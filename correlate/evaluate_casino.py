#!/usr/bin/env python3
"""CasinoLimit: people attacking a small network in a hacking contest, one copy of the network per team.

    evaluate_casino.py --zip syslogs.zip --labels syslogs_labels.zip --sigma DIR --out results/casino.json [--part 0/2]
"""
import argparse, collections, json, os, sys, zipfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from correlate.pipeline import Pipeline
from detect import readers


def main():
    a = argparse.ArgumentParser(); [a.add_argument("--" + x, required=True) for x in ("zip", "labels", "sigma", "out")]; a.add_argument("--part", default="0/1"); a.add_argument("--done", help="results file of runs to skip"); a = a.parse_args()
    k, n = map(int, a.part.split("/")); names = sorted({x.split("/")[1] for x in zipfile.ZipFile(a.zip).namelist() if x.count("/") > 1} - ({r["name"] for r in json.load(open(a.done))} if a.done else set()))[k::n]
    p = Pipeline(a.sigma); out = []
    for name in names:
        ev, truth, ips = readers.casino(a.zip, a.labels, name)
        if not ev: out.append(dict(name=name, empty=True)); continue
        al, li, _ = p.alarms(ev, "linux", ips); en = p.correlate(al, li); t0 = ev[0]["time"]; h = lambda t: round((t - t0) / 3600, 3)
        a0, a1 = (truth[0]["time"], truth[-1]["time"]) if truth else (None, None)
        def when(t): return "no labels" if a0 is None else "before" if t < a0 - 300 else "during" if t <= a1 + 3600 else "after"
        out.append(dict(name=name, hours=h(ev[-1]["time"]), computers=len({e["Computer"] for e in ev}), events=len(ev), alarms=len(al), levels=dict(collections.Counter(x["level"] for x in al)), labels=len(truth), techniques=sorted({x["techniques"][0] for x in truth}), attack_hours=[h(a0), h(a1)] if truth else None,
                        fired=[dict(hour=h(f["time"]), id=f["id"], hosts=f["hosts"], when=when(f["time"]), points=f["points"], stages=f["stages"], strong=f["strong"], why=f["why"][:240]) for f in en.log]))
        json.dump(out, open(a.out, "w"), indent=1)
        print(name, len(ev), len(al), len(truth), [(f["id"], f["when"]) for f in out[-1]["fired"]], flush=True)


if __name__ == "__main__":
    main()
