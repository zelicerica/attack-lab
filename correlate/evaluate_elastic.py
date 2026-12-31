#!/usr/bin/env python3
"""Sigma, Elastic, or both? The same recordings and the same engine, with the rules swapped.

    evaluate_elastic.py --sigma DIR --elastic DIR --run logs/run-a [--recordings DIR] [--mizan DIR] --out results/elastic.json

Linux only, and with this repository's small EQL runner instead of a real Elastic server. See detect/eql_run.py for its limits.
"""
import argparse, collections, json, os, sys, yaml
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from correlate import evaluate
from correlate.pipeline import Pipeline
from detect import eql_run, kept, readers

HERE = evaluate.HERE; family = lambda t: t.split(".")[0]


def lab(p, folder):
    ips = readers.lab_addresses(yaml.safe_load(open(f"{HERE}/lab/hosts.yml"))); ev = [json.loads(l) for l in open(f"{folder}/events.jsonl")]; al, _, _ = p.alarms(ev, "linux", ips); out = []
    for s in (json.loads(l) for l in open(f"{folder}/steps.jsonl")):
        if s["kind"] != "attack": continue
        hit = [a for a in al if s["start"] - .2 <= a["time"] <= s["end"] + .2 and a["host"] == s["host"] and family(s["technique"]) in {family(t) for t in a["techniques"]}]
        out.append(dict(step=s["step"], technique=s["technique"], name=s["name"], sigma=sorted({a["title"] for a in hit if a.get("source") != "elastic"}), elastic=sorted({a["title"] for a in hit if a.get("source") == "elastic"})))
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); [a.add_argument("--" + x) for x in ("sigma", "elastic", "run", "recordings", "mizan", "out")]; a = a.parse_args()
    rules, left = eql_run.load(a.elastic); out = dict(elastic_rules_used=len(rules), elastic_rules_left_out=dict(left)); print(out)
    sets = dict(sigma=Pipeline(a.sigma), elastic=Pipeline(None, elastic=a.elastic), both=Pipeline(a.sigma, elastic=a.elastic))
    if a.run: out["lab"] = r = lab(sets["both"], a.run); print("lab steps", len(r), "| sigma and our own", sum(bool(x["sigma"]) for x in r), "| elastic", sum(bool(x["elastic"]) for x in r), "| either", sum(bool(x["sigma"] or x["elastic"]) for x in r))
    if a.recordings:
        out["unseen_linux"] = {k: [{x: r.get(x) for x in ("name", "events", "alarms", "attack_seconds")} | dict(kill_chain=any(f["id"] == "kill-chain" for f in r["fired"]), stories=len(r["fired"])) for r in (evaluate.one(p, e, a.recordings) for e in evaluate.entries("unseen", a.recordings) if e["platform"] == "linux") if r.get("events")] for k, p in sets.items()}
        for k, v in out["unseen_linux"].items(): print(k, len(v), "recordings", sum(r["alarms"] for r in v), "alarms", sum(r["kill_chain"] for r in v), "kill chains")
    if a.mizan:
        from correlate.evaluate_mizan import END, SHOW, START
        ev = kept.linux(a.mizan); out["mizan_linux"] = {}
        for k, p in sets.items():
            al, li, _ = p.alarms(ev, "linux", kept.IPS); st = [f for f in p.correlate(al, li).log if f["id"] != "artex"]
            out["mizan_linux"][k] = dict(alarms=len(al), before=[(SHOW(f["time"]), f["id"], f["hosts"]) for f in st if f["time"] < START], during=[(SHOW(f["time"]), f["id"], f["hosts"], f["why"][:160]) for f in st if START <= f["time"] <= END], after=[(SHOW(f["time"]), f["id"], f["hosts"]) for f in st if f["time"] > END])
            print(k, len(al), "alarms,", len(out["mizan_linux"][k]["before"]), "stories before the attack,", len(out["mizan_linux"][k]["during"]), "during; first during:", out["mizan_linux"][k]["during"][:1])
    json.dump(out, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
