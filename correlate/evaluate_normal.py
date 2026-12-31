#!/usr/bin/env python3
"""Days of ordinary office work with one short attack: how many stories are real, and how many are false?

    evaluate_normal.py --zip ait_ads.zip --stix enterprise-attack-20.2.json --out results/normal.json fox harrison ...
"""
import argparse, collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from correlate.engine import Stages
from correlate.pipeline import Pipeline
from detect import ait_ads


class P: pass


def main():
    a = argparse.ArgumentParser(); a.add_argument("--zip", required=True); a.add_argument("--stix", required=True); a.add_argument("--out", required=True); a.add_argument("names", nargs="+"); a = a.parse_args()
    P.stages = Stages(); ids = ait_ads.renamed(a.stix); out = []
    for n in a.names:
        al, li, steps = ait_ads.read(a.zip, n, P.stages, ids); en = Pipeline.correlate(P, al, li); t0 = al[0]["time"]
        def during(t): return next((s for s, x, y in steps if x - 60 <= t <= y + 600), None)
        fired = [dict(hour=round((f["time"] - t0) / 3600, 2), id=f["id"], hosts=f["hosts"], during=during(f["time"]), stages=f["stages"], points=f["points"], why=f["why"][:200]) for f in en.log]
        w = [(x - 60, y + 600) for _, x, y in steps]
        r = dict(name=n, days=round((al[-1]["time"] - t0) / 86400, 2), computers=len({x["host"] for x in al}), alarms=len(al), alarms_in_attack=sum(any(x <= z["time"] <= y for x, y in w) for z in al), levels=dict(collections.Counter(x["level"] for x in al)),
                 steps=[(s, round((x - t0) / 3600, 2), round((y - t0) / 3600, 2)) for s, x, y in steps], fired=fired, real=sum(f["during"] is not None for f in fired), false=sum(f["during"] is None for f in fired), kill_chain=next((f["during"] for f in fired if f["id"] == "kill-chain" and f["during"]), None))
        out.append(r); json.dump(out, open(a.out, "w"), indent=1)
        print(f"{n:16} {r['days']:5} days {r['alarms']:7} alarms -> {len(fired)} stories: {r['real']} real, {r['false']} false; kill chain fired during: {r['kill_chain']}", flush=True)


if __name__ == "__main__":
    main()
