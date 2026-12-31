#!/usr/bin/env python3
"""Run every recording in recordings/catalog.yml and write what fired, when, and what did not.

    evaluate.py [--sigma DIR] [--elastic DIR] --recordings DIR --group tune|sibling|unseen [--only NAME] --out results/unseen.json
"""
import argparse, collections, glob, json, os, sys, time, yaml
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from correlate.pipeline import Pipeline
from detect import readers

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FOLDER = {"cam-lds": "zenodo/cam-lds", "attackmate": "zenodo/attackmate-eval", "mordor": "OTRF_Security-Datasets/datasets/compound", "splunk": "splunk_attack_data"}
OLD = {"Defense Evasion": {"stealth", "defense-impairment"}}


def entries(group, rec):
    c = yaml.safe_load(open(f"{HERE}/recordings/catalog.yml")); out = [dict(e, **{k: c["sources"][e["source"]][k] for k in ("platform", "reader")}) for e in c["multi_stage"] if e["group"] == group]
    if group == "sibling":
        have = {e["file"] for e in c["multi_stage"]}
        for f in sorted(glob.glob(f"{rec}/{FOLDER['cam-lds']}/scenario_1_*.zip")):
            if os.path.basename(f) not in have: out.append(dict(name="cam-1-" + os.path.basename(f)[11:-4].replace("_", "-"), source="cam-lds", group=group, file=os.path.basename(f), platform="linux", reader="ait_zip"))
    return out


def one(p, e, rec):
    path = f"{HERE}/{e['file']}" if e["source"] == "lab" else f"{rec}/{FOLDER[e['source']]}/{e['file']}"
    if not os.path.exists(path): return dict(name=e["name"], missing=True)
    ev, truth, ips = getattr(readers, e["reader"])(path); steps = [x for x in truth if x["techniques"]]
    if steps:
        t0, t1 = steps[0]["time"], truth[-1]["time"]; ev = [x for x in ev if t0 - 3600 <= x["time"] <= t1 + 300]
    elif ev: t0, t1 = ev[0]["time"], ev[-1]["time"]
    if not ev: return dict(name=e["name"], empty=True, steps=len(steps))
    al, links, errors = p.alarms(ev, e["platform"], ips); en = p.correlate(al, links)
    want = collections.OrderedDict()
    for x in steps:
        for tac in x["tactics"] or [None]:
            for st in ([tac] if tac else [s.title() for s in sorted(p.stages.of.get(x["techniques"][0], set()))[:1]]): want.setdefault(st, round(x["time"] - t0))
    lv = collections.Counter(a["level"] for a in al)
    chains = [f for f in en.log if f["id"] == "kill-chain"]; last = max(chains, key=lambda f: (len(f["stages"]), f["time"])) if chains else None
    # what the biggest story holds at the end of the recording
    final = en.score(en.alarms(en.story(last["hosts"][0]), al[-1]["time"])) if last else None
    found = set(final["stages"]) if final else set(); hit = {w for w in want if (OLD.get(w) or {w.lower().replace(" ", "-")}) & found}
    return dict(name=e["name"], group=e["group"], platform=e["platform"], events=len(ev), computers=len({x["Computer"] for x in ev}), alarms=len(al), levels=dict(lv), steps=len(steps), attack_seconds=round(t1 - t0) if steps else None,
                fired=[dict(at=round(f["time"] - t0), id=f["id"], hosts=f["hosts"], points=f["points"], stages=f["stages"], strong=f["strong"], why=f["why"][:300]) for f in en.log],
                false_before=[f["id"] for f in en.log if steps and f["time"] < t0], true_stages=list(want), stages_found=sorted(hit), story_hosts=sorted(en.story(last["hosts"][0])) if last else [], final_stages=final["stages"] if final else [],
                final_first={k: round(v - t0) for k, v in final["first"].items()} if final else {}, rule_errors=dict(errors))


def main():
    a = argparse.ArgumentParser(); a.add_argument("--sigma"); a.add_argument("--elastic"); a.add_argument("--recordings", required=True); a.add_argument("--group", required=True); a.add_argument("--only"); a.add_argument("--platform"); a.add_argument("--out", required=True); a = a.parse_args()
    p = Pipeline(a.sigma, elastic=a.elastic); out = []
    for e in entries(a.group, a.recordings):
        if a.platform and e["platform"] != a.platform: continue
        if a.only and a.only != e["name"]: continue
        t = time.time(); r = one(p, e, a.recordings); out.append(r); json.dump(out, open(a.out, "w"), indent=1)
        k = next((f for f in r.get("fired", []) if f["id"] == "kill-chain"), None)
        print(f"{r['name']:28} " + ("missing" if r.get("missing") else "empty" if r.get("empty") else f"{r['events']:7} events {r['alarms']:6} alarms -> {len(r['fired']):2} correlations | kill chain {'at ' + str(k['at']) + ' s' if k else 'NO':10} of {r['attack_seconds']} s | stages {len(r['stages_found'])}/{len(r['true_stages'])} | early {len(r['false_before'])} | {time.time() - t:.0f}s"), flush=True)


if __name__ == "__main__":
    main()
