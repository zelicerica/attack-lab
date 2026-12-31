#!/usr/bin/env python3
"""Is there time to react, and what does reacting by itself cost?

    evaluate_response.py --sigma DIR --recordings DIR [--stix enterprise-attack.json] [--live logs/run-b] --out results/response.json

1. Warning time: six recorded ransomware attacks (CAM-LDS scenario 3). How long between each story and the first locked file?
2. Cost: eight ordinary office networks (AIT Alert Data Set). How often would a computer have been cut off for nothing?
3. Live: a lab run made with run_lab.py --respond. What was stopped, and which honest work broke?
"""
import argparse, collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from correlate import evaluate
from correlate.engine import Stages
from correlate.pipeline import Pipeline
from detect import ait_ads, readers

LOCK = "/lib64/ld-linux-x86-64.so.2 /opt/donotcry encrypt"      # the attack's own step that locks the files (its real name in the recording)


def warning(sigma, rec):
    p = Pipeline(sigma); out = []
    for e in evaluate.entries("tune", rec) + evaluate.entries("sibling", rec):
        if not e["name"].startswith("cam-3"): continue
        ev, truth, ips = getattr(readers, e["reader"])(f"{rec}/{evaluate.FOLDER[e['source']]}/{e['file']}"); s = [x for x in truth if x["techniques"]]; t0 = s[0]["time"]
        ev = [x for x in ev if t0 - 3600 <= x["time"] <= truth[-1]["time"] + 300]; al, li, _ = p.alarms(ev, "linux", ips); lock = next(x["time"] for x in s if x["cmd"].startswith(LOCK)); where = next(x["Computer"] for x in ev if x["kind"] == "process" and "donotcry encrypt" in (x.get("CommandLine") or ""))
        login = next((x["time"] for x in ev if x["kind"] == "login" and x["Outcome"] == "success" and t0 <= x["time"] <= lock), None); st = [f for f in p.correlate(al, li).log if t0 <= f["time"] <= lock]
        named = next((f for f in st if where in f["hosts"]), None)
        out.append(dict(name=e["name"], first_login=round(login - t0) if login else None, locked=round(lock - t0), locked_on=where, first_story=dict(id=st[0]["id"], at=round(st[0]["time"] - t0), hosts=st[0]["hosts"]) if st else None,
                        story_naming_it=dict(id=named["id"], at=round(named["time"] - t0), seconds_left=round(lock - named["time"])) if named else None)); print(out[-1], flush=True)
    return out


def office(rec, stix, minutes=30):
    """A person needs about half an hour to look at a computer and plug it back in. Alarms in that time are not counted again."""
    stages, ids, out = Stages(), ait_ads.renamed(stix), []
    for r in json.load(open(f"{evaluate.HERE}/results/normal_tune.json")) + json.load(open(f"{evaluate.HERE}/results/normal_unseen.json")):
        al, _, steps = ait_ads.read(f"{rec}/zenodo/8263181/ait_ads.zip", r["name"], stages, ids); w = [(x - 60, y + 600) for _, x, y in steps]; last, cuts, hit = {}, 0, set()
        for a in al:
            if a["level"] not in ("medium", "high", "critical") or any(x <= a["time"] <= y for x, y in w): continue
            hit.add(a["host"])
            if a["time"] - last.get(a["host"], -1e18) > minutes * 60: cuts += 1; last[a["host"]] = a["time"]
        out.append(dict(name=r["name"], days=r["days"], computers=r["computers"], cut_on_every_medium_alarm=cuts, computers_hit=len(hit), cut_on_full_story_for_nothing=sum(f["during"] is None for f in r["fired"] if f["id"] == "kill-chain"), attack_caught=bool(r["kill_chain"]))); print(out[-1], flush=True)
    return out


def live(folder):
    r = json.load(open(f"{folder}/response.json")); st = [json.loads(l) for l in open(f"{folder}/steps.jsonl")]; a = [s for s in st if s["kind"] == "attack"]; n = [s for s in st if s["kind"] == "normal"]
    return dict(response=r, attack_steps=len(a), attack_steps_stopped=sum("No route to host" in s["out"] or s["exit"] == 124 and s["end"] - s["start"] > 35 and s["step"] != "a15" for s in a), honest_steps=len(n), honest_steps_failed=collections.Counter(s["name"] for s in n if s["exit"]))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--sigma"); a.add_argument("--recordings"); a.add_argument("--stix"); a.add_argument("--live"); a.add_argument("--out", required=True); a = a.parse_args(); out = {}
    if a.sigma and a.recordings: out["warning"] = warning(a.sigma, a.recordings)
    if a.stix and a.recordings: out["office"] = office(a.recordings, a.stix)
    if a.live: out["live"] = live(a.live); print(out["live"])
    json.dump(out, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
