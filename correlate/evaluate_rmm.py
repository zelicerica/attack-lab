#!/usr/bin/env python3
"""Does the remote-control tool guard see the tools, and does it stay quiet otherwise?

    evaluate_rmm.py --lolrmm DIR --rmm-logs attack_data/datasets/attack_techniques/T1219 --windows DIR --out results/rmm.json

--rmm-logs: Splunk's recordings of real tools (one folder each). --windows: Security-Datasets by Open Threat Research.
For comparison it also counts what a plain match on the listed file names would have raised.
"""
import argparse, collections, glob, json, os, sys, yaml
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detect import kept, readers, rmm


def plain_names(lolrmm):
    out = {}
    for f in glob.glob(f"{lolrmm}/yaml/*.y*ml"):
        d = yaml.safe_load(open(f, encoding="utf-8")); det = d.get("Details") or {}
        for p in [q.get(k) for q in det.get("PEMetadata") or [] if isinstance(q, dict) for k in ("Filename", "OriginalFileName")] + (det.get("InstallationPaths") or []):
            b = rmm.base(p)
            if b.endswith(".exe") and "*" not in b and "<" not in b: out.setdefault(b, d["Name"])
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); [a.add_argument("--" + x, required=x in ("lolrmm", "out")) for x in ("lolrmm", "rmm-logs", "windows", "mizan", "out")]; a = a.parse_args()
    g = rmm.Guard(a.lolrmm); names = plain_names(a.lolrmm); out = dict(tools_on_the_list=len(g.tools), tools=[], other=dict(events=0, computers=0, alarms={}, plain_matches=0, plain_computers=0, plain_names={})); seen, plain, al = set(), collections.Counter(), collections.Counter(); where = set()
    for d in sorted(x for r in (a.rmm_logs or "").split(",") if r for x in glob.glob(f"{r}/*/") or [r]):
        ev = readers.splunk_xml(d)[0]; x = g.alarms(ev); crit = [z for z in x if z["level"] == "critical"]
        if ev: out["tools"].append(dict(recording=os.path.basename(d.rstrip("/")), events=len(ev), found=sorted({z["tool"] for z in crit}), first=crit[0]["title"] if crit else None)); print(out["tools"][-1])
    def others():
        for f in sorted(glob.glob(f"{a.windows}/**/*.zip", recursive=True) + glob.glob(f"{a.windows}/**/*.tar.gz", recursive=True)) if a.windows else []:
            try: yield readers.windows_json(f)[0]
            except Exception: continue
        for n in kept.CHANNEL if a.mizan else []: yield list(kept.windows(a.mizan, n))
    for ev in others():
        out["other"]["events"] += len(ev); seen |= {e["Computer"] for e in ev}
        for z in g.alarms(ev): al[z["level"]] += 1
        for e in ev:
            b = rmm.base(e.get("Image") or e.get("NewProcessName")) if e.get("EventID") in (1, 4688) else None
            if b in names: plain[b] += 1; where.add(e["Computer"])
    out["other"].update(computers=len(seen), alarms=dict(al), plain_matches=sum(plain.values()), plain_computers=len(where), plain_names=dict(plain.most_common(8))); print(out["other"]); json.dump(out, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
