"""ARTEX rules on Splunk's own ARTEX test logs, and on other attacks where they should stay quiet.
Usage: evaluate_artex.py SIGMA SPLUNK_ATTACK_DATA OTRF_SECURITY_DATASETS OUT.json"""
import collections, glob, json, os, sys
sys.path.insert(0, __file__.rsplit("/", 2)[0])
from correlate.pipeline import Pipeline
from detect import readers, web

OTHER = ["LSASS_campaign_0*/*lsass_memory_dump.zip", "apt29/day1/apt29_evals_day1_manual.zip", "apt29/day2/apt29_evals_day2_manual.zip", "windows/apt3/*.tar.gz"]


def main():
    sigma, splunk, otrf, out = sys.argv[1:5]; p = Pipeline(sigma); rows = []
    def one(name, artex, ev, ips, platform):
        al, li, bad = p.alarms(ev, platform, ips); en = p.correlate(al, li); mine = [a for a in al if a.get("family") == "artex"]
        rows.append(dict(name=name, artex=artex, events=len(ev), alarms=len(al), marks=[[k, n] for k, n in collections.Counter(a["title"] for a in mine).items()], artex_story=[f["hosts"] for f in en.log if f["id"] == "artex"], kill_chain=[f["hosts"] for f in en.log if f["id"] == "kill-chain"], errors=dict(bad)))
        r = rows[-1]; print(("ARTEX " if artex else "other ") + name, r["events"], "events | marks", r["marks"], "| ARTEX story", r["artex_story"], "| kill chain", len(r["kill_chain"]), r["errors"] or "", flush=True); json.dump(rows, open(out, "w"), indent=1)
    d = f"{splunk}/datasets/emerging_threats/artex"; ev, _, ips = readers.splunk_xml(d); one("Windows logs", True, ev, ips, "windows")
    for f in sorted(glob.glob(f"{d}/artex_apache*.log") + glob.glob(f"{d}/artex_nginx*.log") + glob.glob(f"{d}/artex_zeek*.log")): one(os.path.basename(f)[6:-4].replace("_", " "), True, web.read(f), {}, "web")
    ev, _, ips = readers.splunk_xml(f"{splunk}/datasets/apt_simulations/ActiveMQ_exploit_Lockbit_Ransomware"); one("ActiveMQ and LockBit (Splunk)", False, ev, ips, "windows")
    for g in OTHER:
        for f in sorted(glob.glob(f"{otrf}/datasets/compound/{g}")): ev, _, ips = readers.windows_json(f); one(os.path.basename(f).split(".")[0].replace("_", " "), False, ev, ips, "windows")


if __name__ == "__main__": main()
