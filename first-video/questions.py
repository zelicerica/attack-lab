#!/usr/bin/env python3
"""The Loudest Machine Was Innocent: the questions put to Michael Haag's server, one by one.

In the video an AI agent (Claude) asks these. Here a script asks them, so you can see the exact question, the exact
answer and the time it took. The server runs on your computer and needs no account.

Run it from the top folder of this repo:
  python3 first-video/questions.py --rules ../rules
"""
import argparse, os, pathlib, sys, tempfile, time, yaml
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from ask.client import Server, detections

ALARM = "DelegateExecute"          # the alarm we want to understand


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--rules", required=True, help="the folder made by tools/fetch_rules.sh"); a.add_argument("--version", default="3.3.4")
    a = a.parse_args(); db = os.path.join(tempfile.mkdtemp(), "detections.db")
    env = detections(a.rules, "detect/rules", db)
    env = {k: v for k, v in env.items() if k != "ELASTIC_PATHS"}; env["SIGMA_PATHS"] = ",".join(env["SIGMA_PATHS"].split(",")[:2])      # the collections used in the first video
    t = time.time(); s = Server(["npx", "-y", f"security-detections-mcp@{a.version}"], env)

    def ask(tool, **args):
        t = time.time(); r = s.tool(tool, **args); print(f"\n> {tool} {args}   ({(time.time() - t) * 1000:.0f} ms)"); return r
    n = 0
    while True:                                               # the server reads the rules after it has started
        r = s.tool("get_stats"); m = r.get("total", 0) if isinstance(r, dict) else 0
        if m and m == n: break
        n = m; time.sleep(1)
    print(f"The server read {n:,} rules in about {time.time() - t:.0f} seconds.")

    r = ask("search", query=ALARM, limit=10)
    for d in r["detections"]: print("   ", d["name"], "|", d.get("severity"), "|", ", ".join(d.get("mitre_ids") or []))
    rule = next(d for d in r["detections"] if ALARM in d["name"]); tech = rule["mitre_ids"][0]
    print(f"\n  What the rule looks for:\n      " + rule["query"].strip().replace("\n", "\n      "))
    text = ask("get_raw_yaml", id=rule["id"]); text = text if isinstance(text, str) else str(text.get("yaml") or text.get("raw_yaml") or text)
    y = yaml.safe_load(text)
    print("    in words:       ", y["description"]); print("    ordinary causes:", y.get("falsepositives")); print("    practise it with:", [f"{x['type']}: {x.get('name')} ({x.get('technique')})" for x in y.get("simulation") or []])
    print("   ", ask("get_technique_count", technique_id=tech))
    r = ask("search", query="Alternate PowerShell Hosts", limit=5)
    for d in r["detections"][:3]: print("   ", d["name"], "| ordinary causes:", d.get("falsepositives") or d.get("false_positives"))
    s.close()


if __name__ == "__main__": main()
