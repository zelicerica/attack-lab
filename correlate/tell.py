#!/usr/bin/env python3
"""Tell the story of one lab run, in the order it happened.

    tell.py --run logs/run-a --rules ../rules [--elastic] [--all]

Shows every new strong alarm on every computer, and the moment each story fired. --all also shows the weak alarms.
"""
import argparse, collections, json, os, sys, yaml
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from correlate.pipeline import Pipeline
from detect import readers

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); STRONG = ("medium", "high", "critical")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); p.add_argument("--run", required=True); p.add_argument("--rules", default="../rules"); p.add_argument("--elastic", action="store_true", help="use Elastic's rules as well"); p.add_argument("--all", action="store_true"); a = p.parse_args()
    ips = readers.lab_addresses(yaml.safe_load(open(f"{HERE}/lab/hosts.yml"))); ev = [json.loads(l) for l in open(f"{a.run}/events.jsonl")]; t0 = ev[0]["time"]
    pipe = Pipeline(f"{a.rules}/sigma", elastic=f"{a.rules}/detection-rules" if a.elastic else None); al, li, _ = pipe.alarms(ev, "linux", ips); log = pipe.correlate(al, li).log
    print(f"{len(ev):,} events, {len(al):,} alarms, {len(log)} stories\n\nTime in seconds since the recording began. * marks a strong alarm.\n"); seen = set()
    rows = [(x["time"], 0, x) for x in al] + [(f["time"], 1, f) for f in log]
    for t, story, x in sorted(rows, key=lambda r: r[:2]):
        if story:
            print(f"\n{t - t0:7.1f}  >>> {x['title'].upper()} on {', '.join(x['hosts'])}: {x['points']} points, {len(x['stages'])} stages, {len(x['strong'])} of them strong\n             {x['why'][:200]}\n"); continue
        if (x["host"], x["rule"]) in seen or not a.all and x["level"] not in STRONG: continue
        seen.add((x["host"], x["rule"])); print(f"{t - t0:7.1f}  {'*' if x['level'] in STRONG else ' '} {x['host']:8} {x['level']:13} {x['title'][:62]:62} {', '.join(sorted(x['stages']))[:60]}")
    n = collections.Counter(x["host"] for x in al); print("\nAlarms per computer:", ", ".join(f"{h} {c}" for h, c in n.most_common()), "\nThe loudest computer is not always the guilty one." if n else "")


if __name__ == "__main__":
    main()
