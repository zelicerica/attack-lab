#!/usr/bin/env python3
"""The Loudest Machine Was Innocent: count 2,725 alarms, then turn them into points.

What it does, in the order of the video:
  1. reads a recorded practice attack on four Windows computers (Security Datasets, APT29 day 1)
  2. asks every public Sigma rule for Windows: did you see your pattern?
  3. counts alarms for each computer (the loud way)
  4. counts each kind of alarm once and gives it points (the quiet way)
  5. draws a line, and says which computers cross it and when

Run it from the top folder of this repo:
  python3 first-video/points.py --recording ../recordings/apt29_evals_day1_manual.zip --sigma ../rules/sigma

Change the two settings below, or pass --line, and watch what happens to the answer.
"""
import argparse, collections, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from detect import readers, sigma_run

POINTS = {"informational": 1, "low": 5, "medium": 15, "high": 40, "critical": 40}   # points for one kind of alarm
LINES = (100, 200)                                                                  # the bell rings at this many


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--recording", required=True); a.add_argument("--sigma", required=True)
    a.add_argument("--line", type=int, nargs="*", default=LINES); a.add_argument("--clues", action="store_true", help="also print every clue")
    a = a.parse_args()

    events, _, _ = readers.windows_json(a.recording, keep_dashes=True); start = events[0]["time"]
    rules, bad = sigma_run.load([f"{a.sigma}/rules/windows"], "windows")
    print(f"{len(events):,} log lines, {(events[-1]['time'] - start) / 60:.0f} minutes, {len(rules):,} rules")
    hits, _ = sigma_run.run(events, rules)

    alarms = collections.Counter(events[n]["Computer"] for _, n in hits); levels = collections.Counter(rules[r]["level"] for r, _ in hits)
    print(f"{len(hits):,} alarms from {len({r for r, _ in hits})} different rules:", ", ".join(f"{n:,} {l}" for l, n in levels.most_common()))

    first = {}                                                # (computer, rule) -> when that rule first rang there
    for r, n in hits:
        k = (events[n]["Computer"], r); first[k] = min(first.get(k, 1e18), events[n]["time"] - start)
    print(f"\n{'computer':<12}{'alarms':>8}{'kinds':>7}{'points':>8}   " + "".join(f"crosses {l:<10}" for l in a.line))
    for c in sorted(alarms, key=lambda c: -alarms[c]):
        clues = sorted((t, r) for (h, r), t in first.items() if h == c); total, crossed = 0, {}
        for t, r in clues:
            total += POINTS[rules[r]["level"]]
            for l in a.line: total >= l and crossed.setdefault(l, t)
        print(f"{c:<12}{alarms[c]:>8,}{len(clues):>7}{total:>8,}   " + "".join(f"{('%d:%02d' % divmod(int(crossed[l]), 60)) if l in crossed else 'never':<18}" for l in a.line))
        if a.clues:
            for t, r in clues: print(f"    {int(t) // 60:>3}:{int(t) % 60:02d}  +{POINTS[rules[r]['level']]:<3} {rules[r]['title']}")
    top = collections.Counter((events[n]["Computer"], rules[r]["title"], rules[r]["level"]) for r, n in hits).most_common(5)
    print("\nThe noisiest alarms:"); [print(f"  {n:>5,}  {c:<10} {t} ({l})") for (c, t, l), n in top]


if __name__ == "__main__": main()
