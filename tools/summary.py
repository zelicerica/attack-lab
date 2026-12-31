#!/usr/bin/env python3
"""Turn results/*.json into results/README.md, so the numbers in the write-up always come from the runs."""
import collections, json, os
R = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results"); J = lambda n: json.load(open(f"{R}/{n}.json")) if os.path.exists(f"{R}/{n}.json") else []
t = ["# Results", "", "Made by `tools/summary.py` from the files in this folder.", ""]


def runs(title, note, name):
    d = [r for r in J(name) if not r.get("missing") and not r.get("empty")]
    if not d: return
    k = [r for r in d if any(f["id"] == "kill-chain" for f in r["fired"])]
    t.extend([f"## {title}", "", note, "", f"**Kill chain fired on {len(k)} of {len(d)}.**", "", "| Recording | Events | Alarms | Kill chain | Attack lasted | Stages found | Fired before the attack |", "|---|---|---|---|---|---|---|"])
    for r in d:
        f = next((f for f in r["fired"] if f["id"] == "kill-chain"), None); lab = bool(r["steps"])
        t.append(f"| {r['name']} | {r['events']:,} | {r['alarms']:,} | {('after ' + str(round(f['at'])) + ' s' if lab else 'yes') if f else 'no'} | {str(r['attack_seconds']) + ' s' if lab else 'no step labels'} | {str(len(r['stages_found'])) + ' of ' + str(len(r['true_stages'])) if lab else ''} | {len(r['false_before']) if lab else ''} |")
    t.append("")


runs("Tuning recordings", "Used to write the rules, so these prove little.", "tune")
runs("Other versions of the tuning attacks", "The same attacks with other steps swapped in. An easier test.", "sibling")
runs("Recordings opened after the first freeze: version 1", "The first honest test. On three Linux recordings the kill chain fired on machine set-up instead of the attack: attackmate-privesc, caldera-privesc and caldera-lateral-ssh.", "unseen")
runs("The same recordings with version 2", "Version 2 counts set-up work less. It was adjusted after looking at these, so this is no longer an unseen test.", "unseen_v2")
c = [r for r in J("casino") if not r.get("empty")]
if c:
    lab = [r for r in c if r["labels"]]; un = [r for r in c if not r["labels"]]
    has = lambda r, i, w: any(f["id"] == i and f["when"] == w for f in r["fired"]); any_ = lambda r, w: any(f["when"] == w for f in r["fired"])
    t += ["## CasinoLimit: people attacking, version 2, unseen", "", f"{len(lab)} networks with labeled attack steps and {len(un)} without any label. {sum(r['events'] for r in c):,} events and {sum(r['alarms'] for r in c):,} alarms.", "",
          "| | Networks | Any story | Kill chain |", "|---|---|---|---|"]
    for a, b, n in ((1, 9, "1 to 9 labeled steps"), (10, 29, "10 to 29"), (30, 10**6, "30 or more")):
        g = [r for r in lab if a <= r["labels"] <= b]; t.append(f"| {n} | {len(g)} | {sum(any_(r, 'during') for r in g)} | {sum(has(r, 'kill-chain', 'during') for r in g)} |")
    t.append(f"| no labeled steps | {len(un)} | {sum(bool(r['fired']) for r in un)} | {sum(any(f['id'] == 'kill-chain' for f in r['fired']) for r in un)} |")
    t += ["", f"Networks with a story more than 5 minutes before the first labeled step: {sum(any_(r, 'before') for r in lab)}. More than an hour after the last one: {sum(any_(r, 'after') for r in lab)}.", ""]
n = J("normal_unseen") + J("normal_tune")
if n:
    t += ["## Days of ordinary office work (AIT Alert Data Set)", "", "The first six networks were not used for tuning, but all eight ran the same attack script.", "", "| Network | Days | Alarms outside the attack | Alarms during it | Real stories | False stories | Kill chain fired during |", "|---|---|---|---|---|---|---|"]
    for r in n: t.append(f"| {r['name']} | {r['days']} | {r['alarms'] - r['alarms_in_attack']:,} | {r['alarms_in_attack']:,} | {r['real']} | {r['false']} | {str(r['kill_chain']).replace('_', ' ')} |")
    t.append("")
open(f"{R}/README.md", "w").write("\n".join(t)); print("\n".join(t))
