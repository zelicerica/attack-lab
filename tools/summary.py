#!/usr/bin/env python3
"""Turn results/*.json into results/README.md, so the numbers in the write-up always come from the runs."""
import collections, json, os
R = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results"); J = lambda n: json.load(open(f"{R}/{n}.json")) if os.path.exists(f"{R}/{n}.json") else []
t = ["# Results", "", "Made by `tools/summary.py` from the files in this folder.", ""]


def runs(title, note, name):
    d = [r for r in J(name) if not r.get("missing") and not r.get("empty")]
    if not d: return
    k = [r for r in d if any(f["id"] == "kill-chain" for f in r["fired"])]
    t.extend([f"## {title}", "", *([note, ""] if note else []), f"**Kill chain fired on {len(k)} of {len(d)}.**", "", "| Recording | Events | Alarms | Kill chain | Attack lasted | Stages found | Fired before the attack |", "|---|---|---|---|---|---|---|"])
    for r in d:
        f = next((f for f in r["fired"] if f["id"] == "kill-chain"), None); lab = bool(r["steps"])
        t.append(f"| {r['name']} | {r['events']:,} | {r['alarms']:,} | {('after ' + str(round(f['at'])) + ' s' if lab else 'yes') if f else 'no'} | {str(r['attack_seconds']) + ' s' if lab else 'no step labels'} | {str(len(r['stages_found'])) + ' of ' + str(len(r['true_stages'])) if lab else ''} | {len(r['false_before']) if lab else ''} |")
    t.append("")


runs("Tuning recordings", "Used to write the rules, so these prove little.", "tune")
runs("Other versions of the tuning attacks", "The same attacks with other steps swapped in. An easier test.", "sibling")
runs("Other versions of the tuning attacks, version 2", "", "sibling_v2")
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
m, m1, ck = J("artex_mizan_improved"), J("artex_mizan_first"), J("artex_check")
if m:
    hosts = lambda j, d: [(x["at"], x["hosts"][0]) for x in j["stories"] if x["id"] == "artex" and x["during"] == d]
    t += ["## ARTEX: an AI agent that attacks by itself", "", "The Mizan Chain recording (Renzon Cruz, CC BY-NC 4.0): one ARTEX attack on a 15-computer company, 6 December 2026, 18:46 to 00:01 UTC. " + f"{sum(m['events'].values()):,} events after leaving out exact repeats, {m['alarms']:,} alarms. The rest of the recording, about 59 hours, is building the network and normal work.", "",
          "The first run used rules written before these logs were opened (tag `frozen-3`). The author's own write-up of the attack had been read, so this is not a perfectly blind test. The improved rules were written after seeing the logs, so the second column shows what is possible, not a test.", "",
          "| Computer | First run | Improved rules |", "|---|---|---|"]
    a, b = {h: x for x, h in reversed(hosts(m1, True))}, {h: x for x, h in reversed(hosts(m, True))}
    t += [f"| {h} | {a.get(h, 'no')[3:] if h in a else 'no'} | {b[h][3:] if h in b else 'no'} |" for h in sorted(set(a) | set(b), key=lambda h: b.get(h, "z"))]
    t += ["", f"ARTEX stories outside the attack: {len(hosts(m1, False))} in the first run, {len(hosts(m, False))} with the improved rules.", ""]
    k = [x for x in m1["stories"] if x["id"] == "kill-chain"]
    t += [f"**The general kill chain did badly here.** In the first run it fired {sum(not x['during'] for x in k)} times before the attack began, on computers that were being built: installing security tools, changing log settings and planting the holes for the exercise all look like an attack. Windows set-up work is not recognised yet.", ""]
if ck:
    t += ["Splunk's own ARTEX test logs, and other attacks where the ARTEX rules should stay quiet (the rules were adjusted on the Splunk logs):", "", "| Recording | Made by ARTEX | Events | ARTEX story |", "|---|---|---|---|"]
    t += [f"| {r['name']} | {'yes' if r['artex'] else 'no'} | {r['events']:,} | {'yes' if r['artex_story'] else 'one weak sign only' if r['marks'] else 'no'} |" for r in ck] + [""]
v = J("coverage")
if v:
    n = collections.Counter(k[0] for r in v for k in r["kinds"]); common = {k for k, c in n.items() if c >= len(v) / 2}      # raised in most tests: the recording set-up itself
    own = [(r["technique"], [k for k in r["kinds"] if k[0] not in common]) for r in v]; base = lambda x: x.split(".")[0]
    lines = [("An alarm that names the exact technique", sum(any(x in k[3] for k in ks) for x, ks in own)), ("An alarm in the right technique family", sum(any(base(t) == base(x) for k in ks for t in k[3]) for x, ks in own)), ("Any alarm of its own", sum(bool(ks) for _, ks in own))]
    t += ["## One attack technique at a time", "", f"{len(v)} small tests ({sum(r['by'] == 'atomic' for r in v)} from Atomic Red Team, {sum(r['by'] == 'caldera' for r in v)} from Caldera) covering {len({r['technique'] for r in v})} techniques. Some tests may simply not have worked when they were recorded. {len(common)} kinds of alarm fired in at least half of all tests, because of how the recordings were made, and are not counted.", ""]
    t += [f"- {a}: {c} ({c / len(v):.0%})" for a, c in lines] + [""]
open(f"{R}/README.md", "w").write("\n".join(t)); print("\n".join(t))
