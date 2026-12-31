#!/usr/bin/env python3
"""A story fired. Before anybody unplugs a computer, ask what each clue is worth.

    case_file.py --run logs/run-a --rules ../rules --out case.md

For every strong clue in a story this asks Michael Haag's Security-Detections-MCP three things:
  1. What does the rule's own author say about innocent causes?
  2. Who else has a rule for the same technique (Splunk, Elastic), so there is a second opinion?
  3. Do Elastic's rules already make an exception for the program behind this clue?
It then says who was at the keyboard. The person reading the case file decides.
"""
import argparse, collections, datetime as dt, json, os, re, shlex, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ask.client import Server, detections
from detect.eql_run import exceptions

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG = ("medium", "high", "critical")
MAINTENANCE = re.compile(r"admin|install|package|legitimate|updat|developer|maint|deploy|expected|script|cloud|container|software", re.I)
PATHS = re.compile(r"/[\w.+/-]{6,}")


def clues(alarms, story, hours=24):
    """The first strong alarm of each kind behind a story."""
    seen = {}
    for a in alarms:
        if a["host"] in story["hosts"] and story["time"] - hours * 3600 <= a["time"] <= story["time"] and a["level"] in STRONG: seen.setdefault((a["host"], a["rule"]), a)
    return sorted(seen.values(), key=lambda a: a["time"])


def folders(a):
    """Folders that say which product is at work: /opt/Elastic, /var/lib/waagent, /opt/microsoft/mdatp ..."""
    text = " ".join((a["detail"], a.get("started_by", ""), a.get("line", ""))); out = collections.OrderedDict()
    for p in PATHS.findall(text):
        q = p.split("/")
        if q[1] in ("opt", "var", "usr") and len(q) > 3 and q[2] not in ("bin", "sbin"): out["/".join(q[:4])] = 1
        elif q[1] in ("opt", "var"): out["/".join(q[:3])] = 1
    return [x for x in out if x not in ("/var/lib", "/usr/lib", "/usr/local", "/usr/share", "/var/log", "/var/tmp")]


KINDS = dict(sigma="Sigma", splunk_escu="Splunk ESCU", elastic="Elastic", kql="KQL", sublime="Sublime", crowdstrike_cql="CrowdStrike CQL")      # the six kinds of rules in Michael's server


def ask(server, a, cache):
    """What does the server know about this clue?"""
    r = server.tool("get_by_id", id=a["rule"]) if len(a["rule"]) == 36 else {}
    r = r if isinstance(r, dict) and "error" not in r else {}
    notes = [n.strip() for n in r.get("falsepositives") or [] if n.strip() and n.strip().lower() not in ("unknown", "none")]
    others = collections.Counter(); excuse = []
    for t in a["techniques"]:
        if t not in cache:
            got = server.tool("list_by_mitre", technique_id=t, limit=400); cache[t] = got.get("detections", got) if isinstance(got, dict) else got
        for x in cache[t]:
            if x["id"] == a["rule"]: continue
            others[KINDS.get(x["source_type"], x["source_type"])] += 1
            if x["source_type"] == "elastic":
                if ("q", x["id"]) not in cache: cache[("q", x["id"])] = exceptions((server.tool("get_by_id", id=x["id"]) or {}).get("query") or "")
                excuse += [(f, x["name"]) for f in folders(a) if any(f in e for e in cache[("q", x["id"])])]
    return dict(author=r.get("author") or "", source=r.get("source_type") or a.get("source", ""), notes=notes, warns=any(MAINTENANCE.search(n) for n in notes), others=dict(others), excuse=sorted(set(excuse)))


def write(story, rows, start, when):
    n = len(rows); warns = sum(k["warns"] for _, k in rows); exc = sum(bool(k["excuse"]) for _, k in rows); people = collections.Counter(a.get("user") or "?" for a, _ in rows)
    out = [f"# Case: {story['title']} on {', '.join(story['hosts'])}", "", f"Fired at **{when(story['time'])}** with {story['points']} points and {len(story['stages'])} stages.", "",
           "## Before you cut anything off", "", f"- **{n}** strong clues came before the alarm.", f"- For **{warns}** of them the rule's own author names an ordinary cause.", f"- For **{exc}** of them an Elastic rule for the same technique already makes an exception for the product at work.",
           "- Who was at the keyboard: " + ", ".join(f"**{u}** ({c})" for u, c in people.most_common()) + ".", "", "## The clues", ""]
    for i, (a, k) in enumerate(rows, 1):
        out += [f"### {i}. {a['title']}", "", f"{when(a['time'])} on {a['host']}, as {a.get('user') or '?'}. Level: {a['level']}. Techniques: {', '.join(a['techniques']) or 'none given'}.", "", "```", a["detail"], "```", ""]
        if a.get("started_by"): out += [f"Started by: `{a['started_by'][:140]}`", ""]
        out += [f"- The author says about innocent causes: {'; '.join(k['notes']) if k['notes'] else 'nothing. Be careful: that is a gap in the rule, not a sign of guilt.'}",
                "- Other rules for this technique: " + (", ".join(f"{c} from {s}" for s, c in sorted(k["others"].items())) or "none")]
        out += [f"- Elastic already ignores `{f}` in \"{t}\"" for f, t in k["excuse"][:3]] + [""]
    return "\n".join(out) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run", required=True, help="a lab run with events.jsonl in it"); p.add_argument("--rules", required=True, help="the folder made by tools/fetch_rules.sh")
    p.add_argument("--server", default="npx -y security-detections-mcp@3.3.4"); p.add_argument("--db", default="logs/detections.db"); p.add_argument("--out", default="case.md"); a = p.parse_args()
    import yaml
    from correlate.pipeline import Pipeline
    from detect import readers
    ips = readers.lab_addresses(yaml.safe_load(open(f"{HERE}/lab/hosts.yml"))); ev = [json.loads(l) for l in open(f"{a.run}/events.jsonl")]
    pipe = Pipeline(f"{a.rules}/sigma"); al, li, _ = pipe.alarms(ev, "linux", ips); log = pipe.correlate(al, li).log
    story = next((f for f in log if f["id"] == "kill-chain"), log[0] if log else None)
    if not story: raise SystemExit("No story fired in this run, so there is no case to write.")
    server = Server(shlex.split(a.server), detections(a.rules, f"{HERE}/detect/rules", a.db)); st = server.tool("get_stats"); print(f"The server has read {st['total']:,} rules: " + ", ".join(f"{st[k]:,} {n}" for k, n in KINDS.items() if st.get(k)))
    cache = {}; rows = [(c, ask(server, c, cache)) for c in clues(al, story)]; server.close(); t0 = ev[0]["time"]
    open(a.out, "w").write(write(story, rows, t0, lambda t: f"{t - t0:.0f} s")); print("Wrote", a.out)


if __name__ == "__main__":
    main()
