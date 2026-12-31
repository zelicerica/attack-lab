"""Recording -> events -> alarms -> correlations."""
import bisect, collections, os, re, sys, yaml
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detect import eql_run, readers, rmm, sigma_run, web
from correlate.engine import Engine, Stages

LOGIN = dict(guess=("Many wrong passwords from one place", "medium", ["credential-access"], ["T1110"]),
             after=("A login worked after many wrong passwords", "high", ["initial-access"], ["T1078", "T1110"]),
             inside=("A login from a computer inside, after many wrong passwords", "high", ["lateral-movement"], ["T1021", "T1110"]))


def recent(times, since):
    """How many of these times (in order) are later than since?"""
    return len(times) - bisect.bisect_right(times, since)


def login_alarms(events, ips, tries=5, minutes=30):
    """Alarms and links that come from logins. ips: address -> name of the computers that are ours."""
    bad, links, out = collections.defaultdict(list), [], []
    for e in events:
        if e["kind"] == "login": src, dst, ok, user = e["SourceIp"], e["Computer"], e["Outcome"], e["User"]
        elif e["kind"] == "windows" and e.get("Channel") == "Security" and e["EventID"] in (4624, 4625) and str(e.get("LogonType")) in ("3", "10"):
            src, dst, ok, user = str(e.get("IpAddress", "")).replace("::ffff:", ""), e["Computer"], "success" if e["EventID"] == 4624 else "failure", e.get("TargetUserName", "")
            if str(user).endswith("$") or src in ("", "::1", "127.0.0.1"): continue
        else: continue
        k = (src, dst); inside = ips.get(src)
        if ok == "failure":
            bad[k].append(e["time"])
            if recent(bad[k], e["time"] - minutes * 60) == tries: out.append(("guess", e, src))
        elif ok == "success":
            if inside and inside != dst: links.append((e["time"], inside, dst, "login", "control"))
            if recent(bad[k], e["time"] - minutes * 60) >= tries: out.append(("inside" if inside else "after", e, src))
    al = [dict(time=e["time"], host=e["Computer"], rule="login-" + k, title=LOGIN[k][0], level=LOGIN[k][1], stages=set(LOGIN[k][2]), techniques=LOGIN[k][3], detail=f'{e["User"]} from {src}', user=e["User"]) for k, e, src in out]
    return al, links


CONTROL = {22, 23, 135, 139, 445, 2222, 3389, 5985, 5986, 10022, *range(5900, 5911)}      # ports for logging in or giving orders
FETCH = {21, 80, 443, 873, 2049, 3128, 8000, 8080, 8140, 8443}                              # ports for taking files


def net_links(events, ips, every=60):
    last = {}
    for e in events:
        if e["kind"] == "network" or e["kind"] == "windows" and e.get("EventID") == 3 and str(e.get("Initiated")).lower() == "true":
            b = ips.get(str(e.get("DestinationIp"))); port = int(e.get("DestinationPort") or 0); kind = "control" if port in CONTROL else "fetch" if port in FETCH else None
            k = (e["Computer"], b, kind)
            if b and kind and b != e["Computer"] and e["time"] - last.get(k, -1e18) > every: last[k] = e["time"]; yield e["time"], e["Computer"], b, f"port {port}", kind


def setup_work(events, cfg):
    """Mark what installers and management tools do, and what a computer does by itself just after it starts.
    Building a new server looks a lot like breaking into one."""
    tools = re.compile("|".join(cfg["tools"])); remote = re.compile("|".join(cfg["remote_tools"])); boots, managed = collections.defaultdict(list), set(); out = {}
    for i, e in enumerate(events):
        h = e["Computer"]
        if e["kind"] == "boot": boots[h].append(e["time"]); continue
        if e["kind"] in ("windows", "login"): continue
        ses = e.get("Session"); logged_in = ses not in (None, "", "4294967295", "unset")
        text = (e.get("Ancestry") or "") + " | " + (e.get("CommandLine") or "" if e["kind"] == "process" else "")
        if remote.search(text):                       # a management tool logged in: its whole session is management work
            out[i] = "installer"
            if logged_in: managed.add((h, ses))
        elif tools.search(text): out[i] = "installer"  # an installer: only what the installer itself starts
        elif logged_in and (h, ses) in managed: out[i] = "installer"
        elif not logged_in and any(0 <= e["time"] - b <= cfg["after_start"] * 60 for b in boots[h][-1:]): out[i] = "start-up"
    return out


class Pipeline:
    def __init__(s, sigma, stages=None, elastic=None, lolrmm=None, approved=None):
        """sigma: a copy of the public Sigma repository, or None. elastic: a copy of Elastic's detection-rules repository, or None.
        Elastic's rules are used on Linux events only. With sigma=None and elastic given, Linux is judged by Elastic's rules alone.
        lolrmm: a copy of the LOLRMM list, or None. approved: your own list of remote-control tools (detect/rmm_approved.yml if left out)."""
        s.guard = rmm.Guard(lolrmm, *([approved] if approved else [])) if lolrmm else None
        s.cfg = yaml.safe_load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.yml"))); s.stages = stages or Stages(); own = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "detect", "rules")
        s.sets = {"linux": sigma_run.load([f"{sigma}/rules/linux", f"{own}/linux", f"{own}/artex/linux"], "linux") if sigma else ([], {}), "windows": sigma_run.load([f"{sigma}/rules/windows", f"{own}/artex/windows"], "windows"), "web": sigma_run.load([f"{sigma}/rules/web/webserver_generic", f"{own}/web", f"{own}/artex/web"], "windows"), "cloud": sigma_run.load([f"{own}/cloud"], "windows")}
        s.elastic = eql_run.load(elastic)[0] if elastic else []; s.elastic_tags = [s.stages.for_tags(r["tags"]) for r in s.elastic]
        s.tags = {p: [s.stages.for_tags(r["tags"]) for r in rs] for p, (rs, _) in s.sets.items()}

    def alarms(s, events, platform, ips, counts=True):
        """counts=False: leave out the alarms that need counting over time (logins, web visitors), when events come in pieces."""
        rules, tags = s.sets[platform][0], s.tags[platform]; hits, errors = sigma_run.run(events, rules) if rules else ([], {}); out = []
        if s.elastic and platform == "linux":
            n = len(rules); hits = hits + [(r + n, e) for r, e in eql_run.run(events, s.elastic)]; rules = rules + s.elastic; tags = tags + s.elastic_tags
        quiet = setup_work(events, s.cfg["setup"]) if s.cfg.get("setup") else {}
        for r, n in hits:
            e = events[n]; st, tech = tags[r]; level = rules[r]["level"]
            if n in quiet and not rules[r]["family"] and (quiet[n] == "installer" or level == "medium"): level = {"high": "low", "critical": "medium"}.get(level, "informational")
            out.append(dict(time=e["time"], host=e["Computer"], rule=rules[r]["id"], source=rules[r].get("source", "sigma"), user=e.get("User") or "", started_by=(e.get("ParentCommandLine") or e.get("ParentImage") or "")[:160], line=str(e.get("Ancestry") or "")[:600], title=rules[r]["title"], level=level, family=rules[r]["family"], stages=st, techniques=tech, detail=str(e.get("CommandLine") or e.get("ScriptBlockText") or e.get("TargetFilename") or e.get("web-text") or e.get("cs-user-agent") or e.get("DestinationIp") or e.get("Image") or "")[:160]))
        la, links = login_alarms(events, ips) if counts else ([], [])
        if counts: la += web.visitor_alarms(events)
        if s.guard: la += s.guard.alarms(events)
        return sorted(out + la, key=lambda a: (a["time"], a["host"], a["rule"])), sorted(links + list(net_links(events, ips)), key=lambda l: l[0]), errors

    def correlate(s, alarms, links, rules=None):
        en = Engine(s.stages, rules) if rules else Engine(s.stages); li = 0
        for a in alarms:
            while li < len(links) and links[li][0] <= a["time"]: en.link(*links[li]); li += 1
            en.feed(a)
        return en
