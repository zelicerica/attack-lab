"""Recording -> events -> alarms -> correlations."""
import collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detect import readers, sigma_run
from correlate.engine import Engine, Stages

LOGIN = dict(guess=("Many wrong passwords from one place", "medium", ["credential-access"], ["T1110"]),
             after=("A login worked after many wrong passwords", "high", ["initial-access"], ["T1078", "T1110"]),
             inside=("A login from a computer inside, after many wrong passwords", "high", ["lateral-movement"], ["T1021", "T1110"]))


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
            if len([t for t in bad[k] if t > e["time"] - minutes * 60]) == tries: out.append(("guess", e, src))
        elif ok == "success":
            if inside and inside != dst: links.append((e["time"], inside, dst, "login", "control"))
            if len([t for t in bad[k] if t > e["time"] - minutes * 60]) >= tries: out.append(("inside" if inside else "after", e, src))
    al = [dict(time=e["time"], host=e["Computer"], rule="login-" + k, title=LOGIN[k][0], level=LOGIN[k][1], stages=set(LOGIN[k][2]), techniques=LOGIN[k][3], detail=f'{e["User"]} from {src}') for k, e, src in out]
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


class Pipeline:
    def __init__(s, sigma, stages=None):
        """sigma: folder of the public Sigma repository."""
        s.stages = stages or Stages(); own = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "detect", "rules")
        s.sets = {"linux": sigma_run.load([f"{sigma}/rules/linux", f"{own}/linux", f"{own}/artex/linux"], "linux"), "windows": sigma_run.load([f"{sigma}/rules/windows", f"{own}/artex/windows"], "windows")}
        s.tags = {p: [s.stages.for_tags(r["tags"]) for r in rs] for p, (rs, _) in s.sets.items()}

    def alarms(s, events, platform, ips):
        rules = s.sets[platform][0]; hits, errors = sigma_run.run(events, rules); out = []
        for r, n in hits:
            e = events[n]; st, tech = s.tags[platform][r]
            out.append(dict(time=e["time"], host=e["Computer"], rule=rules[r]["id"], title=rules[r]["title"], level=rules[r]["level"], family=rules[r]["family"], stages=st, techniques=tech, detail=str(e.get("CommandLine") or e.get("TargetFilename") or e.get("DestinationIp") or e.get("Image") or "")[:160]))
        la, links = login_alarms(events, ips)
        return sorted(out + la, key=lambda a: (a["time"], a["host"], a["rule"])), sorted(links + list(net_links(events, ips)), key=lambda l: l[0]), errors

    def correlate(s, alarms, links, rules=None):
        en = Engine(s.stages, rules) if rules else Engine(s.stages); li = 0
        for a in alarms:
            while li < len(links) and links[li][0] <= a["time"]: en.link(*links[li]); li += 1
            en.feed(a)
        return en
