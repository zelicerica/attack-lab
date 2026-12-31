"""Watch the lab while it runs, and pull a computer off the network when a story is strong enough.

Every few seconds it reads what has been recorded so far, runs the same rules and the same engine as everywhere
else, and follows policy.yml. "Quarantine" here means one Docker command that unplugs the computer's network cable.
The computer keeps running, so nothing on it is lost, and one command plugs it back in.
"""
import datetime as dt, os, subprocess, threading, time
import yaml
from correlate.pipeline import Pipeline
from detect import parse_logs, readers

HERE = os.path.dirname(os.path.abspath(__file__))


def planned(policy, host, now):
    t = dt.datetime.fromtimestamp(now); at = lambda s: dt.datetime.fromisoformat(str(s))
    return any(w["computer"] == host and at(w["from"]) <= t <= at(w["to"]) for w in policy.get("planned_work") or [])


def decide(policy, story, now):
    """-> [(computer, "auto" or "ask")] for one story. Kept apart from the doing, so it can be tested."""
    if story["id"] not in policy["act_on"] or len(story["strong"]) < policy["act_on"][story["id"]]: return []
    return [(h, "ask" if planned(policy, h, now) else policy["computers"].get(h, policy["default"])) for h in story["hosts"]]


class Responder(threading.Thread):
    def __init__(s, lab, sigma, elastic=None, policy=f"{HERE}/policy.yml", every=3):
        super().__init__(daemon=True); s.lab, s.every = lab, every; s.policy = yaml.safe_load(open(policy)); s.pipe = Pipeline(sigma, elastic=elastic)
        s.done, s.log, s.stop = set(), [], threading.Event(); s.ips = readers.lab_addresses(lab.cfg)
        s.watched = [h for h, c in lab.cfg["hosts"].items() if c.get("watched", True)]; s.names = {}

    def events(s):
        out = []
        for h in s.watched:
            if h not in s.names:
                s.names[h] = {int(l.split(":")[2]): l.split(":")[0] for l in s.sh("docker", "exec", f"lab-{h}", "cat", "/etc/passwd").splitlines() if l.count(":") > 3}
            out += parse_logs.host_events(f"{s.lab.out}/{h}.strace", h, s.names[h])
            p = f"{s.lab.out}/{h}.auth.live"; open(p, "w").write(s.sh("docker", "exec", f"lab-{h}", "cat", "/var/log/auth.log")); out += parse_logs.logins(p, h)
        return sorted((e for e in out if e["time"] >= s.lab.t0 - 1), key=lambda e: e["time"])

    @staticmethod
    def sh(*a): return subprocess.run(a, capture_output=True, text=True, errors="replace").stdout

    def look(s):
        ev = s.events()
        if not ev: return
        al, li, _ = s.pipe.alarms(ev, "linux", s.ips)
        for f in s.pipe.correlate(al, li).log:
            for host, how in decide(s.policy, f, time.time()):
                if (host, how) in s.done or host not in s.watched: continue
                s.done.add((host, how))
                if how == "auto": s.sh("docker", "network", "disconnect", "-f", s.lab.cfg["network"], f"lab-{host}")
                r = dict(computer=host, action="cut off" if how == "auto" else "a person was asked", story=f["id"], why=f["why"][:200], stages=f["stages"], last_clue=round(f["time"] - s.lab.t0, 1), done=round(time.time() - s.lab.t0, 1))
                s.log.append(r); print(f"{r['done']:6.1f}s RESPOND {host:8} {r['action'].upper()} because of {f['id']} (last clue at {r['last_clue']} s)", flush=True)

    def run(s):
        while not s.stop.wait(s.every): s.look()
