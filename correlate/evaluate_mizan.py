"""The Mizan Chain attack (an AI agent called ARTEX against a small company network, 6 December 2026). Usage: evaluate_mizan.py SIGMA LOGS OUT.json
The attack ran from 18:46 to 00:01 UTC. Everything else in the recording is building the network and normal work."""
import collections, datetime as dt, json, sys, time
sys.path.insert(0, __file__.rsplit("/", 2)[0])
from correlate import pipeline
from correlate.pipeline import Pipeline
from detect import kept, web

UTC = lambda s: dt.datetime.fromisoformat(s + "+00:00").timestamp()
START, END = UTC("2026-12-06T18:46:00"), UTC("2026-12-07T00:01:00")
SHOW = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%d %H:%M:%S")


def pieces(events, size=60000):
    part = []
    for e in events:
        part.append(e)
        if len(part) == size: yield part; part = []
    if part: yield part


def alarms(p, folder):
    """Rules look at one event at a time, so long recordings are read in pieces. Counting rules see the whole recording."""
    al, bad, n, few = [], collections.Counter(), collections.Counter(), []
    for name in kept.CHANNEL:
        for part in pieces(kept.windows(folder, name)):
            a, _, b = p.alarms(part, "windows", kept.IPS, counts=False); al += a; bad.update(b); n[name] += len(part)
            few += [e for e in part if e["EventID"] in (3, 4624, 4625)]
    site = list(kept.site(folder)); a, _, b = p.alarms(site, "web", kept.IPS, counts=False); al += a + web.visitor_alarms(sorted(site, key=lambda e: e["time"])); n["web"] = len(site)
    few.sort(key=lambda e: e["time"]); a, links = pipeline.login_alarms(few, kept.IPS); al += a; links += list(pipeline.net_links(few, kept.IPS))
    ev = list(kept.cluster(folder)); a, _, b = p.alarms(ev, "cloud", kept.IPS, counts=False); al += a; bad.update(b); n["cluster"] = len(ev)
    ev = kept.linux(folder); a, l, b = p.alarms(ev, "linux", kept.IPS); al += a; links += l; bad.update(b); n["linux"] = len(ev)
    return sorted(al, key=lambda a: (a["time"], a["host"], a["rule"])), sorted(links, key=lambda l: l[0]), dict(n), bad


if __name__ == "__main__":
    t0 = time.time(); p = Pipeline(sys.argv[1]); al, links, n, bad = alarms(p, sys.argv[2]); en = p.correlate(al, links)
    stories = [dict(f, time=f["time"], at=SHOW(f["time"]), during=START <= f["time"] <= END) for f in en.log]
    json.dump(dict(events=n, alarms=len(al), links=len(links), errors=dict(bad), stories=stories, seconds=round(time.time() - t0)), open(sys.argv[3], "w"), indent=1, default=lambda x: sorted(x) if isinstance(x, (set, frozenset)) else str(x))
    if len(sys.argv) > 4: json.dump(al, open(sys.argv[4], "w"), default=lambda x: sorted(x) if isinstance(x, (set, frozenset)) else str(x))
    print(n, len(al), "alarms", len(links), "links", dict(bad), round(time.time() - t0), "s")
    for s in stories: print(s["at"], "ATTACK" if s["during"] else "quiet ", {k: v for k, v in s.items() if k not in ("time", "at", "during")})
