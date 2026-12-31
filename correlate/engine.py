"""Join alarms into attack stories, in time order, the way a live system would see them.

The ideas behind it are other people's: points for a computer (risk-based alerting, from the Splunk community)
and the kill chain (Lockheed Martin). See THIRD_PARTY.md, "Ideas we built on".
"""
import collections, json, os, yaml

HERE = os.path.dirname(os.path.abspath(__file__))
STRONG = {"medium", "high", "critical"}


class Stages:
    """Which stage (ATT&CK tactic) a technique belongs to, read from this repository's own matrix worktrees."""
    def __init__(s, folder=f"{HERE}/../frameworks/enterprise/matrix.json"):
        d = json.load(open(folder)); s.order = [t["short"] for t in d["tactics"]]; s.name = {t["short"]: t["name"] for t in d["tactics"]}
        s.of = collections.defaultdict(set)
        for t in d["tactics"]:
            for x in t["techniques"]: s.of[x].add(t["short"])

    def for_tags(s, tags):
        """Stages an alarm may stand for: the rule's own stage tags, checked against its techniques."""
        tags = [t.split(".", 1)[1].lower() for t in tags if t.startswith("attack.")]
        own = {t.replace("_", "-") for t in tags} & set(s.order); tech = {t.upper() for t in tags if t[:1] == "t" and t[1:5].isdigit()}
        by_tech = set().union(*(s.of.get(t) or s.of.get(t.split(".")[0], set()) for t in tech)) if tech else set()
        return (own & by_tech) or own or by_tech, sorted(tech)


def match(options):
    """Largest number of different stages, when each kind of alarm may stand for only one. Returns {stage: alarm}."""
    taken = {}
    def place(a, seen):
        for st in sorted(options[a]):
            if st in seen: continue
            seen.add(st)
            if st not in taken or place(taken[st], seen): taken[st] = a; return True
        return False
    for a in sorted(options, key=lambda a: (len(options[a]), str(a))): place(a, set())
    return taken


class Engine:
    def __init__(s, stages, rules=f"{HERE}/rules.yml"):
        s.st = stages; s.cfg = yaml.safe_load(open(rules)) if isinstance(rules, str) else rules; s.pt = s.cfg["points"]; s.win = s.cfg["window"] * 60
        s.first = collections.defaultdict(dict)      # computer -> kind of alarm -> its first alarm in the window
        s.links = {}                                 # (from, to) -> (time, how)
        s.joined = []                                # computers joined by "spread"
        s.fired = {}; s.log = []; s.computers = set(); s.recent = collections.defaultdict(dict); s.everywhere = {}; s.since = {}; s.hours = collections.defaultdict(set)

    def link(s, t, a, b, how, kind="control"):
        """control: a can give b orders (a remote login). fetch: a takes files from b, so trouble travels from b to a."""
        if a != b: s.links[(a, b, kind) if kind == "control" else (b, a, kind)] = (t, how)

    def story(s, host):
        group = {host}; grew = True
        while grew:
            grew = False
            for a, b in s.joined:
                if (a in group) != (b in group): group |= {a, b}; grew = True
        return group

    def alarms(s, hosts, now, within=None):
        lo = now - (within * 60 if within else s.win)
        return [a for h in hosts for a in s.first[h].values() if a["time"] >= lo]

    @staticmethod
    def options(al, strong=False): 
        o = collections.defaultdict(set)
        for a in al:
            if a["stages"] and (not strong or a["level"] in STRONG): o[a["rule"]] |= set(a["stages"])
        return o

    def fleet_work(s, a):
        """The same small alarm on most computers at nearly the same moment is usually management work, not an attacker.
        Such alarms are set aside. High alarms never are."""
        f = s.cfg.get("fleet"); h, r, now = a["host"], a["rule"], a["time"]; s.computers.add(h)
        if not f or a["level"] in ("high", "critical"): return False
        s.recent[r][h] = now; near = [x for x, t in s.recent[r].items() if now - t <= f["within"] * 60]
        if len(near) >= f["computers"] and len(near) >= f["share"] * len(s.computers):
            for x in near:
                z = s.first[x].get(r)
                if z and now - z["time"] <= f["within"] * 60: del s.first[x][r]
            s.everywhere[r] = now
        return now - s.everywhere.get(r, -1e18) <= f["within"] * 60

    def usual(s, a):
        """After a day of watching: an alarm this computer raises on most days is ordinary, one it never raised before stands out."""
        u = s.cfg.get("usual")
        if not u: return a["level"]
        h, r, now = a["host"], a["rule"], a["time"]; s.since.setdefault(h, now); past = s.hours[(h, r)]; hour = int(now // 3600)
        watched = (now - s.since[h]) / 3600; seen = len([x for x in past if x < hour]); past.add(hour); lv = a["level"]
        if watched < u["learn_hours"] or lv in ("high", "critical"): return lv
        if seen >= u["seen_hours"]: return "informational"
        if seen == 0 and lv in ("low", "medium"): return {"low": "medium", "medium": "high"}[lv]
        return lv

    def feed(s, a):
        """a: time, host, rule, title, level, stages. Returns the correlations that fired because of it."""
        h, now = a["host"], a["time"]
        a = dict(a, level=s.usual(a))
        if s.fleet_work(a): return []
        old = s.first[h].get(a["rule"])
        if old and a.get("family") and now - old["time"] <= s.win:         # the same weak sign again, but in a different command
            old.setdefault("seen", {old.get("detail", "")}); fresh = a.get("detail", "") not in old["seen"]; old["seen"].add(a.get("detail", "")); old["count"] += 1
            if fresh: return s.check([c for c in s.cfg["correlations"] if c["scope"] == "family"], old, now)
        if old and now - old["time"] <= s.win and s.pt[old["level"]] >= s.pt[a["level"]]: old["count"] += 1; return []
        s.first[h][a["rule"]] = a = dict(a, count=1)
        return s.check(s.cfg["correlations"], a, now)

    def check(s, rules, a, now):
        out = []
        for c in rules:
            hit = getattr(s, "_" + c["scope"])(c, a, now)
            for key, hosts, al, why in hit:
                if (c["id"], key) in s.fired: continue
                s.fired[(c["id"], key)] = now
                f = dict(time=now, id=c["id"], title=c["title"], hosts=sorted(hosts), why=why, **s.score(al)); s.log.append(f); out.append(f)
        return out

    def score(s, al):
        kinds = {}; [kinds.setdefault((a["host"], a["rule"]), a) for a in al]
        taken = match(s.options(al)); strong = match(s.options(al, True)); first = {}
        for a in sorted(al, key=lambda a: a["time"]):
            for st, r in taken.items():
                if a["rule"] == r: first.setdefault(st, a["time"])
        return dict(points=sum(s.pt[a["level"]] for a in kinds.values()), stages=[x for x in s.st.order if x in taken], strong=[x for x in s.st.order if x in strong], first={k: first[k] for k in s.st.order if k in first}, alarms=len(kinds))

    def _computer(s, c, a, now):
        if a["level"] not in STRONG: return
        al = s.alarms([a["host"]], now, c["within"]); strong = [x for x in al if x["level"] in STRONG]
        if "first" in c:
            starts = [x for x in strong if set(x["stages"]) & set(c["first"])]
            for x in starts:
                later = [y for y in strong if y["rule"] != x["rule"] and y["time"] >= x["time"] and set(y["stages"]) & set(c["then_any"])]
                if later: yield a["host"], [a["host"]], al, f'{x["title"]} -> {later[-1]["title"]}'; return
        else:
            o = {r: st & set(c["of"]) for r, st in s.options(strong).items() if st & set(c["of"])}; m = match(o)
            if len(m) >= c["at_least"] and any(x["level"] in ("high", "critical") for x in strong): yield a["host"], [a["host"]], al, ", ".join(sorted(m))

    def _family(s, c, a, now):
        """Signs that name one tool. One strong sign is enough; weak signs need company."""
        if a.get("family") != c["family"]: return
        al = [x for x in s.alarms([a["host"]], now, c["within"]) if x.get("family") == c["family"]]
        if any(x["level"] in ("high", "critical") for x in al) or len(al) >= c["weak_signs"] or any(len(x.get("seen", ())) >= c["repeats"] for x in al): yield a["host"], [a["host"]], s.alarms(s.story(a["host"]), now), "; ".join(sorted({x["title"] for x in al}))

    def _link(s, c, a, now):
        if a["level"] not in STRONG: return
        for (src, dst, kind), (t, how) in list(s.links.items()):
            if dst != a["host"] or {src, dst} <= s.story(src) or not 0 <= now - t <= c["within"] * 60: continue
            if kind == "fetch" and a["level"] not in ("high", "critical"): continue
            before = [z for z in s.alarms([src], now) if z["level"] in STRONG and z["time"] <= now]
            if len(match(s.options(before))) >= c["from_strong_stages"] and any(z["level"] in ("high", "critical") for z in before):
                s.joined.append((src, dst)); yield (src, dst), s.story(dst), s.alarms(s.story(dst), now), f'{src} -> {dst} ({how}), then "{a["title"]}"'

    def _story(s, c, a, now):
        g = s.story(a["host"]); al = s.alarms(g, now); sc = s.score(al)
        key = min(g)
        if "last_any" in c:
            if a["level"] in STRONG and set(a["stages"]) & set(c["last_any"]) and any(x["level"] in ("high", "critical") for x in al):
                rest = match(s.options([x for x in al if x["rule"] != a["rule"]], True))
                if len(set(rest) - set(c["last_any"])) >= c["after_strong_stages"]: yield key, g, al, a["title"]
        elif len(sc["stages"]) >= c["stages"] and len(sc["strong"]) >= c["strong_stages"] and sc["points"] >= c["points"]:
            yield key, g, al, " > ".join(s.st.name[x] for x in sc["stages"])
