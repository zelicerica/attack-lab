"""Run Elastic's public detection rules on the lab's events, without an Elastic server.

Elastic writes most of its Linux rules in EQL, a small question language. The `eql` package (made by Elastic) reads
a rule into a tree. This file walks that tree over our events. It is a stand-in for learning and testing, not
Elastic's own engine: it runs EQL rules only (no ES|QL, KQL, "first time seen", threshold or machine-learning rules),
and it knows only the fields listed in ecs() below. A rule that needs another field stays silent.
"""
import collections, glob, ipaddress, re, shlex, tomllib
import eql
from eql import ast
from eql.schema import Schema

SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
LEVEL = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}


# ---------------------------------------------------------------- our event -> Elastic's field names (ECS)
def words(e):
    if e.get("args"): return [str(a) for a in e["args"]]
    c = e.get("CommandLine") or ""
    try: return shlex.split(c)
    except ValueError: return c.split()


def base(path): return (path or "").rsplit("/", 1)[-1]


def program(prefix, image, cmd, args=None):
    if not image: return {}
    args = args if args is not None else words({"CommandLine": cmd})
    return {f"{prefix}.executable": image, f"{prefix}.name": base(image), f"{prefix}.args": args, f"{prefix}.args_count": len(args), f"{prefix}.command_line": cmd or image}


def ecs(e):
    """One lab event with Elastic's names, or None for a kind that these rules don't use."""
    k, h = e["kind"], e["Computer"]; pid, pp = e.get("ProcessId"), e.get("ParentProcessId")
    d = {"@time": e["time"], "host.os.type": "linux", "host.id": h, "host.name": h, "agent.id": h, "user.name": e.get("User"), "process.pid": pid, "process.entity_id": f"{h}:{pid}"}
    if e.get("User") == "root": d.update({"user.id": "0", "process.user.id": "0"})
    if k == "process":
        d.update(program("process", e.get("Image"), e.get("CommandLine"), words(e))); d.update(program("process.parent", e.get("ParentImage"), e.get("ParentCommandLine")))
        d.update({"event.category": "process", "event.type": "start", "event.action": "exec", "process.parent.pid": pp, "process.parent.entity_id": f"{h}:{pp}", "process.working_directory": e.get("CurrentDirectory")})
    elif k == "file":
        p = e.get("TargetFilename") or ""; n = base(p); d.update(program("process", e.get("Image"), e.get("CommandLine")))
        # the lab's logs say "opened for writing": that is a new file or a changed one
        d.update({"event.category": "file", "event.type": ["creation", "change"], "event.action": ["creation", "modification"], "file.path": p, "file.name": n, "file.extension": n.rsplit(".", 1)[1] if "." in n[1:] else None})
    elif k == "network":
        d.update(program("process", e.get("Image"), e.get("CommandLine")))
        d.update({"event.category": "network", "event.type": "start", "event.action": ["connection_attempted", "connection_accepted"][:1], "destination.ip": e.get("DestinationIp"), "destination.port": int(e.get("DestinationPort") or 0), "network.direction": "egress"})
    elif k == "login": d.update({"event.category": "authentication", "event.type": "start", "event.action": ["ssh_login", "user_login"], "event.outcome": e.get("Outcome"), "source.ip": e.get("SourceIp")})
    else: return None
    return {a: b for a, b in d.items() if b not in (None, "")}


PROGRAM = {f"{p}.{x}" for p in ("process", "process.parent") for x in ("executable", "name", "args", "args_count", "command_line", "pid", "entity_id")}
HAVE = PROGRAM | {"host.os.type", "host.id", "host.name", "agent.id", "user.name", "user.id", "process.user.id", "process.working_directory", "event.category", "event.type", "event.action",
                  "file.path", "file.name", "file.extension", "destination.ip", "destination.port", "network.direction", "source.ip", "event.outcome"}


# ---------------------------------------------------------------- a rule's tree -> a Python function
# A field that is missing never equals anything, so "not (name is x)" is true when there is no name at all.
low = lambda v: v.lower() if isinstance(v, str) else v
many = lambda v: v if isinstance(v, list) else [v]


def glob_rx(patterns): return re.compile("|".join("(?:%s)" % "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in p) for p in patterns), re.I | re.S)


def names(n):
    """Every field a piece of a rule mentions."""
    if isinstance(n, ast.Field): return {".".join([n.base] + [str(p) for p in n.path])}
    out = set()
    for x in getattr(n, "__slots__", ()):
        v = getattr(n, x, None)
        for y in v if isinstance(v, (list, tuple)) else [v]:
            if isinstance(y, ast.BaseNode): out |= names(y)
    return out


def known(n):
    """"Not equal" on something our logs never record would always be true, so such a rule can't be judged here."""
    f = names(n)
    if f and not f & HAVE: raise NotImplementedError("needs " + sorted(f)[0])
    return n


def value(n):
    if isinstance(n, ast.Field):
        name = ".".join([n.base] + [str(p) for p in n.path]); return lambda d: d.get(name)
    if isinstance(n, ast.FunctionCall):
        a = [value(x) for x in n.arguments]
        if n.name == "concat": return lambda d: None if any(x(d) is None for x in a) else "".join(str(x(d)) for x in a)
        if n.name == "length": return lambda d: None if a[0](d) is None else len(a[0](d))
        return test(n)
    if hasattr(n, "value"): v = n.value; return lambda d: v
    raise NotImplementedError(type(n).__name__)


def over(get, ok):
    """True when any of a field's values passes."""
    def f(d):
        v = get(d)
        return v is not None and any(ok(x) for x in many(v))
    return f


def test(n):
    if isinstance(n, ast.And) and any(isinstance(x, ast.Comparison) and names(x) == {"host.os.type"} and x.comparator == "==" and x.right.value != "linux" for x in n.terms): return lambda d: False      # the part for Windows or macOS
    if isinstance(n, ast.And): t = [test(x) for x in n.terms]; return lambda d: all(x(d) for x in t)
    if isinstance(n, ast.Or): t = [test(x) for x in n.terms]; return lambda d: any(x(d) for x in t)
    if isinstance(n, ast.Not): t = test(known(n).term); return lambda d: not t(d)
    if isinstance(n, ast.IsNull): g = value(known(n).expr); return lambda d: g(d) is None
    if isinstance(n, ast.IsNotNull): g = value(n.expr); return lambda d: g(d) is not None
    if isinstance(n, ast.InSet): s = {low(x.value) for x in n.container}; return over(value(n.expression), lambda v: low(v) in s)
    if isinstance(n, ast.Boolean): return lambda d: n.value
    if isinstance(n, ast.Field): g = value(n); return lambda d: bool(g(d))
    if isinstance(n, ast.Comparison):
        a, b = value(n.left), value(n.right); op = n.comparator
        if op == "!=": same = test(known(n) and ast.Comparison(n.left, "==", n.right)); return lambda d: not same(d)
        ok = {"==": lambda x, y: low(x) == low(y), "<": lambda x, y: x < y, "<=": lambda x, y: x <= y, ">": lambda x, y: x > y, ">=": lambda x, y: x >= y}[op]
        def f(d):
            x, y = a(d), b(d)
            if x is None or y is None: return False
            try: return any(ok(p, q) for p in many(x) for q in many(y))
            except TypeError: return False
        return f
    if isinstance(n, ast.FunctionCall):
        name = n.name.rstrip("~").lower(); g = value(n.arguments[0]); rest = [x.value for x in n.arguments[1:] if hasattr(x, "value")]
        if len(rest) != len(n.arguments) - 1: raise NotImplementedError("function over two fields")
        if name in ("wildcard", "match", "matchlite"):
            r = glob_rx(rest) if name == "wildcard" else re.compile("|".join(f"(?:{p})" for p in rest), re.I | re.S); return over(g, lambda v: bool(r.fullmatch(str(v))))
        if name == "cidrmatch": nets = [ipaddress.ip_network(c, strict=False) for c in rest]; return over(g, lambda v: any(ipaddress.ip_address(v) in c for c in nets))
        if name == "startswith": return over(g, lambda v: str(v).lower().startswith(rest[0].lower()))
        if name == "endswith": return over(g, lambda v: str(v).lower().endswith(rest[0].lower()))
        if name == "stringcontains": return over(g, lambda v: rest[0].lower() in str(v).lower())
    raise NotImplementedError(getattr(n, "name", type(n).__name__))


def programs(n):
    """The program names a rule asks for, or None for "any program". Lets us skip most rules for most events."""
    if isinstance(n, ast.And):
        found = [x for x in map(programs, n.terms) if x is not None]; return min(found, key=len) if found else None
    if isinstance(n, ast.Or):
        found = [programs(x) for x in n.terms]; return None if None in found else sorted(set().union(*found))
    if isinstance(n, ast.InSet) and names(n.expression) == {"process.name"}: return [x.value for x in n.container]
    if isinstance(n, ast.Comparison) and n.comparator == "==" and names(n) == {"process.name"}: return [n.right.value]
    if isinstance(n, ast.FunctionCall) and n.name == "wildcard" and names(n) == {"process.name"}: return [x.value for x in n.arguments[1:]]
    return None


def step(q):
    """One step of a rule: (kind of event, which programs, the question)."""
    p = programs(q.query); return q.event_type, glob_rx([str(x) for x in p]) if p is not None else None, test(q.query)


def read(text):
    """Rule text -> tree."""
    text = re.sub(r"\bcidrmatch~?\(", "cidrMatch(", text, flags=re.I); text = re.sub(r"\bstartswith~?\(", "startsWith(", text, flags=re.I)
    text = re.sub(r'"[0-9A-Fa-f]*:[0-9A-Fa-f:]*(?:/\d+)?"', '"255.255.255.255/32"', text)     # IPv6 ranges: the lab has IPv4 only
    with eql.parser.elasticsearch_syntax, eql.parser.allow_runs, Schema({}, allow_any=True, allow_generic=True, allow_missing=True): tree = eql.parse_query(text).first
    return tree


def exceptions(text):
    """Everything a rule says to leave alone: the words that stand under a "not"."""
    def walk(n, inside):
        if isinstance(n, ast.String) and inside: yield n.value
        inside = inside != isinstance(n, ast.Not) if isinstance(n, ast.Not) else inside
        for x in getattr(n, "__slots__", ()):
            v = getattr(n, x, None)
            for y in v if isinstance(v, (list, tuple)) else [v]:
                if isinstance(y, ast.BaseNode): yield from walk(y, inside)
    try: return sorted(set(walk(read(text), False)))
    except (eql.EqlError, NotImplementedError): return []


def compile_rule(text):
    """-> (steps, longest time in seconds). Each step is (question, [the fields that must be the same in every step])."""
    tree = read(text)
    if isinstance(tree, ast.EventQuery): return [(step(tree), [])], 0
    if not isinstance(tree, ast.Sequence): raise NotImplementedError(type(tree).__name__)
    if getattr(tree, "close", None): raise NotImplementedError("until")
    steps = []
    for q in tree.queries:
        if getattr(q, "is_negated", False): raise NotImplementedError("missing step")
        steps += [(step(q.query), [value(j) for j in q.join_values])] * (getattr(q, "runs", 1) or 1)
    span = tree.max_span
    return steps, span.quantity * SECONDS[str(getattr(span.unit, "value", span.unit))[0]] if span else 3600


# ---------------------------------------------------------------- rules in, alarms out
def load(repo):
    """Read a copy of Elastic's detection-rules repository. Returns (rules, why the others were left out)."""
    rules, left = [], collections.Counter()
    for f in sorted(f for k in ("rules/linux", "rules/cross-platform", "rules_building_block") for f in glob.glob(f"{repo}/{k}/*.toml")):
        with open(f, "rb") as h: r = tomllib.load(h)["rule"]
        if "/rules_building_block/" in f.replace("\\", "/") and "linux" not in str(r.get("query")): continue
        if r["type"] != "eql": left[r["type"]] += 1; continue
        try: steps, span = compile_rule(r["query"])
        except NotImplementedError: left["EQL that needs something this runner or our logs don't have"] += 1; continue
        except eql.EqlError: left["EQL that the reader refuses"] += 1; continue
        tags = []
        for t in r.get("threat", []):
            tags.append("attack." + t["tactic"]["name"].lower().replace(" ", "-"))
            for x in t.get("technique", []): tags += ["attack." + y["id"].lower() for y in x.get("subtechnique") or [x]]
        # a "building block" is Elastic's word for a rule too weak to show a person by itself
        rules.append(dict(family="", id=r["rule_id"], title=r["name"], level="informational" if r.get("building_block_type") else LEVEL.get(r["severity"], "medium"), tags=tags, steps=steps, span=span, source="elastic"))
    return rules, left


def run(events, rules):
    """Return [(rule number, event number)] for every match. For a rule with several steps, the event that completed it."""
    asks = [(ri, n, *r["steps"][n]) for ri, r in enumerate(rules) for n in reversed(range(len(r["steps"])))]; useful = {}; hits = []
    open_ = collections.defaultdict(dict)                         # (rule, shared values) -> step number -> when that chain began
    for i, e in enumerate(events):
        d = ecs(e)
        if not d: continue
        k = (d["event.category"], d.get("process.name", ""))
        if k not in useful: useful[k] = [(ri, n, ask, by) for ri, n, (cat, who, ask), by in asks if cat in ("any", k[0]) and (who is None or who.fullmatch(k[1]))]
        done = None
        for ri, n, ask, by in useful[k]:
            if ri == done or not ask(d): continue
            last = len(rules[ri]["steps"]) - 1
            if last == 0: hits.append((ri, i)); continue
            key = tuple(tuple(v) if isinstance(v, list) else low(v) for v in (g(d) for g in by))
            if None in key: continue
            chain = open_[(ri, key)]
            if n == 0: chain[0] = d["@time"]; done = ri; continue
            began = chain.get(n - 1)
            if began is None or d["@time"] - began > rules[ri]["span"]: continue
            if n == last: hits.append((ri, i)); chain.clear()
            else: chain[n] = began
            done = ri                                              # one event moves a rule one step, not several
    return sorted(hits)
