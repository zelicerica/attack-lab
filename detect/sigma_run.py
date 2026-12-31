"""Run public Sigma rules over events in a small in-memory database. Returns alarms.

Zircolite (https://github.com/wagga40/Zircolite) did this first: Sigma rules, turned into SQLite questions. This is our own small
version of the same idea. For real work on Windows logs, look at Zircolite.
"""
import collections, glob, json, pathlib, re, sqlite3, yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation

Q = lambda c: '"' + c.replace('"', "") + '"'
LINUX = {"process_creation": "process", "file_event": "file", "network_connection": "network"}


def linux_pipeline():
    items = [ProcessingItem(AddConditionTransformation({"kind": k}), rule_conditions=[LogsourceCondition(category=c, product="linux")]) for c, k in LINUX.items()]
    items.append(ProcessingItem(AddConditionTransformation({"kind": "auditd"}), rule_conditions=[LogsourceCondition(service="auditd", product="linux")]))
    return ProcessingPipeline(name="lab linux", items=items)


def load(folders, platform):
    """Translate every rule to a database question once. Returns (rules, how many could not be translated and why)."""
    be = sqliteBackend(linux_pipeline() if platform == "linux" else sysmon_pipeline() + windows_logsource_pipeline())
    rules, bad = [], collections.Counter()
    for f in sorted({f for d in folders for f in glob.glob(f"{d}/**/*.yml", recursive=True)}):
        text = pathlib.Path(f).read_text(encoding="utf-8"); y = yaml.safe_load(text)
        try: sql = be.convert(SigmaCollection.from_yaml(text))
        except Exception as e: bad[type(e).__name__] += 1; continue
        rules.append(dict(family="artex" if "/artex/" in f.replace("\\", "/") else "", id=str(y["id"]), title=y["title"], level=y.get("level", "medium"), tags=y.get("tags") or [], sql=[s.replace("<TABLE_NAME>", "logs").replace("SELECT *", "SELECT _n", 1) for s in sql]))
    return rules, bad


def run(events, rules):
    """Return [(rule number, event number)] for every match."""
    cols, low = [], set()
    for c in sorted({k for e in events for k in e}):
        if c.lower() not in low: low.add(c.lower()); cols.append(c)
    db = sqlite3.connect(":memory:"); db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 2000) if hasattr(db, "setlimit") else None
    seen = {}
    def rx(p, v):
        if v is None: return False
        r = seen.get(p)
        if r is None:
            try: r = seen[p] = re.compile(p)
            except re.error: r = seen[p] = False
        return bool(r and r.search(str(v)))
    db.create_function("REGEXP", 2, rx)
    db.execute(f"create table logs ({','.join(map(Q, cols))},_n integer)")
    # one prepared insert for each shape of event, so mostly empty columns cost nothing
    shapes, known = collections.defaultdict(list), {c.lower(): c for c in cols}
    for i, e in enumerate(events):
        keys = tuple(k for k in e if known.get(k.lower()) == k); shapes[keys].append(i)
    for keys, ids in shapes.items():
        rows = ([json.dumps(v) if isinstance(v, (list, dict)) else v for v in map(events[i].get, keys)] + [i] for i in ids)
        db.executemany(f"insert into logs ({','.join(map(Q, keys))},_n) values ({','.join('?' * (len(keys) + 1))})", rows)
    db.execute('create index a on logs("kind")'); 
    if "Channel" in cols: db.execute('create index b on logs("Channel","EventID")')
    db.execute("analyze"); hits, errors = [], collections.Counter()
    for ri, r in enumerate(rules):
        got = set()
        for s in r["sql"]:
            for _ in range(60):
                try: got |= {x[0] for x in db.execute(s)}; break
                except sqlite3.OperationalError as e:
                    m = re.search(r"no such column: (\S+)", str(e))
                    if m: db.execute("alter table logs add column " + Q(m[1].strip('"`').split(".")[-1])); continue
                    errors[str(e)[:80]] += 1; break
        hits += [(ri, n) for n in got]
    db.close(); return hits, errors
