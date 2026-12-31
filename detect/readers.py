"""Read many kinds of attack recordings into one simple list of events.

Every event has: kind (process, network, file, login, auditd, windows), time (seconds, UTC), Computer, and the
field names Sigma rules use (Image, CommandLine, ParentImage, User, TargetFilename, DestinationIp ...).
A recording is only ever read as data. Nothing in it is run.
"""
import datetime as dt, io, json, re, tarfile, zipfile, collections

KV = re.compile(r'([\w-]+)=("(?:[^"]*)"|\'(?:[^\']*)\'|\{[^}]*\}|\S*)')
HEX = re.compile(r"^(?:[0-9A-F]{2})+$")
SHELL_CALLS = {"59": "execve", "322": "execveat", "42": "connect", "257": "openat", "2": "open", "85": "creat"}


def unhex(s):
    s = s.strip('"')
    return bytes.fromhex(s).replace(b"\0", b" ").decode("utf-8", "replace") if HEX.match(s) and len(s) > 1 else s


def audit_records(lines, host):
    """auditd log -> events. Several log lines share one number and describe one action, so they are joined first."""
    procs, group, last = {}, [], None
    for line in lines:
        m = re.match(r"(?:node=\S+ )?type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):\s?(.*)$", line, re.S)
        if not m: continue
        if m[3] != last and group:
            yield from audit_group(group, host, procs); group = []
        last = m[3]; group.append((m[1], float(m[2]), m[4]))
    if group: yield from audit_group(group, host, procs)


WRITE_CALLS = {"82", "264", "316", "87", "263", "90", "91", "268", "92", "93", "94", "260", "86", "88", "265", "266", "83", "258", "76", "188", "85"}


def writes(call, path):
    """Did this action change the file, rather than only open it to read?"""
    if path.get("nametype") in ("CREATE", "DELETE"): return True
    n = call.get("syscall"); f = int(call.get("a2" if n == "257" else "a1", "0") or "0", 16) if n in ("257", "2") else 0
    return n in WRITE_CALLS or bool(f & 0x43)


def account(q):
    a = q.get("acct") or q.get("id") or ""
    return a.strip('"') if a[:1] == '"' else unhex(a) if not a.isdigit() else a


def line(procs, pid):
    w = procs.get(pid, ("", "", ())); return " <- ".join(((w[0] + " " + w[1])[:200],) + tuple(reversed(w[2])))


def audit_group(group, host, procs):
    recs = []
    for typ, t, body in group:
        d = {k: v if v[:1] in "{'" else v.strip('"') for k, v in KV.findall(body.replace("\x1d", " "))}
        quoted = {k for k, v in KV.findall(body) if v[:1] == '"'}
        recs.append((typ, t, d, quoted, body))
    base = {}
    for typ, t, d, quoted, body in recs:
        if typ == "SYSTEM_BOOT": yield dict(kind="boot", time=t, Computer=host)
        who = procs.get(base.get("pid"), ("", "", ())) if base else ("", "", ())
        raw = dict(kind="auditd", time=t, Computer=host, type=typ, **(dict(Session=base.get("ses"), AuditUser=base.get("AUID", base.get("auid", "")), Ancestry=" <- ".join(((who[0] + " " + who[1])[:200],) + tuple(reversed(who[2])))) if base else {}), **{k: (unhex(v) if re.match(r"a\d+$|name|proctitle|cwd|cmd", k) and k not in quoted and typ != "SYSCALL" else v) for k, v in d.items() if k not in ("type", "time", "kind", "Computer", "Session", "AuditUser", "Ancestry") and not (k[0] == "a" and k[1:].isdigit() and int(k[1:]) > 39)})   # some commands have thousands of words
        if typ == "SYSCALL": base = dict(d, time=t)
        # file rules in Sigma expect only writes to be logged ("-p wa"); some recordings log every read as well
        if typ != "PATH" or writes(base, raw): yield raw
        if typ in ("USER_LOGIN", "USER_AUTH") and "sshd" in body or typ == "USER_AUTH" and "ssh" in body:
            q = dict(KV.findall(body.split("msg='", 1)[-1].rstrip("'"))); a = (q.get("addr") or "").strip('"')
            if a not in ("", "?"):
                yield dict(kind="login", time=t, Computer=host, service="sshd", Outcome="success" if "res=success" in body else "failure",
                           User=account(q), SourceIp=a, message=body)
    if not base or base.get("success") == "no" and SHELL_CALLS.get(base.get("syscall")) != "connect": return
    call = SHELL_CALLS.get(base.get("syscall")); pid, ppid = base.get("pid"), base.get("ppid"); user = base.get("UID", base.get("uid", ""))
    get = lambda typ: [r[2] for r in recs if r[0] == typ]
    if call in ("execve", "execveat"):
        x = get("EXECVE"); q = [r[3] for r in recs if r[0] == "EXECVE"]
        args = [unhex(v) if k not in q[0] else v for k, v in sorted(((k, v) for k, v in x[0].items() if re.match(r"a\d+$", k)), key=lambda kv: int(kv[0][1:]))] if x else []
        cwd = next((unhex(d.get("cwd", "")) for d in get("CWD")), ""); cmd = " ".join(args); par = procs.get(ppid, ("", "", ()))
        ev = dict(kind="process", time=base["time"], Computer=host, Image=base.get("exe", ""), CommandLine=cmd, ParentImage=par[0], ParentCommandLine=par[1], User=user,
                  AuditUser=base.get("AUID", base.get("auid", "")), Session=base.get("ses"), CurrentDirectory=cwd, ProcessId=pid, ParentProcessId=ppid, args=args)
        # the program file itself (a script's own path is the first file named in the call)
        old = procs.get(pid)                       # the same process can start a second program in its place
        chain = (par[2] + ((par[0] + " " + par[1])[:200],) if par[0] else old[2] + ((old[0] + " " + old[1])[:200],) if old else ())[-8:]
        procs[pid] = (ev["Image"], cmd, chain); ev["Ancestry"] = " <- ".join(reversed(chain)); yield ev
    elif call == "connect" and base.get("success") == "yes" or call == "connect" and base.get("exit") == "-115":
        m = re.search(r"saddr_fam=inet6? laddr=(\S+) lport=(\d+)", " ".join(r[4] for r in recs))
        if m and m[2] != "0": yield dict(kind="network", time=base["time"], Session=base.get("ses"), AuditUser=base.get("AUID", base.get("auid", "")), Ancestry=line(procs, pid), Computer=host, Image=base.get("exe", ""), User=user, DestinationIp=m[1].replace("::ffff:", ""), DestinationPort=int(m[2]), Initiated="true", ProcessId=pid)
    elif call in ("openat", "open", "creat"):
        flags = int(base.get("a2" if call == "openat" else "a1", "0"), 16)
        if call == "creat" or flags & 0x43:
            cwd = next((unhex(d.get("cwd", "")) for d in get("CWD")), "")
            for r in recs:
                if r[0] == "PATH" and r[2].get("nametype") in ("CREATE", "NORMAL"):
                    n = r[2].get("name", ""); n = n if "name" in r[3] else unhex(n)
                    if n.startswith("/dev/") or n.startswith("/proc/"): continue
                    yield dict(kind="file", time=base["time"], Session=base.get("ses"), AuditUser=base.get("AUID", base.get("auid", "")), Ancestry=line(procs, pid), Computer=host, Image=base.get("exe", ""), User=user, TargetFilename=n if n.startswith("/") else f"{cwd.rstrip('/')}/{n}", ProcessId=pid)


SERIAL = re.compile(r"type=(\S+) msg=audit\((\d+\.\d+):(\d+)\)")
KEEP_CALLS = WRITE_CALLS | {"59", "322", "42"}


def thin(lines):
    """Very large audit logs: drop the entries about files that were only opened to be read."""
    skip = None
    for l in lines:
        m = SERIAL.search(l, 0, 90)
        if not m or m[1] == "PROCTITLE" or m[3] == skip: continue
        if m[1] == "SYSCALL":
            c = re.search(r" syscall=(\d+) ", l); c = c[1] if c else ""
            if c not in KEEP_CALLS:
                f = re.search(r" a2=([0-9a-f]+)" if c == "257" else r" a1=([0-9a-f]+)", l) if c in ("257", "2") else None
                if not f or not int(f[1][-8:], 16) & 0x43: skip = m[3]; continue
        yield l


def casino(path, labels, name):
    """CasinoLimit (Inria): one team's try at a hacking contest. Returns events, true steps (time and technique) and addresses."""
    ev, truth, ips, when = [], [], {}, {}
    with zipfile.ZipFile(labels) as z:
        n = f"system_labels/{name}.json"; lab = json.loads(z.read(n)) if n in z.namelist() else {}
    need = collections.defaultdict(set); [need[h.split(".")[0].rsplit("-", 1)[0]].update(ids) for v in lab.values() for h, ids in v["auditd_events"].items()]
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            p = n.split("/")
            if len(p) < 4 or p[1] != name: continue
            h = p[2].split(".")[0].rsplit("-", 1)[0]
            if p[3] == "cloud-init-output.log":
                for ip in re.findall(r"\|\s+\w+\s+\|\s+True\s+\|\s+(\d+\.\d+\.\d+\.\d+)", z.read(n).decode("utf-8", "replace")):
                    if not ip.startswith("127."): ips[ip] = h
            elif p[3] == "audit.log":
                def lines():
                    with z.open(n) as f:
                        for b in f:
                            l = b.decode("utf-8", "replace").rstrip("\n"); m = SERIAL.search(l, 0, 90)
                            if m and m[3] in need[h]: when[(h, m[3])] = float(m[2])
                            yield l
                ev += audit_records(thin(lines()), h)
    for v in lab.values():
        t = [when[(h.split(".")[0].rsplit("-", 1)[0], i)] for h, ids in v["auditd_events"].items() for i in ids if (h.split(".")[0].rsplit("-", 1)[0], i) in when]
        if t: truth.append(dict(time=min(t), cmd=v["technique"], techniques=[v["technique"].split(":")[0]], tactics=[]))
    ev.sort(key=lambda e: e["time"]); return ev, sorted(truth, key=lambda x: x["time"]), ips


def attackmate_labels(text):
    """The attacker's own diary: what was done, when, and which ATT&CK technique it was."""
    out = []
    for l in text.splitlines():
        d = json.loads(l); m = (d.get("parameters") or {}).get("metadata") or {}
        t = dt.datetime.fromisoformat(d["start-datetime"]).replace(tzinfo=dt.timezone.utc).timestamp()
        out.append(dict(time=t, cmd=d.get("cmd", ""), techniques=[x.strip() for x in (m.get("techniques") or "").split(",") if x.strip()], tactics=[x.strip() for x in (m.get("tactics") or "").split(",") if x.strip()]))
    return sorted(out, key=lambda d: d["time"])


def facts_ips(text):
    d = json.loads(text); d = d.get("ansible_facts", d)
    return d.get("all_ipv4_addresses") or d.get("ansible_all_ipv4_addresses") or []


def ait_zip(path):
    """CAM-LDS and AttackMate evaluation archives (Austrian Institute of Technology): one folder per computer."""
    ev, truth, ips = [], [], {}
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            p = n.split("/"); 
            if n.endswith("attackmate.json"): truth = attackmate_labels(z.read(n).decode())
            elif n.endswith("facts.json") and len(p) >= 2 and p[-2] != "attacker":
                for ip in facts_ips(z.read(n)): ips[ip] = p[-2]
            elif re.search(r"/audit/audit\.log(\.\d+)?$", n) and "attacker" not in n:
                # one entry per line; the logs also hold an unusual separator character, so split on line ends only
                ev += audit_records(z.read(n).decode("utf-8", "replace").split("\n"), n.split("/logs/")[0].split("/")[-1])
    ev.sort(key=lambda e: e["time"])
    return ev, truth, ips


SKIP_WIN = {"Message", "tags", "@version", "host", "port"}
FIX = {"security": "Security", "system": "System", "application": "Application"}


def wtime(d):
    s = d.get("UtcTime") or d.get("@timestamp") or d.get("EventTime") or d.get("TimeCreated")
    s = str(s).replace("Z", "").replace("T", " ")[:26].rstrip(".")
    for f in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try: return dt.datetime.strptime(s, f).replace(tzinfo=dt.timezone.utc).timestamp()
        except ValueError: pass
    return None


def windows_json(path, keep_dashes=False):
    """Security-Datasets (Open Threat Research): Windows events, one JSON object per line, inside a zip or tar.
    Sysmon writes "-" where it knows nothing. Those are left out, unless you ask for the log exactly as written."""
    empty = (None,) if keep_dashes else (None, "", "-")
    def files():
        if path.endswith(".zip"):
            with zipfile.ZipFile(path) as z:
                for n in z.namelist():
                    if n.endswith(".json"):
                        with z.open(n) as f: yield io.TextIOWrapper(f, "utf-8", "replace")
        else:
            with tarfile.open(path) as t:
                for m in t:
                    if m.isfile() and m.name.endswith(".json") and "/._" not in m.name and not m.name.startswith("._"): yield io.TextIOWrapper(t.extractfile(m), "utf-8", "replace")
    ev, ips = [], collections.defaultdict(collections.Counter)
    for f in files():
        for l in f:
            try: d = json.loads(l)
            except ValueError: continue
            if "EventID" not in d and isinstance(d.get("event_data"), dict): d = dict(d["event_data"], EventID=d.get("event_id"), Channel=d.get("log_name"), Hostname=d.get("computer_name"), **{"@timestamp": d.get("@timestamp")})
            if isinstance(d.get("winlog"), dict):      # the newer Winlogbeat layout
                w = d["winlog"]; d = dict(w.get("event_data") or {}, EventID=w.get("event_id") or (d.get("event") or {}).get("code"), Channel=w.get("channel"), Hostname=w.get("computer_name"), **{"@timestamp": d.get("@timestamp")})
            t = wtime(d); h = str(d.get("Hostname") or d.get("Computer") or d.get("host") or "").split(".")[0].upper()
            if t is None or not h: continue
            e = {k: v for k, v in d.items() if k not in SKIP_WIN and v not in empty}
            try: e["EventID"] = int(e.get("EventID"))
            except (TypeError, ValueError): continue
            e.update(kind="windows", time=t, Computer=h, Channel=FIX.get(e.get("Channel"), e.get("Channel"))); ev.append(e)
            if e["EventID"] == 3 and str(e.get("Initiated")).lower() == "true" and ":" not in str(e.get("SourceIp", ":")) and not str(e.get("SourceIp")).startswith("127."): ips[e["SourceIp"]][h] += 1
    ev.sort(key=lambda e: e["time"])
    return ev, [], {ip: c.most_common(1)[0][0] for ip, c in ips.items()}


XEV = re.compile(r"<Event\b.*?</Event>", re.S)


def splunk_xml(folder):
    """Splunk's attack_data: Windows events kept as XML. A file stored in Git LFS and not downloaded is skipped."""
    import html, os
    ev, ips = [], collections.defaultdict(collections.Counter)
    for n in sorted(os.listdir(folder)):
        if not n.endswith(".log"): continue
        text = open(f"{folder}/{n}", encoding="utf-8", errors="replace").read()
        if text.startswith("version https://git-lfs"): continue
        for x in XEV.findall(text):
            g = lambda rx: (re.search(rx, x) or [None, ""])[1]
            d = {k: html.unescape(v) for k, v in re.findall(r"<Data Name=['\"]([^'\"]+)['\"]>(.*?)</Data>", x, re.S) if v not in ("", "-")}
            d.update({"EventID": g(r"<EventID[^>]*>(\d+)"), "Channel": g(r"<Channel>([^<]*)"), "Hostname": g(r"<Computer>([^<]*)"), "@timestamp": g(r"SystemTime=['\"]([^'\"]+)")})
            t = wtime(d)
            if not d["EventID"] or t is None: continue
            h = d["Hostname"].split(".")[0].upper(); e = dict(d, EventID=int(d["EventID"]), kind="windows", time=t, Computer=h, Channel=FIX.get(d["Channel"], d["Channel"])); ev.append(e)
            if e["EventID"] == 3 and str(e.get("Initiated")).lower() == "true" and ":" not in str(e.get("SourceIp", ":")): ips[e["SourceIp"]][h] += 1
    ev.sort(key=lambda e: e["time"]); return ev, [], {ip: c.most_common(1)[0][0] for ip, c in ips.items()}


def lab_addresses(cfg):
    """Address -> name for the computers that belong to the company. The attacker's own server does not."""
    return {c["ip"]: h for h, c in cfg["hosts"].items() if c.get("ours", True)}


def lab_run(folder):
    """A run of this repository's own sealed lab."""
    ev = [json.loads(l) for l in open(f"{folder}/events.jsonl")]
    truth = [dict(time=d["start"], cmd=d["name"], techniques=[d["technique"]], tactics=[]) for d in map(json.loads, open(f"{folder}/steps.jsonl")) if d["kind"] == "attack"]
    return ev, truth, {"10.77.0.10": "web01", "10.77.0.20": "files01", "10.77.0.30": "build01", "10.77.0.50": "desk01"}
