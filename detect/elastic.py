"""Events exported from Elastic (one JSON object per line, gzip), such as the ARTEX vs Mizan Chain evidence set by Renzon Cruz."""
import collections, datetime as dt, gzip, re
try: from orjson import loads
except ImportError: from json import loads
from detect import readers, web

LINE = re.compile(r"^\t?([A-Za-z][\w ]*?):[ \t]*(.*)$")


def stamp(s): return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def rows(path, lo=None, hi=None):
    with gzip.open(path, "rb") as f:
        for l in f:
            d = loads(l)["_source"]; t = stamp(d["@timestamp"])
            if (lo is None or t >= lo) and (hi is None or t <= hi): yield t, d


def host(d): 
    h = d.get("host", {}).get("hostname") or d.get("winlog", {}).get("computer_name") or d.get("agent", {}).get("name") or "?"
    return h.split(".")[0].lower()


def get(d, path):
    for k in path.split("."):
        if not isinstance(d, dict): return None
        d = d.get(k)
    return d


def sysmon(path, lo, hi):
    """Sysmon repeats every field in its message text, one per line."""
    for t, d in rows(path, lo, hi):
        w = d["winlog"]; e = {}
        for l in (d.get("message") or "").split("\n")[1:]:
            k, s, v = l.partition(": ")
            if s and k.isalpha() and v.strip() not in ("", "-"): e.setdefault(k, v.strip())
        yield dict(e, EventID=int(w["event_id"]), Channel="Microsoft-Windows-Sysmon/Operational", kind="windows", time=t, Computer=host(d))


SEC = dict(NewProcessName="process.executable", ProcessName="process.executable", CommandLine="process.command_line", ParentProcessName="process.parent.executable", IpAddress="source.ip", LogonType="winlog.logon.type", ServiceName="service.name")
KIND = {"Interactive": "2", "Network": "3", "Batch": "4", "Service": "5", "Unlock": "7", "NetworkCleartext": "8", "NewCredentials": "9", "RemoteInteractive": "10", "CachedInteractive": "11"}


def security(path, lo, hi, skip=(4689, 5156, 5158, 4658, 4656, 4690, 5145, 4703)):
    for t, d in rows(path, lo, hi):
        w = d["winlog"]; n = int(w["event_id"])
        if n in skip: continue
        e = {k: v for k, v in (w.get("event_data") or {}).items() if v not in ("", "-", None)}
        for k, p in SEC.items():
            v = get(d, p)
            if k not in e and v not in (None, ""): e[k] = v
        if "LogonType" in e: e["LogonType"] = KIND.get(str(e["LogonType"]), str(e["LogonType"]))
        if n != 4688: e.pop("NewProcessName", None)
        yield dict(e, EventID=n, Channel="Security", Keywords=" ".join(w.get("keywords") or []), Outcome=get(d, "event.outcome"), kind="windows", time=t, Computer=host(d))


def powershell(path, lo, hi):
    for t, d in rows(path, lo, hi):
        w = d["winlog"]
        if w["event_id"] != "4104": continue
        s = get(d, "powershell.file.script_block_text") or (w.get("event_data") or {}).get("ScriptBlockText") or d.get("message", "")
        yield dict(EventID=4104, Channel="Microsoft-Windows-PowerShell/Operational", ScriptBlockText=s, Path=get(d, "file.path"), User=get(d, "winlog.user.name"), kind="windows", time=t, Computer=host(d))


def auditd(path, lo, hi):
    """Elastic splits the audit log into single records. Put the lines back together by number."""
    groups = collections.defaultdict(list)
    for t, d in rows(path, lo, hi):
        a = get(d, "auditd.log") or {}; groups[(host(d), a.get("sequence"))].append((t, a.get("record_type"), a, d))
    procs = collections.defaultdict(dict)
    for (h, n), g in sorted(groups.items(), key=lambda kv: kv[1][0][0]):
        recs = []
        for t, typ, a, d in g:
            b = {k: ("yes" if v is True else "no" if v is False else str(v)) for k, v in a.items() if k not in ("sequence", "record_type") and not isinstance(v, (dict, list))}
            for k, p in (("exe", "process.executable"), ("pid", "process.pid"), ("ppid", "process.parent.pid"), ("cwd", "process.working_directory"), ("proctitle", "process.title"), ("name", "file.path"), ("addr", "source.ip"), ("acct", "user.name"), ("res", "event.outcome")):
                v = get(d, p)
                if v is not None and k not in b: b[k] = str(v)
            if typ == "EXECVE" and get(d, "process.args"): b.update({f"a{i}": x for i, x in enumerate(get(d, "process.args")[:40])})
            recs.append((typ, t, b))
        yield from joined(recs, h, procs[h])


def joined(recs, h, procs):
    base = next((b for typ, _, b in recs if typ == "SYSCALL"), None)
    for typ, t, b in recs:
        if typ in ("PROCTITLE", None): continue
        if typ == "PATH" and base and not readers.writes(base, b): continue
        yield dict({k: v for k, v in b.items() if k not in ("type", "kind", "time")}, kind="auditd", time=t, Computer=h, type=typ)
    if not base or base.get("success") == "no": return
    call = base.get("SYSCALL") or readers.SHELL_CALLS.get(base.get("syscall")); pid, pp = base.get("pid"), base.get("ppid"); t = recs[0][1]
    common = dict(time=t, Computer=h, User=base.get("UID") or base.get("uid", ""), AuditUser=base.get("AUID") or base.get("auid", ""), Session=base.get("ses"), ProcessId=pid)
    if call in ("execve", "execveat"):
        x = next((b for typ, _, b in recs if typ == "EXECVE"), {}); args = [v for k, v in sorted(((k, v) for k, v in x.items() if re.match(r"a\d+$", k)), key=lambda kv: int(kv[0][1:]))]
        par = procs.get(pp, ("", "", ())); old = procs.get(pid); chain = (par[2] + ((par[0] + " " + par[1])[:200],) if par[0] else old[2] + ((old[0] + " " + old[1])[:200],) if old else ())[-8:]
        cmd = " ".join(args) or base.get("exe", ""); procs[pid] = (base.get("exe", ""), cmd, chain)
        yield dict(common, kind="process", Image=base.get("exe", ""), CommandLine=cmd, ParentImage=par[0], ParentCommandLine=par[1], ParentProcessId=pp, Ancestry=" <- ".join(reversed(chain)), CurrentDirectory=next((b.get("cwd", "") for typ, _, b in recs if typ == "CWD"), ""))
    elif call in ("openat", "open", "creat"):
        for typ, _, b in recs:
            if typ == "PATH" and readers.writes(base, b) and str(b.get("name", "")).startswith("/") and not b["name"].startswith(("/dev/", "/proc/")): yield dict(common, kind="file", Image=base.get("exe", ""), TargetFilename=b["name"])


def ssh(path, lo, hi):
    for t, d in rows(path, lo, hi):
        o, ip = get(d, "event.outcome"), get(d, "source.ip")
        if ip and o in ("success", "failure") and "ssh" in str(get(d, "process.name")): yield dict(kind="login", time=t, Computer=host(d), service="sshd", Outcome=o, User=get(d, "user.name") or "", SourceIp=ip, message=d.get("message", ""))


def iis(path, lo, hi):
    for t, d in rows(path, lo, hi):
        yield web.event(t, get(d, "network.forwarded_ip") or get(d, "source.ip"), host(d), get(d, "http.request.method"), get(d, "url.path"), get(d, "url.query"), get(d, "http.response.status_code"), get(d, "user_agent.original"), get(d, "destination.port"))
