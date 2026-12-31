"""Events from the cut-down Mizan Chain logs (see tools/trim_mizan.py)."""
import os
try: from orjson import loads
except ImportError: from json import loads
from detect import web
from detect.elastic import KIND

ADDR = {"dc01": "10.10.1.10", "fs01": "10.10.1.15", "web01": "10.10.1.20", "ca01": "10.10.1.25", "lnx01": "10.10.1.30", "k8s01": "10.10.3.10", "k8s02": "10.10.3.11", "egress01": "10.10.0.4", **{f"ws0{i + 1}": f"10.10.2.{10 + i}" for i in range(7)}}
IPS = {v: k for k, v in ADDR.items()}


def rows(folder, name):
    p = os.path.join(folder, name + ".jsonl")
    if os.path.exists(p):
        with open(p, "rb") as f:
            for l in f: yield loads(l)


CHANNEL = {"windows.sysmon_operational": "Microsoft-Windows-Sysmon/Operational", "system.security": "Security", "windows.powershell_operational": "Microsoft-Windows-PowerShell/Operational"}


def windows(folder, name):
    for e in rows(folder, name):
        t, h, i = e.pop("t"), e.pop("h"), e.pop("n")
        if "LogonType" in e: e["LogonType"] = KIND.get(e["LogonType"], e["LogonType"])
        yield dict(e, EventID=i, Channel=CHANNEL[name], kind="windows", time=t, Computer=h)


def site(folder):
    for e in rows(folder, "iis.access"): yield web.event(e["t"], e["ip"], e["h"], e["m"], e["p"], e["q"], e["s"], e["a"])


def linux(folder):
    out = []
    for e in rows(folder, "auditd"):
        if e["k"] == "p": out.append(dict(kind="process", time=e["t"], Computer=e["h"], Image=e["i"], CommandLine=e["c"], ParentImage=e["pi"], ParentCommandLine=e["pc"], Ancestry=" <- ".join(e["an"]), User=e["u"], AuditUser=e["au"], Session=e["ses"], CurrentDirectory=e["cwd"], ProcessId=str(e["pid"]), ParentProcessId=str(e["pp"])))
        else: out += [dict(kind="file", time=e["t"], Computer=e["h"], Image=e["i"], TargetFilename=p, User=e.get("u", ""), AuditUser=e.get("au", ""), Session=e.get("ses")) for p, how in e["paths"] if how == "CREATE" and str(p).startswith("/")]
    for e in rows(folder, "system.auth"):
        if e.get("ip"): out.append(dict(kind="login", time=e["t"], Computer=e["h"], service="sshd", Outcome="success" if e["o"] == "Accepted" else "failure", User=e["User"], SourceIp=e["ip"]))
    return sorted(out, key=lambda e: e["time"])


def cluster(folder):
    """Kubernetes audit log: who asked the cluster for what."""
    for e in rows(folder, "cloud"):
        if e["src"] == "k8s": yield dict(kind="k8s", time=e["t"], Computer="cluster", User=e["u"] or "", Verb=e["v"] or "", Resource=e["r"] or "", Namespace=e["ns"] or "", ObjectName=e["o"] or "", Status=int(e["s"] or 0), UserAgent=str(e["a"] or ""), SourceIp=str(e["ip"] or ""))
