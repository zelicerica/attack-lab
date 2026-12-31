#!/usr/bin/env python3
"""Turn a run's raw logs into events with the field names Sigma rules use.

    parse_logs.py logs/run-a            ->  logs/run-a/events.jsonl

kinds: process (a program started), network (a connection out), file (a file opened for writing), login (one line of the login log)
"""
import json, re, sys, glob, os

LINE = re.compile(r"^(\d+)\s+(\d+\.\d+) (.*)$")
STR = re.compile(r'"((?:[^"\\]|\\.)*)"(\.\.\.)?')
NS = re.compile(r"= \d+ /\* (\d+) in strace's PID NS \*/|= (\d+)$")
FLAGS = ("O_CREAT", "O_TRUNC", "O_WRONLY", "O_RDWR")


def unq(s):
    return bytes(s, "utf-8").decode("unicode_escape", "replace").encode("latin-1", "replace").decode("utf-8", "replace")


def host_events(path, host, users):
    proc = {}          # pid -> dict(img, cmd, uid, cwd)
    half = {}          # pid -> an unfinished call
    out = []
    name = lambda u: users.get(u, str(u))

    def child(parent, pid):
        proc[pid] = dict(proc.get(parent, dict(img="", cmd="", uid=0)), ppid=parent, own=False)

    for raw in open(path, encoding="utf-8", errors="replace"):
        m = LINE.match(raw.rstrip("\n"))
        if not m:
            continue
        pid, t, rest = int(m[1]), float(m[2]), m[3]
        if rest.endswith("<unfinished ...>"):
            half[pid] = (t, rest[:-len("<unfinished ...>")]); continue
        r = re.match(r"<\.\.\. \w+ resumed>(.*)$", rest)
        if r:
            if pid not in half: continue
            t, a = half.pop(pid); rest = a + r[1]
        call = rest.split("(", 1)[0]
        if call in ("clone", "clone3", "fork", "vfork"):
            k = NS.search(rest)
            if k: child(pid, int(k[1] or k[2]))
        elif call == "execve" and rest.rstrip().endswith("= 0"):
            img = STR.search(rest); argv = rest[rest.index("["): rest.rindex("]") + 1] if "[" in rest else ""
            args = [unq(x[0]) for x in STR.findall(argv)]
            p = proc.get(pid, dict(img="", cmd="", uid=0, ppid=0, own=False))
            # the parent is whoever forked this process; a second program in the same process keeps that parent
            par = proc.get(p.get("ppid", 0), dict(img="", cmd="", uid=0)) if p.get("own") or p.get("ppid") else p
            image = unq(img[1]); cmd = " ".join(args)
            if p.get("ppid") and not p.get("own"): par = proc.get(p["ppid"], par)
            out.append(dict(kind="process", time=t, Computer=host, ProcessId=pid, ParentProcessId=p.get("ppid", 0), Image=image, CommandLine=cmd,
                            ParentImage=par["img"], ParentCommandLine=par["cmd"], User=name(p["uid"]), args=args))
            proc[pid] = dict(p, img=image, cmd=cmd, own=True)
        elif call in ("setuid", "setresuid") and rest.rstrip().endswith("= 0"):
            nums = re.findall(r"-?\d+", rest.split("(", 1)[1].split(")")[0]); eff = [int(n) for n in nums if int(n) >= 0]
            if eff: proc.setdefault(pid, dict(img="", cmd="", uid=0, ppid=0, own=False)); proc[pid]["uid"] = eff[1] if call == "setresuid" and len(eff) > 1 else eff[0]
        elif call == "connect" and "sa_family=AF_INET," in rest and (rest.rstrip().endswith("= 0") or "EINPROGRESS" in rest):
            port = int(re.search(r"htons\((\d+)\)", rest)[1]); ip = re.search(r'inet_addr\("([^"]+)"\)', rest)[1]; p = proc.get(pid, {})
            if port and ip != "0.0.0.0":
                out.append(dict(kind="network", time=t, Computer=host, ProcessId=pid, Image=p.get("img", ""), CommandLine=p.get("cmd", ""), User=name(p.get("uid", 0)),
                                DestinationIp=ip, DestinationPort=port, Initiated="true"))
        elif call in ("openat", "creat") and "= -1" not in rest and (call == "creat" or any(f in rest for f in FLAGS)):
            f = re.search(r"= \d+<([^>]*)>\s*$", rest); p = proc.get(pid, {})
            if f and not f[1].startswith(("/dev/", "/proc/", "pipe:", "socket:")):
                out.append(dict(kind="file", time=t, Computer=host, ProcessId=pid, Image=p.get("img", ""), CommandLine=p.get("cmd", ""), User=name(p.get("uid", 0)), TargetFilename=f[1]))
    return out


LOGIN = [(re.compile(r"Accepted (\w+) for (\S+) from (\S+) port"), "success"), (re.compile(r"Failed (\w+) for (?:invalid user )?(\S+) from (\S+) port"), "failure")]


def logins(path, host):
    for l in open(path, errors="replace"):
        t, _, msg = l.rstrip("\n").partition(" ")
        for rx, res in LOGIN:
            m = rx.search(msg)
            if m: yield dict(kind="login", time=float(t), Computer=host, service="sshd", Outcome=res, Method=m[1], User=m[2], SourceIp=m[3], message=msg)


def main(run):
    ev = []
    for f in sorted(glob.glob(f"{run}/*.strace")):
        h = os.path.basename(f)[:-7]; users = {int(l.split(":")[2]): l.split(":")[0] for l in open(f"{run}/{h}.passwd") if l.count(":") > 3}
        ev += host_events(f, h, users) + list(logins(f"{run}/{h}.auth.log", h))
    t0 = min(json.loads(l)["start"] for l in open(f"{run}/steps.jsonl"))
    ev = sorted((e for e in ev if e["time"] >= t0 - 1), key=lambda e: e["time"])
    with open(f"{run}/events.jsonl", "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in ev)
    from collections import Counter
    print(run, "events", len(ev), dict(Counter(e["kind"] for e in ev)), dict(Counter(e["Computer"] for e in ev)))


if __name__ == "__main__":
    main(sys.argv[1].rstrip("/"))
