#!/usr/bin/env python3
"""One small attack test at a time (Atomic Red Team and Caldera, recorded with Tracee on Linux by the University of Calabria team).
For each test: did an alarm fire for the technique that was really used?

    coverage.py --zip mitre_art_caldera_linux_tracee_logs.zip --sigma DIR --out results/coverage.json
"""
import argparse, collections, json, os, re, sys, zipfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from correlate.pipeline import Pipeline

WANT = re.compile(r'\\"eventName\\":\\"(execve|execveat|security_socket_connect|security_file_open)\\"')


def tracee(lines, procs):
    for l in lines:
        m = WANT.search(l)
        if not m or m[1] == "security_file_open" and "O_CREAT" not in l and "O_WRONLY" not in l and "O_RDWR" not in l: continue
        try: d = json.loads(json.loads(l)["event"])
        except (ValueError, KeyError): continue
        if d.get("returnValue", 0) not in (0, None): continue
        a = {x["name"]: x.get("value") for x in d.get("args") or []}; pid, pp = d["hostProcessId"], d["hostParentProcessId"]; user = "root" if d.get("userId") == 0 else str(d.get("userId"))
        b = dict(time=d["timestamp"] / 1e9, Computer=d.get("container", {}).get("name") or "host", User=user, ProcessId=pid)
        if m[1].startswith("exec"):
            cmd = " ".join(map(str, a.get("argv") or [])); img = a.get("pathname") or ""; par = procs.get(pp, ("", "")); procs[pid] = (img, cmd)
            yield dict(b, kind="process", Image=img, CommandLine=cmd, ParentImage=par[0], ParentCommandLine=par[1])
            yield dict(b, kind="auditd", type="EXECVE", **{f"a{i}": str(v) for i, v in enumerate(a.get("argv") or [])})
        elif m[1] == "security_file_open":
            p = str(a.get("pathname") or "")
            if p and not p.startswith(("/dev/", "/proc/", "/sys/")): yield dict(b, kind="file", Image=procs.get(pid, ("", ""))[0], TargetFilename=p); yield dict(b, kind="auditd", type="PATH", name=p, nametype="NORMAL")
        else:
            r = a.get("remote_addr") or {}
            if r.get("sa_family") == "AF_INET" and str(r.get("sin_port")) not in ("0", "53"): yield dict(b, kind="network", Image=procs.get(pid, ("", ""))[0] or d.get("processName", ""), DestinationIp=r.get("sin_addr"), DestinationPort=int(r["sin_port"]), Initiated="true")


def main():
    a = argparse.ArgumentParser(); a.add_argument("--zip", required=True); a.add_argument("--sigma", required=True); a.add_argument("--out", required=True); a = a.parse_args()
    p = Pipeline(a.sigma); z = zipfile.ZipFile(a.zip); tests = collections.defaultdict(list); rows = []
    for i in z.infolist():
        if i.filename.endswith(".log") and "__MACOSX" not in i.filename: tests[i.filename.split("/")[-2]].append(i.filename)
    for n, t in enumerate(sorted(tests)):
        ev, procs = [], {}
        for f in sorted(tests[t], key=lambda f: int(re.search(r"_(\d+)\.log$", f)[1])):
            with z.open(f) as h: ev += tracee((l.decode("utf-8", "replace") for l in h), procs)
        ev.sort(key=lambda e: e["time"]); al, _, err = p.alarms(ev, "linux", {}) if ev else ([], [], {})
        kinds = {}; [kinds.setdefault(x["rule"], (x["title"], x["level"], x["techniques"])) for x in al]
        m = re.match(r"(T\d+)(?:-(\d{3}))?-(\d+)$", t); tech = m[1] + ("." + m[2] if m[2] else "")
        rows.append(dict(test=t, technique=tech, by="caldera" if int(m[3]) > 100 else "atomic", events=len(ev), alarms=len(al), kinds=[[k, *v] for k, v in kinds.items()]))
        if n % 40 == 39: json.dump(rows, open(a.out, "w")); print(n + 1, "tests", flush=True)
    json.dump(rows, open(a.out, "w")); print(len(rows), "tests done")


if __name__ == "__main__":
    main()
