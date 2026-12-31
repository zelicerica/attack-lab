#!/usr/bin/env python3
"""Run one lab scenario and keep the raw logs.

    run_lab.py --atomics DIR --name run-a --attack attack_a.yml --normal normal_a.yml

Starts sealed computers on a network with no way out, records every program they start, connection they
open and file they write (strace, from outside the containers), then runs the steps.
Atomic Red Team commands run exactly as published; only their own input settings are changed.
"""
import argparse, json, os, re, shlex, shutil, subprocess, sys, threading, time
import yaml

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(HERE))
sh = lambda *a, **k: subprocess.run(a, check=k.pop("check", True), capture_output=True, text=True, **k)


def atomic(root, ref, args):
    """Return (name, guid, shell, command) for 'T1082:3', with its input settings filled in."""
    tid, n = ref.split(":")
    t = yaml.safe_load(open(f"{root}/{tid}/{tid}.yaml", encoding="utf-8"))["atomic_tests"][int(n) - 1]
    if "linux" not in t["supported_platforms"]:
        raise SystemExit(f"{ref} is not a Linux test")
    vals = {k: str(v["default"]) for k, v in (t.get("input_arguments") or {}).items()}
    unknown = set(args or {}) - set(vals)
    if unknown:
        raise SystemExit(f"{ref} has no setting called {unknown}")
    vals.update({k: str(v) for k, v in (args or {}).items()})
    cmd = t["executor"]["command"]
    for k, v in vals.items():
        cmd = cmd.replace("#{%s}" % k, v)
    cmd = cmd.replace("$PathToAtomicsFolder", "/atomics").replace("PathToAtomicsFolder", "/atomics")
    return t["name"], t["auto_generated_guid"], t["executor"]["name"], cmd.strip()


class Lab:
    def __init__(s, a):
        s.a = a; s.cfg = yaml.safe_load(open(f"{HERE}/hosts.yml")); s.out = os.path.abspath(f"{a.logs}/{a.name}")
        shutil.rmtree(s.out, ignore_errors=True); os.makedirs(s.out); s.tr = []; s.srv = []; s.steps = []; s.lock = threading.Lock()

    def up(s):
        k = f"{s.out}/keys"; os.makedirs(k)
        for n in ("maya", "backup"):
            sh("docker", "run", "--rm", "--network", "none", "-v", f"{k}:/k", "lab-base:1", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"{n}@lab", "-f", f"/k/{n}")
        # a throwaway certificate, so uploads to the lab's stand-in for file.io work like the real thing
        sh("docker", "run", "--rm", "--network", "none", "-v", f"{k}:/k", "lab-base:1", "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
           "-keyout", "/k/site.key", "-out", "/k/site.crt", "-subj", "/CN=file.io", "-addext", "subjectAltName=DNS:file.io")
        for h, c in s.cfg["hosts"].items():
            sh("docker", "rm", "-f", f"lab-{h}", check=False)
            sh("docker", "run", "-d", "--name", f"lab-{h}", "--hostname", h, "--network", s.cfg["network"], "--ip", c["ip"],
               "--memory", "600m", "--pids-limit", "400", "--security-opt", "no-new-privileges=false", "-v", f"{k}:/keys:ro",
               "-v", f"{os.path.abspath(s.a.atomics)}:/atomics:ro", "-v", f"{HERE}/prepare_host.sh:/prepare.sh:ro", "-v", f"{HERE}/sink.py:/lab_sink.py:ro", "-v", f"{HERE}/stamp.py:/lab_stamp.py:ro", "lab-base:1",
               "bash", "-c", "umask 022; until [ -e /go ]; do sleep 0.1; done; cron; exec /usr/sbin/sshd -D -e 2> >(exec python3 -u /lab_stamp.py)")
        for h in s.cfg["hosts"]:
            sh("docker", "exec", f"lab-{h}", "bash", "/prepare.sh")
        net = sh("docker", "exec", "lab-web01", "bash", "-c", "ip route; timeout 3 curl -sS -m 2 http://1.1.1.1 2>&1 || true").stdout
        if "default" in net or "Failed" not in net and "refused" not in net and "unreachable" not in net.lower() and "connect" not in net.lower():
            raise SystemExit(f"the lab is not sealed: {net}")
        for h, c in s.cfg["hosts"].items():
            if c.get("watched", True):
                pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", f"lab-{h}").stdout.strip()
                s.tr.append(subprocess.Popen(["strace", "-f", "--pidns-translation", "-ttt", "-s", "1500", "-y", "-qq", "-e", "signal=none",
                                              "-e", "trace=execve,clone,clone3,fork,vfork,connect,openat,creat,unlink,unlinkat,rename,renameat2,setuid,setresuid",
                                              "-o", f"{s.out}/{h}.strace", "-p", pid], stderr=subprocess.DEVNULL))
        time.sleep(1.5)
        for h in s.cfg["hosts"]:
            sh("docker", "exec", f"lab-{h}", "touch", "/go")
        time.sleep(3)
        s.srv = [subprocess.Popen(["docker", "exec", "lab-outside", "bash", "-c", c], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for c in
                 ("cd /srv/drop && exec python3 -m http.server 80", "exec python3 /lab_sink.py")]

    def run(s, who, st):
        """who: attack or normal. Runs one step the way a person would: over SSH, into the right computer."""
        root = st.get("root", False); on = st["host"]; meta = dict(kind=who, step=st["id"], host=on)
        if "atomic" in st:
            name, guid, shell, cmd = atomic(s.a.atomics, st["atomic"], st.get("args")); meta.update(atomic=st["atomic"], guid=guid, name=name)
        else:
            shell, cmd = "bash", st["do"]; meta.update(name=st.get("name", st["id"]))
        meta["technique"] = st.get("technique") or (st["atomic"].split(":")[0] if "atomic" in st else None)
        inner = f"{'sudo ' if root else ''}{shell} -c {shlex.quote(cmd)}"
        path = st.get("path", [])          # e.g. ["outside", "webadmin@web01", "backup@files01"]
        frm, hops = path[0], path[1:]
        for i, h in enumerate(reversed(hops)):
            first = i == len(hops) - 1
            opt = "" if h.startswith("maya@") else "-i ~/.ssh/id_rsa " if not first else "sshpass -p webadmin "
            inner = (f"{opt}ssh {h} {shlex.quote(inner)}" if opt.startswith("sshpass") else f"ssh {opt}{h} {shlex.quote(inner)}")
        user = "maya" if frm == "desk01" or not hops and who == "normal" else "root"
        t0 = time.time()
        r = subprocess.run(["docker", "exec", "-u", user, "-w", "/tmp" if user == "root" else "/home/maya", "-e", f"HOME={'/root' if user == 'root' else '/home/maya'}",
                            f"lab-{frm}", "timeout", str(st.get("limit", 40)), "bash", "-c", inner], capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL)
        meta.update(start=round(t0, 2), end=round(time.time(), 2), exit=r.returncode, out=(r.stdout + r.stderr)[-1500:], command=cmd)
        with s.lock:
            s.steps.append(meta); print(f"{meta['start'] - s.t0:6.1f}s {who:6} {on:8} {st.get('atomic', ''):13} {meta['name'][:64]:64} exit {r.returncode}", flush=True)

    def play(s, who, f, scale):
        d = yaml.safe_load(open(f if os.path.exists(f) else f"{HERE}/scenarios/{f}"))
        def loop(st):
            for _ in range(st["times"]):
                time.sleep(st["every"] * scale); s.run(who, st)
        th = [threading.Thread(target=loop, args=(st,)) for st in d.get("loops", [])]
        [t.start() for t in th]
        for st in d["steps"]:
            time.sleep(st.get("wait", 1) * scale); s.run(who, st)
        [t.join() for t in th]

    @staticmethod
    def login_log(h):
        """The login log, with the part that "rotate the logs" has renamed. We once forgot that part, and lost every login on the file server."""
        return sh("docker", "exec", f"lab-{h}", "bash", "-c", "cat /var/log/auth.log.1 /var/log/auth.log 2>/dev/null; true", check=False).stdout

    def down(s):
        for h, c in s.cfg["hosts"].items():
            if c.get("watched", True):
                open(f"{s.out}/{h}.passwd", "w").write(sh("docker", "exec", f"lab-{h}", "cat", "/etc/passwd", check=False).stdout)
                open(f"{s.out}/{h}.auth.log", "w").write(s.login_log(h))
        open(f"{s.out}/received.log", "w").write(sh("docker", "exec", "lab-outside", "cat", "/srv/received.log", check=False).stdout)
        for h in s.cfg["hosts"]:
            sh("docker", "rm", "-f", f"lab-{h}", check=False)
        for p in s.tr + s.srv:
            try: p.wait(20)
            except subprocess.TimeoutExpired: p.kill()
        shutil.rmtree(f"{s.out}/keys")
        s.steps.sort(key=lambda m: m["start"])
        with open(f"{s.out}/steps.jsonl", "w") as f:
            f.writelines(json.dumps(m) + "\n" for m in s.steps)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--atomics", required=True); p.add_argument("--name", required=True); p.add_argument("--logs", default="logs")
    p.add_argument("--attack"); p.add_argument("--normal"); p.add_argument("--scale", type=float, default=1.0)
    p.add_argument("--respond", action="store_true", help="let the detector cut computers off while the lab runs (see respond/policy.yml)")
    p.add_argument("--sigma", help="with --respond: your copy of the Sigma rules"); p.add_argument("--elastic", help="with --respond: also use Elastic's rules")
    a = p.parse_args(); lab = Lab(a); guard = None
    if a.respond:
        from respond.live import Responder
        guard = Responder(lab, a.sigma, a.elastic)
    try:
        lab.up(); lab.t0 = time.time()
        if guard: guard.start()
        th = [threading.Thread(target=lab.play, args=(w, f, a.scale)) for w, f in (("normal", a.normal), ("attack", a.attack)) if f]
        [t.start() for t in th]; [t.join() for t in th]; time.sleep(2)
    finally:
        if guard:
            guard.stop.set(); guard.join(30); json.dump(guard.log, open(f"{lab.out}/response.json", "w"), indent=1)
        lab.down()


if __name__ == "__main__":
    sys.exit(main())
