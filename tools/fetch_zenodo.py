"""Download recordings from Zenodo, check them, and keep only the logs (not packet captures or tool caches)."""
import sys, json, hashlib, os, re, shutil, subprocess, urllib.request, zipfile
rec, out = sys.argv[1], sys.argv[2]; want = re.compile(sys.argv[3]) if len(sys.argv) > 3 else re.compile(".")
os.makedirs(out, exist_ok=True)
SKIP = re.compile(r"/\.msf4/|\.pcap|\.pcapng|/configs/|netflow|/\.cache/|/journal/")
r = json.load(urllib.request.urlopen(urllib.request.Request(f"https://zenodo.org/api/records/{rec}", headers={"User-Agent": "curl/8"}), timeout=60))
for f in r["files"]:
    if not want.search(f["key"]) or os.path.exists(f"{out}/{f['key']}.done"): continue
    t = f"{out}/{f['key']}.part"
    subprocess.run(["curl", "-sS", "-L", "--retry", "4", "-m", "1500", "-o", t, f["links"]["self"]], check=True)
    h = hashlib.md5(); fh = open(t, "rb")
    for b in iter(lambda: fh.read(1 << 20), b""): h.update(b)
    if "md5:" + h.hexdigest() != f["checksum"]: print("BAD CHECKSUM", f["key"], flush=True); os.remove(t); continue
    if f["key"].endswith(".zip") and "--trim" in sys.argv:
        with zipfile.ZipFile(t) as a, zipfile.ZipFile(f"{out}/{f['key']}", "w", zipfile.ZIP_DEFLATED) as b:
            for i in a.infolist():
                if i.is_dir() or SKIP.search(i.filename): continue
                with a.open(i) as s, b.open(i.filename, "w", force_zip64=True) as d: shutil.copyfileobj(s, d, 1 << 20)
        os.remove(t)
    else: os.rename(t, f"{out}/{f['key']}")
    open(f"{out}/{f['key']}.done", "w").write(f["checksum"]); print(f["key"], round(os.path.getsize(f"{out}/{f['key']}") / 1e6, 1), "MB", flush=True)
