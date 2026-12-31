"""Web server logs: readers, and alarms for what one visitor does over a short time."""
import collections, datetime as dt, json, re
from urllib.parse import unquote_plus

KV = re.compile(r'([\w.-]+)=("(?:[^"\\]|\\.)*"|[^,\s"]+)')
TOOL = re.compile(r"(sqlmap|nikto|ffuf|fuzz faster|gobuster|dirbuster|feroxbuster|wfuzz|nuclei|httpx|nmap|masscan|hydra|python-requests|python-urllib|aiohttp|go-http-client|curl|wget|powershell|winrm client|psrp)", re.I)


def event(t, src, dst, method, path, query, status, agent, port=80):
    full = (path or "") + ("?" + query if query else "")
    return {"kind": "web", "time": t, "Computer": dst, "SourceIp": src, "cs-method": method, "cs-uri": full, "cs-uri-stem": path or "", "cs-uri-query": query or "", "web-text": unquote_plus(unquote_plus(full)), "sc-status": int(status or 0), "cs-user-agent": agent or "", "c-ip": src, "DestinationPort": int(port or 0)}


def read(path):
    """Apache or nginx key=value lines, or Zeek http.log as JSON."""
    out = []
    for l in open(path, encoding="utf-8", errors="replace"):
        if l.startswith("{"):
            d = json.loads(l); t = d["ts"]; t = float(t) if not isinstance(t, str) else dt.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp(); p, _, q = str(d.get("uri", "")).partition("?")
            out.append(event(t, d["id.orig_h"], d["id.resp_h"], d.get("method"), p, q, d.get("status_code"), d.get("user_agent"), d.get("id.resp_p")))
        elif "=" in l:
            d = {k: v.strip('"') for k, v in KV.findall(l)}; t = d.get("time")
            if t: t = float(t)
            elif d.get("time_local"): t = dt.datetime.strptime(d["time_local"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
            else: continue
            out.append(event(t, d.get("src_ip") or d.get("client"), d.get("dest_ip"), d.get("http_method"), d.get("uri_path"), d.get("uri_query"), d.get("status"), d.get("http_user_agent"), d.get("dest_port")))
    return sorted(out, key=lambda e: e["time"])


R = dict(scan=("One visitor asked for many pages that do not exist", "medium", ["reconnaissance"], ["T1595.003"], ""),
         guess=("One visitor tried to log in very many times", "high", ["credential-access"], ["T1110"], ""),
         tools=("One visitor used several different attack tools", "medium", ["reconnaissance"], ["T1595"], "artex"),
         console=("The control panel of the ARTEX agent was opened", "high", ["command-and-control"], ["T1071.001"], "artex"),
         clients=("One computer gave remote orders with two kinds of program", "medium", ["lateral-movement"], ["T1021.006"], "artex"))
CONSOLE = re.compile(r"^/(api/(intercept/(pending|task)|exploration/(activity|findings)|companies|skills|conversations)|function/(tasks|findings)/detail)")


def visitor_alarms(events, missing=100, logins=100, minute=60, tools=3, quarter=900):
    """Counting rules, worked out per visitor and server while time runs."""
    miss, post, fam, con, wsman, out, last = [collections.defaultdict(collections.deque) for _ in range(5)] + [[], {}]
    def add(k, e, detail):
        key = (k, e["SourceIp"], e["Computer"])
        if e["time"] - last.get(key, -1e18) > 3600: last[key] = e["time"]; t, lv, st, te, fm = R[k]; out.append(dict(time=e["time"], host=e["Computer"], rule="web-" + k, title=t, level=lv, stages=set(st), techniques=te, family=fm, detail=f"{detail} from {e['SourceIp']}"))
    def push(q, t, v, span):
        q.append((t, v))
        while q[0][0] < t - span: q.popleft()
        return q
    for e in events:
        if e["kind"] != "web": continue
        k, t, p, a = (e["SourceIp"], e["Computer"]), e["time"], e["cs-uri-stem"], e["cs-user-agent"]
        if e["sc-status"] == 404 and len({v for _, v in push(miss[k], t, p, minute)}) >= missing: add("scan", e, f"{missing} pages in a minute")
        if e["cs-method"] == "POST" and re.search(r"(login|signin|admin|auth|default\.aspx)", p, re.I) and len(push(post[k + (p,)], t, 1, minute)) >= logins: add("guess", e, f"{logins} tries a minute at {p}")
        m = TOOL.search(a)
        if m and len({v for _, v in push(fam[k], t, m[1].lower(), quarter)}) >= tools: add("tools", e, ", ".join(sorted({v for _, v in fam[k]})))
        if CONSOLE.search(p) and len({v for _, v in push(con[k], t, p.split("?")[0], quarter)}) >= 3: add("console", e, p)
        if e["DestinationPort"] in (5985, 5986) and a and len({v for _, v in push(wsman[k], t, a, quarter)}) >= 2: add("clients", e, ", ".join(sorted({v for _, v in wsman[k]})))
    return out
