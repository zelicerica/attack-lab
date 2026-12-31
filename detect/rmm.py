"""Remote-control tools (RMM): you name the ones you approved, every other known one is a critical alarm.

Why: callers who pretend to be the help desk ask people to start AnyDesk, ScreenConnect, Quick Assist and the like.
These are real, signed products. Many start from the Downloads folder without administrator rights, and virus
scanners leave them alone. So the useful question is not "is this program bad?" but "is this program ours?".

The list of tools is LOLRMM (lolrmm.io, Apache 2.0). A plain match on its file names would be noisy, because some tools
use ordinary names: svchost.exe, setup.exe, agent.exe. So each sign gets a weight, and only a sure sign is critical.
"""
import collections, functools, glob, os, pathlib, re
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
flat = lambda s: re.sub(r"[^a-z0-9]", "", str(s).lower())
base = lambda p: re.split(r"[\\/]", str(p or "").strip('"'))[-1].lower()

# Words that many products share. They never identify a tool by themselves.
PLAIN = set("""access admin advanced agent also anywhere app apple application assist assistant automate automation backup beta center central chrome classic client cloud code
    command connect connected connection console control controller core deploy desktop dev device discovery endpoint everywhere express free gateway gold help helpdesk host https
    inspector install installer known light link live local lite manage management manager micro microsoft mini mobile monitor monitoring network online open pocket portal private pro quick recovery
    remote rescue screen screens secure security server service servicedesk setup share sharing software solution solutions studio suite support system systems team tool tools total tunnel tunnels update
    user utilities utility viewer virtual visual watch windows work workforce works world
    administrator assistance basic beacon borders browser chaos chicken cyber deployment display distant electric employees engine extension freeze housecall insight instant inventory launcher
    level manipulator mouse opener overlord pandora protect quest remotely ripple rocket roster royal sentinel solar synergy tactical terminals ultra without mstsc mstscexe
    adobe sophos parallels acronis barracuda comodo cloudflare ivanti rapid7 yandex webex""".split())
WINDOWS = set("svchost.exe dwm.exe mstsc.exe msra.exe rundll32.exe explorer.exe services.exe cmd.exe powershell.exe setup.exe installer.exe update.exe updater.exe agent.exe client.exe service.exe server.exe host.exe".split())
# File names that don't contain the product's name but belong to one product only.
SURE = {"client32.exe": "NetSupport Manager", "rutserv.exe": "Remote Utilities", "rfusclient.exe": "Remote Utilities", "romserver.exe": "LiteManager", "ltsvc.exe": "ConnectWise Automate", "dwrcs.exe": "DameWare", "winvnc.exe": "VNC", "winvnc4.exe": "VNC", "tvnserver.exe": "TightVNC",
        "strwinclt.exe": "Splashtop", "srserver.exe": "Splashtop", "basupsrvc.exe": "N-able Take Control", "dwagent.exe": "DWAgent", "dwagsvc.exe": "DWAgent", "rserver3.exe": "Radmin", "quickassist.exe": "Quick Assist", "remoting_host.exe": "Chrome Remote Desktop", "g2comm.exe": "GoToMyPC", "za_connect.exe": "Zoho Assist"}
# Other names a product goes by.
ALSO = dict(gotoresolve="GoTo Resolve", meshagent="MeshCentral", immyagent="ImmyBot", lmirescue="LogMeIn Rescue", bomgar="BeyondTrust Remote Support (Bomgar)", basupsrvc="N-able Take Control", orayremote="AweSun", sunlogin="Sunlogin", xeoxagent="XEOX", ninjarmmagent="NinjaRMM", cloudflared="Cloudflare Tunnel",
            microsoftcorporationiiquickassist="Quick Assist")
BROWSERS = re.compile(r"(chrome|msedge|firefox|iexplore|brave|opera|safari)(\.exe)?$", re.I)
SHELLS = re.compile(r"(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|bash|sh|zsh)(\.exe)?$", re.I)
NO_ADMIN = re.compile(r"\\(downloads|desktop|temp|appdata|public)\\|^/(tmp|home/[^/]+/(downloads|desktop))/", re.I)
INFRA = re.compile(r"(^|\.)(github\.com|githubusercontent\.com|google\.com|googleapis\.com|microsoft\.com|windows\.net|amazonaws\.com|cloudfront\.net|visualstudio\.com|sharepoint\.com|apple\.com|cloudflare\.com|basecamp\.com|softonic\.com|azurewebsites\.net|firebaseapp\.com|\d+\.\d+\.\d+\.\d+)$", re.I)


def words(tool):
    """The parts of a tool's name that point to it and nothing else: 'Splashtop (Beta)' -> splashtop."""
    name = re.sub(r"\(.*?\)", " ", tool); w = [flat(x) for x in re.split(r"[^A-Za-z0-9]+", name)]; out = {x for x in w if len(x) >= 5 and x not in PLAIN and not x.isdigit()}
    whole = flat(name); return out | ({whole} if len(whole) >= 6 and whole not in PLAIN else set())


class Guard:
    def __init__(s, lolrmm, approved=f"{HERE}/rmm_approved.yml"):
        """lolrmm: a copy of github.com/magicsword-io/LOLRMM. approved: your own list."""
        s.cfg = yaml.safe_load(pathlib.Path(approved).read_text(encoding="utf-8")) or {}; s.names, s.odd, s.product, s.tokens, s.sites = {}, {}, {}, {}, []; s.tools = []
        for f in sorted(glob.glob(f"{lolrmm}/yaml/*.y*ml")):
            d = yaml.safe_load(pathlib.Path(f).read_text(encoding="utf-8")); tool = d["Name"]; s.tools.append(tool); mine = words(tool); det = d.get("Details") or {}
            for w in mine: s.tokens.setdefault(w, tool)
            pe = [p for p in det.get("PEMetadata") or [] if isinstance(p, dict)]; files = {base(p.get(k)) for p in pe for k in ("Filename", "OriginalFileName") if p.get(k)} | {base(p) for p in det.get("InstallationPaths") or [] if str(p).lower().endswith(".exe")}
            for n in files:
                if not n.endswith(".exe") or n in WINDOWS or n.startswith(("*", "<")): continue
                (s.names if any(w in flat(n) for w in mine) else s.odd).setdefault(n, tool)
            for p in pe:
                for k in ("Product", "OriginalFileName"):
                    v = str(p.get(k) or ""); 
                    if v and len(v) < 60 and base(v) not in WINDOWS and any(w in flat(v) for w in mine): s.product.setdefault(v.lower(), tool)
            for n in (d.get("Artifacts") or {}).get("Network") or []:
                for x in n.get("Domains") or []:
                    x = str(x).lower().strip().rstrip("."); root = x.lstrip("*.")
                    if "." in root and not re.search(r"[<>\s/]", x) and not INFRA.search(root): s.sites.append((re.compile("(^|\\.)" + ".*".join(map(re.escape, root.split("*"))) + "$"), tool))
        for n, t in SURE.items(): s.names[n] = t; s.odd.pop(n, None)
        s.tokens.update(ALSO)
        s.wild = [(re.compile(".*".join(map(re.escape, n.split("*"))) + "$"), t) for n, t in s.names.items() if "*" in n]
        s.find = functools.lru_cache(200000)(s._find); s.site = functools.lru_cache(200000)(s._site)
        s.ok = [(flat(a["tool"]), a) for a in s.cfg.get("approved") or []]; s.out = [flat(t) for t in s.cfg.get("admin_tools") or []]

    # ---------------------------------------------------------------- which tool is this?
    def _find(s, path, product="", original=""):
        """-> (tool, how sure, why) or None."""
        n = base(path)
        for v, what in ((product, "product name"), (original, "original file name")):
            t = s.product.get(str(v or "").lower())
            if t: return t, "sure", f"its {what} is {v}" + ("" if any(w in flat(n) for w in words(t)) else f", although the file is called {n}")
        t = s.names.get(n) or next((t for rx, t in s.wild if rx.match(n)), None)
        if t: return t, "sure", f"the file name {n}"
        stem = flat(re.sub(r"\.\w{2,4}$", "", n)); t = next((t for w, t in s.tokens.items() if len(w) >= 7 and w in stem), None)
        if t: return t, "sure", f"the file name {n}"
        folders = [flat(x) for x in re.split(r"[\\/]", str(path or ""))[:-1]]; t = next((t for x in folders for w, t in s.tokens.items() if len(w) >= 7 and w in x), None)
        if t: return t, "sure", f"the folder it runs from: {path}"
        return (s.odd[n], "maybe", f"the file name {n}, which other programs may use too") if n in s.odd else None

    def _site(s, name):
        name = str(name or "").lower().rstrip("."); return next((t for rx, t in s.sites if rx.search(name)), None)

    # ---------------------------------------------------------------- is it ours?
    def judge(s, tool, sure, text, host):
        """-> (level, reason). text: everything we know about the event, to find whose account the tool belongs to."""
        f = flat(re.sub(r"\(.*?\)", " ", tool)) or flat(tool)
        for key, a in s.ok:
            if key not in f and f not in key: continue
            if a.get("computers") and not any(re.fullmatch(c.replace("*", ".*"), host, re.I) for c in a["computers"]): return "critical", f"{tool} is approved, but not on this computer"
            m = re.search(a["account_in"], text, re.I) if a.get("account_in") else None
            if m and not any(str(o).lower() in m[1].lower() for o in a.get("ours") or []): return "critical", f"{tool} is approved, but this one reports to somebody else: {m[1]}"
            return "informational", f"{tool} is on the approved list" + ("" if m or not a.get("account_in") else ". This event doesn't show whose account it reports to")
        if any(o in f for o in s.out): return "low", f"{tool} is an ordinary admin tool"
        return ("critical", f"{tool} is not on the approved list") if sure == "sure" else ("medium", f"This may be {tool}, which is not on the approved list")

    # ---------------------------------------------------------------- events in, alarms out
    def look(s, e):
        """-> [(tool, level, title, reason)] for one event."""
        k, n, h = e["kind"], e.get("EventID"), e["Computer"]; ch = str(e.get("Channel") or ""); sysmon = "Sysmon" in ch; out = []
        def add(hit, what, text, cap=None):
            if not hit: return
            tool, sure, why = hit; level, verdict = s.judge(tool, sure, text, h)
            if cap and level == "critical": level = cap
            out.append((tool, level, what, f"{verdict} (seen by {why})"))
        image = e.get("Image") or e.get("NewProcessName") or ""; cmd = str(e.get("CommandLine") or ""); parent = e.get("ParentImage") or e.get("ParentProcessName") or ""
        if k == "process" or n == 1 and sysmon or n == 4688 and ch == "Security":
            add(s.find(image, e.get("Product") or "", e.get("OriginalFileName") or ""), "was started" + (", and it needed no administrator rights" if NO_ADMIN.search(image) else ""), f"{image} {cmd}")
            if not out and SHELLS.search(base(parent and image)) and parent: add(s.find(parent), f"was used to run {base(image)}", f"{parent} {e.get('ParentCommandLine') or ''} {cmd}")
            if not out and re.search(r"msiexec|curl|wget|powershell|bitsadmin|certutil", base(image)): add(next((x for x in (s.find(p) for p in re.findall(r"[\w.%~()+-]+\.(?:exe|msi)", cmd)) if x and x[1] == "sure"), None), "was named in a download or install command", cmd)
        elif n == 7 and sysmon: add(s.find(image), "was running" + (", and it needed no administrator rights" if NO_ADMIN.search(image) else ""), image)
        elif n == 4104:
            text = str(e.get("ScriptBlockText") or "")
            for w in re.findall(r"https?://([\w.-]+)", text, re.I):
                t = s.site(w)
                if t: add((t, "sure", f"the address {w}"), "was fetched by a PowerShell script", text); break
        elif k == "file" or n == 11 and sysmon:
            t = e.get("TargetFilename") or ""
            if re.search(r"\.(exe|msi|dmg|pkg|deb|rpm|zip)$", t, re.I): add(s.find(t), "arrived on the computer", t, "high")
        elif n == 7045 or n == 4697 and ch == "Security":
            p = str(e.get("ImagePath") or e.get("ServiceFileName") or ""); exe = re.match(r'\s*"?([^"]+?\.exe)', p, re.I); add(s.find(exe[1] if exe else p) or s.find(str(e.get("ServiceName") or "")), "installed itself as a service", p)
        elif n == 22 and sysmon or n == 3 and sysmon and e.get("DestinationHostname"):
            q = e.get("QueryName") or e.get("DestinationHostname"); t = s.site(q)
            if t: add((t, "sure", f"the address {q}"), "address was looked up" if n == 22 else "address was contacted", f"{cmd} ?h={q}", "medium" if BROWSERS.search(base(image)) else "high")
        return out

    def alarms(s, events):
        """One alarm for each new thing a tool does on a computer."""
        seen, out = set(), []
        for e in events:
            for tool, level, what, why in s.look(e):
                key = (e["Computer"], tool, level, what.split(",")[0])
                if key in seen: continue
                seen.add(key); out.append(dict(time=e["time"], host=e["Computer"], rule="rmm-" + flat(tool), title=f"{tool} {what}", level=level, family="rmm" if level == "critical" else "", stages={"command-and-control"}, techniques=["T1219"], source="lolrmm", tool=tool, user=e.get("User") or e.get("SubjectUserName") or "", started_by=str(e.get("ParentCommandLine") or e.get("ParentImage") or e.get("ParentProcessName") or "")[:160], why=why,
                                           detail=str(e.get("CommandLine") or e.get("ImagePath") or e.get("TargetFilename") or e.get("QueryName") or e.get("Image") or e.get("NewProcessName") or "")[:160]))
        return out
