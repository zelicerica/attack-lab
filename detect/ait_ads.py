"""AIT Alert Data Set: alarms that Wazuh and Suricata raised during days of ordinary office work with one attack in each network."""
import csv, datetime as dt, json, os, zipfile
from correlate.engine import Stages

LEVELS = ((12, "high"), (7, "medium"), (4, "low"), (0, "informational"))
SURICATA = {"1": "medium", "2": "low", "3": "informational"}
# Suricata gives a kind of traffic, not an ATT&CK stage. This small table is ours.
KIND = {"Attempted Information Leak": "reconnaissance", "Detection of a Network Scan": "reconnaissance", "Information Leak": "reconnaissance", "Web Application Attack": "initial-access",
        "Attempted Administrator Privilege Gain": "initial-access", "Attempted User Privilege Gain": "initial-access", "access to a potentially vulnerable web application": "initial-access",
        "A Network Trojan was detected": "command-and-control", "Malware Command and Control Activity Detected": "command-and-control", "Successful Administrator Privilege Gain": "privilege-escalation"}


def read(archive, name, stages, ids=None):
    """Returns (alarms, links, attack steps). ids: old ATT&CK numbers -> the numbers that replaced them."""
    ids = ids or {}; alarms, links, ips = [], [], {}
    with zipfile.ZipFile(archive) as z, z.open(f"{name}_wazuh.json") as f:
        rows = []
        for l in f:
            d = json.loads(l); r = d["rule"]; t = dt.datetime.fromisoformat(d["@timestamp"].replace("Z", "+00:00")).timestamp(); h = d["agent"]["ip"]; data = d.get("data") or {}
            if d.get("predecoder", {}).get("hostname"): ips.setdefault(h, d["predecoder"]["hostname"])
            al = data.get("alert") if isinstance(data.get("alert"), dict) else None
            m = r.get("mitre") or {}; tech = m.get("id") if isinstance(m, dict) else []; tech = [tech] if isinstance(tech, str) else tech or []
            if al: rows.append((t, h, "suricata-" + str(al.get("signature_id")), al.get("signature", ""), SURICATA.get(str(al.get("severity")), "low"), {KIND[al["category"]]} if al.get("category") in KIND else set(), [], str(data.get("src_ip"))))
            else:
                tech = [ids.get(x, x) for x in tech]; st, _ = stages.for_tags(["attack." + x.lower() for x in tech])
                rows.append((t, h, "wazuh-" + r["id"], r["description"], next(n for lo, n in LEVELS if r["level"] >= lo), st, tech, str(data.get("srcip") or "")))
                if "authentication_success" in r.get("groups", []) and data.get("srcip"): links.append((t, data["srcip"], h, "login", "control"))
    name_of = lambda ip: ips.get(ip, ip)
    alarms = [dict(time=t, host=name_of(h), rule=r, title=ti, level=lv, stages=st, techniques=te, detail=de) for t, h, r, ti, lv, st, te, de in rows]
    links = sorted((t, name_of(a), name_of(b), how, k) for t, a, b, how, k in links if a in ips and b in ips)
    steps = [(r["attack"], float(r["start"]), float(r["end"])) for r in csv.DictReader(open(os.path.join(os.path.dirname(archive), "labels.csv"))) if r["scenario"] == name]
    return sorted(alarms, key=lambda a: (a["time"], a["host"], a["rule"])), links, sorted(steps, key=lambda s: s[1])


def renamed(stix_file):
    """Old technique number -> new one, from ATT&CK's own 'revoked by' notes."""
    o = json.load(open(stix_file))["objects"]; num = {x["id"]: next((r["external_id"] for r in x.get("external_references", []) if r.get("source_name") == "mitre-attack"), None) for x in o if x["type"] == "attack-pattern"}
    m = {num.get(r["source_ref"]): num.get(r["target_ref"]) for r in o if r["type"] == "relationship" and r.get("relationship_type") == "revoked-by" and r["source_ref"] in num}
    for k in m:
        seen = set()
        while m[k] in m and m[k] not in seen: seen.add(m[k]); m[k] = m[m[k]]
    return m
