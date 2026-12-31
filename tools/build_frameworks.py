#!/usr/bin/env python3
"""Turn MITRE's own data into one small folder per matrix.

ATT&CK (STIX 2.1):  https://github.com/mitre-attack/attack-stix-data
ATLAS (format v6):  https://github.com/mitre-atlas/atlas-data

    build_frameworks.py --stix DIR --atlas DIR --out DIR [--only NAME]

Each folder gets matrix.csv, matrix.json, a Navigator layer and a README.
"""
import argparse, csv, hashlib, json, os, subprocess, sys
import yaml

V = "20.2"
ATLAS = "2026.12"
# name -> (domain file, platforms to keep or None for all, plain description)
SETS = {
    "enterprise":        ("enterprise", None, "The whole Enterprise matrix"),
    "windows":           ("enterprise", {"Windows"}, "Enterprise, Windows only"),
    "macos":             ("enterprise", {"macOS"}, "Enterprise, macOS only"),
    "linux":             ("enterprise", {"Linux"}, "Enterprise, Linux only"),
    "cloud":             ("enterprise", {"IaaS", "SaaS", "Office Suite", "Identity Provider"}, "All four cloud platforms together"),
    "iaas":              ("enterprise", {"IaaS"}, "Cloud servers, storage and networks"),
    "saas":              ("enterprise", {"SaaS"}, "Software as a service"),
    "office-suite":      ("enterprise", {"Office Suite"}, "Cloud email and documents"),
    "identity-provider": ("enterprise", {"Identity Provider"}, "Cloud sign-in services"),
    "containers":        ("enterprise", {"Containers"}, "Docker and Kubernetes"),
    "esxi":              ("enterprise", {"ESXi"}, "VMware ESXi hosts"),
    "network-devices":   ("enterprise", {"Network Devices"}, "Routers, switches and firewalls"),
    "pre":               ("enterprise", {"PRE"}, "What happens before the break-in"),
    "mobile":            ("mobile", None, "Android and iOS"),
    "ics":               ("ics", None, "Industrial control systems"),
    "atlas":             ("atlas", None, "Attacks on AI systems (MITRE ATLAS)"),
}
FIELDS = ["tactic_id", "tactic", "technique_id", "technique", "sub_technique_of", "platforms", "url"]


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def commit(d):
    return subprocess.check_output(["git", "-C", d, "rev-parse", "HEAD"], text=True).strip()


def ext(o):
    return next(r for r in o["external_references"] if r["source_name"].startswith("mitre-") and "external_id" in r)


def stix(path, platforms):
    """Return ordered tactics and one row per live technique in each of its tactics."""
    objs = json.load(open(path, encoding="utf-8"))["objects"]
    live = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")
    by = {o["id"]: o for o in objs}
    tactics = []
    for m in (o for o in objs if o["type"] == "x-mitre-matrix" and live(o)):
        for r in m["tactic_refs"]:
            t = by[r]
            if (t["x_mitre_shortname"], t["name"], ext(t)["external_id"]) not in tactics:
                tactics.append((t["x_mitre_shortname"], t["name"], ext(t)["external_id"]))
    parent = {o["source_ref"]: o["target_ref"] for o in objs
              if o["type"] == "relationship" and o["relationship_type"] == "subtechnique-of" and live(o)}
    rows = []
    for o in objs:
        if o["type"] != "attack-pattern" or not live(o):
            continue
        plats = set(o.get("x_mitre_platforms", []))
        if platforms and not plats & platforms:
            continue
        phases = {k["phase_name"] for k in o["kill_chain_phases"]}
        for short, name, tid in tactics:
            if short in phases:
                e = ext(o)
                rows.append(dict(tactic_id=tid, tactic=name, technique_id=e["external_id"], technique=o["name"],
                                 sub_technique_of=ext(by[parent[o["id"]]])["external_id"] if o["id"] in parent else "",
                                 platforms=";".join(sorted(plats)), url=e["url"]))
    return tactics, rows


def atlas(path):
    a = yaml.safe_load(open(path, encoding="utf-8"))
    rel = a["relationships"]
    order = [r["target"] for r in sorted(rel["ATLAS-matrix"]["sequences"], key=lambda r: r.get("order", r.get("position", 0)))] \
        if "ATLAS-matrix" in rel and "sequences" in rel["ATLAS-matrix"] else list(a["tactics"])
    tactics = [(a["tactics"][t]["name"].lower().replace(" ", "-"), a["tactics"][t]["name"], t) for t in order]
    rows = []
    for tid, t in a["techniques"].items():
        r = rel.get(tid, {})
        for _, name, tac in tactics:
            if any(x["target"] == tac for x in r.get("achieves", [])):
                rows.append(dict(tactic_id=tac, tactic=name, technique_id=tid, technique=t["name"],
                                 sub_technique_of=next((x["target"] for x in r.get("specializes", [])), ""),
                                 platforms=";".join(t.get("platforms", [])), url=f"https://atlas.mitre.org/techniques/{tid}"))
    return tactics, rows


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--stix", required=True); p.add_argument("--atlas", required=True)
    p.add_argument("--out", required=True); p.add_argument("--only")
    a = p.parse_args()
    src = {k: f"{a.stix}/{k}-attack/{k}-attack-{V}.json" for k in ("enterprise", "mobile", "ics")}
    src["atlas"] = f"{a.atlas}/dist/v6/ATLAS-{ATLAS}.yaml"
    for name, (dom, plats, desc) in SETS.items():
        if a.only and name != a.only:
            continue
        tactics, rows = atlas(src["atlas"]) if dom == "atlas" else stix(src[dom], plats)
        order = {t[2]: i for i, t in enumerate(tactics)}
        rows.sort(key=lambda r: (order[r["tactic_id"]], r["technique_id"]))
        used = [t for t in tactics if any(r["tactic_id"] == t[2] for r in rows)]
        out = os.path.join(a.out, name); os.makedirs(out, exist_ok=True)
        uniq = {r["technique_id"]: r["sub_technique_of"] for r in rows}
        top = sum(1 for v in uniq.values() if not v)
        with open(f"{out}/matrix.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, FIELDS, lineterminator="\n"); w.writeheader(); w.writerows(rows)
        ver = ATLAS if dom == "atlas" else V
        meta = dict(name=name, description=desc, source="MITRE ATLAS" if dom == "atlas" else "MITRE ATT&CK", version=ver,
                    source_commit=commit(a.atlas if dom == "atlas" else a.stix), source_file=os.path.relpath(src[dom], a.atlas if dom == "atlas" else a.stix),
                    source_sha256=sha(src[dom]), platforms=sorted(plats) if plats else "all",
                    counts=dict(tactics=len(used), techniques=top, sub_techniques=len(uniq) - top))
        json.dump(dict(meta=meta, tactics=[dict(id=t[2], name=t[1], short=t[0],
                       techniques=[r["technique_id"] for r in rows if r["tactic_id"] == t[2]]) for t in used]),
                  open(f"{out}/matrix.json", "w", encoding="utf-8"), indent=1)
        if dom != "atlas":
            json.dump(dict(name=f"ATT&CK {V}: {name}", versions=dict(attack=V.split(".")[0], navigator="5.1.0", layer="4.5"),
                           domain=f"{dom}-attack", description=desc,
                           techniques=[dict(techniqueID=t, score=1) for t in sorted(uniq)]),
                      open(f"{out}/navigator-layer.json", "w", encoding="utf-8"), indent=1)
        with open(f"{out}/README.md", "w", encoding="utf-8") as f:
            f.write(f"# {name}\n\n{desc}.\n\n- Source: {meta['source']} {ver}\n- Stages (tactics): {len(used)}\n"
                    f"- Techniques: {top}\n- Sub-techniques: {len(uniq) - top}\n\n| Stage | Techniques and sub-techniques |\n|---|---|\n"
                    + "".join(f"| {t[1]} | {sum(r['tactic_id'] == t[2] for r in rows)} |\n" for t in used)
                    + "\n`matrix.csv` has one row for each technique in each of its stages. A technique that belongs to two stages has two rows.\n\n"
                    + ("ATLAS is licensed under Apache 2.0. Copyright MITRE.\n" if dom == "atlas" else
                       "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.\n"))
        print(f"{name:18} tactics {len(used):2}  techniques {top:3}  sub-techniques {len(uniq)-top:3}")


if __name__ == "__main__":
    sys.exit(main())
