#!/usr/bin/env python3
"""Turn your approved list into rules for the system you already have.

    rmm_export.py --lolrmm ../rules/lolrmm [--approved detect/rmm_approved.yml] --out rmm-rules

Writes two Sigma rules (a program started, an address looked up), the same two as searches for Splunk, Elastic and
Microsoft Sentinel, and a plain list of web addresses for a DNS filter or firewall.
"""
import argparse, os, sys, uuid, yaml
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detect import rmm
from sigma.collection import SigmaCollection


def build(g):
    skip = lambda t: any(k in rmm.flat(t) or rmm.flat(t) in k for k, _ in g.ok) or any(o in rmm.flat(t) for o in g.out)
    names = sorted({"\\" + n for n, t in g.names.items() if not skip(t) and "*" not in n}); starts = sorted({"\\" + n.split("*")[0] for n, t in g.names.items() if not skip(t) and "*" in n and len(n.split("*")[0]) >= 6})
    products = sorted({p for p, t in g.product.items() if not skip(t)}); web = sorted({rx.pattern for rx, t in g.sites if not skip(t)})
    plain = sorted({p.replace("(^|\\.)", "").rstrip("$").replace("\\", "").split(".*")[-1].lstrip(".") for p in web}); plain = [p for p in plain if "." in p and p[0].isalnum()]
    head = lambda what, text: dict(title=what, id=str(uuid.uuid5(uuid.NAMESPACE_URL, "attack-lab/" + what)), status="experimental", description=text, references=["https://lolrmm.io", "https://attack.mitre.org/techniques/T1219/"], author="attack-lab, from the LOLRMM list (Apache 2.0)", tags=["attack.command-and-control", "attack.t1219"], level="critical")
    proc = dict(head("A remote-control tool nobody approved was started", "The program is on the LOLRMM list and not on your approved list."), logsource=dict(category="process_creation", product="windows"),
                detection=dict(by_name={"Image|endswith": names}, by_start_of_name={"Image|contains": starts}, by_product={"Product": products}, by_original_name={"OriginalFileName": products}, condition="1 of by_*"), falsepositives=["A tool your organization uses that is missing from the approved list"])
    dns = dict(head("The address of a remote-control tool nobody approved was looked up", "Somebody may only have visited the maker's web site, so check which program asked."), logsource=dict(category="dns_query", product="windows"),
               detection=dict(address={"QueryName|endswith": plain}, condition="address"), falsepositives=["A visit to the maker's web site"], level="high")
    return proc, dns, plain


Q = lambda v: "dynamic([" + ", ".join('"%s"' % x.replace("\\", "") for x in v) + "])"


def kql(r):
    """Microsoft Defender and Sentinel. Written by hand from Microsoft's table names, and not tested on a real tenant."""
    d = r["detection"]; return f"""let names = {Q(d["by_name"]["Image|endswith"])};
let products = {Q(d["by_product"]["Product"])};
DeviceProcessEvents
| where FileName in~ (names) or ProcessVersionInfoProductName in~ (products) or ProcessVersionInfoOriginalFileName in~ (products)
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, ProcessIntegrityLevel
"""


def kql_dns(web): return f"""let web = {Q(web)};
DeviceNetworkEvents
| where isnotempty(RemoteUrl) and RemoteUrl has_any (web)
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, RemoteUrl, RemoteIP
"""


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); p.add_argument("--lolrmm", required=True); p.add_argument("--approved", default=f"{rmm.HERE}/rmm_approved.yml"); p.add_argument("--out", default="rmm-rules"); a = p.parse_args()
    from sigma.backends.elasticsearch import LuceneBackend
    from sigma.backends.splunk import SplunkBackend
    from sigma.pipelines.elasticsearch.windows import ecs_windows
    from sigma.pipelines.splunk import splunk_windows_pipeline
    g = rmm.Guard(a.lolrmm, a.approved); proc, dns, plain = build(g); os.makedirs(a.out, exist_ok=True)
    for name, r in (("started", proc), ("address", dns)):
        text = yaml.safe_dump(r, sort_keys=False, width=1000, allow_unicode=True); open(f"{a.out}/{name}.yml", "w").write(text); c = SigmaCollection.from_yaml(text)
        for kind, be in (("splunk.spl", SplunkBackend(splunk_windows_pipeline())), ("elastic.lucene", LuceneBackend(ecs_windows()))):
            open(f"{a.out}/{name}.{kind}", "w").write("\n".join(be.convert(c)) + "\n")
    open(f"{a.out}/started.defender-sentinel.kql", "w").write(kql(proc)); open(f"{a.out}/address.defender-sentinel.kql", "w").write(kql_dns(plain))
    open(f"{a.out}/addresses.txt", "w").write("\n".join(plain) + "\n")
    print(f"{len(g.tools)} tools on the list, {len(g.ok)} approved. {len(proc['detection']['by_name']['Image|endswith'])} file names, {len(proc['detection']['by_product']['Product'])} product names, {len(plain)} web addresses -> {a.out}/")


if __name__ == "__main__":
    main()
