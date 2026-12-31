"""A small client for any MCP server that talks over standard input and output.

MCP is a way for programs to offer "tools" to an AI assistant. Underneath it is simple: one JSON message per line.
Here a script asks the questions, so you can see exactly what is sent and what comes back. No AI is needed.
"""
import json, os, subprocess, tempfile


class Server:
    def __init__(s, command, env):
        s.err = tempfile.NamedTemporaryFile("w+", suffix=".log", delete=False)
        keep = {k: os.environ[k] for k in ("PATH", "HOME", "HTTPS_PROXY", "NODE_EXTRA_CA_CERTS") if k in os.environ}      # nothing else of yours is passed on
        s.p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=s.err, text=True, env=dict(keep, **env)); s.n = 0
        s.ask("initialize", dict(protocolVersion="2025-06-18", capabilities={}, clientInfo=dict(name="attack-lab", version="1")))
        s.send(dict(jsonrpc="2.0", method="notifications/initialized"))

    def send(s, m): s.p.stdin.write(json.dumps(m) + "\n"); s.p.stdin.flush()

    def ask(s, method, params):
        s.n += 1; s.send(dict(jsonrpc="2.0", id=s.n, method=method, params=params))
        while True:
            line = s.p.stdout.readline()
            if not line: raise SystemExit("The server stopped. Its last words:\n" + open(s.err.name).read()[-1500:])
            r = json.loads(line)
            if r.get("id") == s.n:
                if "error" in r: raise RuntimeError(r["error"].get("message"))
                return r["result"]

    def tool(s, name, **args):
        text = s.ask("tools/call", dict(name=name, arguments=args))["content"][0]["text"]
        try: return json.loads(text)
        except ValueError: return text

    def close(s): s.p.stdin.close(); s.p.wait(10); os.unlink(s.err.name)


def detections(rules, own, db):
    """Settings for Michael Haag's Security-Detections-MCP. rules: the folder made by tools/fetch_rules.sh.
    All six kinds of rules it can read: Sigma, Splunk ESCU, Elastic, KQL, Sublime (Sublime Security and delivr.to) and CrowdStrike CQL."""
    j = lambda *p: os.path.abspath(os.path.join(rules, *p))
    want = dict(SIGMA_PATHS=[j("sigma", "rules"), j("sigma", "rules-threat-hunting"), j("sigma", "rules-emerging-threats"), os.path.abspath(own)], SPLUNK_PATHS=[j("security_content", "detections")], STORY_PATHS=[j("security_content", "stories")],
                ELASTIC_PATHS=[j("detection-rules", "rules"), j("detection-rules", "rules_building_block")],
                KQL_PATHS=[j("kql-bertjanp"), j("kql-jkerai1")], SUBLIME_PATHS=[j("sublime-rules", "detection-rules"), j("delivr-detections", "sublime-rules")], CQL_HUB_PATHS=[j("cql-hub", "queries")], ATTACK_STIX_PATH=[j("attack-stix-data", "enterprise-attack", "enterprise-attack.json")])
    return dict({k: ",".join(p for p in v if os.path.exists(p)) for k, v in want.items() if any(map(os.path.exists, v))}, DETECTIONS_DB_PATH=os.path.abspath(db))
