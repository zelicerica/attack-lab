# Other people's work

This project stands on the work below. Only the MITRE matrices (on the `framework/*` branches) are copied here. Everything else is downloaded by the scripts in `tools/`, straight from its makers, and keeps its own license.

| What | By | License | How it is used |
|---|---|---|---|
| ATT&CK 20.2 | MITRE | [ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. | tables on the `framework/*` branches |
| ATLAS 2026.12 | MITRE | Apache 2.0 | table on `framework/atlas` |
| [Sigma rules](https://github.com/SigmaHQ/sigma) | SigmaHQ and its authors | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) | downloaded, run on logs |
| [detection-rules](https://github.com/elastic/detection-rules) | Elastic | **Elastic License 2.0**. You may not offer them to others as a hosted service | downloaded, run on logs |
| [security_content](https://github.com/splunk/security_content), [attack_data](https://github.com/splunk/attack_data) | Splunk Threat Research Team. Michael Haag is named as an author on 447 of the 2,267 rules we use | Apache 2.0 | downloaded: rules for lookups, recordings for tests |
| [Hunting-Queries-Detection-Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules) | Bert-JanP | BSD 3-Clause | downloaded: KQL, for lookups |
| [KQL-Queries](https://github.com/jkerai1/KQL-Queries) | jkerai1 | MIT | downloaded: KQL, for lookups |
| [sublime-rules](https://github.com/sublime-security/sublime-rules) | Sublime Security | MIT | downloaded: e-mail rules, for lookups |
| [detections](https://github.com/delivr-to/detections) | delivr.to | **no license file**. Ask them before you copy or share these | downloaded: e-mail rules, for lookups |
| [Query-Hub](https://github.com/ByteRay-Labs/Query-Hub) | ByteRay and its community | MIT | downloaded: CrowdStrike CQL, for lookups |
| [LOLRMM](https://github.com/magicsword-io/LOLRMM) | the LOLRMM project, many entries by Michael Haag | Apache 2.0 | downloaded, the list behind the remote-control tool guard |
| [Security-Detections-MCP](https://github.com/MHaggis/Security-Detections-MCP) | Michael Haag | Apache 2.0 | downloaded by `npx`, answers questions about rules. Our list of rule collections, some folder names and the settings in `.mcp.json.example` follow [his setup guide](https://github.com/MHaggis/Security-Detections-MCP#getting-detection-content) |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | Red Canary and its community | MIT | downloaded, 20 of the 21 attack steps in the lab |
| [pySigma](https://github.com/SigmaHQ/pySigma) and its backends | SigmaHQ | LGPL | translates Sigma rules |
| [eql](https://github.com/endgameinc/eql) | Endgame, now Elastic | AGPL 3.0 | reads EQL rules. **If you build a product on this project, check this one first** |
| Attack recordings | see [recordings/README.md](recordings/README.md) | each its own | downloaded, only ever read |

## Ideas we built on

The code here is our own, but many of the ideas came from others first.

| Idea | Who had it first | Where we use it |
|---|---|---|
| The list of public rule collections, and asking all of them in one place | Michael Haag, [Security-Detections-MCP](https://github.com/MHaggis/Security-Detections-MCP) | `tools/fetch_rules.sh`, `ask/` |
| Points for a computer, instead of a case for every alarm (*risk-based alerting*) | The Splunk community. Jim Apger and Stuart McIntosh showed it at Splunk's .conf in 2018. [Haylee Mills tells the story](https://www.splunk.com/en_us/blog/security/risk-based-alerting-the-new-frontier-for-siem) | `first-video/points.py`, `correlate/` |
| The *kill chain*: an attack is a row of steps, and you can break it at any of them | Eric Hutchins, Michael Cloppert and Rohan Amin, Lockheed Martin, 2011. [The paper](https://securityandtechnology.org/wp-content/uploads/2020/07/lm-white-paper-intel-driven-defense.pdf) | `correlate/` |
| The names of the stages and techniques | MITRE ATT&CK | everywhere |
| Turning Sigma rules into SQLite questions | wagga40, [Zircolite](https://github.com/wagga40/Zircolite) | `detect/sigma_run.py` |
| A public list of remote-control tools, to compare with the ones you approved | the [LOLRMM](https://lolrmm.io) project | `detect/rmm.py` |
| The signs of ARTEX | [Huntress](https://www.huntress.com/blog/detecting-artex-intrusions), the [Splunk Threat Research Team](https://github.com/splunk/attack_data/tree/master/datasets/emerging_threats/artex), [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections) and [Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) | `detect/rules/artex/`. Each rule links to its source |

**Is your idea in here without your name?** That's a mistake, and we want to fix it. Please [open an issue](https://github.com/zelicerica/attack-lab/issues).

The Mizan Chain recording by Renzon Cruz (AIR-DS-2026-001) is CC BY-NC 4.0. Only our results on it are here, no log lines. Ask him before any commercial use.

This project is not made, checked or approved by any of the people and companies above. Mistakes are ours.
