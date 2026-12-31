# Other people's work

This project stands on the work below. Only the MITRE matrices (on the `framework/*` branches) are copied here. Everything else is downloaded by the scripts in `tools/`, straight from its makers, and keeps its own license.

| What | By | License | How it is used |
|---|---|---|---|
| ATT&CK 20.2 | MITRE | [ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. | tables on the `framework/*` branches |
| ATLAS 2026.12 | MITRE | Apache 2.0 | table on `framework/atlas` |
| [Sigma rules](https://github.com/SigmaHQ/sigma) | SigmaHQ and its authors | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) | downloaded, run on logs |
| [detection-rules](https://github.com/elastic/detection-rules) | Elastic | **Elastic License 2.0**. You may not offer them to others as a hosted service | downloaded, run on logs |
| [security_content](https://github.com/splunk/security_content), [attack_data](https://github.com/splunk/attack_data) | Splunk Threat Research Team | Apache 2.0 | downloaded: rules for lookups, recordings for tests |
| [Hunting-Queries-Detection-Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules) | Bert-JanP | BSD 3-Clause | downloaded: KQL, for lookups |
| [KQL-Queries](https://github.com/jkerai1/KQL-Queries) | jkerai1 | MIT | downloaded: KQL, for lookups |
| [sublime-rules](https://github.com/sublime-security/sublime-rules) | Sublime Security | MIT | downloaded: e-mail rules, for lookups |
| [detections](https://github.com/delivr-to/detections) | delivr.to | **no license file**. Ask them before you copy or share these | downloaded: e-mail rules, for lookups |
| [Query-Hub](https://github.com/ByteRay-Labs/Query-Hub) | ByteRay and its community | MIT | downloaded: CrowdStrike CQL, for lookups |
| [LOLRMM](https://github.com/magicsword-io/LOLRMM) | the LOLRMM project, many entries by Michael Haag | Apache 2.0 | downloaded, the list behind the remote-control tool guard |
| [Security-Detections-MCP](https://github.com/MHaggis/Security-Detections-MCP) | Michael Haag | Apache 2.0 | downloaded by `npx`, answers questions about rules |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | Red Canary and its community | MIT | downloaded, 20 of the 21 attack steps in the lab |
| [pySigma](https://github.com/SigmaHQ/pySigma) and its backends | SigmaHQ | LGPL | translates Sigma rules |
| [eql](https://github.com/endgameinc/eql) | Endgame, now Elastic | AGPL 3.0 | reads EQL rules. **If you build a product on this project, check this one first** |
| Attack recordings | see [recordings/README.md](recordings/README.md) | each its own | downloaded, only ever read |

The Mizan Chain recording by Renzon Cruz (AIR-DS-2026-001) is CC BY-NC 4.0. Only our results on it are here, no log lines. Ask him before any commercial use.

This project is not made, checked or approved by any of the people and companies above. Mistakes are ours.
