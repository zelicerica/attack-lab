# Public attack recordings we found (30 December 2026)

| Collection | By | Covers | What is in it | License | Status here |
|---|---|---|---|---|---|
| [CAM-LDS](https://zenodo.org/records/18861762) | AIT Austrian Institute of Technology | Linux | 34 runs of 7 multi-step attacks, every step labeled | CC BY 4.0 | used |
| [AttackMate evaluation](https://zenodo.org/records/19810174) | AIT Austrian Institute of Technology | Linux | the same attacks run by hand, by Caldera and by Atomic Red Team | CC BY 4.0 | used |
| [AIT Alert Data Set](https://zenodo.org/records/8263181) | AIT Austrian Institute of Technology | Linux, network | 4 to 6 days of ordinary office work on 8 networks, one attack in each, labeled | CC BY 4.0 | used |
| [CasinoLimit](https://zenodo.org/records/17256954) | Inria and partners | Linux | 140 copies of a hacking contest network, 114 with labeled attack steps | CC BY 4.0 | used |
| [Tracee-ATT&CK](https://zenodo.org/records/24059589) | Lupinacci, Blefari, Arena, Furfaro | Linux containers | 456 single Atomic Red Team and Caldera tests | CC BY 4.0 | used |
| [Security-Datasets (Mordor)](https://github.com/OTRF/Security-Datasets) | Roberto and Jose Rodriguez, Open Threat Research | Windows, some Linux and AWS | APT29 days 1 and 2, APT3 twice, seven password-theft campaigns, many single tests | MIT | used |
| [Suzaku sample data](https://github.com/Yamato-Security/suzaku-sample-data) | Yamato Security | AWS, Azure | Stratus Red Team and Invictus cloud attacks, flaws.cloud, a storage ransom lab | not stated | collected, not used yet |
| [aws_dataset, o365_dataset](https://github.com/invictus-ir) | Invictus Incident Response | AWS, Microsoft 365 | cloud attack logs | MIT, CC BY 4.0 | collected, not used yet |
| [det-eng-samples](https://github.com/blueteam0ps/det-eng-samples) | blueteam0ps | Microsoft 365 | single cloud attack steps, labeled | Apache-2.0 | collected, not used yet |
| [EVTX-ATTACK-SAMPLES, macOS-ATTACK-DATASET](https://github.com/sbousseaden) | Samir Bousseaden | Windows, macOS | single attack steps by stage | GPL-3.0 | collected, not used yet |
| [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | Michel de Crevoisier | Windows | single attack steps by technique | CC0 | collected, not used yet |
| [hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx) | Yamato Security | Windows | a large collection of attack event files | not stated | collected, not used yet |
| [Shell honeypot attacks](https://github.com/zyw-286/shell-attack-evolution-dataset) | zyw-286 | Linux | real attackers' commands on decoy servers, 2021 to 2024, labeled | MIT | collected, not used yet |
| [attack_data](https://github.com/splunk/attack_data) | Splunk Threat Research Team | Windows, cloud, AI tools | thousands of single tests, incl. ARTEX, MCP servers and a LockBit case | Apache-2.0 | ARTEX and LockBit used |
| [ARTEX vs Mizan Chain (AIR-DS-2026-001)](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) | Renzon Cruz | Windows, Linux, Azure, Entra ID, Kubernetes | one full AI-run intrusion, 401 GB | CC BY-NC 4.0, accept the author's terms first | used, cut down with `tools/mizan/` |

Bigger sets we did not download: AIT Log Data Set V2 (131 GB), DARPA OpTC and Transparent Computing, PWNJUTSU (82 GB), DEDALE (8 TB). The [COMIDDS](https://fkie-cad.github.io/COMIDDS/) list by Fraunhofer FKIE covers many more.

Everything is treated as data. Nothing in a recording is ever run. Check each license before you use a recording for anything commercial.
