# Attack lab

Many small alarms, joined into one story: who got in, what they did next, and which computers they reached.

![Kill chain on one recorded attack](results/kill-chain-one-attack.png)

## What is in here

| Folder | What it does |
|---|---|
| `frameworks/` | 16 MITRE matrices (Enterprise, Windows, macOS, Linux, Cloud, IaaS, SaaS, Office Suite, Identity Provider, Containers, ESXi, Network Devices, PRE, Mobile, ICS and ATLAS). Each one is its own git branch, checked out side by side as a worktree. |
| `detect/` | Readers for many log formats, a runner for public [Sigma](https://github.com/SigmaHQ/sigma) rules, 27 extra Linux rules, a few for web servers and Kubernetes, and 18 for the ARTEX agent |
| `correlate/` | The correlation engine and its rules in `rules.yml` |
| `recordings/` | A list of public attack recordings, and which ones were kept aside for testing |
| `lab/` | A small sealed network of throwaway computers that runs Atomic Red Team tests. All data in it is fake and it has no internet. |
| `results/` | What fired, what did not, and the numbers |
| `tests/` | Quick tests: no internet or recordings needed |

## Start

```bash
pip install pysigma pysigma-backend-sqlite pysigma-pipeline-sysmon pysigma-pipeline-windows pyyaml
tools/setup_worktrees.sh                       # check out the 16 matrices
python3 -m unittest discover tests

git clone --depth 1 https://github.com/SigmaHQ/sigma ../sigma
tools/fetch_recordings.sh ../recordings        # about 6 GB
python3 correlate/evaluate.py --sigma ../sigma --recordings ../recordings --group unseen --out results/unseen.json
python3 tools/summary.py                       # write results/README.md
```

## How alarms become a kill chain

1. **Name the stage.** Every alarm points to an ATT&CK technique. The matrix says which stage that technique belongs to. One kind of alarm can stand for one stage only, so a single noisy rule can't fill the whole chain.
2. **Take away the ordinary.** Three things count less: the same small alarm on most computers at once, alarms a computer raises on most days, and work done by installers and management tools. An alarm a computer has never raised before counts more.
3. **Link computers.** Trouble moves from A to B only if A already looks bad, A logged in to B (or B took files from A), and B then raises a strong alarm.
4. **Fire.** Six stages, four of them strong, and enough points, on one computer or a linked group.

| Correlation | Fires when |
|---|---|
| Foothold | Someone got in, then started working |
| Takeover | Two of: more power, a way to stay, stolen passwords, switched-off defenses |
| Spread | The trouble moved to another computer |
| Theft or damage | Data leaves or breaks after three other stages |
| Kill chain | Six stages, four strong |
| ARTEX | One clear mark of this AI agent, or two weak ones: `artx_9d2f5d30` tables and files, `i230_` task numbers, `==EC2==` banners, `zz201_` names, web clients that call themselves `artex` |

## Finding ARTEX

![ARTEX marks on each computer in the Mizan Chain recording](results/artex-mizan.png)

ARTEX is a framework that lets an AI agent attack by itself. The rules were tested on the two public ARTEX recordings we know of: Splunk's test logs and Renzon Cruz's Mizan Chain attack on a 15-computer company.

- **First run**, with rules written before those logs were opened: it named ARTEX on 10 of 15 computers, but the first story came 74 minutes after the attack began.
- **After learning from the logs**: the first story comes 25 minutes in, at the web server. The agent writes its own names into web addresses, and the first rules did not look there. This number shows what is possible. It is not a test, because the rule was written after seeing the attack.
- **No ARTEX story outside the attack**, in about 59 hours of building and normal work, and none on 12 recordings of other attacks.
- The marks are easy to change. An attacker who renames things will not be caught by these rules.

## What to keep in mind

- The numbers are in [results/README.md](results/README.md), including what was missed.
- **The general kill chain is not ready for a network that is still being built.** On the Mizan Chain recording it fired 14 times before the attack began. Installing security tools, changing log settings and planting the holes for the exercise look like an attack, and set-up work on Windows is not recognised yet. On eight office networks (about 40 days) it had no false stories.
- Monitoring agents can look like attackers too. The rule "started by way of the system loader" also fires when `ldd` or a boot script lists libraries.
- It sees only what the logs hold. An attack step on a computer nobody records can't be found.
- An attacker who already has a working password and moves slowly may never reach six stages.
- Installers and management tools count less, so an attacker could try to hide behind them. Change the lists in `rules.yml` to fit your own tools.
- This is research code. Test it on your own logs before you rely on it.

## Thanks

MITRE ATT&CK and ATLAS, SigmaHQ, Red Canary's Atomic Red Team, the Austrian Institute of Technology, Inria, Open Threat Research, and the authors named in `recordings/README.md`. ARTEX signs come from Huntress, Splunk Threat Research, ThreatDefence and Renzon Cruz's AIR-DS-2026-001 recording (CC BY-NC 4.0: ask him before any commercial use). Each keeps its own license.
