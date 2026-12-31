# Attack lab

Many small alarms, joined into one story: who got in, what they did next, and which computers they reached.

![Kill chain on one recorded attack](results/kill-chain-one-attack.png)

## What is in here

| Folder | What it does |
|---|---|
| `frameworks/` | 16 MITRE matrices (Enterprise, Windows, macOS, Linux, Cloud, IaaS, SaaS, Office Suite, Identity Provider, Containers, ESXi, Network Devices, PRE, Mobile, ICS and ATLAS). Each one is its own git branch, checked out side by side as a worktree. |
| `detect/` | Readers for many log formats, a runner for public [Sigma](https://github.com/SigmaHQ/sigma) rules, 27 extra Linux rules, and rules for the ARTEX agent |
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
| ARTEX | The marks this AI agent is reported to leave: `zz201_` names, `i94_` task numbers, `==EC2==` banners, `artx_` files |

## What to keep in mind

- The numbers are in [results/README.md](results/README.md), including what was missed.
- **The ARTEX rules have not met real ARTEX logs yet.** They are written from published reports, and tested only on made-up lines and for false alarms.
- It sees only what the logs hold. An attack step on a computer nobody records can't be found.
- An attacker who already has a working password and moves slowly may never reach six stages.
- Installers and management tools count less, so an attacker could try to hide behind them. Change the lists in `rules.yml` to fit your own tools.
- This is research code. Test it on your own logs before you rely on it.

## Thanks

MITRE ATT&CK and ATLAS, SigmaHQ, Red Canary's Atomic Red Team, the Austrian Institute of Technology, Inria, Open Threat Research, and the authors named in `recordings/README.md`. ARTEX signs come from Huntress, Splunk Threat Research and ThreatDefence. Each keeps its own license.
