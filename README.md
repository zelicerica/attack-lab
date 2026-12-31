# Attack lab

**Thousands of small alarms, joined into one story: who got in, what they did next, and which computers they reached.** Everything you need to rebuild it at home, break it, and learn from it.

![Kill chain on one recorded attack](results/kill-chain-one-attack.png)

> **New here? Open [GUIDE.md](GUIDE.md).** It explains every step in plain words, with every command, what you should see, and the mistakes we made. You don't need a security background.
>
> **Only 20 minutes?** Start with [first-video/](first-video/README.md): count 2,725 alarms on four computers, and find out why the loudest one was innocent. It runs on any laptop, and nothing is attacked.

## What you can do with it

| | |
|---|---|
| **Run a safe attack at home** | Five throwaway computers on a network with no way out. 21 attack steps and 74 honest ones, side by side. |
| **See 943 alarms become one story** | A correlation engine of about 160 lines of Python that you can read in one sitting. |
| **Get a second opinion** | [Michael Haag's Security-Detections-MCP](https://github.com/MHaggis/Security-Detections-MCP) puts six kinds of rules into one library: Sigma, Splunk ESCU, Elastic, KQL, Sublime (Sublime Security and delivr.to) and CrowdStrike CQL. In this lab that's 10,794 rules. It tells you what innocent causes each rule's author already wrote down. |
| **Flag every remote-control tool that isn't yours** | You approve your RMM. The rest of the 358 on the [LOLRMM](https://lolrmm.io) list is critical, and so is *your* tool with *somebody else's* account. Exports rules for Splunk, Elastic and Microsoft. |
| **Let the detector pull the plug** | Automatic quarantine with a written policy: what it may do alone, and when it must ask a person. |

## Quick start

```bash
git clone https://github.com/zelicerica/attack-lab && cd attack-lab
python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
tools/check.sh                                 # what is ready, what is missing
tools/setup_worktrees.sh                       # 16 MITRE matrices, side by side
tools/fetch_rules.sh ../rules                  # public rules, about 500 MB
python3 -m unittest discover tests

sudo lab/build_image.sh                        # the sealed lab (Linux, needs Docker)
sudo .venv/bin/python lab/run_lab.py --atomics ../rules/atomic-red-team/atomics --name run-a --attack attack_a.yml --normal normal_a.yml
sudo chown -R $USER logs && python3 detect/parse_logs.py logs/run-a
python3 correlate/tell.py --run logs/run-a --rules ../rules
```

**Only on a computer you can afford to wipe, and never on a network that isn't yours.** The safety rules are at the top of the [guide](GUIDE.md#step-0-before-you-start).

## How it fits together

```
recordings ──> detect/ ──> alarms ──> correlate/ ──> a story ──> ask/     what is each clue worth?
 (lab, logs)   rules from Sigma,      stages from                └─> respond/  cut off, or ask a person
               Elastic, LOLRMM, us    frameworks/
```

| Folder | What it does |
|---|---|
| `lab/` | The sealed network and the script that attacks it, using published Atomic Red Team tests |
| `detect/` | Readers for many log formats, a runner for Sigma rules, a small reader for Elastic's EQL rules, the remote-control tool guard, and 48 rules of our own |
| `frameworks/` | 16 MITRE matrices (ATT&CK 20.2 and ATLAS), each on its own git branch and checked out as a worktree |
| `correlate/` | The engine, its settings in `rules.yml`, and the scripts behind every number we publish |
| `ask/` | Questions for Michael Haag's server, and the case file it fills in |
| `respond/` | Automatic quarantine and its policy |
| `recordings/` | Public attack recordings: who made them, what's inside, which license |
| `first-video/` | The small version: one recording, two scripts, 20 minutes |
| `results/` | [The numbers](results/README.md), good and bad |

## What we learned

- **The loudest computer is usually innocent.** In our lab, the build server raised 626 of the 943 alarms by doing its job.
- **Building looks like breaking in.** On a network that was still being set up, the full kill chain fired 14 times before the attacker arrived. With automatic quarantine on, 14 of 15 computers would have been offline for nothing.
- **There's no time for a meeting.** In six recorded ransomware attacks, the alarm that named the file server came two and a half to three minutes before its files were locked.
- **So decide beforehand.** On eight ordinary office networks, cutting a computer off on every medium alarm would have meant 1,826 needless cut-offs in 40 days. Waiting for the full story meant none, and it caught every attack.
- **More rules aren't better.** Elastic's are careful and quiet, Sigma's are broad and loud. Use one to find and the other to check.
- **An alarm can be right for the wrong reasons.** Our best-looking alarm rang on the right computer in the right minute. All nine clues behind it came from software being installed.

## What to keep in mind

- **This is research and teaching code.** Test it on your own logs before you rely on it for anything.
- It sees only what the logs hold. A step on a computer nobody records can't be found.
- A patient attacker with a working password may never reach six stages. In a hacking contest we caught 48 of 61 busy attackers, and only 2 of 19 quiet ones.
- Work by known installers counts less, so an attacker could hide behind them. Change the list in `correlate/rules.yml` to fit your own tools.
- The remote-control tool guard was tested on five recordings. A tool that isn't on the list isn't found.
- The Elastic part is a small stand-in, not Elastic's own engine. It runs 390 of about 600 Linux rules.

## Finding ARTEX

![ARTEX marks on each computer in the Mizan Chain recording](results/artex-mizan.png)

ARTEX is a framework that lets an AI agent attack by itself. We tested on the two public recordings we know of: Splunk's test logs, and Renzon Cruz's Mizan Chain attack on a 15-computer company.

- **First run**, with rules written before those logs were opened: ARTEX was named on 10 of 15 computers, but the first story came 74 minutes after the attack began.
- **After learning from the logs**: 25 minutes, at the web server. The agent writes its own name into web addresses, and the first rules did not look there. This shows what is possible. It's not a test, because the rule was written after seeing the attack.
- **No ARTEX story outside the attack**, in about 59 hours of building and normal work, and none on 12 recordings of other attacks.
- The marks are easy to change. An attacker who renames things won't be caught by these rules.

## Thanks

To **Michael Haag** ([GitHub](https://github.com/MHaggis), [X](https://x.com/M_haggis), [YouTube](https://www.youtube.com/@haggis9592)) for Security-Detections-MCP, for the list of rule collections in his setup guide, which our download script follows, and for his work on LOLRMM and the Splunk rules. To SigmaHQ, Elastic, the Splunk Threat Research Team, Red Canary, MITRE, the Austrian Institute of Technology, Inria, Open Threat Research and Renzon Cruz, who share their work with everybody. ARTEX signs come from Huntress, Splunk, ThreatDefence and Renzon Cruz. Each keeps its own license: [THIRD_PARTY.md](THIRD_PARTY.md). That page also names the [ideas we built on](THIRD_PARTY.md#ideas-we-built-on).

Made by [Erica Zelic](https://github.com/zelicerica) with Claude for **[The Cyber Meadow](https://www.youtube.com/@TheCyberMeadow)**. Our own code is MIT licensed.
