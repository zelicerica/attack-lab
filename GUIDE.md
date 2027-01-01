# Build it yourself: the step-by-step guide

This guide is for people who are new to security work. It explains every part, every command, what you should see, and the mistakes we made. Take it one step at a time. Each step works by itself, so you can stop and come back.

**What you will build:** a small company network that lives inside your computer, a safe practice attack on it, and a detector that joins many small alarms into one story: who got in, what they did, and which computers they reached. Then you will ask a second opinion, look for remote-control tools, and let the detector pull a computer off the network by itself.

| Step | You will | Time | Needs |
|---|---|---|---|
| [0](#step-0-before-you-start) | Read the safety rules | 5 min | nothing |
| [1](#step-1-get-the-code) | Get the code | 5 min | git, Python |
| [2](#step-2-get-the-public-rules) | Download the public rules | 1 to 15 min | 500 MB of disk |
| [3](#step-3-the-mitre-frameworks-as-git-worktrees) | Lay out 16 MITRE matrices | 1 min | git |
| [4](#step-4-build-the-sealed-lab) | Build the sealed lab | 10 min | Linux, Docker |
| [5](#step-5-run-an-attack-and-an-ordinary-day-at-the-same-time) | Run an attack and an ordinary day | 6 min | step 4 |
| [6](#step-6-turn-raw-logs-into-events) | Turn logs into events | 1 min | step 5 |
| [7](#step-7-rules-turn-events-into-alarms) | Read a rule, write a rule | 20 min | step 6 |
| [8](#step-8-correlation-turns-alarms-into-a-story) | Watch alarms become a story | 15 min | step 6 |
| [9](#step-9-ask-michael-haags-server-what-each-clue-is-worth) | Ask Michael Haag's server for a second opinion | 15 min | Node.js |
| [10](#step-10-add-elastics-rules) | Add Elastic's rules | 5 min | step 6 |
| [11](#step-11-remote-control-tools-approve-yours-flag-the-rest) | Approve your remote-control tool, flag the rest | 15 min | nothing more |
| [12](#step-12-the-15-minute-problem-and-automatic-quarantine) | Let the detector cut a computer off | 6 min | step 4 |
| [13](#step-13-test-on-attacks-you-did-not-make) | Test on attacks you did not make | an evening | 6 GB of disk |
| [14](#step-14-exercises) | Practice | as long as you like | |

If something goes wrong, look at [When something goes wrong](#when-something-goes-wrong). Strange words are in the [word list](#word-list).

---

## Step 0: Before you start

**Safety rules. Please read these even if you skip everything else.**

1. **Use a computer you can afford to wipe.** A virtual machine is best. Don't use your work computer: its security tools will (rightly) raise alarms, and your security team will have a bad day.
2. **Never run these steps on a network or a computer that isn't yours.** That is a crime in most countries, even as a joke or "just to test".
3. **Keep the lab sealed.** The lab network has no way out to the internet. The script checks this and refuses to start if it finds a way out. Don't "fix" that.
4. **Recordings are only ever read.** Attack recordings can contain harmful commands. Our code reads them as text. Never copy a command out of one and run it.
5. **Everything in the lab is fake:** the people, the passwords, the customer letters.

**What you need**

- For steps 1, 2, 3, 7, 9, 10, 11 and 13: any computer with Python 3.11 or newer and git. Windows users: use WSL 2, which is a Linux inside Windows (`wsl --install` in PowerShell).
- For the sealed lab (steps 4, 5, 6 and 12): **Linux with administrator rights**. A virtual machine with 2 processors, 4 GB of memory and 10 GB of free disk is enough. Ours had 2 processors and 7 GB.
- For Michael Haag's server (step 9): Node.js 20 or newer.

We built and tested this on Linux with Python 3.13, Docker 29.10 and Node 22.24, on 30 and 31 December 2026.

---

## Step 1: Get the code

```bash
sudo apt update
sudo apt install -y git python3 python3-venv docker.io strace debootstrap

git clone https://github.com/zelicerica/attack-lab
cd attack-lab

python3 -m venv .venv            # a private box for this project's Python packages
source .venv/bin/activate        # do this again each time you open a new terminal
pip install -r requirements.txt

tools/check.sh                   # tells you what is ready and what is missing
python3 -m unittest discover tests
```

**What you should see** at the end:

```
Ran 36 tests in 0.2s
OK (skipped=1)
```

One test is skipped for now because it needs step 3. After step 3, the last line is just `OK`.

**Getting the code needs the internet, running the tests doesn't.** `apt`, `git clone` and `pip install` all download something, once. After that, the tests use only what is already on your computer. They need no lab and no recordings either. They check small things, such as "one alarm may stand for one stage only". If they pass, your copy works.

You need the internet again in step 2 (the rules), step 4 (a small Ubuntu for the lab), step 9 (Michael Haag's server, the first time), and steps 11 and 13 (the recordings). The attacks themselves run in the sealed lab, which has no way out to the internet.

**What the folders are for**

| Folder | In one sentence |
|---|---|
| `lab/` | The small network and the script that runs an attack on it |
| `detect/` | Reads logs, runs rules, raises alarms |
| `correlate/` | Joins alarms into stories |
| `ask/` | Asks Michael Haag's server about each clue |
| `respond/` | Cuts a computer off, following your policy |
| `tools/` | Download scripts and helpers |
| `recordings/` | A list of public attack recordings, with their makers and licenses |
| `results/` | Our numbers, straight from the runs |
| `tests/` | Small checks |

---

## Step 2: Get the public rules

Thousands of detection rules are free. You don't have to write your own.

**Where the list comes from:** the eight rule collections, and some of the folder names, come from [Michael Haag's setup guide](https://github.com/MHaggis/Security-Detections-MCP#getting-detection-content) for Security-Detections-MCP (step 9). Our script downloads the same collections straight from their makers, and adds exact versions, LOLRMM, Atomic Red Team and MITRE's data.

```bash
tools/fetch_rules.sh ../rules
```

This makes a folder **next to** `attack-lab`, about 500 MB. It takes the exact versions our numbers come from, so you can compare. Later, `LATEST=1 tools/fetch_rules.sh ../rules-new` gets today's versions.

| Folder | What it is | Made by |
|---|---|---|
| `sigma` | About 3,800 rules in a format that works with any product | the Sigma community |
| `detection-rules` | About 2,500 rules for Elastic | Elastic |
| `security_content` | About 2,300 rules for Splunk (Splunk ESCU) | the Splunk Threat Research Team. Michael Haag is named as an author on 447 of them |
| `kql-bertjanp`, `kql-jkerai1` | About 480 hunting questions in KQL, for Microsoft Defender and Sentinel | Bert-JanP and jkerai1 on GitHub |
| `sublime-rules`, `delivr-detections` | About 1,500 rules for bad e-mail | Sublime Security, delivr.to |
| `cql-hub` | About 190 hunting questions for CrowdStrike (CQL) | ByteRay and its community |
| `lolrmm` | 358 remote-control tools and how to recognize them | the LOLRMM project |
| `atomic-red-team` | Small, well-described attack tests | Red Canary |
| `attack-stix-data` | MITRE ATT&CK as data | MITRE |

> **Why don't we copy these into our repository?** They belong to other people and have their own licenses. A link to an exact version is honest, and keeps this repository small. See [THIRD_PARTY.md](THIRD_PARTY.md).

---

## Step 3: The MITRE frameworks as git worktrees

**The idea.** MITRE ATT&CK is a big table of how attackers work. The columns are *stages* (getting in, staying in, stealing passwords ...). Under each stage are *techniques*, with numbers such as `T1110` for guessing passwords. A detector needs this table to know which stage an alarm belongs to.

There isn't one table but many: Windows, Linux, cloud, phones, factories, AI systems. We keep each one on its own git *branch*. Normally git shows you one branch at a time. A **worktree** lets you open several branches at once, each in its own folder.

```bash
tools/setup_worktrees.sh
ls frameworks
```

You should see 16 folders: `atlas cloud containers enterprise esxi iaas ics identity-provider linux macos mobile network-devices office-suite pre saas windows`.

Look inside one:

```bash
cat frameworks/linux/README.md
python3 - <<'PY'
import json
for t in json.load(open("frameworks/linux/matrix.json"))["tactics"]: print(f'{len(t["techniques"]):4} techniques in {t["name"]}')
PY
```

**How we made them:** `tools/build_frameworks.py` reads MITRE's own data and writes one folder for each matrix. Then, for each matrix:

```bash
git switch --orphan framework/linux      # an empty branch
git add . && git commit -m "ATT&CK 20.2, Linux"
git switch main
git worktree add frameworks/linux framework/linux
```

**Why bother?** When MITRE publishes a new version you can update one matrix, compare it with the old one using `git diff`, and nothing else changes.

**Try it:** open `frameworks/enterprise/navigator-layer.json` in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) ("Open Existing Layer").

---

## Step 4: Build the sealed lab

**The idea.** A *container* is a small, throwaway computer inside your computer. It starts in a second and leaves nothing behind. We use five:

| Name | Address | Plays the part of | Recorded? |
|---|---|---|---|
| `outside` | 10.77.0.66 | the attacker's own server | no |
| `desk01` | 10.77.0.50 | the administrator's desk, where honest work starts | no |
| `web01` | 10.77.0.10 | the web shop. It has one weak password | yes |
| `files01` | 10.77.0.20 | the file server with (fake) customer letters | yes |
| `build01` | 10.77.0.30 | a busy build server that looks suspicious all day | yes |

```bash
sudo systemctl start docker
sudo lab/build_image.sh
```

This takes a few minutes. The script does three things. Read it, it's 10 lines:

1. `debootstrap` downloads a very small Ubuntu into a folder, with a login server, `curl`, a compiler and other everyday tools.
2. `docker import` turns that folder into an image called `lab-base:1`. All five computers start from it.
3. `docker network create --internal` makes a network **with no way out**. `--internal` means: no internet. The `isolated` setting also hides your own computer from the lab.

**Check that it's sealed:**

```bash
sudo docker run --rm --network labnet lab-base:1 bash -c "ip route; curl -m 3 http://1.1.1.1 || echo 'no way out: good'"
```

You should see only the lab's own route, and `no way out: good`.

**The one mistake we planted.** `lab/prepare_host.sh` sets up each computer. On `web01` the account `webadmin` has the password `webadmin`, and somebody left a key to the file server there. That's the whole weakness. It's also very common in real life.

---

## Step 5: Run an attack and an ordinary day at the same time

```bash
sudo .venv/bin/python lab/run_lab.py \
     --atomics ../rules/atomic-red-team/atomics \
     --name run-a --attack attack_a.yml --normal normal_a.yml
```

It runs for about six minutes and prints each step as it finishes:

```
   5.0s normal web01                  Look around after logging in                                     exit 0
  20.0s attack web01    T1110.004:1   SSH Credential Stuffing From Linux                               exit 5
 109.4s attack web01    T1059.004:12  Detecting pipe-to-shell                                          exit 2
```

**Two stories run side by side.**

- `lab/scenarios/attack_a.yml`: 21 steps. 20 of them are published [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests, run exactly as written. The attacker guesses the password, looks around, takes over `web01`, finds the key, walks to `files01`, packs the customer letters, sends them out and locks one file.
- `lab/scenarios/normal_a.yml`: 17 honest jobs plus two loops, together 74 steps. It's written to be *awkward*: the administrator really does make backups, add an account, change permissions and read log files. Without honest noise, any detector looks brilliant.

`exit 2` isn't a mistake in the lab. Some attack steps fail, as they do in real life, and a good detector should notice the try.

**How the recording works.** From *outside* the containers, a tool called `strace` writes down every program that starts, every connection that opens and every file that is written. It runs on the computer that hosts the containers. They share its kernel, so their programs are visible from there, and each computer gets its own file. The attacker can't see it or switch it off. The login logs are different: they're written inside each computer and copied out at the end, so somebody inside could change them. In a real company, a Linux audit log or an EDR agent does this job.

Everything lands in `logs/run-a/`:

| File | What it holds |
|---|---|
| `web01.strace` ... | the raw recording of each computer (67,018 lines in ours) |
| `web01.auth.log` ... | the login log |
| `steps.jsonl` | the truth: which step ran when. **The detector never sees this file.** We use it only to grade |

---

## Step 6: Turn raw logs into events

Raw logs are hard to read. This is one line of ours. The first number is the process, the second is the time in seconds since 1970, and the rest is what happened:

```
23656 1798681324.636909 execve("/usr/bin/cat", ["cat", "/etc/shadow"], ...) = 0
```

```bash
sudo chown -R $USER logs
python3 detect/parse_logs.py logs/run-a
```

```
logs/run-a events 4089 {...}
```

The same line is now an *event* with names that rules understand:

```bash
grep '"/usr/bin/cat"' logs/run-a/events.jsonl | grep -m1 'cat /etc/shadow' | python3 -m json.tool
```

```json
{
    "kind": "process",
    "Computer": "web01",
    "Image": "/usr/bin/cat",
    "CommandLine": "cat /etc/shadow",
    "ParentCommandLine": "sudo cat /etc/shadow",
    "User": "root"
}
```

`Image` is the program, `CommandLine` is what was typed, `Parent...` is who started it. **The parent matters most.** `cat` started by a person is normal. `cat` started by a web server is not.

`detect/readers.py` does the same for other formats: Linux audit logs, Windows event logs, Splunk and Elastic exports.

---

## Step 7: Rules turn events into alarms

A rule is a question you ask about every event. This one is ours (`detect/rules/linux/a1.yml`):

```yaml
title: Password hashes read from the shadow file
logsource:                       # which events to look at
    category: process_creation
    product: linux
detection:
    selection:                   # both lines must be true
        Image|endswith: [/cat, /cp, /less, ...]
        CommandLine|contains: [/etc/shadow, /etc/gshadow]
    condition: selection
falsepositives:                  # innocent causes. Never leave this out
    - "Backup programs and tools that check settings read this file as root"
level: high                      # informational, low, medium, high, critical
tags:
    - attack.credential-access   # the MITRE stage
    - attack.t1003.008           # the MITRE technique
```

This format is called **Sigma**. A translator turns it into a search for whatever product you own. Ours (`detect/sigma_run.py`) turns it into questions for a small database.

**Exercise: write your own.** Save this as `detect/rules/linux/my_first.yml` and fill in the two gaps. It should notice somebody listing the files in the customer folder.

```yaml
title: Somebody looked through the customer folder
id: 11111111-2222-4333-8444-555555555555
status: experimental
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith: [ ??? ]
        CommandLine|contains: [ ??? ]
    condition: selection
falsepositives:
    - "Who does this on an ordinary day? Look at normal_a.yml before you answer"
level: low
tags:
    - attack.discovery
    - attack.t1083
```

Then run step 8 with `--all` and look for your title. Did it catch the attacker? How often did it catch the administrator?

---

## Step 8: Correlation turns alarms into a story

```bash
python3 correlate/tell.py --run logs/run-a --rules ../rules
```

```
4,089 events, 943 alarms, 6 stories

   15.6  * web01    medium   Many wrong passwords from one place              credential-access
   91.5  * web01    high     A login worked after many wrong passwords        initial-access
  123.3  * web01    medium   Chmod Targeting Sensitive Directories            defense-impairment
  137.0  * web01    medium   Linux Logs Clearing Attempts                     defense-impairment

  137.0  >>> KILL CHAIN on web01: 162 points, 11 stages, 6 of them strong

  236.8  >>> THE TROUBLE MOVED TO ANOTHER COMPUTER on files01, web01
             web01 -> files01 (port 22), then "Suspicious Curl File Upload - Linux"

Alarms per computer: build01 626, web01 255, files01 62
```

*This is our first run. Yours will differ a little. When we ran the same attack again, the kill chain rang 24 seconds later: guessing the password took longer, and one small clue showed up on three computers at once and stopped counting. And since a fix on 31 December 2026, the "moved" line says `(login)` instead of `(port 22)`.*

**943 alarms, and the busiest computer is innocent.** `build01` raised 626 of them just by doing its job. If you sort by "most alarms", you start in the wrong place. That's why single alarms aren't enough.

**How the engine decides** (`correlate/engine.py`, about 160 lines, and `correlate/rules.yml`, where you change the numbers):

1. **Name the stage.** Each alarm points to a technique, and the matrix from step 3 says which stage that is. **One kind of alarm can fill one stage only.** Otherwise a single noisy rule could fill the whole chain by itself.
2. **Give points.** Informational 1, low 5, medium 15, high 40, critical 60.
3. **Take away the ordinary.** The same small alarm on most computers at once counts less. So does an alarm a computer raises every day, and so does work by known installers. Something a computer has *never* done before counts more.
4. **Follow the attacker.** Trouble moves from A to B only if A already looks bad, A logged in to B, and then B raises a strong alarm.
5. **Fire.** The big one, the *kill chain*, needs six different stages, four of them strong, and 150 points.

| Story | Fires when |
|---|---|
| Foothold | someone got in, then started working |
| Takeover | two of: more power, a way to stay, stolen passwords, switched-off defenses |
| Spread | the trouble moved to another computer |
| Theft or damage | data leaves or breaks after three other stages |
| Kill chain | six stages, four strong, 150 points |

**These ideas aren't ours.** Giving points to a computer instead of opening a case for every alarm is called *risk-based alerting*, and the Splunk community made it popular. The *kill chain* comes from Lockheed Martin. Our part is one small engine that puts them together. See [Ideas we built on](THIRD_PARTY.md#ideas-we-built-on).

**Exercise:** open `correlate/rules.yml`, set `stages: 6` to `3`, and run `tell.py` again. It fires earlier. Would it now fire on `build01` too? This is the main trade in this work: **early or sure, pick one.**

---

## Step 9: Ask Michael Haag's server what each clue is worth

A story fired. Before you unplug the web shop, ask: *what else could cause these alarms?* The people who wrote the rules often wrote the answer inside them. Nobody has time to open nine rule files at three in the morning.

[**Security-Detections-MCP**](https://github.com/MHaggis/Security-Detections-MCP) by **Michael Haag** ([@M_haggis](https://x.com/M_haggis)) reads six kinds of rules into one searchable library: **Sigma, Splunk ESCU, Elastic, KQL, Sublime** (Sublime Security and delivr.to) and **CrowdStrike CQL**. It offers 81 tools to ask it questions. **MCP** is a common language between programs and AI assistants. Underneath, it's one line of JSON at a time.

**A. Without any AI.** Our small script asks it about each clue:

```bash
python3 ask/case_file.py --run logs/run-a --rules ../rules --out case.md
```

```
The server has read 10,794 rules: 3,827 Sigma, 2,267 Splunk ESCU, 2,530 Elastic, 480 KQL, 1,498 Sublime, 192 CrowdStrike CQL
Wrote case.md
```

The first time, `npx` downloads the server (we use the fixed version 3.3.4), and reading the rules takes about 20 to 25 seconds. (The 3,827 Sigma rules include 48 of our own. We only *run* Sigma and Elastic rules on our logs. The others are for looking things up.) Open `case.md` ([ours is here](results/case-example.md)). For every strong clue it says who was at the keyboard, what the rule's author wrote about innocent causes, how many other rules cover the same technique, and whether Elastic already makes an exception for that program.

**On our real false alarm** this was worth a lot. Nine strong clues, and it looked like a break-in. The server showed that the authors of four of the nine rules had already named an ordinary cause, such as *"Administrators or installed processes that leverage nohup"*. The accounts were `root` and `mdatp` (Microsoft Defender's own account). The attacker's account wasn't among them. It was software being installed.

Four of the other five rules were **ours**, and had no such notes at all. That was our mistake, and they have them now. Write down innocent causes *while* you write a rule. You'll need them at three in the morning.

**B. With an AI assistant.** Copy `.mcp.json.example` to `.mcp.json`, replace `/FULL/PATH` with your folders (`pwd` shows it), and start Claude Code in this folder. For the Claude desktop app, put the same block into its settings file. Then try:

- *"Nohup Execution fired on lnx01 as root. What does the rule say about false positives, and which Elastic and Splunk rules cover the same technique?"*
- *"Which ransomware techniques do my rules not cover on Linux?"*
- *"Compare how Sigma, Splunk and Elastic detect a new systemd service."*

**Set it up safely**

1. **Fix the version** (`@3.3.4`). Otherwise you run whatever was published this morning.
2. **Load only rule folders you trust.** Text from a rule goes straight to your AI assistant. Somebody who can change a rule file can put instructions in it.
3. **Set `ATTACK_STIX_PATH`.** Without it, the coverage tools compare your rules only with themselves and always answer 100%.
4. **Give it its own database** (`DETECTIONS_DB_PATH`), so you can delete it without losing anything.
5. **Keep your logs out of it.** It needs rules, not your company's data.
6. **Known problem in 3.3.4:** saved decisions and learnings can't be read back. Everything else we used works.

---

## Step 10: Add Elastic's rules

You already downloaded them. Use them in two ways.

**In Michael's server:** the setting is `ELASTIC_PATHS`. `ask/client.py` fills it in for you. We counted: 2,492 rule files, 141 of them retired, and the server read all 2,351 live ones, plus 179 weaker "building block" rules.

**On your own logs:**

```bash
python3 correlate/tell.py --run logs/run-a --rules ../rules --elastic
python3 correlate/evaluate_elastic.py --sigma ../rules/sigma --elastic ../rules/detection-rules --run logs/run-a --out /tmp/elastic.json
```

Elastic writes rules in its own language, **EQL**. A rule looks like this:

```
process where host.os.type == "linux" and process.name == "sudo" and process.args == "-l"
  and not process.parent.name in ("dpkg", ...)
```

`detect/eql_run.py` is a small reader for this language, about 200 lines. It isn't Elastic's real engine. It can run 390 of about 600 Linux rules, and only those written in EQL.

**What we learned, and it surprised us:**

| | Sigma and our rules | Elastic | Both |
|---|---|---|---|
| Attack steps noticed in our lab (of 21) | 15 | 7 | **18** |
| Stories *before* the attack, on the network that fooled us (Linux computers) | 8 | **0** | 9 |
| Kinds of strong alarm on the attacked computer until our rules noticed him | 13, of which **1** about him | 5, of which **3** about him | |
| Kill chains on 11 Linux recordings not used for tuning | **5** | 0 | 5 |

Neither was *fast*: the attacker started scanning from that computer at 19:13:03, and both sets first noticed him at 19:18, five minutes later.

Elastic's rules are quiet because they're full of exceptions: more than 4,000 in the Linux rules alone. The rule for "a new background service" has 108. That makes them trustworthy, and also blind to many small steps. Sigma's rules are loud and see more. **Use the broad rules to find things and the careful ones to check them.** More rules is not automatically better: with both together, the false stories came back.

(One warning: that network ran Elastic's own agent, so Elastic had the home advantage. And it's one recording.)

---

## Step 11: Remote-control tools: approve yours, flag the rest

**The problem.** The phone rings. "This is the help desk. We see a virus on your computer. Please start Quick Assist and read me the code." There is no virus to find: AnyDesk, ScreenConnect and Quick Assist are real, signed products. Many start from the Downloads folder without administrator rights.

- Voice phishing was the second most common way in, in 11% of the break-ins Mandiant investigated in 2025. Email phishing was 6%.
- Huntress saw abuse of these tools (called **RMM**, remote monitoring and management) rise 277% in a year.
- Blackpoint Cyber found them in 30% of its incidents in 2025. ScreenConnect was in about 7 of 10 of those.

So don't ask "is this program bad?" Ask **"is this program ours?"**

**A. Say what's yours.** Open `detect/rmm_approved.yml`:

```yaml
approved:
  - tool: ScreenConnect
    ours: [instance-abc123-relay.screenconnect.com]   # YOUR address
    account_in: '[?&]h=([^&"\s]+)'                    # where that address stands in the command line
    computers: ["*"]
  - tool: Quick Assist
    computers: ["helpdesk-*"]                         # only the help desk may use it
```

| What starts | Alarm |
|---|---|
| your tool, reporting to your address | informational: only noted |
| your tool on a computer where it doesn't belong | **critical** |
| **your tool, reporting to somebody else** | **critical** |
| any other tool on the list | **critical** |
| a tool that was renamed to `invoice.exe` | **critical**: the product name inside the file gives it away |
| PuTTY, WinSCP and other tools for going *out* | low: only noted |

The third line matters most. If you use ScreenConnect, an attacker will use ScreenConnect too, with *his* account. A list of approved names alone doesn't notice.

**B. Try it on real recordings** (made by Splunk's team, one of them by Michael Haag himself):

```bash
sudo apt install -y git-lfs
GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/splunk/attack_data ../attack_data
git -C ../attack_data lfs pull --include "datasets/attack_techniques/T1219/**"
python3 correlate/evaluate_rmm.py --lolrmm ../rules/lolrmm --rmm-logs ../attack_data/datasets/attack_techniques/T1219 --out /tmp/rmm.json
```

**C. Take it to work.** This writes rules for the system you already have:

```bash
python3 tools/rmm_export.py --lolrmm ../rules/lolrmm --out rmm-rules
```

You get Sigma rules, a Splunk search, an Elastic search, a Microsoft Defender/Sentinel search, and a list of web addresses for your DNS filter. (We tested the Sigma version on recordings. We have no Splunk, Elastic or Microsoft system here, so try those on yours first.)

**Our numbers.** In five recordings it named every tool: AnyDesk, TeamViewer, GoToAssist, LogMeIn, ScreenConnect, NetSupport, Pulseway and Level. (Two of these, NetSupport and Level, it missed at first. We added what was missing and ran it again.) In 2.7 million other events from 34 computers it raised no false critical alarm. That's a small test. Yours will be bigger.

**Why not just match the file names on the list?** We tried: 7,478 alarms on 32 of 34 computers. Some tools on the list use ordinary Windows names on purpose, such as `svchost.exe` and `dwm.exe`. So a name only counts as sure when it contains the product's own name, or when the product name inside the file, or the folder, agrees.

**D. How to start in a real company**

1. Leave the approved list empty and only *watch* for a week. What shows up is your real list. Expect surprises.
2. Ask for each tool: who uses it, for what, and does it have an owner? Remove the ones nobody can explain.
3. Fill in the list, with your own account addresses.
4. Then turn on critical alarms. Then, and only then, automatic blocking.
5. Block the addresses of the tools you don't use at your DNS filter. Read the list first.
6. If you don't use Quick Assist, uninstall it. It comes with Windows.
7. Tell everybody one sentence: **"The help desk never calls you first. Hang up and call the number you know."**

---

## Step 12: The 15-minute problem, and automatic quarantine

**Attackers are fast.** In September 2026 GreyNoise reported a US high school that went from first access to complete loss of control (*domain administrator*) in **seven minutes**. CrowdStrike's average in 2025, from the first computer to the second, was 29 minutes. The fastest was 27 seconds.

We measured it on six recorded ransomware attacks:

| Recording | Files locked after | The story naming that server came | Time left |
|---|---|---|---|
| cam-3-ssh-puppet | 11 min 33 s | after 9 min 2 s | 2 min 31 s |
| cam-3-ssh-healthcheck | 15 min 1 s | after 11 min 58 s | 3 min 3 s |
| cam-3-vnc-puppet | 18 min 1 s | after 15 min 28 s | 2 min 32 s |
| cam-3-ssh-apt | 19 min 12 s | after 16 min 39 s | 2 min 32 s |
| cam-3-vnc-healthcheck | 19 min 33 s | after 16 min 29 s | 3 min 4 s |
| cam-3-vnc-apt | 23 min 30 s | after 20 min 58 s | 2 min 32 s |

**Two and a half to three minutes.** Nobody reads an alarm, understands it, finds the right person and acts in that time. A program can.

**But a program can also be wrong, quickly.** We checked what automatic quarantine would have cost:

- On the network that fooled us, our detector would have taken **14 of 15 computers offline before the attacker arrived**. It mistook installing software for an attack.
- On eight ordinary office networks (about 40 days, 82 computers), cutting off a computer for every medium alarm would have meant **1,826 needless cut-offs**. Waiting for the full kill chain: **none**, and it still caught the attack in all eight.

So the question isn't "automatic or not?" It's **"automatic for what, and who agreed to it?"** Write the answer down *before* the attack, together with the people who run the business. Ours is `respond/policy.yml`:

```yaml
act_on:              # the stories that may cut a computer off, and how many strong stages they need
  kill-chain: 4
  spread: 4
  remote-tool: 0     # nobody loses a business service when an unapproved tool stops, so act at once
computers:
  web01:   auto      # faces the internet
  files01: auto      # holds what an attacker would lock
  build01: ask       # stopping a build helps nobody
default: ask
planned_work: []     # tell the detector about installs, and it asks instead of acting
```

**Watch it act:**

```bash
sudo .venv/bin/python lab/run_lab.py --atomics ../rules/atomic-red-team/atomics \
     --name run-b --attack attack_a.yml --normal normal_a.yml \
     --respond --sigma ../rules/sigma
```

```
 143.4s attack web01    T1685.006:2   rm -rf                                                           exit 0
 145.0s RESPOND web01    CUT OFF because of kill-chain (last clue at 143.8 s)
 179.0s normal web01                  Health check of the web server                                   exit 255
```

**1.2 seconds** from the last clue to the unplugged computer. The other 10 of the attack's 21 steps failed with `No route to host`, including stealing the password list, walking to the file server, and taking and locking the customer letters.

And look at the third line. **The shop's health check fails too.** 7 of the 74 honest steps broke, all of them on that web server. That's the price. In this case it was worth it. On the network from the last section, it would have been paid 14 times for nothing.

"Cut off" here is one command, and undoing it is one command. The computer keeps running, so nothing on it is lost:

```bash
sudo docker network disconnect labnet lab-web01                      # pull the plug
sudo docker network connect --ip 10.77.0.10 labnet lab-web01         # put it back
```

In a real company the same idea is called *network isolation* or *host containment*. Most EDR products have a button and an API for it.

**A ladder, from cheap to expensive.** Take the lowest step that stops the attacker:

1. Stop an unapproved remote-control tool. Costs nobody anything.
2. Lock one account, or end its sessions. One person waits.
3. Block new connections *between* computers, but leave the shop running.
4. Cut off a desktop computer. One person waits.
5. Cut off a server. The business waits. Decide beforehand which ones, and who may say no.

**Before you turn this on in real life:** test the way back. A quarantine you can't undo in a minute is an outage.

---

## Step 13: Test on attacks you did not make

A detector that only works on its maker's own attack is worth nothing. Free recordings of real attack exercises exist, and `recordings/README.md` lists them with their makers and licenses.

```bash
tools/fetch_recordings.sh ../recordings        # about 6 GB. Start it and go to bed
python3 correlate/evaluate.py --sigma ../rules/sigma --recordings ../recordings --group unseen --out /tmp/unseen.json
```

**The most important habit in this whole guide: freeze before you look.**

```bash
git commit -am "Rules before the test" && git tag frozen-1
```

Then open the recordings. Once you've looked at the answers you'll change your rules to fit them, without even noticing. Then your score means nothing. A tag proves what you had *before*. Ours are [`frozen-1`](https://github.com/zelicerica/attack-lab/commit/2c2530db3820d608c11805484aaa102f36226616), [`frozen-2`](https://github.com/zelicerica/attack-lab/commit/7801f811ebafb08799d1d09993132d5667bf5cc2) and [`frozen-3`](https://github.com/zelicerica/attack-lab/commit/248d11680745471813acbbe9fc8f7eff15c8311d).

**Our honest scores** ([all of them](results/README.md)):

- **456 tiny tests**, one technique each: an alarm in the right family for 19%. Nothing at all for 39%.
- **21 multi-step recordings** we had never opened: the first version fired on 16. But on 3 of those it fired on the *setup* of the computers, not on the attack.
- **A hacking contest**, 114 networks: 48 of 61 busy attackers caught, 13 of 34 medium ones, 2 of 19 quiet ones.
- **Eight office networks**, about 40 days: no false story.
- **A network being built**: 14 false kill chains.

One number never tells the story. Always ask: tested on what? Seen before? How many false ones?

---

## Step 14: Exercises

Easy:

1. Run `tell.py --all`. Which honest job on `build01` raises the most alarms? Which rule, and what would you change?
2. Change the weak password in `lab/prepare_host.sh` and run the attack again. How far does it get?
3. Add your own remote-control tool to the approved list and check that everything else turns critical.

Medium:

4. Write a rule that notices the key being used to walk from `web01` to `files01`. Test it on the honest nightly backup, which uses **the same key**. What makes them different?
5. Add a new honest job to `normal_a.yml`: install a program the way a real installer does. Does a story fire? Fix it without going blind to the attack.
6. Set `web01: ask` in the policy and run step 12 again. How many attack steps get through while a person thinks for five minutes?

Hard:

7. The attacker reads the engine's source code. How would he stay below six stages? Now make that harder.
8. Find an attack recording that isn't on our list. Freeze, test, and write down the score, including what you missed.
9. `detect/eql_run.py` can't run "first time seen" rules (`new_terms`). Add them.

---

## Clean up

```bash
sudo docker rm -f lab-outside lab-desk01 lab-web01 lab-files01 lab-build01
sudo docker network rm labnet
sudo docker image rm lab-base:1
sudo rm -rf rootfs logs
```

---

## When something goes wrong

These all happened to us.

| What you see | Why | What to do |
|---|---|---|
| `Cannot connect to the Docker daemon` | Docker isn't running | `sudo systemctl start docker`. In WSL 2: `sudo service docker start` |
| `No such image: lab-base:1` | Step 4 didn't finish | Run `sudo lab/build_image.sh` again. If it says `labnet already exists`, that's fine |
| `the lab is not sealed` | The lab found a way to the internet | Good that it stopped. `sudo docker network rm labnet`, then step 4 again |
| `strace: ... Operation not permitted` | No administrator rights, or your system forbids it | Use `sudo`. Inside another container it won't work, use a virtual machine |
| `ModuleNotFoundError` with `sudo` | `sudo` uses another Python | Write the full path: `sudo .venv/bin/python ...` |
| `Permission denied: logs/...` | The lab ran as root, so root owns the files | `sudo chown -R $USER logs` |
| `tell.py` finds no `events.jsonl` | Step 6 is missing | `python3 detect/parse_logs.py logs/run-a` |
| `No such file: frameworks/enterprise/matrix.json` | Step 3 is missing | `tools/setup_worktrees.sh` |
| Coverage always says 100% | The server doesn't know the full ATT&CK list | Set `ATTACK_STIX_PATH` |
| Your numbers differ a little from ours | Timing changes from run to run, or newer rules | Normal. Big differences are interesting: find out why |
| The kill chain fires on a computer you're installing | Building looks like breaking in | Add the tool under `setup:` in `correlate/rules.yml`, or `planned_work` in the policy |

**Mistakes we made, so you don't have to**

1. **We trusted the loudest computer.** It was the build server. Innocent.
2. **One rule filled three stages.** The first engine let a single alarm count as several stages at once. A noisy rule built a whole kill chain alone.
3. **We let the detector see its own exam.** Early rules were changed after looking at a recording and then "tested" on it. That's why there are frozen tags now.
4. **We forgot that building looks like breaking in.** Every false kill chain came from software being installed.
5. **We left out innocent causes** in our own rules.
6. **A rule matched the lab owner's own test**, not the attacker. Always read what your rule really caught, line by line.
7. **We checked too few normal days.** Nearly all public recordings show attacks. Ordinary days are the harder and more useful test.
8. **We lost a whole login log, and didn't notice.** One of the honest jobs in the lab is "rotate the logs". It renames `auth.log` to `auth.log.1` and starts a new, empty one. Our script only collected the new one, so the file server's logins were missing. Erica asked how the recording works, and that's how we found it. `strace`, watching from outside, still had the connection. Fixed on 31 December 2026. The alarms stayed the same, 943, but they might not next time. **Don't trust just one log.**

---

## Word list

| Word | Meaning |
|---|---|
| Alarm | A rule's answer was "yes" for one event |
| ATT&CK | MITRE's public table of how attackers work |
| ATLAS | The same idea for attacks on and with AI |
| Atomic Red Team | A free library of tiny, well-described attack tests |
| Container | A small throwaway computer inside your computer |
| Correlation | Joining several alarms into one story |
| Domain administrator | The account that controls every Windows computer in a company. Lose it and you've lost the company |
| EDR | A product that records what happens on a computer and can act on it |
| EQL | Elastic's language for writing rules |
| Event | One thing that happened: a program started, a file was written |
| False positive | An alarm about something harmless |
| Kill chain | The stages of an attack, from getting in to doing damage |
| Lateral movement | Going from one computer to the next |
| LOLRMM | A public list of remote-control tools that attackers misuse |
| MCP | A common language between AI assistants and other programs |
| Quarantine | Cutting a computer off the network while it keeps running |
| RMM | Software for controlling other people's computers from far away |
| Sigma | A common format for detection rules |
| SOC | The team that watches the alarms |
| Technique | One way to do something, with a number such as T1110 |
| Vishing | Phishing by phone |
| Worktree | A second, third ... folder of the same git repository, showing another branch |

---

## Where the numbers about real attacks come from

- Seven minutes to domain administrator: GreyNoise, 9 September 2026, [reported by Help Net Security](https://www.helpnetsecurity.com/2026/09/11/ai-agents-papercut-ng-mf-attack-campaign/)
- 29 minutes on average, 27 seconds at the fastest: [CrowdStrike 2026 Global Threat Report](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/)
- Voice phishing 11%, email phishing 6%: Mandiant M-Trends 2026, [reported by BleepingComputer and others](https://gazewire.com/technology-innovation/cybersecurity/vishing-overtakes-email-as-social-engineering-exploits-human-trust)
- RMM abuse up 277%: Huntress 2026 Cyber Threat Report, [reported by IT Security Guru](https://www.itsecurityguru.org/2026/09/09/huntress-uncovers-phishing-attacks-using-fake-browser-pages-and-rogue-rmm-tools/)
- 30.3% of incidents, ScreenConnect in 71.5% of those: [Blackpoint Cyber 2026 Annual Threat Report](https://blackpointcyber.com/blog/msp-clients-protected-5-attack-vectors-2026/)

Everything else comes from our own runs. The files are in `results/`, and the scripts that made them are in `correlate/`.
