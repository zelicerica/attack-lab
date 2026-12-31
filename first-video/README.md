# The Loudest Machine Was Innocent: do it yourself

2,725 alarms in 33 minutes, on four computers. The loudest computer was innocent. This page repeats everything in the video, on an ordinary laptop, in about 20 minutes. **Nothing is attacked:** you read a recording that somebody else made and shared.

You need: Python 3.11 or newer, Node.js 20 or newer, git, about 4 GB of free memory and 600 MB of disk space. Linux, macOS, or Windows with WSL.

| Step | What you do | Script |
|---|---|---|
| [1](#step-1-get-the-code-and-the-rules) | Get the code and the public rules | `tools/fetch_rules.sh` |
| [2](#step-2-get-the-recording) | Get the recorded attack | |
| [3](#step-3-run-the-rules) | Hold 196,081 log lines against 2,414 rules | `first-video/points.py` |
| [4](#step-4-ask-michaels-server) | Ask Michael Haag's server what an alarm means, then check your own log | `first-video/questions.py` |
| [5](#step-5-points-and-a-line) | Give each kind of alarm points, and draw a line | `points.py --clues --line` |
| [6](#step-6-give-the-server-to-your-own-ai-safely) | Give the server to your AI agent, safely | `first-video/settings.example.json` |

The steps have the same numbers as in the video.

## Step 1: get the code and the rules

```bash
git clone https://github.com/zelicerica/attack-lab && cd attack-lab
python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
```

**Now the rules. Why do you need them, if Michael's tool exists?** His tool arrives empty, like a librarian without books. You bring the rules, and it helps you search them. It also doesn't read logs, so step 3 needs the rule files as well. (His [hosted version](https://detect.michaelhaag.org) has the rules loaded already. It needs an account, and your questions leave your computer.)

There are two ways to get them. Both download the same collections, straight from the people who made them:

- **Michael's way, as in the video:** the block of commands under [Getting Detection Content](https://github.com/MHaggis/Security-Detections-MCP#getting-detection-content) in his guide. You get today's rules in a folder called `detections`. Run it next to `attack-lab`, and write `../detections` where this page says `../rules`.
- **Our script:** `tools/fetch_rules.sh ../rules`. It follows his list, but takes the exact versions from the video, so your numbers match ours.

The rules are plain text files. Have a look at the one from the video:

```bash
cat ../rules/sigma/rules/windows/registry/registry_set/registry_set_bypass_uac_using_delegateexecute.yml
```

## Step 2: get the recording

```bash
mkdir -p ../recordings
curl -L -o ../recordings/apt29_evals_day1_manual.zip \
  https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/apt29/day1/apt29_evals_day1_manual.zip
sha256sum ../recordings/apt29_evals_day1_manual.zip
```

It should be 14 MB, and the long number should start with `98a073140860` (on a Mac, use `shasum -a 256`). Don't unzip it. The script reads it as it is, and nothing inside is ever run.

**What is it?** Roberto Rodriguez recorded a practice attack on 1 May 2020 for the [Security Datasets](https://github.com/OTRF/Security-Datasets) project. It follows the plan of a public test by MITRE that copies a real group, APT29. Inside are 196,081 log lines from four Windows computers:

| Name in the log | In the video | What happened to it |
|---|---|---|
| `SCRANTON` | computer 1 | Broken into. This is where it started. |
| `NASHUA` | computer 2 | Broken into. A program here called home 348 times. |
| `NEWYORK` | computer 3, the loudest | Innocent. |
| `UTICA` | computer 4 | Innocent. |

## Step 3: run the rules

```bash
python3 first-video/points.py --recording ../recordings/apt29_evals_day1_manual.zip --sigma ../rules/sigma
```

A **log line** says what happened: which computer, which program, and what it did. A **rule** says what to look for. This is the log line behind the first serious alarm, and the part of the rule that matches it:

| In the log | |
|---|---|
| Computer | `SCRANTON` |
| Time | `02:58:30.649`, which is 3 minutes and 7 seconds into the recording |
| Program (`Image`) | `C:\windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Setting (`TargetObject`) | `HKU\...\Folder\shell\open\command\DelegateExecute` |
| New value (`Details`) | `(Empty)` |

```yaml
detection:
    selection:
        TargetObject|endswith: '\open\command\DelegateExecute'
        Details: '(Empty)'
    condition: selection
```

The script asks every rule the same question about every line. After about half a minute you should see this:

```
196,081 log lines, 33 minutes, 2,414 rules
2,725 alarms from 73 different rules: 1,708 medium, 883 informational, 71 high, 63 low

computer      alarms  kinds  points   crosses 100       crosses 200
NEWYORK        1,188      9     107   8:17              never
SCRANTON       1,106     59   1,100   3:20              5:06
NASHUA           428     24     387   14:07             19:41
UTICA              3      2      30   never             never

The noisiest alarms:
    954  NEWYORK    Alternate PowerShell Hosts - PowerShell Module (medium)
    620  SCRANTON   PowerShell Decompress Commands (informational)
    348  NASHUA     Python Initiated Connection (medium)
```

**alarms** is the loud way to count. By that number, `NEWYORK` is the worst computer. The other columns are step 5.

## Step 4: ask Michael's server

[Security-Detections-MCP](https://github.com/MHaggis/Security-Detections-MCP) by [Michael Haag](https://x.com/M_haggis) is an MCP (Model Context Protocol) server. It puts six kinds of detection rules into one library, and lets a program, or your AI agent, ask it questions. We loaded all six, with the folders from Michael's own setup guide:

| Kind | For | Rules |
|---|---|---|
| Sigma | any product | 3,304 |
| Splunk ESCU | Splunk | 2,267 |
| Elastic | Elastic | 2,351 |
| KQL | Microsoft Defender and Sentinel | 480 |
| Sublime (Sublime Security and delivr.to) | e-mail | 1,498 |
| CrowdStrike CQL | CrowdStrike | 192 |
| **Together** | | **10,092** |

This script asks the same questions as the video, without any AI:

```bash
python3 first-video/questions.py --rules ../rules
```

The first start takes up to half a minute, because `npx` downloads the server, and the server reads 10,092 rules. Then every answer comes back in a few thousandths of a second:

| Question | Tool | Answer |
|---|---|---|
| Which rules know about phishing? | `count_by_source` with `phishing` | 1,304 rules, from all six kinds. 1,141 of them are Sublime's, because that's where the e-mail rules are |
| What is "Bypass UAC Using DelegateExecute"? | `search` | A trick to skip the Windows question "do you want to allow this app to make changes?" |
| What does the rule really look for? | `search`, field `query` | A registry entry ending in `\open\command\DelegateExecute`, left empty |
| Can I practise it? | `get_raw_yaml`, field `simulation` | Yes, with a published Atomic Red Team test |
| Which other rules watch this trick? | `get_technique_count` with `T1548.002` | 84 rules |
| What ordinary things set off the noisy alarm? | `search`, field `falsepositives` | Programs that use PowerShell without opening it |

The last answer is the clue to the innocent computer. All 954 alarms on `NEWYORK` came from `wmiprvse.exe`, running as SYSTEM: Windows checking its own settings.

**Then check your own log.** A rule can only say "this looks like a trick". Whether it is one, you see in what happened next on the same computer:

| Time | Program | What the log says |
|---|---|---|
| 3:07 | `powershell.exe` | Changes the setting (Sysmon event 13) |
| 3:18 | `sdclt.exe` | Windows' own backup tool starts (event 1) |
| 3:19 | `consent.exe` | The program that asks "do you want to allow this?" starts (event 1) and ends (event 5) after 0.115 seconds. No person clicks that fast. |
| 3:20 | `powershell.exe` | A hidden window, now with full rights (event 1, `IntegrityLevel: High`) |

So this alarm is real. Fifteen seconds of log settled it.

## Step 5: points and a line

Adding up points for each computer isn't our idea. It's called *risk-based alerting*, and the Splunk community made it popular ([more about that](../THIRD_PARTY.md#ideas-we-built-on)).

It's the same script. Now ask it to show its work:

```bash
python3 first-video/points.py --recording ../recordings/apt29_evals_day1_manual.zip --sigma ../rules/sigma --clues --line 100 200
```

- **kinds** counts each rule once for each computer. 954 copies of one alarm are still one clue.
- **points** adds up the kinds: 1 point for "informational", 5 for "low", 15 for "medium", 40 for "high". These four numbers are our choice, at the top of the script. Change them.
- **crosses** is the minute in the recording when the points reach the line. A line at 100 rings for three computers, and one of them is innocent. A line at 200 rings for the two that were really broken into, but later: by 1 minute 45 seconds, and by 5 minutes 37 seconds.
- `--clues` prints every clue with its time and its points. This is the list a responder would want to see. On `SCRANTON` it starts like this:

```
      0:51  +5   Non Interactive PowerShell Process Spawned
      0:51  +1   New PowerShell Instance Created
      3:07  +40  Bypass UAC Using DelegateExecute
      3:19  +15  Potential UAC Bypass Via Sdclt.EXE
      3:19  +15  Sdclt Child Processes
      3:20  +15  Change PowerShell Policies to an Insecure Level
      3:20  +40  Suspicious PowerShell Parameter Substring        <- past 100
```

**How the script works, in five lines:** it reads each log line, translates each Sigma rule into a database question ([pySigma](https://github.com/SigmaHQ/pySigma) does that), asks all 2,414 questions, keeps the first time each rule rang on each computer, and adds up the points in order of time. The part that counts is 12 lines long: `first-video/points.py`, from `first = {}` down.

**Now the fair test.** We chose 200 after we had seen the answer for day 1. So try day 2 of the same recording: replace every `day1` with `day2` in the download command of step 2, and use the new file. On day 2, three computers are attacked: `UTICA`, `NEWYORK` and, near the end, `SCRANTON`.

- How many of the three does a line at 200 catch? And a line at 100?
- Try `--line 50 100 150 200 400` on both days. Is there a number that is right for both?
- Change `"medium": 15` to `5` in the script. Who is first now?

**What this does not prove.** Four computers, one lab, two days. A real network is busier. The [main guide](../GUIDE.md) tests the idea on 21 recordings that it had never seen, and on eight networks with ordinary office work.

## Step 6: give the server to your own AI, safely

1. **Your own machine, one exact version.** Copy `.mcp.json.example` to `.mcp.json` and replace `/FULL/PATH`. It asks for `security-detections-mcp@3.3.4`, not "the newest". Any app that speaks MCP can use the same block.
2. **Only rules from people you trust.** The words in a rule go straight to your AI. A bad rule could hide instructions there.
3. **Reading is free, writing asks.** The server has 81 tools, and some of them save, delete or rebuild. In Claude Code, put this in `.claude/settings.json` (there's a copy in `first-video/settings.example.json`). Everything that isn't on the list asks you first:

   ```json
   {
     "permissions": {
       "allow": [
         "mcp__security-detections__search",
         "mcp__security-detections__get_*",
         "mcp__security-detections__list_*"
       ]
     }
   }
   ```

4. **Keep a copy of its database.** `rebuild_index` clears your notes too. The file is the one you named in `DETECTIONS_DB_PATH`. Close the app that uses the server, then: `cp logs/detections.db logs/detections-backup.db`
5. **No passwords, no customer names.** What your agent reads can go to the company that runs your AI.

Now ask your agent, in your own words. These work well:

- "Use security-detections. What does the alarm *Bypass UAC Using DelegateExecute* mean, and how would I check whether it's real?"
- "Which rules watch the program `python.exe` making network connections, and what ordinary causes do their authors name?"
- "Here are nine alarms from one computer. For each, tell me what the rule's author wrote under false positives. Say 'unknown' if nothing is written."

**Want to prove that it doesn't phone home?** On Linux, run it once so that it's downloaded, then start it with no network at all: `unshare -rn npx --offline security-detections-mcp@3.3.4`. It still reads its rules and answers.

**A bug we found in 3.3.4:** `log_decision` saves your note, but `get_relevant_decisions` can't find it again (`no such table: kg_decisions_fts`). Until that's fixed, keep your notes in a file of your own.

Next: [the big guide](../GUIDE.md), where you build your own sealed lab, and points turn into whole stories.
