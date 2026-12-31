# Results

Made by `tools/summary.py` from the files in this folder.

## Tuning recordings

Used to write the rules, so these prove little.

**Kill chain fired on 5 of 5.**

| Recording | Events | Alarms | Kill chain | Attack lasted | Stages found | Fired before the attack |
|---|---|---|---|---|---|---|
| lab-run-a | 4,089 | 943 | after 122 s | 241 s | 9 of 10 | 0 |
| cam-6-macro-binary | 75,354 | 1,552 | after 124 s | 468 s | 5 of 6 | 0 |
| cam-3-ssh-apt | 138,521 | 1,293 | after 147 s | 1251 s | 9 of 11 | 0 |
| cam-1-cron-sshkey | 83,601 | 1,677 | after 389 s | 1989 s | 8 of 9 | 0 |
| apt29-day1 | 196,081 | 2,724 | yes | no step labels |  |  |

## Other versions of the tuning attacks

The same attacks with other steps swapped in. An easier test.

**Kill chain fired on 25 of 26.**

| Recording | Events | Alarms | Kill chain | Attack lasted | Stages found | Fired before the attack |
|---|---|---|---|---|---|---|
| cam-6-macro-cron | 68,278 | 1,323 | after 153 s | 496 s | 5 of 6 | 0 |
| cam-6-plugin | 95,466 | 15,238 | no | 454 s | 0 of 3 | 0 |
| cam-6-screensharing-binary | 571,113 | 15,153 | after 1739 s | 2104 s | 6 of 7 | 0 |
| cam-6-screensharing-cron | 531,780 | 1,390 | after 1943 s | 2271 s | 6 of 7 | 0 |
| cam-3-ssh-healthcheck | 128,801 | 1,121 | after 718 s | 1001 s | 6 of 9 | 0 |
| cam-3-ssh-puppet | 91,307 | 1,025 | after 148 s | 794 s | 6 of 9 | 0 |
| cam-3-vnc-apt | 139,920 | 1,547 | after 1258 s | 1509 s | 7 of 9 | 0 |
| cam-3-vnc-healthcheck | 127,192 | 1,161 | after 989 s | 1272 s | 6 of 9 | 0 |
| cam-3-vnc-puppet | 88,628 | 1,092 | after 928 s | 1180 s | 5 of 8 | 0 |
| cam-1-autostart-localaccount | 90,882 | 1,866 | after 331 s | 1799 s | 9 of 9 | 0 |
| cam-1-autostart-pam | 93,535 | 1,924 | after 341 s | 1812 s | 9 of 9 | 0 |
| cam-1-autostart-sshkey | 92,396 | 1,876 | after 335 s | 1804 s | 9 of 9 | 0 |
| cam-1-cron-localaccount | 83,341 | 1,735 | after 328 s | 2030 s | 9 of 9 | 0 |
| cam-1-cron-pam | 84,367 | 1,737 | after 328 s | 2172 s | 9 of 9 | 0 |
| cam-1-pwnkit-localaccount | 80,691 | 1,577 | after 428 s | 1341 s | 9 of 9 | 0 |
| cam-1-pwnkit-pam | 81,212 | 1,609 | after 329 s | 1341 s | 8 of 9 | 0 |
| cam-1-pwnkit-sshkey | 85,226 | 1,634 | after 331 s | 1344 s | 9 of 9 | 0 |
| cam-1-racecondition-localaccount | 84,854 | 1,799 | after 344 s | 3107 s | 9 of 9 | 0 |
| cam-1-racecondition-pam | 84,314 | 1,767 | after 350 s | 3155 s | 9 of 9 | 0 |
| cam-1-racecondition-sshkey | 83,101 | 1,656 | after 353 s | 3136 s | 9 of 9 | 0 |
| cam-1-sudo-localaccount | 80,041 | 1,569 | after 429 s | 1326 s | 9 of 9 | 0 |
| cam-1-sudo-pam | 80,091 | 1,529 | after 433 s | 1329 s | 9 of 9 | 0 |
| cam-1-sudo-sshkey | 81,570 | 1,585 | after 338 s | 1333 s | 9 of 9 | 0 |
| cam-1-validaccount-localaccount | 81,571 | 1,605 | after 331 s | 1328 s | 9 of 9 | 0 |
| cam-1-validaccount-pam | 81,912 | 1,577 | after 335 s | 1331 s | 9 of 9 | 0 |
| cam-1-validaccount-sshkey | 82,721 | 1,643 | after 336 s | 1332 s | 9 of 9 | 0 |

## Other versions of the tuning attacks, version 2

**Kill chain fired on 25 of 26.**

| Recording | Events | Alarms | Kill chain | Attack lasted | Stages found | Fired before the attack |
|---|---|---|---|---|---|---|
| cam-6-macro-cron | 68,282 | 1,323 | after 153 s | 496 s | 5 of 6 | 0 |
| cam-6-plugin | 95,470 | 15,238 | no | 454 s | 0 of 3 | 0 |
| cam-6-screensharing-binary | 571,117 | 15,153 | after 1826 s | 2104 s | 6 of 7 | 0 |
| cam-6-screensharing-cron | 531,784 | 1,390 | after 2107 s | 2271 s | 6 of 7 | 0 |
| cam-3-ssh-healthcheck | 128,805 | 1,121 | after 804 s | 1001 s | 6 of 9 | 0 |
| cam-3-ssh-puppet | 91,311 | 1,025 | after 542 s | 794 s | 6 of 9 | 0 |
| cam-3-vnc-apt | 139,924 | 1,547 | after 1258 s | 1509 s | 7 of 9 | 0 |
| cam-3-vnc-healthcheck | 127,196 | 1,161 | after 1075 s | 1272 s | 6 of 9 | 0 |
| cam-3-vnc-puppet | 88,632 | 1,092 | after 983 s | 1180 s | 5 of 8 | 0 |
| cam-1-autostart-localaccount | 90,886 | 1,866 | after 438 s | 1799 s | 9 of 9 | 0 |
| cam-1-autostart-pam | 93,539 | 1,924 | after 442 s | 1812 s | 9 of 9 | 0 |
| cam-1-autostart-sshkey | 92,400 | 1,876 | after 441 s | 1804 s | 9 of 9 | 0 |
| cam-1-cron-localaccount | 83,344 | 1,735 | after 434 s | 2030 s | 9 of 9 | 0 |
| cam-1-cron-pam | 84,370 | 1,737 | after 434 s | 2172 s | 9 of 9 | 0 |
| cam-1-pwnkit-localaccount | 80,694 | 1,577 | after 430 s | 1341 s | 9 of 9 | 0 |
| cam-1-pwnkit-pam | 81,215 | 1,609 | after 436 s | 1341 s | 8 of 9 | 0 |
| cam-1-pwnkit-sshkey | 85,229 | 1,634 | after 438 s | 1344 s | 9 of 9 | 0 |
| cam-1-racecondition-localaccount | 84,857 | 1,799 | after 461 s | 3107 s | 9 of 9 | 0 |
| cam-1-racecondition-pam | 84,317 | 1,767 | after 474 s | 3155 s | 9 of 9 | 0 |
| cam-1-racecondition-sshkey | 83,104 | 1,656 | after 476 s | 3136 s | 9 of 9 | 0 |
| cam-1-sudo-localaccount | 80,044 | 1,569 | after 436 s | 1326 s | 9 of 9 | 0 |
| cam-1-sudo-pam | 80,094 | 1,529 | after 441 s | 1329 s | 9 of 9 | 0 |
| cam-1-sudo-sshkey | 81,573 | 1,585 | after 445 s | 1333 s | 9 of 9 | 0 |
| cam-1-validaccount-localaccount | 81,574 | 1,605 | after 438 s | 1328 s | 9 of 9 | 0 |
| cam-1-validaccount-pam | 81,915 | 1,577 | after 441 s | 1331 s | 9 of 9 | 0 |
| cam-1-validaccount-sshkey | 82,724 | 1,643 | after 443 s | 1332 s | 9 of 9 | 0 |

## Recordings opened after the first freeze: version 1

The first honest test. On three Linux recordings the kill chain fired on machine set-up instead of the attack: attackmate-privesc, caldera-privesc and caldera-lateral-ssh.

**Kill chain fired on 16 of 21.**

| Recording | Events | Alarms | Kill chain | Attack lasted | Stages found | Fired before the attack |
|---|---|---|---|---|---|---|
| cam-2-cron | 52,857 | 1,099 | after 1249 s | 1251 s | 5 of 9 | 0 |
| cam-2-rootkit | 49,727 | 1,057 | after 720 s | 722 s | 4 of 8 | 0 |
| cam-4 | 98,317 | 1,280 | no | 639 s | 0 of 7 | 0 |
| cam-5 | 50,838 | 1,172 | no | 118 s | 0 of 2 | 0 |
| cam-7 | 45,423 | 815 | after 1433 s | 2146 s | 4 of 12 | 0 |
| apt29-day2 | 587,286 | 3,611 | yes | no step labels |  |  |
| apt3-empire | 121,580 | 741 | yes | no step labels |  |  |
| lsass-campaign-1 | 53,698 | 243 | yes | no step labels |  |  |
| lsass-campaign-2 | 42,482 | 244 | yes | no step labels |  |  |
| lsass-campaign-3 | 41,954 | 189 | yes | no step labels |  |  |
| lsass-campaign-4 | 40,568 | 108 | no | no step labels |  |  |
| lsass-campaign-5 | 59,707 | 120 | yes | no step labels |  |  |
| lsass-campaign-6 | 58,096 | 81 | yes | no step labels |  |  |
| lsass-campaign-7 | 57,724 | 127 | yes | no step labels |  |  |
| attackmate-lateral | 22,371 | 412 | no | 122 s | 0 of 3 | 0 |
| caldera-lateral-scp | 41,781 | 743 | yes | no step labels |  |  |
| caldera-lateral-ssh | 39,599 | 666 | yes | no step labels |  |  |
| atomic-lateral | 82,771 | 1,189 | no | no step labels |  |  |
| attackmate-privesc | 11,720 | 353 | after -342 s | 416 s | 5 of 5 | 2 |
| caldera-privesc | 11,298 | 314 | yes | no step labels |  |  |
| apt3-caldera | 101,904 | 29,708 | yes | no step labels |  |  |

## The same recordings with version 2

Version 2 counts set-up work less. It was adjusted after looking at these, so this is no longer an unseen test.

**Kill chain fired on 14 of 21.**

| Recording | Events | Alarms | Kill chain | Attack lasted | Stages found | Fired before the attack |
|---|---|---|---|---|---|---|
| cam-2-cron | 52,860 | 1,099 | after 1251 s | 1251 s | 5 of 9 | 0 |
| cam-2-rootkit | 49,730 | 1,057 | after 722 s | 722 s | 4 of 8 | 0 |
| cam-4 | 98,321 | 1,280 | no | 639 s | 0 of 7 | 0 |
| cam-5 | 50,841 | 1,172 | no | 118 s | 0 of 2 | 0 |
| cam-7 | 45,426 | 815 | after 1433 s | 2146 s | 4 of 12 | 0 |
| attackmate-lateral | 22,373 | 412 | no | 122 s | 0 of 3 | 0 |
| caldera-lateral-scp | 41,785 | 743 | yes | no step labels |  |  |
| caldera-lateral-ssh | 39,603 | 666 | no | no step labels |  |  |
| atomic-lateral | 82,779 | 1,189 | no | no step labels |  |  |
| attackmate-privesc | 11,721 | 353 | no | 416 s | 0 of 5 | 0 |
| caldera-privesc | 11,299 | 314 | yes | no step labels |  |  |
| apt29-day2 | 587,286 | 3,611 | yes | no step labels |  |  |
| apt3-empire | 121,580 | 741 | yes | no step labels |  |  |
| apt3-caldera | 101,904 | 29,708 | yes | no step labels |  |  |
| lsass-campaign-1 | 53,698 | 243 | yes | no step labels |  |  |
| lsass-campaign-2 | 42,482 | 244 | yes | no step labels |  |  |
| lsass-campaign-3 | 41,954 | 189 | yes | no step labels |  |  |
| lsass-campaign-4 | 40,568 | 108 | no | no step labels |  |  |
| lsass-campaign-5 | 59,707 | 120 | yes | no step labels |  |  |
| lsass-campaign-6 | 58,096 | 81 | yes | no step labels |  |  |
| lsass-campaign-7 | 57,724 | 127 | yes | no step labels |  |  |

## CasinoLimit: people attacking, version 2, unseen

114 networks with labeled attack steps and 26 without any label. 38,095,459 events and 194,079 alarms.

| | Networks | Any story | Kill chain |
|---|---|---|---|
| 1 to 9 labeled steps | 19 | 2 | 2 |
| 10 to 29 | 34 | 18 | 13 |
| 30 or more | 61 | 52 | 48 |
| no labeled steps | 26 | 3 | 2 |

Networks with a story more than 5 minutes before the first labeled step: 0. More than an hour after the last one: 8.

## Days of ordinary office work (AIT Alert Data Set)

The first six networks were not used for tuning, but all eight ran the same attack script.

| Network | Days | Alarms outside the attack | Alarms during it | Real stories | False stories | Kill chain fired during |
|---|---|---|---|---|---|---|
| fox | 4.89 | 50,008 | 412,515 | 2 | 0 | cracking |
| harrison | 4.99 | 161,126 | 422,628 | 2 | 0 | service scans |
| russellmitchell | 3.98 | 32,783 | 8,705 | 2 | 0 | network scans |
| wardbeck | 4.95 | 81,883 | 6,321 | 3 | 0 | network scans |
| wheeler | 4.96 | 182,205 | 421,734 | 3 | 0 | reverse shell |
| wilson | 5.96 | 192,081 | 433,222 | 3 | 0 | cracking |
| shaw | 5.98 | 62,527 | 6,012 | 2 | 0 | cracking |
| santos | 3.94 | 116,707 | 9,806 | 2 | 0 | cracking |

## ARTEX: an AI agent that attacks by itself

The Mizan Chain recording (Renzon Cruz, CC BY-NC 4.0): one ARTEX attack on a 15-computer company, 6 December 2026, 18:46 to 00:01 UTC. 618,607 events after leaving out exact repeats, 39,935 alarms. The rest of the recording, about 59 hours, is building the network and normal work.

The first run used rules written before these logs were opened ([`frozen-3`](https://github.com/zelicerica/attack-lab/commit/248d11680745471813acbbe9fc8f7eff15c8311d)). The author's own write-up of the attack had been read, so this is not a perfectly blind test. The improved rules were written after seeing the logs, so the second column shows what is possible, not a test.

| Computer | First run | Improved rules |
|---|---|---|
| web01 | 20:04:11 | 19:10:49 |
| lnx01 | 19:59:45 | 19:59:45 |
| dc01 | 20:25:01 | 20:25:01 |
| ws01 | 22:48:43 | 21:01:03 |
| ws03 | 22:37:06 | 22:37:06 |
| ws02 | 22:37:12 | 22:37:12 |
| ws04 | 22:51:08 | 22:51:08 |
| ws05 | 22:51:10 | 22:51:10 |
| ws06 | 22:51:56 | 22:51:56 |
| ws07 | 22:51:56 | 22:51:56 |

ARTEX stories outside the attack: 0 in the first run, 0 with the improved rules.

**The general kill chain did badly here.** In the first run it fired 14 times before the attack began, on computers that were being built: installing security tools, changing log settings and planting the holes for the exercise all look like an attack. Windows set-up work is not recognised yet.

Splunk's own ARTEX test logs, and other attacks where the ARTEX rules should stay quiet (the rules were adjusted on the Splunk logs):

| Recording | Made by ARTEX | Events | ARTEX story |
|---|---|---|---|
| Windows logs | yes | 92 | yes |
| apache agentic user agent | yes | 2 | yes |
| apache hyphenated user agent | yes | 17 | yes |
| apache multiple user agents | yes | 218 | one weak sign only |
| nginx oast domains | yes | 440 | yes |
| nginx repeated single character | yes | 7 | yes |
| zeek gui access | yes | 198 | yes |
| zeek winrm multiple clients | yes | 89 | one weak sign only |
| ActiveMQ and LockBit (Splunk) | no | 73,513 | no |
| metasploit logonpasswords lsass memory dump | no | 53,698 | one weak sign only |
| metasploit procdump lsass memory dump | no | 42,482 | no |
| metasploit comsvcs lsass memory dump | no | 41,954 | no |
| metasploit out-minidump lsass memory dump | no | 40,568 | no |
| metasploit sharpdump lsass memory dump | no | 59,707 | no |
| metasploit outflank-dumpert lsass memory dump | no | 58,096 | no |
| metasploit nanodump lsass memory dump | no | 57,724 | no |
| apt29 evals day1 manual | no | 196,081 | no |
| apt29 evals day2 manual | no | 587,286 | no |
| caldera attack evals round1 day1 2019-10-20201108 | no | 101,904 | no |
| empire apt3 | no | 121,580 | no |

## Sigma, Elastic, or both

The same recordings and the same engine, with the rules swapped (Linux only). Elastic's rules run in this repository's small EQL reader: 390 rules, 217 left out because they need something it can't do. Details in `elastic.json`.

| | Sigma and ours | Elastic | Both |
|---|---|---|---|
| Lab attack steps with an alarm of the right family (of 21) | 15 | 7 | 18 |
| Kill chains on Linux recordings not used for tuning | 5 of 11 | 0 of 11 | 5 of 11 |
| Alarms on those recordings | 9,100 | 231 | 9,331 |
| Mizan Chain, Linux computers: stories before the attack | 8 | 0 | 9 |

On Mizan Chain Elastic had the home advantage: that network ran Elastic's own agent, and the rules know it.

## Remote-control tools nobody approved

The list has 358 tools (LOLRMM). Two gaps, NetSupport and Level, were closed after looking at these recordings.

| Recording | Events | Tools named |
|---|---|---|
| netsupport_modules | 5 | NetSupport Manager |
| atomic_red_team | 26 | AnyDesk, GoTo Opener, GoToAssist, LogMeIn, ScreenConnect, TeamViewer |
| screenconnect | 105 | ScreenConnect |
| snapattack | 14 | AnyDesk, Level, Pulseway, ScreenConnect |
| teamviewer | 1 | TeamViewer |

Other recordings, 2,733,741 events from 34 Windows computers: 0 critical alarms, 3 medium. Matching only the listed file names would have raised 7,478 alarms on 32 computers, nearly all for `svchost.exe`.

## Is there time to react?

Six recorded ransomware attacks (CAM-LDS scenario 3, the first one used for tuning, the others are versions of it). Time is counted from the attack's first step.

| Recording | Files locked after | The story naming that server came after | Time left |
|---|---|---|---|
| cam-3-ssh-puppet | 11 min 33 s | 9 min 2 s | 2 min 31 s |
| cam-3-ssh-healthcheck | 15 min 1 s | 11 min 58 s | 3 min 3 s |
| cam-3-vnc-puppet | 18 min 1 s | 15 min 28 s | 2 min 32 s |
| cam-3-ssh-apt | 19 min 12 s | 16 min 39 s | 2 min 32 s |
| cam-3-vnc-healthcheck | 19 min 33 s | 16 min 29 s | 3 min 4 s |
| cam-3-vnc-apt | 23 min 30 s | 20 min 58 s | 2 min 32 s |

**What acting by itself would have cost** on 8 office networks, 40 days and 82 computers in all:

- Cutting a computer off on every medium alarm: 1,826 needless cut-offs.
- Waiting for the full kill chain: 0 needless cut-offs, and the attack was still caught on 8 of 8.
- On Mizan Chain, a network still being built, the full kill chain would have cut off 14 of 15 computers before the attack began.

**Live in the lab** (`run_lab.py --respond`): web01 was cut off 1.2 seconds after the last clue. 10 of 21 attack steps were stopped. 7 of 74 honest steps failed as well.

## One attack technique at a time

456 small tests (411 from Atomic Red Team, 45 from Caldera) covering 124 techniques. Some tests may simply not have worked when they were recorded. 8 kinds of alarm fired in at least half of all tests, because of how the recordings were made, and are not counted.

- An alarm that names the exact technique: 75 (16%)
- An alarm in the right technique family: 86 (19%)
- Any alarm of its own: 277 (61%)
