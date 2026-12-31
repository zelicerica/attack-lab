# Case: Kill chain on web01

Fired at **137 s** with 162 points and 11 stages.

## Before you cut anything off

- **7** strong clues came before the alarm.
- For **4** of them the rule's own author names an ordinary cause.
- For **0** of them an Elastic rule for the same technique already makes an exception for the product at work.
- Who was at the keyboard: **root** (4), **Administrator** (1), **maya** (1), **webadmin** (1).

## The clues

### 1. Many wrong passwords from one place

16 s on web01, as Administrator. Level: medium. Techniques: T1110.

```
Administrator from 10.77.0.66
```

- The author says about innocent causes: nothing. Be careful: that is a gap in the rule, not a sign of guilt.
- Other rules for this technique: 2 from CrowdStrike CQL, 50 from Elastic, 4 from KQL, 23 from Sigma, 23 from Splunk ESCU

### 2. Execution Of Script Located In Potentially Suspicious Directory

37 s on web01, as maya. Level: medium. Techniques: none given.

```
bash -c bash -c 'sudo tar -czf /tmp/www.tar.gz /srv/www && sudo scp -i /home/webadmin/.ssh/id_rsa /tmp/www.tar.gz backup@files01:/srv/backups/ && sudo rm /tmp/w
```

Started by: `/usr/sbin/sshd -D -e`

- The author says about innocent causes: nothing. Be careful: that is a gap in the rule, not a sign of guilt.
- Other rules for this technique: none

### 3. A login worked after many wrong passwords

92 s on web01, as webadmin. Level: high. Techniques: T1078, T1110.

```
webadmin from 10.77.0.66
```

- The author says about innocent causes: nothing. Be careful: that is a gap in the rule, not a sign of guilt.
- Other rules for this technique: 9 from CrowdStrike CQL, 297 from Elastic, 12 from KQL, 74 from Sigma, 61 from Splunk ESCU

### 4. Access of Sudoers File Content

119 s on web01, as root. Level: medium. Techniques: T1592.004.

```
cat /etc/sudoers
```

Started by: `sudo cat /etc/sudoers`

- The author says about innocent causes: Legitimate administration activities
- Other rules for this technique: 2 from Sigma, 1 from Splunk ESCU

### 5. Chmod Targeting Sensitive Directories

123 s on web01, as root. Level: medium. Techniques: T1222.002.

```
chmod u+xs /tmp/evilBinary
```

Started by: `sudo chmod u+xs /tmp/evilBinary`

- The author says about innocent causes: Some false positives are to be expected. Apply additional filters as needed before pushing to production.
- Other rules for this technique: 11 from Elastic, 3 from Sigma, 4 from Splunk ESCU

### 6. A scheduled job was added or changed

129 s on web01, as root. Level: medium. Techniques: T1053.003.

```
sh -c echo "echo '*/5     *       *       *       *       root    echo "Hello from Atomic Red Team"' > /tmp/atomic.log" > /etc/cron.d/persistevil
```

- The author says about innocent causes: Installing programs that clean up or update themselves
- Other rules for this technique: 12 from Elastic, 6 from Sigma, 10 from Splunk ESCU

### 7. Linux Logs Clearing Attempts

137 s on web01, as root. Level: medium. Techniques: T1685.006.

```
rm -rf /var/log/messages
```

Started by: `sh -c rm -rf /var/log/messages
rm -rf /var/log/security`

- The author says about innocent causes: Legitimate administration activities
- Other rules for this technique: 3 from Sigma

