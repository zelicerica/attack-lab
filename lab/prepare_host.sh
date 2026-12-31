#!/bin/bash
# Runs once inside each new lab computer, before logging starts. All data is fake.
set -e
umask 022
H=$(hostname)
mkdir -p /run/sshd /root/.ssh /srv
ssh-keygen -A >/dev/null 2>&1 || true
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/; s/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
echo 'MaxStartups 200' >> /etc/ssh/sshd_config
sed -i 's/pam_unix.so nullok/pam_unix.so nullok nodelay/' /etc/pam.d/common-auth   # wrong passwords answer at once, so runs are short
printf 'StrictHostKeyChecking no\nUserKnownHostsFile /dev/null\nLogLevel ERROR\n' >> /etc/ssh/ssh_config
printf '10.77.0.66 outside updates.example.test file.io\n10.77.0.50 desk01\n10.77.0.10 web01\n10.77.0.20 files01\n10.77.0.30 build01\n' >> /etc/hosts
cp /keys/site.crt /usr/local/share/ca-certificates/lab-site.crt && update-ca-certificates >/dev/null 2>&1   # the stand-in for file.io
mk() { useradd -m -s /bin/bash "$1"; echo "$1:$2" | chpasswd; }
mk maya "$(openssl rand -hex 12)"; echo 'maya ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/maya
mkdir -p /home/maya/.ssh; cp /keys/maya.pub /home/maya/.ssh/authorized_keys
printf 'cd /srv\nls\nsudo tail /var/log/auth.log\n' > /home/maya/.bash_history
case "$H" in
  desk01) cp /keys/maya /home/maya/.ssh/id_ed25519;;
  web01)
    mk webadmin webadmin; echo 'webadmin ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/webadmin
    printf 'cd /srv/www\nmysql -u shop -p s3cret-lab-only\nssh backup@files01\n' > /home/webadmin/.bash_history
    mkdir -p /srv/www /home/webadmin/.ssh /srv/backup-key
    cp /keys/backup /home/webadmin/.ssh/id_rsa                       # the mistake: a key to the file server, left on the web server
    printf 'DB_USER=shop\nDB_PASSWORD=s3cret-lab-only\n' > /srv/www/.env
    for i in $(seq 1 40); do echo "<h1>page $i</h1>" > /srv/www/page$i.html; done; chown -R webadmin: /home/webadmin /srv/www;;
  files01)
    mk backup2 x; userdel -r backup2 2>/dev/null || true
    usermod -s /bin/bash -d /home/backup backup; mkdir -p /home/backup/.ssh /srv/customers /srv/backups; cp /keys/backup.pub /home/backup/.ssh/authorized_keys
    python3 - <<'P'
import sqlite3, random
random.seed(7)
for n in ("customers", "orders"):
    c = sqlite3.connect(f"/srv/customers/{n}.db"); c.execute("create table t(id int, name text, note text)")
    c.executemany("insert into t values(?,?,?)", [(i, f"Made Up Person {i}", f"fake record {random.randrange(10**6)}") for i in range(400)]); c.commit()
for i in range(60):
    open(f"/srv/customers/letter_{i:02}.txt", "w").write(f"Fake letter {i}\n" * 40)
P
    ln -s /srv/customers /home/backup/customers; chown -R backup: /home/backup /srv/customers /srv/backups;;
  build01)
    mkdir -p /srv/build/src; for i in $(seq 1 12); do printf 'int f%s(int x){return x*%s;}\n' $i $i > /srv/build/src/f$i.c; done; chown -R maya: /srv/build;;
  outside)
    mkdir -p /srv/drop; cp -r /atomics /srv/drop/atomics;;
esac
chmod 700 /home/*/.ssh 2>/dev/null || true; chmod 600 /home/*/.ssh/* 2>/dev/null || true; chown -R maya: /home/maya
[ "$H" = web01 ] && chown -R webadmin: /home/webadmin; [ "$H" = files01 ] && chown -R backup: /home/backup
touch /var/log/auth.log /var/log/syslog /var/log/messages
