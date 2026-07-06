#!/usr/bin/env bash
# =============================================================================
# setup_honeyfs.sh - Build Cowrie's Fake Filesystem & Command Responses
# Mirage Platform
#
# Run this ONCE on the host before starting the Cowrie container.
# It creates honeyfs/ (the directory tree an attacker navigates) and
# txtcmds/ (plain-text files whose names match Linux commands that
# Cowrie serves as fake command output).
#
# Usage:
#   chmod +x cowrie/setup_honeyfs.sh
#   bash cowrie/setup_honeyfs.sh
#
# Both directories are bind-mounted into the Cowrie container at runtime.
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HONEYFS="${SCRIPT_DIR}/honeyfs"
TXTCMDS="${SCRIPT_DIR}/txtcmds"

echo "[*] Creating honeyfs structure at ${HONEYFS}"
mkdir -p \
    "${HONEYFS}/bin" \
    "${HONEYFS}/etc" \
    "${HONEYFS}/home/ubuntu" \
    "${HONEYFS}/proc" \
    "${HONEYFS}/root" \
    "${HONEYFS}/tmp" \
    "${HONEYFS}/usr/bin" \
    "${HONEYFS}/usr/sbin" \
    "${HONEYFS}/var/log" \
    "${HONEYFS}/var/run" \
    "${HONEYFS}/var/www/html"

# =============================================================================
# /etc/passwd - Realistic user list for a minimal Ubuntu 22.04 web server.
# Shadow passwords are redacted (*) to avoid trivially handing credentials.
# A few service accounts are present to look plausible.
# =============================================================================
cat > "${HONEYFS}/etc/passwd" <<'PASSWD'
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
_apt:x:100:65534::/nonexistent:/usr/sbin/nologin
systemd-network:x:101:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:102:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:103:104::/nonexistent:/usr/sbin/nologin
systemd-timesync:x:104:105:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin
syslog:x:106:113::/home/syslog:/usr/sbin/nologin
_chrony:x:107:115:Chrony daemon,,,:/var/lib/chrony:/usr/sbin/nologin
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
PASSWD

echo "[+] Written: /etc/passwd"

# =============================================================================
# /etc/shadow - All passwords locked except ubuntu (which has an empty marker).
# Attackers often cat this - real shadow shows hashed passwords; we show '!'
# (locked) to stay realistic without revealing anything useful.
# =============================================================================
cat > "${HONEYFS}/etc/shadow" <<'SHADOW'
root:!:19500:0:99999:7:::
daemon:*:19500:0:99999:7:::
bin:*:19500:0:99999:7:::
sys:*:19500:0:99999:7:::
sync:*:19500:0:99999:7:::
games:*:19500:0:99999:7:::
man:*:19500:0:99999:7:::
lp:*:19500:0:99999:7:::
mail:*:19500:0:99999:7:::
news:*:19500:0:99999:7:::
uucp:*:19500:0:99999:7:::
proxy:*:19500:0:99999:7:::
www-data:*:19500:0:99999:7:::
backup:*:19500:0:99999:7:::
nobody:*:19500:0:99999:7:::
ubuntu:$6$rounds=4096$saltsaltsalt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:19500:0:99999:7:::
SHADOW

echo "[+] Written: /etc/shadow"

# =============================================================================
# /etc/os-release - Match the SSH banner (Ubuntu 22.04 LTS).
# Attackers use this to select the right exploit for the OS version.
# =============================================================================
cat > "${HONEYFS}/etc/os-release" <<'OSRELEASE'
PRETTY_NAME="Ubuntu 22.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.3 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=jammy
OSRELEASE

echo "[+] Written: /etc/os-release"

# =============================================================================
# /etc/hostname
# =============================================================================
echo "prod-web-01" > "${HONEYFS}/etc/hostname"
echo "[+] Written: /etc/hostname"

# =============================================================================
# /etc/hosts
# =============================================================================
cat > "${HONEYFS}/etc/hosts" <<'HOSTS'
127.0.0.1       localhost
127.0.1.1       prod-web-01
::1             localhost ip6-localhost ip6-loopback
ff02::1         ip6-allnodes
ff02::2         ip6-allrouters
HOSTS
echo "[+] Written: /etc/hosts"

# =============================================================================
# /proc/version - Kernel version string. Must match uname -r output.
# =============================================================================
cat > "${HONEYFS}/proc/version" <<'PROCVER'
Linux version 5.15.0-91-generic (buildd@lcy02-amd64-014) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023
PROCVER
echo "[+] Written: /proc/version"

# =============================================================================
# /proc/cpuinfo - Fake 4-core CPU. Matches recommended honeypot hardware.
# =============================================================================
cat > "${HONEYFS}/proc/cpuinfo" <<'CPUINFO'
processor	: 0
vendor_id	: GenuineIntel
cpu family	: 6
model		: 85
model name	: Intel(R) Xeon(R) Gold 6140 CPU @ 2.30GHz
stepping	: 4
microcode	: 0x2006e05
cpu MHz		: 2300.000
cache size	: 25344 KB
physical id	: 0
siblings	: 4
core id		: 0
cpu cores	: 4
bogomips	: 4600.00
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc
CPUINFO
echo "[+] Written: /proc/cpuinfo"

# =============================================================================
# /var/log - Fake log files. Attackers often check these for clues.
# =============================================================================
cat > "${HONEYFS}/var/log/auth.log" <<'AUTHLOG'
Jan 15 03:22:11 prod-web-01 sshd[1234]: Accepted publickey for ubuntu from 10.0.0.1 port 52341 ssh2
Jan 15 04:00:01 prod-web-01 CRON[2345]: pam_unix(cron:session): session opened for user root
Jan 15 04:00:01 prod-web-01 CRON[2345]: pam_unix(cron:session): session closed for user root
Jan 15 08:14:07 prod-web-01 sshd[3456]: Failed password for invalid user admin from 192.168.1.50 port 43210 ssh2
AUTHLOG

cat > "${HONEYFS}/var/log/syslog" <<'SYSLOG'
Jan 15 04:00:01 prod-web-01 cron[987]: (CRON) INFO (pidfile fd = 3)
Jan 15 04:17:02 prod-web-01 systemd[1]: Starting Daily apt download activities...
Jan 15 04:17:04 prod-web-01 systemd[1]: Finished Daily apt download activities.
Jan 15 08:00:01 prod-web-01 cron[987]: (root) CMD (/usr/local/bin/backup.sh)
SYSLOG

echo "[+] Written: /var/log/{auth.log,syslog}"

# =============================================================================
# /var/www/html - Minimal web server root to make nginx look real.
# =============================================================================
cat > "${HONEYFS}/var/www/html/index.html" <<'INDEXHTML'
<!DOCTYPE html>
<html><head><title>Welcome to nginx!</title></head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>
</body></html>
INDEXHTML
echo "[+] Written: /var/www/html/index.html"

# =============================================================================
# /root - fake root home directory contents
# =============================================================================
touch "${HONEYFS}/root/.bash_history"
cat > "${HONEYFS}/root/.bash_history" <<'HISTORY'
ls -la
cd /var/www/html
systemctl status nginx
cat /etc/passwd
apt update
HISTORY

cat > "${HONEYFS}/root/.bashrc" <<'BASHRC'
# ~/.bashrc: executed by bash(1) for non-login shells.
export PS1='\u@\h:\w\$ '
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
BASHRC

echo "[+] Written: /root/{.bash_history,.bashrc}"

# =============================================================================
# TXTCMDS - Fake command outputs
# Each file in txtcmds/ is served when an attacker runs the matching command.
# Cowrie looks up the command name, finds the file, and prints its contents.
# Keep outputs realistic for the Ubuntu 22.04 + 4-core server profile.
# =============================================================================
echo "[*] Creating txtcmds at ${TXTCMDS}"
mkdir -p \
    "${TXTCMDS}/bin" \
    "${TXTCMDS}/sbin" \
    "${TXTCMDS}/usr/bin" \
    "${TXTCMDS}/usr/sbin"

# uname
cat > "${TXTCMDS}/bin/uname" <<'EOF'
Linux prod-web-01 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux
EOF

# id
cat > "${TXTCMDS}/usr/bin/id" <<'EOF'
uid=0(root) gid=0(root) groups=0(root)
EOF

# whoami
cat > "${TXTCMDS}/usr/bin/whoami" <<'EOF'
root
EOF

# w
cat > "${TXTCMDS}/usr/bin/w" <<'EOF'
 08:42:03 up 14 days,  3:17,  1 user,  load average: 0.08, 0.05, 0.01
USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT
ubuntu   pts/0    10.0.0.5         08:40    0.00s  0.03s  0.00s -bash
EOF

# uptime
cat > "${TXTCMDS}/usr/bin/uptime" <<'EOF'
 08:42:03 up 14 days,  3:17,  1 user,  load average: 0.08, 0.05, 0.01
EOF

# ps
# ps aux output - believable process list for a web server
cat > "${TXTCMDS}/bin/ps" <<'EOF'
USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root         1  0.0  0.1 169320 11020 ?        Ss   Jan01   0:12 /sbin/init
root         2  0.0  0.0      0     0 ?        S    Jan01   0:00 [kthreadd]
root       512  0.0  0.1  18704  9852 ?        Ss   Jan01   0:01 /lib/systemd/systemd-journald
root       567  0.0  0.0  24992  5012 ?        Ss   Jan01   0:00 /lib/systemd/systemd-udevd
root       783  0.0  0.1  12172  7692 ?        Ss   Jan01   0:00 sshd: /usr/sbin/sshd -D
www-data  1024  0.0  0.2  57380 18420 ?        S    Jan01   1:48 nginx: worker process
root      1025  0.0  0.0      0     0 ?        S    Jan01   0:00 nginx: master process /usr/sbin/nginx -g daemon on; master_process on;
root      1842  0.0  0.1  14572  9124 pts/0    Ss   08:40   0:00 -bash
root      1901  0.0  0.0  10888  3076 pts/0    R+   08:42   0:00 ps aux
EOF

# ifconfig
cat > "${TXTCMDS}/sbin/ifconfig" <<'EOF'
eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 10.0.1.25  netmask 255.255.255.0  broadcast 10.0.1.255
        inet6 fe80::f816:3eff:fe12:3456  prefixlen 64  scopeid 0x20<link>
        ether fa:16:3e:12:34:56  txqueuelen 1000  (Ethernet)
        RX packets 8234512  bytes 9874432012 (9.8 GB)
        TX packets 4123456  bytes 3456789012 (3.4 GB)

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        inet6 ::1  prefixlen 128  scopeid 0x10<host>
        loop  txqueuelen 1000  (Local Loopback)
EOF

# ip
# Modern systems use `ip addr` rather than ifconfig
cat > "${TXTCMDS}/sbin/ip" <<'EOF'
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host
       valid_lft forever preferred_lft forever
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000
    link/ether fa:16:3e:12:34:56 brd ff:ff:ff:ff:ff:ff
    inet 10.0.1.25/24 brd 10.0.1.255 scope global dynamic eth0
       valid_lft 85234sec preferred_lft 85234sec
    inet6 fe80::f816:3eff:fe12:3456/64 scope link
       valid_lft forever preferred_lft forever
EOF

# netstat
cat > "${TXTCMDS}/bin/netstat" <<'EOF'
Active Internet connections (w/o servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 10.0.1.25:22            203.0.113.42:54321      ESTABLISHED
tcp        0      0 10.0.1.25:80            198.51.100.10:49876     TIME_WAIT
Active UNIX domain sockets (w/o servers)
Proto RefCnt Flags       Type       State         I-Node   Path
unix  2      [ ]         DGRAM                    12345    /run/systemd/journal/syslog
EOF

# free
cat > "${TXTCMDS}/usr/bin/free" <<'EOF'
               total        used        free      shared  buff/cache   available
Mem:        16384000     3124256     9034512      123456     4225232    12834456
Swap:        2097152           0     2097152
EOF

# df
cat > "${TXTCMDS}/bin/df" <<'EOF'
Filesystem      Size  Used Avail Use% Mounted on
/dev/vda1        99G   18G   76G  20% /
tmpfs           7.8G     0  7.8G   0% /dev/shm
tmpfs           1.6G  1.1M  1.6G   1% /run
tmpfs           5.0M     0  5.0M   0% /run/lock
EOF

# last
cat > "${TXTCMDS}/usr/bin/last" <<'EOF'
ubuntu   pts/0        10.0.0.5         Mon Jan 15 08:40   still logged in
ubuntu   pts/0        10.0.0.5         Sun Jan 14 22:10 - 22:45  (00:35)
ubuntu   pts/0        10.0.0.5         Sun Jan 14 09:15 - 11:30  (02:15)

wtmp begins Mon Jan  1 00:00:01 2024
EOF

# crontab
cat > "${TXTCMDS}/usr/bin/crontab" <<'EOF'
no crontab for root
EOF

# systemctl
cat > "${TXTCMDS}/bin/systemctl" <<'EOF'
UNIT                               LOAD   ACTIVE SUB     DESCRIPTION
nginx.service                      loaded active running A high performance web server
ssh.service                        loaded active running OpenBSD Secure Shell server
cron.service                       loaded active running Regular background program processing
systemd-journald.service           loaded active running Journal Service
systemd-timesyncd.service          loaded active running Network Time Synchronization

LOAD   = Reflects whether the unit definition was properly loaded.
ACTIVE = The high-level unit activation state.
SUB    = The low-level unit activation state.
5 loaded units listed.
EOF

echo "[+] Written: txtcmds for uname, id, whoami, w, uptime, ps, ifconfig, ip, netstat, free, df, last, crontab, systemctl"

# =============================================================================
# Summary
# =============================================================================
echo ""
echo "============================================================"
echo "  Cowrie fake filesystem setup complete."
echo ""
echo "  honeyfs/   → ${HONEYFS}"
echo "  txtcmds/   → ${TXTCMDS}"
echo ""
echo "  Next steps:"
echo "  1. Start the Cowrie container:  docker compose up -d cowrie"
echo "  2. Test SSH connection:         ssh root@localhost -p 22"
echo "  3. Verify logs:                 tail -f cowrie/log/cowrie.json | python3 -m json.tool"
echo "============================================================"
