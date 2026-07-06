#!/bin/sh
# honeyd startup script
# Replaces the baked-in entrypoint.sh because the image is missing several
# data files that honeyd 1.6c requires, and the log directory must be
# world-writable before honeyd drops privileges to uid 65534 (nobody).

set -e

HONEYD_DATA=/usr/local/share/honeyd
mkdir -p "$HONEYD_DATA"

# Fingerprint databases
# honeyd 1.6c cannot parse the modern nmap-os-db ("2nd Generation" format).
# The 2nd Gen format uses | alternation in SEQ/OPS fields (e.g. SP=5A-72|87-91)
# that the old honeyd parser rejects with a parse error and then exits.
# Filter out any fingerprint entry that contains | and write a compat file.
    # honeyd 1.6c can't parse | alternation in fingerprint TEST fields:
    #   SEQ(SP=5A-72|87-91%...) -- value alternation, rejects with parse error
    # Class lines also contain |, but as a CLASS SEPARATOR, not value alternation:
    #   Class Microsoft | Windows | XP | general purpose  -- always fine
    # Strategy: buffer each entry (blank-line delimited), check every test-field
    # line (SEQ/OPS/WIN/ECN/T1-T7/U1/IE/PU) for | inside their parens.
    # Print the entry only if no test-field line has | inside its parens.
    # Always regenerate - do NOT cache: stale file persists across restarts
    # (Docker recycles the writable layer) and masks config changes.
    awk '
      /^\$Revision/ || /^#/ { print; next }
      /^$/ {
        if (!bad) { for (i=1;i<=n;i++) print buf[i]; print "" }
        n=0; bad=0; delete buf; next
      }
      /^(SEQ|OPS|WIN|ECN|T[1-7]|U1|IE|PU)\(.*\|/ { bad=1 }
      { buf[++n] = $0 }
    ' /usr/share/nmap/nmap-os-db > "$HONEYD_DATA/nmap-os-db"

# nmap-mac-prefixes - same format in all nmap versions, copy from nmap package
[ -f "$HONEYD_DATA/nmap-mac-prefixes" ] || \
    cp /usr/share/nmap/nmap-mac-prefixes "$HONEYD_DATA/"

# xprobe2.conf, nmap.assoc, pf.os - honeyd logs a warning if these are missing
# but only exits if pf.os can't be opened. Empty files silence the warnings.
for f in xprobe2.conf nmap.assoc pf.os; do
    [ -f "$HONEYD_DATA/$f" ] || touch "$HONEYD_DATA/$f"
done

# Log directory
# honeyd drops privileges to uid 65534 (nobody) after pcap initialisation.
# Log files are opened AFTER the drop, so they must be writable by nobody.
# Pre-create the files and set them world-writable. Previous runs may have
# left root-owned files that nobody can't overwrite.
mkdir -p /var/log/honeyd
chmod 777 /var/log/honeyd
for logfile in /var/log/honeyd/honeyd.log /var/log/honeyd/service.log; do
    touch "$logfile"
    chmod 666 "$logfile"
done

# Virtual host IPs
IFACE=$(ip route show default | awk '/default/ { print $5 }' | head -1)
[ -z "$IFACE" ] && IFACE=eth0
echo "[honeyd] Using interface: $IFACE"

for ip in 172.20.0.50 172.20.0.51 172.20.0.52 172.20.0.53; do
    if ip addr show "$IFACE" | grep -q "$ip"; then
        echo "[honeyd] Alias $ip already present on $IFACE"
    else
        ip addr add "${ip}/24" dev "$IFACE"
        echo "[honeyd] Added alias $ip on $IFACE"
    fi
    # Bypass conntrack for virtual IPs so Honeyd's raw packet responses are
    # not rejected as INVALID by the state machine.
    iptables -t raw -C PREROUTING -d "$ip" -j NOTRACK 2>/dev/null || \
        iptables -t raw -A PREROUTING -d "$ip" -j NOTRACK
    iptables -t raw -C OUTPUT -s "$ip" -j NOTRACK 2>/dev/null || \
        iptables -t raw -A OUTPUT -s "$ip" -j NOTRACK
    # Drop packets at the kernel level for each virtual IP so the kernel never
    # sends a TCP RST. pcap runs before iptables, so honeyd still sees and
    # handles every connection - the kernel just stays out of the way.
    iptables -C INPUT -d "$ip" -j DROP 2>/dev/null || \
        iptables -A INPUT -d "$ip" -j DROP
done

# Start honeyd
# -d  foreground mode (required for Docker PID 1)
# -p  nmap fingerprint database (compat version generated above)
# -l  connection log (Filebeat reads this)
# -s  service script activity log
# stderr redirected to debug log so Filebeat only ships structured logs
exec honeyd \
    -d \
    -f /etc/honeyd/honeyd.conf \
    -p "$HONEYD_DATA/nmap-os-db" \
    -l /var/log/honeyd/honeyd.log \
    -s /var/log/honeyd/service.log \
    -i "$IFACE" \
    172.20.0.48/29 \
    2>>/var/log/honeyd/honeyd-debug.log
