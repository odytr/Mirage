#!/bin/sh
# Honeyd entrypoint
# 1. Detect the container's primary interface
# 2. Add virtual IP aliases for each simulated host
# 3. Start honeyd bound to those IPs

set -e

# Detect primary interface
IFACE=$(ip route show default | awk '/default/ { print $5 }' | head -1)
if [ -z "$IFACE" ]; then
    IFACE=eth0
fi
echo "[honeyd] Using interface: $IFACE"

# Virtual host IPs
# These IPs live on the same subnet as the honeypot network (172.20.0.0/24)
# but are not assigned to any real container - honeyd owns them.
VIRTUAL_IPS="
172.20.0.50
172.20.0.51
172.20.0.52
172.20.0.53
172.20.0.54
"

for ip in $VIRTUAL_IPS; do
    if ip addr show "$IFACE" | grep -q "$ip"; then
        echo "[honeyd] Alias $ip already present on $IFACE"
    else
        ip addr add "${ip}/24" dev "$IFACE"
        echo "[honeyd] Added alias $ip on $IFACE"
    fi
done

# Start honeyd
# Flags:
#   -f  config file
#   -p  nmap OS fingerprint database
#   -l  connection log (one line per connection, plain text)
#   -s  service log   (script activity log)
#   -i  interface to capture on
#   172.20.0.50/29   network range honeyd owns (.50 through .57)
#
# -d keeps honeyd in the foreground (required for Docker PID 1).
# Without -d honeyd daemonizes, PID 1 exits, and the container stops.
# stderr (debug lines) is redirected to a separate log file so Filebeat
# only ships the structured connection log (-l) and service log (-s).

exec honeyd \
    -d \
    -f /etc/honeyd/honeyd.conf \
    -p /usr/share/nmap/nmap-os-db \
    -l /var/log/honeyd/honeyd.log \
    -s /var/log/honeyd/service.log \
    -i "$IFACE" \
    172.20.0.50/29 \
    2>>/var/log/honeyd/honeyd-debug.log
