#!/bin/sh
# Expose Honeyd virtual hosts on the public interface via iptables DNAT.
# Runs as a privileged host-network container on stack startup.
# Idempotent - uses -C (check) before -A so re-running is safe.
#
# Ports forwarded (non-conflicting with Cowrie/Dionaea):
#   135/tcp  → 172.20.0.50  Windows XP RPC/DCOM
#   139/tcp  → 172.20.0.50  Windows XP NetBIOS
#   3389/tcp → 172.20.0.50  Windows XP RDP
#   8080/tcp → 172.20.0.51  Ubuntu HTTP-alt
#   161/udp  → 172.20.0.52  Cisco SNMP
#   1433/tcp → 172.20.0.53  Windows Server 2003 MSSQL
#
# NOTE: 25/tcp is NOT forwarded to Honeyd - the real email honeypot (smtp-sink)
# owns public port 25 via Docker (-p 25:25). A Honeyd DNAT here would shadow it
# (PREROUTING is evaluated before the DOCKER chain for ingress traffic) and send
# real inbound mail to Honeyd's canned fake Exchange, which bounces it (502).

IFACE=$(ip route get 1.1.1.1 2>/dev/null \
  | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' \
  | head -1)
[ -z "$IFACE" ] && IFACE=eth0
echo "[honeyd-expose] interface: $IFACE"

dnat() {
  proto=$1; sport=$2; dest=$3
  if iptables -t nat -C PREROUTING -i "$IFACE" -p "$proto" --dport "$sport" \
       -j DNAT --to-destination "$dest" 2>/dev/null; then
    echo "[honeyd-expose] already set: $proto $sport -> $dest"
  else
    iptables -t nat -A PREROUTING -i "$IFACE" -p "$proto" --dport "$sport" \
      -j DNAT --to-destination "$dest"
    echo "[honeyd-expose] added: $proto $sport -> $dest"
  fi
}

# Allow forwarding to Honeyd subnet via DOCKER-USER, which Docker guarantees
# not to flush. Inserting into FORWARD position 1 was fragile - container
# rebuilds cause Docker to re-insert its own chains at position 1, pushing our
# rule below DOCKER-FORWARD's catch-all DROP for the honeypot bridge.
iptables -C DOCKER-USER -d 172.20.0.0/24 -j ACCEPT 2>/dev/null || \
  iptables -I DOCKER-USER 1 -d 172.20.0.0/24 -j ACCEPT

# Egress relay guard: honeypots must never ORIGINATE outbound SMTP. The smtp-sink
# is accept-and-store only (its code never opens an outbound socket); this enforces
# that at the network layer too, so even a future code bug can't turn the trap into
# an open relay. No honeypot has any legitimate outbound :25, so scope it to the
# whole honeypot subnet. Direction-safe: matches src=subnet + dport 25 only, so
# inbound mail (dst=subnet) and reply traffic (ephemeral dport) are untouched.
iptables -C DOCKER-USER -s 172.20.0.0/24 -p tcp --dport 25 -j DROP 2>/dev/null || \
  iptables -I DOCKER-USER 1 -s 172.20.0.0/24 -p tcp --dport 25 -j DROP

# Windows XP SP3
dnat tcp 135  172.20.0.50:135
dnat tcp 139  172.20.0.50:139
dnat tcp 3389 172.20.0.50:3389

# Ubuntu 20.04
dnat tcp 8080 172.20.0.51:8080

# Cisco IOS 12.2
dnat udp 161  172.20.0.52:161

# Windows Server 2003 R2
# 25/tcp intentionally omitted - owned by smtp-sink (real email honeypot). See top.
dnat tcp 1433 172.20.0.53:1433

# Disable TX checksum offloading on veth interfaces connected to the honeypot bridge.
# The Linux veth driver passes kernel TCP SYNs with CHECKSUM_PARTIAL (checksum not yet
# computed). Honeyd's pcap captures at the netdev level before checksum completion, so
# it sees an invalid checksum and silently drops the packet. Disabling TX checksumming
# forces the kernel to compute the full checksum before handing off to the veth driver.
HONEYPOT_BRIDGE=$(ip link | awk '/br-/{print $2}' | tr -d ':' | while read br; do
  ip link show "$br" 2>/dev/null | grep -q '172.20.0' && echo "$br" && break
  ip route | grep -q "172.20.0.*$br" && echo "$br" && break
done)
# Fallback: find any bridge with veth peers in 172.20.0.0/24
if [ -z "$HONEYPOT_BRIDGE" ]; then
  HONEYPOT_BRIDGE=$(ip route | awk '/172\.20\.0/ && /br-/{print $3}' | head -1)
fi
echo "[honeyd-expose] honeypot bridge: ${HONEYPOT_BRIDGE:-not found, fixing all veths}"
for VETH in $(ls /sys/class/net/ | grep '^veth'); do
  if [ -n "$HONEYPOT_BRIDGE" ]; then
    MASTER=$(cat "/sys/class/net/$VETH/master/ifindex" 2>/dev/null)
    BR_IDX=$(cat "/sys/class/net/$HONEYPOT_BRIDGE/ifindex" 2>/dev/null)
    [ "$MASTER" != "$BR_IDX" ] && continue
  fi
  ethtool -K "$VETH" tx off 2>/dev/null && \
    echo "[honeyd-expose] disabled tx checksum offload on $VETH"
done

echo "[honeyd-expose] done"
