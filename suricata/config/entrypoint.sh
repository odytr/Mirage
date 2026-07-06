#!/bin/sh
set -e

IFACE="${SURICATA_IFACE:-eth0}"

echo "[suricata] Fetching Emerging Threats Open rules..."
suricata-update \
    --no-test \
    --suricata-conf /etc/suricata/suricata.yaml \
    2>&1 || true

rm -f /var/run/suricata.pid

echo "[suricata] Starting on interface ${IFACE}..."
exec suricata \
    -c /etc/suricata/suricata.yaml \
    -i "${IFACE}" \
    -l /var/log/suricata \
    --pidfile /var/run/suricata.pid
