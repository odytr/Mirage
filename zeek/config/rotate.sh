#!/bin/sh
# Daily PCAP rotation wrapper.
# Runs Zeek with a date-stamped output file (capture-YYYY-MM-DD.pcap),
# then restarts at midnight so each day gets its own file.
set -e

mkdir -p /pcaps /usr/local/zeek/logs/current
cd /usr/local/zeek/logs/current

while true; do
    DATE=$(date +%Y-%m-%d)
    OUTFILE="/pcaps/capture-${DATE}.pcap"

    NOW=$(date +%s)
    MIDNIGHT=$(date -d "tomorrow 00:00:00" +%s)
    SECS=$(( MIDNIGHT - NOW ))

    echo "[rotate] Writing to ${OUTFILE} - rotating in ${SECS}s at midnight"

    # timeout exits 124 on expiry (normal rotation), non-zero on Zeek crash.
    # --kill-after gives Zeek 5 s to flush its pcap buffer before SIGKILL.
    timeout --kill-after=5 "${SECS}" \
        zeek -C -i "${ZEEK_IFACE}" -w "${OUTFILE}" /usr/local/zeek/etc/local.zeek \
        || true

    echo "[rotate] Zeek stopped - starting new file"
    sleep 2
done
