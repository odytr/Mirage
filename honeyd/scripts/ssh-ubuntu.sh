#!/bin/sh
# Fake SSH banner - Ubuntu 20.04 / OpenSSH 8.2p1
# Outputs the SSH identification string (plain text, pre-auth).
# SSH clients will see this as a valid SSH server offering key exchange.
# The connection resets immediately after - honeyd logs the probe.

printf "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"
