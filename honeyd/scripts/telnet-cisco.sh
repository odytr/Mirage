#!/bin/sh
# Fake Telnet service - Cisco IOS 12.4
# Presents the IOS enable-mode login banner and prompt.
# Captures credential brute-force attempts against Cisco devices.
#
# Note: Real Telnet negotiation (IAC sequences) is handled by honeyd before
# calling this script. We receive clean text from the client.

# IOS login banner
printf "\r\n"
printf "User Access Verification\r\n"
printf "\r\n"
printf "Password: "

ATTEMPT=0
MAX_ATTEMPTS=3

while IFS= read -r line; do
    line=$(printf '%s' "$line" | tr -d '\r')
    ATTEMPT=$((ATTEMPT + 1))

    if [ $ATTEMPT -ge $MAX_ATTEMPTS ]; then
        printf "\r\n"
        printf "\r\n% Bad passwords\r\n"
        exit 0
    fi

    # Always fail - log the password attempt via honeyd service log
    printf "\r\n"
    printf "\r\n"
    printf "Password: "
done
