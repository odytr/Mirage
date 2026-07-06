#!/bin/sh
# Fake SMTP server - Ubuntu 20.04 / Postfix 3.4.13
# Implements a minimal SMTP greeting exchange to capture:
#   - EHLO/HELO hostname (attacker's claimed domain)
#   - MAIL FROM / RCPT TO (spam campaign targets)
#   - DATA payload (spam body / malware delivery attempt)

# Greeting
printf "220 prod-web-01 ESMTP Postfix (Ubuntu)\r\n"

while IFS= read -r line; do
    line=$(printf '%s' "$line" | tr -d '\r')
    VERB=$(printf '%s' "$line" | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]')
    case "$VERB" in
        EHLO|HELO)
            printf "250-prod-web-01\r\n"
            printf "250-PIPELINING\r\n"
            printf "250-SIZE 10240000\r\n"
            printf "250-VRFY\r\n"
            printf "250-ETRN\r\n"
            printf "250-STARTTLS\r\n"
            printf "250-ENHANCEDSTATUSCODES\r\n"
            printf "250-8BITMIME\r\n"
            printf "250 DSN\r\n"
            ;;
        MAIL)
            printf "250 2.1.0 Ok\r\n"
            ;;
        RCPT)
            printf "250 2.1.5 Ok\r\n"
            ;;
        DATA)
            printf "354 End data with <CR><LF>.<CR><LF>\r\n"
            ;;
        QUIT)
            printf "221 2.0.0 Bye\r\n"
            exit 0
            ;;
        RSET)
            printf "250 2.0.0 Ok\r\n"
            ;;
        NOOP)
            printf "250 2.0.0 Ok\r\n"
            ;;
        *)
            printf "502 5.5.2 Error: command not recognized\r\n"
            ;;
    esac
done
