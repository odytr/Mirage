#!/bin/sh
# Fake SMTP server - Windows Server 2003 / Microsoft Exchange 2003

printf "220 prod-web-01 Microsoft ESMTP MAIL Service, Version: 6.0.3790.3959 ready at"
printf " $(date -u '+%a, %d %b %Y %H:%M:%S +0000')\r\n"

while IFS= read -r line; do
    line=$(printf '%s' "$line" | tr -d '\r')
    VERB=$(printf '%s' "$line" | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]')
    case "$VERB" in
        EHLO|HELO)
            printf "250-prod-web-01 Hello\r\n"
            printf "250-TURN\r\n"
            printf "250-ATRN\r\n"
            printf "250-SIZE 10485760\r\n"
            printf "250-ETRN\r\n"
            printf "250-PIPELINING\r\n"
            printf "250-DSN\r\n"
            printf "250-ENHANCEDSTATUSCODES\r\n"
            printf "250-8bitmime\r\n"
            printf "250-BINARYMIME\r\n"
            printf "250-CHUNKING\r\n"
            printf "250-VRFY\r\n"
            printf "250-X-EXPS GSSAPI NTLM LOGIN\r\n"
            printf "250-X-EXPS=LOGIN\r\n"
            printf "250-AUTH GSSAPI NTLM LOGIN\r\n"
            printf "250-AUTH=LOGIN\r\n"
            printf "250-X-LINK2STATE\r\n"
            printf "250-XEXCH50\r\n"
            printf "250 OK\r\n"
            ;;
        MAIL)
            printf "250 2.1.0 %s....Sender OK\r\n" "$line"
            ;;
        RCPT)
            printf "250 2.1.5 OK\r\n"
            ;;
        DATA)
            printf "354 Start mail input; end with <CRLF>.<CRLF>\r\n"
            ;;
        QUIT)
            printf "221 2.0.0 prod-web-01 Service closing transmission channel\r\n"
            exit 0
            ;;
        RSET)
            printf "250 2.0.0 Resetting\r\n"
            ;;
        NOOP)
            printf "250 2.0.0 OK\r\n"
            ;;
        *)
            printf "502 5.5.2 Command not implemented\r\n"
            ;;
    esac
done
