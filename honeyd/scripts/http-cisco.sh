#!/bin/sh
# Fake HTTP server - Cisco IOS 12.4 embedded web server (HTTP Basic Auth prompt)

read -t 5 REQUEST_LINE 2>/dev/null || true

printf "HTTP/1.1 401 Unauthorized\r\n"
printf "Server: cisco-IOS\r\n"
printf "Date: $(date -u '+%a, %d %b %Y %H:%M:%S GMT')\r\n"
printf "WWW-Authenticate: Basic realm=\"level_15_access\"\r\n"
printf "Content-Type: text/html\r\n"
printf "Connection: close\r\n"
printf "\r\n"
printf "<html><head><title>401 Unauthorized</title></head>"
printf "<body><h1>Authorization Required</h1>"
printf "<p>This server could not verify that you are authorized to access the document"
printf " requested. Either you supplied the wrong credentials (e.g., bad password),"
printf " or your browser doesn't understand how to supply the credentials required.</p>"
printf "</body></html>\r\n"
