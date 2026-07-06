#!/bin/sh
# Fake HTTP server - Windows Server 2003 R2 / IIS 6.0

read -t 5 REQUEST_LINE 2>/dev/null || true

printf "HTTP/1.1 200 OK\r\n"
printf "Server: Microsoft-IIS/6.0\r\n"
printf "Date: $(date -u '+%a, %d %b %Y %H:%M:%S GMT')\r\n"
printf "X-Powered-By: ASP.NET\r\n"
printf "Content-Type: text/html\r\n"
printf "Connection: close\r\n"
printf "\r\n"
printf "<html><head><title>Welcome</title></head>"
printf "<body><h2>Welcome</h2>"
printf "<p>This is the default Web site for this server.</p>"
printf "</body></html>\r\n"
