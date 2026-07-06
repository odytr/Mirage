#!/bin/sh
# Fake HTTP server - Ubuntu 20.04 / Apache 2.4.41

read -t 5 REQUEST_LINE 2>/dev/null || true

printf "HTTP/1.1 200 OK\r\n"
printf "Server: Apache/2.4.41 (Ubuntu)\r\n"
printf "Date: $(date -u '+%a, %d %b %Y %H:%M:%S GMT')\r\n"
printf "Content-Type: text/html; charset=UTF-8\r\n"
printf "X-Powered-By: PHP/7.4.3\r\n"
printf "Connection: close\r\n"
printf "\r\n"
printf "<html><head><title>Apache2 Ubuntu Default Page</title></head>"
printf "<body><h1>Apache2 Ubuntu Default Page</h1>"
printf "<p>If you can see this page, the Apache2 web server is successfully installed and"
printf " working. Further configuration is required.</p></body></html>\r\n"
