#!/bin/sh
# Fake HTTP server - Windows XP / IIS 5.1
# Honeyd calls this script per connection; stdin=client data, stdout=response.
# Read the request line so the kernel does not close the socket before we reply.

read -t 5 REQUEST_LINE 2>/dev/null || true

printf "HTTP/1.1 200 OK\r\n"
printf "Server: Microsoft-IIS/5.1\r\n"
printf "Date: $(date -u '+%a, %d %b %Y %H:%M:%S GMT')\r\n"
printf "Content-Type: text/html\r\n"
printf "Connection: close\r\n"
printf "\r\n"
printf "<html><head><title>Under Construction</title></head>"
printf "<body><h1>Under Construction</h1>"
printf "<p>The site you are trying to view does not currently have a default page.</p>"
printf "</body></html>\r\n"
