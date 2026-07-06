##! Mirage honeypot - Zeek site policy
##! Loaded by the Docker command: zeek -C -i <iface> /usr/local/zeek/etc/local.zeek
##! Also referenced by SitePolicyScripts in zeekctl.cfg for manual zeekctl use.

# Change from the default so file IDs don't collide if someone runs another
# Zeek instance with the same default salt on the same network.
redef digest_salt = "mirage-honeypot-2024";

# Add the Docker overlay networks to Site::local_nets so Zeek correctly
# marks honeypot container traffic as local. RFC-1918 space is already
# included automatically; these are explicit for clarity in conn.log.
redef Site::local_nets += {
    172.20.0.0/24,   # honeypot net
    172.21.0.0/24,   # ELK net
    172.22.0.0/24,   # management net
};

#  Files
# Hash every file seen over HTTP/FTP/SMTP/SMB.
# SHA-256 hashes land in files.log - cross-reference against VirusTotal later.
@load frameworks/files/hash-all-files

#  Software tracking
# Logs every unique software version banner to software.log.
# Shows what clients, bots, and exploit frameworks attackers are running.
@load frameworks/software/vulnerable
@load frameworks/software/version-changes

# Software banners per protocol
@load protocols/ftp/software
@load protocols/smtp/software
@load protocols/ssh/software
@load protocols/http/software

#  Protocol detections
# FTP: log suspicious commands (SITE EXEC, PASV abuse, etc.)
@load protocols/ftp/detect

# HTTP: log SQL injection attempts in URIs and POST bodies
@load protocols/http/detect-sql-injection

#  Asset tracking
# known-hosts.log  - every unique src/dst IP seen, with first/last-seen times.
# known-services.log - every unique IP:port:proto tuple.
# Both are useful for seeing the full scope of what scanned the honeypot.
@load protocols/conn/known-hosts
@load protocols/conn/known-services

#  Community ID
# Adds a `community_id` field to conn.log.
# The ID is a hash of the 5-tuple (src_ip, src_port, dst_ip, dst_port, proto).
# Use it to join Zeek conn records with Filebeat/Elastic logs, Cowrie sessions,
# and Dionaea captures that originated from the same TCP/UDP flow.
@load policy/protocols/conn/community-id-logging

#  MAC address logging
# Adds orig_l2_addr and resp_l2_addr to conn.log.
# Useful for spotting honeyd virtual MACs and confirming ARP resolution
# for the .50-.54 virtual IP range.
@load policy/protocols/conn/mac-logging

#  Capture health
# capture-loss.log  - estimated packet drop percentage per interval.
#                     If this climbs above a few percent under attack load,
#                     increase the pcap buffer or reduce the interface rate.
@load misc/capture-loss

# stats.log - Zeek memory usage, events/sec, TCP/UDP/ICMP packet counts.
#             Written every 5 minutes by default. Useful for sizing the host.
@load misc/stats

# loaded-scripts.log - records which scripts are active each run.
#                       Makes it easy to diff configs between deployments.
@load misc/loaded-scripts
