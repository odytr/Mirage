FROM jasonish/suricata:latest

COPY config/suricata.yaml /etc/suricata/suricata.yaml
COPY config/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
