FROM mirror.gcr.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    snmpd \
    snmp \
  && rm -rf /var/lib/apt/lists/*

# Main daemon config
COPY snmpd.conf /etc/snmp/snmpd.conf

# SNMPv3 user — processed once on first start, converted to usmUser entry.
# Must be in the persistent state file location.
RUN mkdir -p /var/lib/snmp
COPY snmpv3.conf /var/lib/snmp/snmpd.conf

EXPOSE 1161/udp

CMD ["snmpd", "-f", "-Lo", "-c", "/etc/snmp/snmpd.conf", "udp:0.0.0.0:1161"]
