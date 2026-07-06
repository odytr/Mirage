# Honeyd virtual honeypot - custom image
# honeyd 1.6c was removed from Debian package repos before Buster.
# We compile from the DataSoft/Honeyd fork which patches honeyd for
# libevent 2.x compatibility on modern Debian/Ubuntu systems.

FROM debian:bullseye-slim

# Build dependencies + runtime dependencies in one layer.
# Build tools are left in the image (lab environment - size acceptable).
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        git \
        ca-certificates \
        autoconf \
        automake \
        libtool \
        libevent-dev \
        libdumbnet-dev \
        libpcap-dev \
        libpcre3-dev \
        libreadline-dev \
        zlib1g-dev \
        nmap \
        iproute2 \
        iptables \
    && rm -rf /var/lib/apt/lists/*

# Clone and build the DataSoft/Honeyd fork.
# This fork patches honeyd 1.6c for libevent 2.x + modern GCC.
# Build only honeyd + honeydctl - honeydstats/hsniff fail on GCC 10+ due to
# non-tentative header-defined globals; they are not needed for the honeypot.
# CFLAGS=-fcommon suppresses the linker errors for the targets we do build.
RUN git clone --depth=1 https://github.com/DataSoft/Honeyd.git /tmp/honeyd \
    && cd /tmp/honeyd \
    && autoreconf -fi \
    && ./configure --prefix=/usr/local \
         CFLAGS="-fcommon" \
         LDFLAGS="-Wl,--allow-multiple-definition" \
    && make -j"$(nproc)" honeyd honeydctl \
    && install -m 755 honeyd     /usr/local/bin/honeyd \
    && install -m 755 honeydctl  /usr/local/bin/honeydctl \
    && rm -rf /tmp/honeyd
# Data files (scripts, OS profiles) come from: nmap package (/usr/share/nmap/)
# and our own scripts copied below - no need for make install-data.

# Create log directory (named volume is mounted here at runtime)
RUN mkdir -p /var/log/honeyd

# Bake service response scripts into the image so the config volume
# (/etc/honeyd) can be mounted read-only without needing chmod at runtime.
COPY scripts/ /usr/local/share/honeyd/scripts/
RUN chmod +x /usr/local/share/honeyd/scripts/*.sh

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# honeyd intercepts traffic via pcap on the virtual IP aliases -
# no ports need to be exposed in the Dockerfile.

ENTRYPOINT ["/entrypoint.sh"]
