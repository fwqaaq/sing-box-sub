FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 openvpn curl ca-certificates util-linux \
 && rm -rf /var/lib/apt/lists/*
COPY scripts/build_clash.py scripts/harvest.py scripts/auto_watchdog.py /opt/vpngate-gw/
COPY mihomo entrypoint.sh /opt/vpngate-gw/
RUN chmod +x /opt/vpngate-gw/mihomo /opt/vpngate-gw/entrypoint.sh
ENTRYPOINT ["/opt/vpngate-gw/entrypoint.sh"]
