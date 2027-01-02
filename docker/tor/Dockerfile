# Minimal Tor Sidecar Image for TorLoader (Docker / Podman)
# Includes tor-geoipdb for instant local Guard / Relay / Exit country resolution.
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        netcat-openbsd \
        tor \
        tor-geoipdb \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/tor \
    && chown -R debian-tor:debian-tor /var/lib/tor \
    && chmod 700 /var/lib/tor

COPY entrypoint.sh /usr/local/bin/tor-sidecar-entrypoint.sh
RUN chmod +x /usr/local/bin/tor-sidecar-entrypoint.sh

USER debian-tor

EXPOSE 9050 9051

HEALTHCHECK --interval=15s --timeout=5s --start-period=25s --retries=5 \
    CMD nc -z 127.0.0.1 9050 || exit 1

ENTRYPOINT ["/usr/local/bin/tor-sidecar-entrypoint.sh"]
