#!/bin/sh
set -eu

if [ -z "${TOR_CONTROL_PASSWORD:-}" ]; then
    echo "[tor-sidecar] ERROR: TOR_CONTROL_PASSWORD must be set in docker/.env." >&2
    exit 1
fi

# Generate HashedControlPassword at container startup (zero secrets baked into image layers).
HASHED_PW="$(tor --quiet --hash-password "$TOR_CONTROL_PASSWORD" 2>/dev/null | grep '^16:' | tail -n 1 || true)"
if [ -z "$HASHED_PW" ]; then
    echo "[tor-sidecar] ERROR: Failed to hash TOR_CONTROL_PASSWORD." >&2
    exit 1
fi

cat > /tmp/torrc <<EOF
DataDirectory /var/lib/tor
SOCKSPort 0.0.0.0:9050 IsolateSOCKSAuth
ControlPort 0.0.0.0:9051
HashedControlPassword ${HASHED_PW}
CookieAuthentication 0
GeoIPFile /usr/share/tor/geoip
GeoIPv6File /usr/share/tor/geoip6
ClientUseIPv6 0
Log notice stdout
EOF

exec tor -f /tmp/torrc
