#!/bin/sh
set -eu

mkdir -p /app/instance /app/storage/downloads /app/storage/temp
[ -f /app/storage/downloads/.gitkeep ] || : > /app/storage/downloads/.gitkeep
[ -f /app/storage/temp/.gitkeep ] || : > /app/storage/temp/.gitkeep

if [ "${ADMIN_PASSWORD:-admin123}" = "admin123" ]; then
    echo "[torloader] WARNING: ADMIN_PASSWORD is still set to default 'admin123'. Change it in docker/.env immediately!" >&2
fi

if [ -z "${SECRET_KEY:-}" ] || [ "${SECRET_KEY:-}" = "change-this-to-a-long-random-secret-key-in-production" ]; then
    echo "[torloader] INFO: Using persisted random secret in /app/instance/.secret_key." >&2
fi

# When started as root (typical Docker Compose with PUID/PGID), ensure mount ownership and drop privileges.
# When already non-root (rootless Podman or Compose `user:`), exec directly.
if [ "$(id -u)" = "0" ]; then
    TARGET_UID="${PUID:-1000}"
    TARGET_GID="${PGID:-1000}"

    for dir in /app/instance /app/storage /app/storage/downloads /app/storage/temp; do
        cur_owner="$(stat -c '%u:%g' "$dir" 2>/dev/null || echo '')"
        if [ "$cur_owner" != "${TARGET_UID}:${TARGET_GID}" ]; then
            chown "${TARGET_UID}:${TARGET_GID}" "$dir" || true
        fi
    done

    exec gosu "${TARGET_UID}:${TARGET_GID}" "$@"
fi

exec "$@"
