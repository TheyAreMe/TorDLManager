# TorLoader (TorDLManager) - Optional Multi-Arch Container Image (Docker / Podman)
# Build from repository root context:
#   docker compose -f docker/docker-compose.yml up -d --build
#   podman compose -f docker/docker-compose.yml up -d --build
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MALLOC_ARENA_MAX=2 \
    PORT=5443 \
    GUNICORN_BIND=0.0.0.0:5443

# Pure Debian main packages (multi-arch amd64 + arm64 / Raspberry Pi):
# - ffmpeg: video/audio muxing & MP3 extraction (yt-dlp)
# - p7zip-full & unrar-free: archive extraction (.7z, basic .rar)
# - ca-certificates & curl: TLS roots & container healthcheck
# - gosu: safe root -> non-root drop when PUID/PGID is set on Docker
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        ffmpeg \
        gosu \
        p7zip-full \
        unrar-free \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 torloader \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/sh torloader

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=torloader:torloader . /app

RUN mkdir -p /app/instance /app/storage/downloads /app/storage/temp \
    && touch /app/storage/downloads/.gitkeep /app/storage/temp/.gitkeep \
    && chmod +x /app/docker/entrypoint.sh \
    && chown -R torloader:torloader /app/instance /app/storage

EXPOSE 5443 9052

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5443/login >/dev/null || exit 1

ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["gunicorn", "-c", "gunicorn.conf.py", "wsgi:app"]
