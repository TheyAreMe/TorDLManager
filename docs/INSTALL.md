# TorLoader (TorDLManager) — Installation Guide

TorLoader supports **two independent deployment modes**:

1. **Bare-Metal / Systemd** *(Debian, Ubuntu, Proxmox LXC/VM, Raspberry Pi)* — uses the system `tor` daemon on `127.0.0.1:9050` / `:9051` with cookie auth.
2. **Optional Docker / Podman Compose** *(all files isolated under [`docker/`](../docker/))* — runs a dedicated `tor` sidecar container (`tor` + `tor-geoipdb`) alongside `torloader`.

---

## Option 1: Bare-Metal / Systemd (Recommended for Dedicated Hosts & Pi)

**Requirements:** Python 3.10+, Tor (`tor` + `tor-geoipdb`), optional `ffmpeg` and `p7zip-full`.

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv tor tor-geoipdb ffmpeg p7zip-full git

git clone https://github.com/TheyAreMe/TorDLManager.git torloader
cd torloader
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Set a strong SECRET_KEY and ADMIN_PASSWORD (e.g. openssl rand -hex 32)
nano .env
```

### Enable Tor SOCKS5 + ControlPort (for Guard / Relay / Exit Map & `NEWNYM`)

Merge [deploy/torrc.example](../deploy/torrc.example) into `/etc/tor/torrc`:

```text
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFileGroupReadable 1
```

Allow your TorLoader service user to read Tor's control cookie, verify the config, and restart Tor:

```bash
sudo usermod -a -G debian-tor <service-user>
sudo tor --defaults-torrc /usr/share/tor/tor-service-defaults-torrc -f /etc/tor/torrc --verify-config
sudo systemctl enable --now tor@default
sudo systemctl restart tor@default
```

*(Avoid duplicating `CookieAuthentication 1` lines in `/etc/tor/torrc` — Tor warns and ignores earlier duplicates.)*

### Run as a Managed Systemd Service

1. Copy the repo (or run directly) at `/opt/torloader`, create the `torloader` user in group `debian-tor`, and install [deploy/torloader.service](../deploy/torloader.service):
   ```bash
   sudo cp deploy/torloader.service /etc/systemd/system/torloader.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now torloader
   ```
2. Optional OS egress kill-switch (restricts the `torloader` user to Tor + private LAN only):
   ```bash
   sudo bash deploy/setup_tor_killswitch.sh --apply
   sudo bash deploy/setup_tor_killswitch.sh --verify
   ```
3. For direct Gunicorn or quick local development without systemd:
   ```bash
   ./venv/bin/gunicorn -c gunicorn.conf.py wsgi:app   # Production WSGI
   python wsgi.py                                     # Local dev server
   ```
   Open `http://127.0.0.1:5443`.
4. **Running Tests:**
   ```bash
   pytest -q
   ```

---

## Option 2: Optional Docker / Podman Compose

Container files live strictly under [`docker/`](../docker/) and do not modify bare-metal installs. The stack runs:
* **`tor` sidecar (`debian:bookworm-slim`):** `tor` + `tor-geoipdb`, `SOCKSPort 0.0.0.0:9050 IsolateSOCKSAuth`, `ControlPort 0.0.0.0:9051` protected by runtime `HashedControlPassword` (internal network only — never published to host).
* **`torloader` (`python:3.12-slim`):** multi-arch (`amd64` + `arm64`), `ffmpeg`, `p7zip-full`, `unrar-free`, Gunicorn on `:5443`, Companion Extension Tor bridge on `:9052`.

### Start With Docker Compose

```bash
git clone https://github.com/TheyAreMe/TorDLManager.git torloader
cd torloader
cp docker/.env.example docker/.env
# Generate strong values for SECRET_KEY, ADMIN_PASSWORD, TOR_CONTROL_PASSWORD:
openssl rand -hex 32
nano docker/.env

docker compose -f docker/docker-compose.yml up -d --build
```

### Start With Podman Compose

```bash
cp docker/.env.example docker/.env
nano docker/.env

podman compose --env-file docker/.env -f docker/docker-compose.yml up -d --build
```

* **SELinux (Fedora / RHEL / CentOS):** Append `:Z` to `./data/instance:/app/instance:Z` and `./data/storage:/app/storage:Z` in `docker/docker-compose.yml`.
* **Rootless Podman permissions:** `docker/entrypoint.sh` automatically skips `chown`/`gosu` when already non-root; if needed run `podman unshare chown -R 1000:1000 docker/data`.

### Logs, Stop, Upgrade & Backup

```bash
# Follow logs
docker compose -f docker/docker-compose.yml logs -f torloader tor

# Upgrade (in-app file patching is disabled inside containers; Admin badge & release notes remain active)
git pull && docker compose -f docker/docker-compose.yml up -d --build

# Stop stack (data persists in docker/data/ and the tor_data volume)
docker compose -f docker/docker-compose.yml down
```

*(Replace `docker` with `podman` and pass `--env-file docker/.env` if required by older Podman Compose.)*

* **Backups:** Back up `docker/data/instance/` (SQLite DB, `.secret_key`, TLS certs) and `docker/data/storage/` (Vault).
* **Rotating `TOR_CONTROL_PASSWORD` after first boot:** TorLoader persists settings in SQLite, so also update it under **Settings → Tor & Kill-Switch → ControlPort Password**.
* **Security note:** `tor` ports `9050`/`9051` stay internal-only (never published). `TORLOADER_BRIDGE_BIND` defaults to `127.0.0.1`; only set it to a private LAN IP if connecting the Companion Extension from another LAN device (**never** expose `9052` publicly).

### Optional Container Egress Hardening (`DOCKER-USER`)

Application code already routes all outbound HTTP/media/SFTP traffic over `tor:9050` under `TOR_STRICT_KILLSWITCH=true`. Setting `internal: true` on the Compose bridge would break host port publishing, so if you also want kernel-level egress blocking on Linux hosts, add an `iptables` rule on `DOCKER-USER` restricting the `torloader` container subnet to `RELATED,ESTABLISHED` + private LAN destinations only (leaving the `tor` sidecar unrestricted).

### Using an External Host/LAN Tor Daemon Instead

Skip the `tor` sidecar by pointing `TOR_SOCKS_HOST` / `TOR_CONTROL_HOST` at your existing Tor host IP (remember `ControlPort` must be reachable from the container and protected by `HashedControlPassword`).

---

## HTTPS, TLS & Reverse Proxy Options

By default, Gunicorn serves HTTP on port `5443`. Choose the option that matches your network:

| Setup | Best For | Companion Extension Compatibility |
| :--- | :--- | :--- |
| **Plain HTTP on private LAN (`:5443`)** | Trusted home LAN / VPN | Works immediately with zero cert warnings |
| **Reverse proxy + Let's Encrypt** *(Nginx, Caddy, Traefik)* | Domain access / HTTPS everywhere | Full support (valid public CA cert) |
| **Self-signed TLS certificate** *(Settings → TLS)* | HTTPS on LAN IP without a domain | Browsers require importing/trusting `.crt` in OS/browser root store so extension background `fetch()` succeeds |

---

## Migrating Bare-Metal Data Into Docker / Podman

1. Stop the bare-metal service: `sudo systemctl stop torloader`.
2. Copy runtime state (preserving `.secret_key` so Fernet-encrypted SFTP/hoster credentials remain readable):
   ```bash
   mkdir -p docker/data/instance docker/data/storage
   cp -a instance/. docker/data/instance/
   cp -a storage/. docker/data/storage/
   ```
3. Configure `docker/.env` and start Compose. After first boot, verify **Tor ControlPort** password matches `docker/.env` under **Settings → Tor & Kill-Switch**.

---

## Troubleshooting

* **First boot stays `RED` for 15–45 s:** Tor is still bootstrapping its consensus (`docker compose -f docker/docker-compose.yml logs -f tor`). Refresh once `Bootstrapped 100%` appears.
* **ControlPort unreachable / auth failed:** On bare metal confirm `127.0.0.1:9051` is listening (`ss -tlnp | grep 9051`) and your user is in `debian-tor`. In containers ensure `TOR_CONTROL_PASSWORD` matches the value seeded into `Settings → Tor & Kill-Switch`.
* **Bind-mount permission denied (Docker):** Match `PUID` / `PGID` in `docker/.env` to your host user (`id -u` / `id -g`).
* **`.rar` v5 archives fail to extract:** Container images ship pure Debian main `unrar-free` (plus `p7zip-full` for `.7z`/`.zip`). For RAR5 archives, install the non-free `unrar` package on bare metal or in a local Dockerfile override.
* **Companion Extension cannot reach port `9052`:** In `docker/.env`, `TORLOADER_BRIDGE_BIND` defaults to `127.0.0.1` for safety. Set it to your server's **private LAN IP** only (never public `0.0.0.0` on an internet-exposed host).
