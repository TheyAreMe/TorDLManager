# 🧅 TorDLManager (TorLoader)

**Self-hosted, privacy-first web download manager, Tor browser & dual-pane SFTP/FTP transfer suite routed over the Tor network (`SOCKS5h`). It usage is intended to give a self hostable and free download hub secured by the tor network to protect the privacy of individuals, journalists, activists and other people that need to download files securely, while not having access to a secure connection.**

> **Disclaimer:** TorLoader is intended strictly for lawful private, educational, and administrative use (e.g., Linux ISOs, open datasets, Nextcloud shares, public archives, and authorized media). Users are responsible for complying with local laws and terms of service.

---

## 📸 Screenshots

### Home — Tor Status Map, Downloads & Vault Overview
![TorLoader Home Dashboard](docs/screenshots/home.png)

### Active Downloads Queue
![TorLoader Active Downloads Queue](docs/screenshots/downloads.png)

### LinkGrabber — Collapsible Package Tree & Quick-Filter Sidebar
![TorLoader LinkGrabber](docs/screenshots/linkgrabber.png)

### Integrated Tor Browser (Zero-JS Safest Mode)
![TorLoader Integrated Tor Browser](docs/screenshots/browser.png)

### Completed Vault & Dual-Pane SFTP / FTP Commander
![TorLoader Transfers and SFTP Commander](docs/screenshots/transfers.png)

### Universal Plugin Manager & Community Templates
![TorLoader Plugin Manager](docs/screenshots/plugins.png)

---

## ✨ Major Features

* **Tor-First Security & Kill-Switch**
  * All probes, crawls, downloads, and public SFTP/FTP transfers route via `socks5h://` with remote DNS and per-package `IsolateSOCKSAuth` stream isolation.
  * Live **RAG indicator** (`GREEN` / `AMBER` / `RED`) with exit-node geolocation map, latency monitoring (`AMBER` when latency exceeds `5000 ms`), and Admin **Rotate Exit (`NEWNYM`)**.
  * Optional OS-level `nftables`/`iptables` egress kill-switch (`deploy/setup_tor_killswitch.sh`) locks the `torloader` user to Tor + local private LAN only.
* **Advanced LinkGrabber**
  * Paste URLs, defanged `hxxp://` links, containers (`.txt`, `.m3u`, `.metalink`, `.rss`), or enable **Clipboard Monitor**.
  * Concurrent Tor crawler extracts direct files, multi-part archives, `<!--sse-->` hoster lists, open-directory subfolders, and embedded media/hoster links.
  * Collapsible package tree with **Quick-Filter sidebar**, **Filter & Packagizer rules**, duplicate detection, inline rename/edit, and **Start Selected / Start All**.
* **Active Downloads Queue**
  * Chunked HTTP `Range` resume, per-package circuit isolation, live speed/ETA, pause/resume/cancel/retry, and optional archive extraction (`.zip`, `.tar.gz`, `.7z`, `.rar`).
  * Completed downloads automatically move into the user's isolated **Vault** (`storage/downloads/<username>/`).
* **Integrated Tor Browser Tab**
  * Full-height, zero-JS rewriting proxy browser (*Tor Safest Mode*) supporting clearnet and `.onion` sites with up to 5 tabs.
  * Native text selection/copy, link drawer, and right-click **Send to LinkGrabber** (works even over plain HTTP LAN).
* **Completed Vault & SFTP / FTPS / FTP Commander**
  * Browse, download, zip-export, or delete Vault files on the left; connect to remote servers on the right with saved **Fernet-encrypted favourites** and live entry filtering.
  * Public/`.onion` transfers tunnel through Tor; private RFC1918 LAN targets connect directly when allowed by Admin (explicitly badged).
* **Universal Plugin Suite & Community Templates**
  * **Debrid Bridge:** Real-Debrid, AllDebrid, TorBox, Premiumize.me, and Debrid-Link with dynamic `/hosts` syncing.
  * **Hosters & Cloud:** XFileSharingPro (`clicknupload.*`, `clickndownload.*`, `rapidrar.*`, etc.), YetiShare, One-Click Hosters (`nitroflare`, `rapidgator`, `pixeldrain`, `gofile`, `mediafire`, `1fichier`, etc.), Nextcloud/ownCloud/WebDAV, Google Drive, Dropbox, OneDrive.
  * **Media & Scraping:** `yt-dlp` (1,800+ sites, optional `cookies.txt`), `gallery-dl`, deep HTML/open-directory crawler, and **Community JSON Hoster Templates** in Plugin Manager.
* **Companion Browser Extension (`browser_extension/`, MV3 `v1.2.0`)**
  * Human-in-the-loop popups for origin-bound CAPTCHAs and Cloudflare-gated webpages routed through the always-on zero-subleak Tor PAC proxy (`TorPopupProxyBridge`, port `9052`), with in-popup **New Tor Circuit** rotation.
* **Multi-User Isolation & Governance**
  * Isolated queues, Vaults, credentials, and preferences per user; Dark/Bright theme toggle, disk quotas, and central Admin oversight via the user dropdown menu.

---

## 🚀 Quick Usage

1. **Log in** with the seeded Admin account (`ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env`, default `admin` / `admin123` — change immediately).
2. **Verify Tor** is 🟢 **TOR: SECURED** in the top bar (or click **Diagnostics** on Home).
3. **Add links** via Home **Quick-Add**, **LinkGrabber** (paste/container/clipboard), or right-click **Send to LinkGrabber** in the **Tor Browser** tab.
4. **Collect & transfer** finished files from **Transfers / SFTP** (Save to Device, ZIP download, or push to a remote SFTP/FTP server).
5. *(Optional)* Configure **Debrid / hoster credentials**, **YouTube `cookies.txt`**, and **subfolder creation** under **User Menu → Settings**, or install the **Companion Extension** from the verification modal.

---

## 🧩 Companion Browser Extension

TorLoader includes a lightweight Manifest V3 companion extension (**TorLoader Companion**, under [browser_extension/](browser_extension/)) for **Chrome-based browsers** and **Firefox (109+)**.

* Supports **remote login** (URL/IP, username, password → revocable Bearer token managed under **Settings → Connected Browser Extensions**), **live queue/CAPTCHA status & badge**, optional desktop alerts, **right-click context menus** (download now / stage links, selections, or scan page), a copy-paste **Add Links** tab, inline pause/resume/cancel controls, and **zero-leak Tor CAPTCHA popups** (even with no TorLoader tab open).

* Opens a popup on the hoster's real domain when TorLoader needs human CAPTCHA or Cloudflare verification.
* Always routes **all** popup traffic (including subresources like reCAPTCHA/hCaptcha/Turnstile assets) through TorLoader's zero-subleak Tor proxy bridge (`TorPopupProxyBridge`, port `9052`), with an in-popup **New Tor Circuit** button.
* Automatically intercepts the unlocked download URL + cookies, cancels the local browser download, hands the link back to TorLoader over a short-lived signed token, and starts the download over Tor.

### 1. Get the Extension
* Download `torloader-companion-extension.zip` from **Settings → Browser Extensions → Download Extension (.zip)** or the CAPTCHA/verification modal (or directly from `https://<your-torloader-host>:5443/api/downloads/companion-extension.zip`) and **unzip** it — **or** use the [browser_extension/](browser_extension/) folder from this repository directly.

![Settings — Browser Extensions & Download Button](docs/screenshots/extension-download.png)

| Sign In | Live Status & CAPTCHA | Add Links | Tor Proxy & Alerts |
| :---: | :---: | :---: | :---: |
| ![Extension Login](docs/screenshots/extension-login.png) | ![Extension Status](docs/screenshots/extension-status.png) | ![Extension Add Links](docs/screenshots/extension-add.png) | ![Extension Proxy Settings](docs/screenshots/extension-proxy.png) |

### 2. Install on Chrome-Based Browsers (Chrome, Edge, Brave, Vivaldi, Opera)
1. Open your browser's extensions page:
   * **Chrome:** `chrome://extensions`
   * **Edge:** `edge://extensions`
   * **Brave:** `brave://extensions`
   * **Vivaldi / Opera:** `vivaldi://extensions` or `opera://extensions`
2. Enable **Developer mode** (toggle in the top-right corner).
3. Click **Load unpacked**.
4. Select the unzipped `torloader-companion-extension` folder (or the repo's `browser_extension/` folder).
5. Refresh your TorLoader tab — the verification modal will show **Companion Extension Connected**.

### 3. Install on Firefox (109+)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…**.
3. Select `manifest.json` inside the unzipped `torloader-companion-extension` folder (or `browser_extension/manifest.json`).
4. Refresh your TorLoader tab — the verification modal will show **Companion Extension Connected**.

> **Note for Firefox:** Temporary add-ons are removed when Firefox restarts. For persistent loading without signing via addons.mozilla.org (AMO), use **Firefox Developer Edition / Nightly / ESR** with `xpinstall.signatures.required` set to `false` in `about:config`, and install a zipped `.xpi` of the extension folder.

---

## 💻 Local Setup

**Requirements:** Python 3.10+, Tor daemon (`SOCKS5` `:9050`, `ControlPort` `:9051`), optional `ffmpeg` and `p7zip-full`.

```bash
# Debian / Ubuntu / Raspberry Pi
sudo apt update
sudo apt install -y python3 python3-pip python3-venv tor ffmpeg p7zip-full git
sudo systemctl enable --now tor

git clone <your-repo-url> torloader
cd torloader
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env and set a strong SECRET_KEY and ADMIN_PASSWORD
python wsgi.py
```

Open `http://127.0.0.1:5443`.

---

## 🚢 Deployment

* **Production WSGI (Systemd / Gunicorn):**
  ```bash
  ./venv/bin/gunicorn -c gunicorn.conf.py wsgi:app
  ```
  Use [deploy/torloader.service](deploy/torloader.service) and [deploy/torrc.example](deploy/torrc.example) for a managed Debian/Ubuntu/Proxmox/Raspberry Pi install.
* **Optional OS Egress Kill-Switch:** Enable `ENABLE_OS_TOR_KILLSWITCH: "true"` in CI or run:
  ```bash
  sudo bash deploy/setup_tor_killswitch.sh --apply
  sudo bash deploy/setup_tor_killswitch.sh --verify
  ```
* **Tests:**
  ```bash
  pytest -q
  ```

---

## ⚠️ Limitations

* **Partial file hoster support & testing:** Not all file hosters are supported, and even fewer have been tested end-to-end — especially hoster-specific **CAPTCHA dialogs**, countdown timers, and anti-bot flows that change frequently.
* **Manual human verification:** CAPTCHAs and Cloudflare checks are **not** bypassed automatically; they require human verification via the Companion Browser Extension.
* **Tor speed & exit-IP blocking:** 3-hop Tor routing reduces throughput and increases latency. Some hosters and video sites (e.g., YouTube) block or challenge Tor exit IPs unless you supply **Debrid/premium accounts** or `cookies.txt`.
* **Integrated Tor Browser limits:** **Safest (No JS)** strips all JavaScript; **Medium (JS Proxied)** runs scripts inside an opaque-origin sandbox over the Tor proxy shim, so complex SPAs relying on WebRTC, WebSockets, Service Workers, `localStorage`/IndexedDB, or anti-bot scripts may not work fully.
* **Optional host tools:** Video/audio merging (`yt-dlp` >360p, MP3 conversion) and certain archives (`.7z`, `.rar`) require `ffmpeg`, `p7zip-full`, or `unrar` installed on the server.
* **Firefox extension:** On regular Firefox builds, loading the Companion Extension via `about:debugging` is temporary and must be reloaded after a browser restart.

---

## 📄 License & Support

Distributed under the [MIT License](LICENSE).

<a href="https://ko-fi.com/theyareme" target="_blank"><img src="https://storage.ko-fi.com/cdn/kofi5.png" height="28" alt="Support with Ko-Fi"></a>&nbsp;&nbsp;<a href="https://www.buymeacoffee.com/theyareme" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" height="28" alt="Buy Me A Coffee"></a>
