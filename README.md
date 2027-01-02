# 🧅 TorDLManager (TorLoader)

**Self-hosted, privacy-first web download manager, Tor browser & dual-pane SFTP/FTP transfer suite routed over the Tor network (`SOCKS5h`).** Designed to provide a free, self-hostable download hub routed through Tor to help protect the privacy of individuals, journalists, activists, and anyone who needs to download files securely without a trusted connection.

**License:** [MIT](LICENSE) &bull; **Install Guide:** [docs/INSTALL.md](docs/INSTALL.md)

> **Disclaimer:** TorLoader is intended strictly for lawful private, educational, and administrative use (e.g., Linux ISOs, open datasets, Nextcloud shares, public archives, and authorized media). Users are responsible for complying with local laws and terms of service.

---

## 📸 Screenshots

### Home — Multi-Hop Tor Map, Downloads & Vault Overview
![TorLoader Home Dashboard](docs/screenshots/home.png)

### Active Downloads Queue
![TorLoader Active Downloads Queue](docs/screenshots/downloads.png)

### LinkGrabber — Collapsible Package Tree & Quick-Filter Sidebar
![TorLoader LinkGrabber](docs/screenshots/linkgrabber.png)

### Integrated Tor Browser (Zero-JS Safest Mode)
![TorLoader Integrated Tor Browser](docs/screenshots/browser.png)

### Completed Vault & Dual-Pane SFTP / FTP Commander
![TorLoader Transfers and SFTP Commander](docs/screenshots/transfers.png)

### Post-Download Automation Rules Modal
![TorLoader Post-Download Automation Rules Modal](docs/screenshots/transfers-automation-rules.png)

### Universal Plugin Manager & Community Templates
![TorLoader Plugin Manager](docs/screenshots/plugins.png)

### Hoster Coverage Overview Modal
![TorLoader Hoster Coverage Overview](docs/screenshots/plugins-coverage.png)

---

## ✨ Key Features

* **Tor-First Security & Kill-Switch**
  * All probes, crawls, downloads, and public/`.onion` SFTP/FTP transfers route via `socks5h://` with remote DNS and per-package `IsolateSOCKSAuth` stream isolation.
  * Live **Guard / Relay / Exit map** with circuit auto-zoom ↔ World View toggle, Admin **Rotate Exit (`NEWNYM`)**, and **Per-Section SOCKS Diagnostics** (**Tor Browser**, **Downloader**, **LinkGrabber**, **SFTP/FTP**, **Extension Bridge `:9052`**, **Update Checker**).
  * **Anonymity-first RAG indicator:** `GREEN` when Tor is secured (intentional Direct LAN SFTP stays neutral blue without degrading global `GREEN`), `AMBER` on subsystem SOCKS errors or sustained high-latency hysteresis (default `8000 ms`, configurable), and `RED` on Tor failure, Clearnet Override, or non-LAN bypass.
  * Optional OS-level `nftables`/`iptables` egress kill-switch (`deploy/setup_tor_killswitch.sh`) locks the `torloader` service user to Tor and private LAN only.
* **Advanced LinkGrabber**
  * Paste URLs, defanged `hxxp://` links, containers (`.txt`, `.m3u`, `.metalink`, `.rss`), or enable **Clipboard Monitor**.
  * Concurrent Tor crawler extracts direct files, multi-part archives, `<!--sse-->` hoster lists, open-directory subfolders, and embedded media/hoster links.
  * Collapsible package tree with **Quick-Filter sidebar**, **Filter & Packagizer rules**, duplicate detection, inline rename/edit, **customizable columns**, and **Start Selected / Start All**.
* **Active Downloads Queue**
  * Chunked HTTP `Range` resume, per-package circuit isolation, live speed/ETA, **customizable columns** (ETA visible by default), pause/resume/cancel/retry, and optional archive extraction (`.zip`, `.tar.gz`, `.7z`, `.rar`).
  * Completed downloads automatically move into the user's isolated **Vault** (`storage/downloads/<username>/`).
* **Integrated Tor Browser Tab**
  * Full-height zero-JS rewriting proxy browser (*Tor Safest Mode*, optional sandboxed JS mode) supporting clearnet and `.onion` sites across up to 5 tabs (touch-scrollable tab bar on mobile).
  * Native text selection/copy, link drawer, and right-click **Send to LinkGrabber** (works even over plain HTTP LAN).
* **Completed Vault, SFTP / FTPS / FTP Commander & Automation Rules**
  * Browse, download, zip-export, or delete Vault files on the left; connect to remote servers on the right with saved **Fernet-encrypted favourites** and live filtering.
  * **Post-Download Automation Rules** modal: trigger per-item or per-package uploads by pattern/category/size, preserve Vault subfolders, optionally delete local Vault copies only after verified error-free transfer, and inspect the **Activity & Error Log**.
  * Public/`.onion` transfers tunnel through Tor; private RFC1918 LAN targets connect directly when allowed by Admin (explicitly badged).
* **Universal Plugin Suite & Coverage Overview**
  * **Debrid Bridge:** Real-Debrid, AllDebrid, TorBox, Premiumize.me, and Debrid-Link with dynamic `/hosts` syncing.
  * **Hosters & Cloud:** XFileSharingPro, YetiShare, One-Click Hosters (`nitroflare`, `rapidgator`, `pixeldrain`, `gofile`, `mediafire`, `1fichier`, etc.), Nextcloud/ownCloud/WebDAV, Google Drive, Dropbox, OneDrive.
  * **Media & Scraping:** `yt-dlp` (1,800+ sites, optional `cookies.txt`), `gallery-dl`, deep HTML/open-directory crawler, **Community JSON Hoster Templates**, and **Hoster Coverage Overview** modal (current vs. planned coverage).
* **UI, Mobile & Multi-User Governance**
  * **Polar Night (Dark)** and **Nordic Daylight (Bright)** themes across both the web app and browser extension.
  * Responsive mobile & tablet layout (compact top bar, 5-item bottom tab bar, stacked card rows on phones, full tables on tablets).
  * Isolated queues, Vaults, credentials, and preferences per user; disk quotas; categorized & searchable **Settings**; and Admin oversight via the user dropdown menu.
* **Admin-Only Software Updates**
  * Footer release indicator and modal querying GitHub Releases strictly over Tor, with **live in-modal update installation** (progress bar, SHA-256 verification, backup/rollback) on bare metal and container-aware upgrade instructions under Docker/Podman.
* **Companion Browser Extension (`browser_extension/`, MV3 `v1.4.2`)**
  * Remote login, live queue/CAPTCHA status, context menus, and zero-leak Tor CAPTCHA popups (see below).

---

## 🚀 Quick Usage

1. **Log in** with the seeded Admin account (`ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env` or `docker/.env`, default `admin` / `admin123` — change immediately).
2. **Verify Tor** is 🟢 **TOR: SECURED** in the top bar (or click **Diagnostics** on Home to inspect circuit hops and per-section SOCKS status).
3. **Add links** via Home **Quick-Add**, **LinkGrabber** (paste/container/clipboard), right-click **Send to LinkGrabber** in **Tor Browser**, or the **Companion Extension**.
4. **Collect & automate** finished files in **Transfers / SFTP** (Save to Device, ZIP download, remote SFTP/FTP transfer, or configure **Automation Rules**).
5. *(Optional)* Use the searchable **Settings** page for Debrid/hoster credentials, YouTube `cookies.txt`, subfolder creation, TLS, and connected extensions, or browse **Hoster Coverage Overview** under **Plugins**.

---

## 🧩 Companion Browser Extension

**TorLoader Companion** ([browser_extension/](browser_extension/), Manifest V3 `v1.4.2`) supports **Chrome-based browsers** and **Firefox (109+)**:

* **Remote login & live status:** Connect via server URL/IP, username, and password (revocable SHA-256-hashed Bearer token under **Settings → Connected Browser Extensions**), view ongoing downloads/CAPTCHAs, pause/resume/cancel inline, toggle **Dark / Bright mode**, and enable optional desktop alerts.
* **Smart connectivity status:** Distinguishes unreachable servers from self-signed HTTPS certificate restrictions (`Cert / Tab` state with **Open Tab** / **Trust Cert** actions).
* **Context menus & link staging:** Right-click links, selections, or pages to **Download now**, **Send to LinkGrabber**, or **Scan page**, or paste links directly in the **Add Links** tab.
* **Zero-leak Tor CAPTCHA popups:** Opens human verification on the hoster's real domain (even with no TorLoader tab open), routing all popup traffic and subresources through `TorPopupProxyBridge` (port `9052`) with an in-popup **New Tor Circuit** button, then hands the unlocked URL + cookies back to TorLoader over a short-lived signed token.

### 1. Get the Extension
Download `torloader-companion-extension.zip` from **Settings → Browser Extensions → Download Extension (.zip)** or the verification modal (or `http(s)://<your-torloader-host>:5443/api/downloads/companion-extension.zip`) and **unzip** it — or load the [browser_extension/](browser_extension/) folder directly.

![Settings — Browser Extensions & Download Button](docs/screenshots/extension-download.png)

| Sign In | Live Status & CAPTCHA | Add Links | Tor Proxy & Alerts |
| :---: | :---: | :---: | :---: |
| ![Extension Login](docs/screenshots/extension-login.png) | ![Extension Status](docs/screenshots/extension-status.png) | ![Extension Add Links](docs/screenshots/extension-add.png) | ![Extension Proxy Settings](docs/screenshots/extension-proxy.png) |

### 2. Install on Chrome-Based Browsers (Chrome, Edge, Brave, Vivaldi, Opera)
1. Open `chrome://extensions` (or `edge://`, `brave://`, `vivaldi://`, `opera://extensions`).
2. Enable **Developer mode** (top-right).
3. Click **Load unpacked** and select the unzipped `torloader-companion-extension` (or `browser_extension/`) folder.
4. Refresh your TorLoader tab (or sign in from the extension popup).

### 3. Install on Firefox (109+)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and select `manifest.json` inside the extension folder.
3. Refresh your TorLoader tab (or sign in from the extension popup).

> **Note for Firefox:** Temporary add-ons are removed on restart. For persistent unsigned loading, use **Firefox Developer Edition / Nightly / ESR** with `xpinstall.signatures.required` set to `false` in `about:config` and install a zipped `.xpi`.

---

## 💻 Installation & Deployment

All installation, configuration, and upgrade instructions live in **[docs/INSTALL.md](docs/INSTALL.md)**, covering:

* **Bare-Metal / Systemd** (Debian, Ubuntu, Proxmox, Raspberry Pi, Tor `ControlPort`, OS kill-switch, Gunicorn & `pytest`)
* **Optional Docker / Podman Compose** (all container files isolated under [`docker/`](docker/))
* **HTTPS / Reverse Proxy, Migration & Troubleshooting**

---

## ⚠️ Limitations

* **Partial file hoster support & testing:** Not all hosters are supported, and fewer have been tested end-to-end — especially hoster-specific **CAPTCHA dialogs**, countdown timers, and evolving anti-bot flows.
* **Manual human verification:** CAPTCHAs and Cloudflare checks are **not** bypassed automatically; they require human verification via the Companion Browser Extension.
* **Tor speed & exit-IP blocking:** 3-hop Tor routing lowers throughput and increases latency. Some hosters and video sites (e.g., YouTube) block or challenge Tor exits unless you provide **Debrid/premium accounts** or `cookies.txt`.
* **Integrated Tor Browser limits:** **Safest (No JS)** strips all JavaScript; **Medium (JS Proxied)** runs scripts inside an opaque-origin sandbox, so complex SPAs using WebRTC, WebSockets, Service Workers, `localStorage`/IndexedDB, or anti-bot scripts may not work fully.
* **Optional host tools:** Video/audio merging (`yt-dlp` >360p, MP3 conversion) and `.7z`/`.rar` extraction require `ffmpeg`, `p7zip-full`, and `unrar-free` (or non-free `unrar` on bare metal for RAR5 archives).
* **Firefox extension:** On standard Firefox builds, temporary add-ons loaded via `about:debugging` must be reloaded after a browser restart.

---

## 📄 License & Support

Distributed under the [MIT License](LICENSE).

<a href="https://ko-fi.com/theyareme" target="_blank"><img src="https://storage.ko-fi.com/cdn/kofi5.png" height="28" alt="Support with Ko-Fi"></a>&nbsp;&nbsp;<a href="https://www.buymeacoffee.com/theyareme" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" height="28" alt="Buy Me A Coffee"></a>
