# TorLoader Companion Extension

Lightweight Manifest V3 browser extension for **Chrome, Edge, Brave, and Firefox (109+)**.

## What It Does
- **Remote TorLoader Login**: Sign into any local or remote TorLoader server (URL/IP, username, password) using a **revocable SHA-256-hashed Bearer token** (no password stored in the browser; manage or revoke connected devices under **Settings → Connected Browser Extensions**).
- **Live Status & Toolbar Badge**: Displays Tor RAG status, exit IP/country, aggregate speed, active downloads, staged LinkGrabber count, and pending CAPTCHAs/passwords — with optional desktop alerts.
- **Right-Click Context Menus & Copy-Paste Add**: Send links, selected text blocks, or full webpages to LinkGrabber (`Stage`) or start them immediately (`Download now in TorLoader`), or paste links into the popup's **Add Links** tab.
- **Queue & CAPTCHA Controls**: Pause, resume, or cancel active downloads from the extension popup (or in TorLoader's web Download Manager), and launch **1-click zero-leak Tor CAPTCHA popups** directly without needing an open TorLoader tab.

## 3-Step Installation

### Chrome / Edge / Brave
1. Unzip `torloader-companion-extension.zip`.
2. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`) and enable **Developer mode** (top right).
3. Click **Load unpacked** and select the unzipped `torloader-companion-extension` folder.
4. Click the TorLoader toolbar icon to sign in (and refresh any open TorLoader web tab).

### Firefox (109+)
1. Unzip `torloader-companion-extension.zip`.
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on...** and select `manifest.json` inside the unzipped folder.
4. Click the TorLoader toolbar icon to sign in (and refresh any open TorLoader web tab).
