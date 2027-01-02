/**
 * TorLoader Companion — Background Service Worker (Manifest V3)
 *
 * - Remote TorLoader authentication via revocable Bearer API tokens (no raw password stored)
 * - Live background status polling, toolbar badge updates, and optional desktop notifications
 * - Context menus (link / selection / page) to stage or immediately start downloads on TorLoader
 * - MV3 service-worker sleep resilience for active zero-leak Tor CAPTCHA popups
 * - Domain-scoped strict Tor SOCKS5 PAC proxy + New Tor Circuit rotation
 */
const api = typeof browser !== "undefined" ? browser : chrome;

const EXT_VERSION = "1.4.2";
const STATUS_ALARM_NAME = "tl_status_poll";
const REMOTE_AUTH_KEY = "tl_remote_auth";
const REMOTE_SNAPSHOT_KEY = "tl_remote_snapshot";
const REMOTE_PREV_STATE_KEY = "tl_remote_prev_state";

const MENU_IDS = {
    STAGE_LINK: "tl-stage-link",
    START_LINK: "tl-start-link",
    STAGE_SELECTION: "tl-stage-selection",
    START_SELECTION: "tl-start-selection",
    SCAN_PAGE: "tl-scan-page"
};

const DEFAULT_SETTINGS = {
    torEnabled: true,
    torHost: "",
    torPort: 0
};

const activeSessions = new Map();

async function loadSettings() {
    if (!api.storage || !api.storage.local) return { ...DEFAULT_SETTINGS };
    try {
        const res = await api.storage.local.get("tl_ext_settings");
        const merged = Object.assign({}, DEFAULT_SETTINGS, (res && res.tl_ext_settings) || {});
        // Migrate legacy v1.1.0-v1.1.4 default torPort=9050 when no custom torHost was entered
        if (!merged.torHost && merged.torPort === 9050) {
            merged.torPort = 0;
        }
        return merged;
    } catch (_) {
        return { ...DEFAULT_SETTINGS };
    }
}

async function saveSettings(newSettings) {
    const rawPort = parseInt(newSettings.torPort, 10);
    const clean = {
        torEnabled: newSettings.torEnabled !== false,
        torHost: String(newSettings.torHost || "").trim(),
        torPort: !Number.isNaN(rawPort) && rawPort > 0 ? Math.min(65535, rawPort) : 0
    };
    if (api.storage && api.storage.local) {
        await api.storage.local.set({ tl_ext_settings: clean }).catch(() => {});
    }
    return clean;
}

function saveSessionState(tabId, session) {
    activeSessions.set(tabId, session);
    if (api.storage && api.storage.session) {
        api.storage.session.set({ [`tl_cap_${tabId}`]: session }).catch(() => {});
    }
}

async function rehydrateAllSessions() {
    if (!api.storage || !api.storage.session) return;
    try {
        const all = await api.storage.session.get(null);
        if (!all) return;
        for (const [k, v] of Object.entries(all)) {
            if (k.startsWith("tl_cap_") && v && !v.completed) {
                const tid = parseInt(k.slice(7), 10);
                if (!Number.isNaN(tid) && !activeSessions.has(tid)) {
                    activeSessions.set(tid, v);
                }
            }
        }
    } catch (_) {}
}

async function getSessionState(tabId) {
    if (activeSessions.has(tabId)) return activeSessions.get(tabId);
    if (api.storage && api.storage.session) {
        try {
            const res = await api.storage.session.get(`tl_cap_${tabId}`);
            if (res && res[`tl_cap_${tabId}`]) {
                activeSessions.set(tabId, res[`tl_cap_${tabId}`]);
                return res[`tl_cap_${tabId}`];
            }
        } catch (_) {}
    }
    return null;
}

function clearSessionState(tabId) {
    activeSessions.delete(tabId);
    if (api.storage && api.storage.session) {
        api.storage.session.remove(`tl_cap_${tabId}`).catch(() => {});
    }
}

function extractRootDomain(urlStr) {
    try {
        return new URL(urlStr).hostname.toLowerCase().replace(/^www\./, "");
    } catch (_) {
        return "";
    }
}

function getActiveTorDomains() {
    const domains = new Set();
    for (const sess of activeSessions.values()) {
        if (!sess.completed && sess.torRouted) {
            if (sess.hosterDomain) domains.add(sess.hosterDomain);
            if (Array.isArray(sess.extraDomains)) {
                for (const d of sess.extraDomains) {
                    if (d) domains.add(d);
                }
            }
        }
    }
    return Array.from(domains);
}

async function clearScopedTorProxy() {
    if (!api.proxy || !api.proxy.settings) return;
    try {
        await api.proxy.settings.clear({ scope: "regular" });
    } catch (_) {}
}

function setupContextMenus() {
    if (!api.contextMenus) return;
    try {
        api.contextMenus.removeAll(() => {
            const create = (opts) => {
                try {
                    api.contextMenus.create(opts, () => {
                        if (api.runtime && api.runtime.lastError) { /* ignore duplicate */ }
                    });
                } catch (_) {}
            };
            create({ id: MENU_IDS.START_LINK, title: "Download now in TorLoader", contexts: ["link"] });
            create({ id: MENU_IDS.STAGE_LINK, title: "Send link to TorLoader (LinkGrabber)", contexts: ["link"] });
            create({ id: MENU_IDS.START_SELECTION, title: "Download selected links in TorLoader", contexts: ["selection"] });
            create({ id: MENU_IDS.STAGE_SELECTION, title: "Send selected links to TorLoader", contexts: ["selection"] });
            create({ id: MENU_IDS.SCAN_PAGE, title: "Scan page in TorLoader LinkGrabber", contexts: ["page"] });
        });
    } catch (_) {}
}

function ensureStatusAlarm() {
    if (!api.alarms) return;
    try {
        api.alarms.create(STATUS_ALARM_NAME, { periodInMinutes: 0.5 });
    } catch (_) {}
}

function normalizeServerUrl(raw) {
    let val = String(raw || "").trim();
    if (!val) return { ok: false, error: "Server URL is required." };
    if (/^(javascript|data|file|about|chrome|moz-extension|chrome-extension):/i.test(val)) {
        return { ok: false, error: "Use an http:// or https:// server URL." };
    }
    if (!/^https?:\/\//i.test(val)) {
        val = `http://${val}`;
    }
    try {
        const u = new URL(val);
        if (u.protocol !== "http:" && u.protocol !== "https:") {
            return { ok: false, error: "Use an http:// or https:// server URL." };
        }
        const cleaned = `${u.origin}${u.pathname}`.replace(/\/+$/, "");
        return { ok: true, url: cleaned };
    } catch (_) {
        return { ok: false, error: "Invalid server URL." };
    }
}

async function loadRemoteAuth() {
    if (!api.storage || !api.storage.local) return null;
    try {
        const res = await api.storage.local.get(REMOTE_AUTH_KEY);
        const auth = res && res[REMOTE_AUTH_KEY];
        if (auth && auth.serverUrl && auth.token) return auth;
        return null;
    } catch (_) {
        return null;
    }
}

async function saveRemoteAuth(auth) {
    if (!api.storage || !api.storage.local) return;
    try {
        if (!auth) {
            await api.storage.local.remove(REMOTE_AUTH_KEY);
        } else {
            await api.storage.local.set({ [REMOTE_AUTH_KEY]: auth });
        }
    } catch (_) {}
}

async function saveRemoteSnapshot(snap) {
    if (!api.storage || !api.storage.session) return;
    try {
        if (!snap) await api.storage.session.remove(REMOTE_SNAPSHOT_KEY);
        else await api.storage.session.set({ [REMOTE_SNAPSHOT_KEY]: snap });
    } catch (_) {}
}

async function loadRemoteSnapshot() {
    if (!api.storage || !api.storage.session) return null;
    try {
        const res = await api.storage.session.get(REMOTE_SNAPSHOT_KEY);
        return (res && res[REMOTE_SNAPSHOT_KEY]) || null;
    } catch (_) {
        return null;
    }
}

function setBadge(text, color) {
    if (!api.action || !api.action.setBadgeText) return;
    try {
        api.action.setBadgeText({ text: text || "" });
        if (text && color && api.action.setBadgeBackgroundColor) {
            api.action.setBadgeBackgroundColor({ color });
        }
    } catch (_) {}
}

function notifyUser(title, message, idPrefix = "tl-note") {
    if (!api.notifications || !api.notifications.create) return;
    try {
        api.notifications.create(`${idPrefix}-${Date.now()}`, {
            type: "basic",
            iconUrl: "icons/icon48.png",
            title: String(title || "TorLoader"),
            message: String(message || "")
        });
    } catch (_) {}
}

function updateBadgeFromSnapshot(snap) {
    if (!snap || !snap.ok) {
        setBadge("", "#6366f1");
        return;
    }
    const pkgs = Array.isArray(snap.packages) ? snap.packages : [];
    const attention = pkgs.filter((p) => p.status === "waiting_captcha" || p.status === "waiting_password").length;
    const downloading = Number((snap.summary && snap.summary.downloading_packages) || 0);
    const rag = String((snap.tor && snap.tor.rag_status) || "").toUpperCase();

    if (attention > 0) {
        setBadge(attention > 9 ? "9+" : `!${attention}`, "#f59e0b");
    } else if (downloading > 0) {
        setBadge(downloading > 99 ? "99+" : String(downloading), "#6366f1");
    } else if (rag === "RED") {
        setBadge("!", "#ef4444");
    } else {
        setBadge("", "#10b981");
    }
}

function compactPackage(pkg) {
    return {
        id: pkg.id,
        name: pkg.name,
        status: pkg.status,
        progress_pct: Number(pkg.progress_pct || 0),
        speed_bps: Number(pkg.speed_bps || 0),
        eta_seconds: pkg.eta_seconds,
        total_bytes: Number(pkg.total_bytes || 0),
        downloaded_bytes: Number(pkg.downloaded_bytes || 0),
        item_count: Number(pkg.item_count || (Array.isArray(pkg.items) ? pkg.items.length : 0)),
        has_image_challenge: Boolean(pkg.has_image_challenge),
        error_message: pkg.error_message || ""
    };
}

async function findTorLoaderTabsForOrigin(serverUrl) {
    if (!api.tabs || !api.tabs.query) return [];
    let targetOrigin = "";
    try {
        targetOrigin = new URL(serverUrl).origin;
    } catch (_) {
        return [];
    }
    try {
        const tabs = await api.tabs.query({});
        const matches = [];
        for (const tab of tabs || []) {
            if (!tab || !tab.id || !tab.url || tab.discarded) continue;
            try {
                if (new URL(tab.url).origin === targetOrigin) {
                    matches.push(tab);
                }
            } catch (_) {}
        }
        // Prefer active & fully loaded tabs first
        matches.sort((a, b) => {
            const aScore = (a.active ? 2 : 0) + (a.status === "complete" ? 1 : 0);
            const bScore = (b.active ? 2 : 0) + (b.status === "complete" ? 1 : 0);
            return bScore - aScore;
        });
        return matches.map((t) => t.id);
    } catch (_) {
        return [];
    }
}

async function fetchJsonWithTabFallback(url, options = {}) {
    // Prefer an open, live TorLoader tab on the same origin so self-signed LAN HTTPS certs work seamlessly.
    // Try every matching non-discarded tab (active/complete first) in case one tab is stale.
    const tabIds = await findTorLoaderTabsForOrigin(url);
    for (const tabId of tabIds) {
        const tabResp = await sendToOriginTab(tabId, {
            type: "TL_EXT_REMOTE_FETCH_VIA_TAB",
            url,
            method: options.method || "GET",
            headers: options.headers || {},
            body: options.body
        });
        if (tabResp && tabResp.relayed) {
            return { ok: true, status: tabResp.status, data: tabResp.data || {}, viaTab: true };
        }
    }
    // Fallback: direct service-worker fetch (works for trusted HTTPS / Let's Encrypt or plain HTTP)
    try {
        const resp = await fetch(url, {
            method: options.method || "GET",
            headers: options.headers || {},
            credentials: "omit",
            body: options.body
        });
        const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
        return { ok: true, status: resp.status, data, viaTab: false };
    } catch (err) {
        return {
            ok: false,
            networkError: true,
            hadOpenTab: tabIds.length > 0,
            error: (err && err.message) || "Network error"
        };
    }
}

async function remoteFetch(path, options = {}, explicitAuth = null) {
    const auth = explicitAuth || (await loadRemoteAuth());
    if (!auth || !auth.serverUrl || !auth.token) {
        return { ok: false, authRequired: true, error: "Not signed in to TorLoader." };
    }
    const headers = Object.assign({ Accept: "application/json" }, options.headers || {}, {
        Authorization: `Bearer ${auth.token}`
    });
    let body = options.body;
    if (options.json !== undefined) {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(options.json);
    }
    const targetUrl = `${auth.serverUrl}${path}`;
    const res = await fetchJsonWithTabFallback(targetUrl, {
        method: options.method || "GET",
        headers,
        body
    });
    if (!res.ok) {
        const isHttps = targetUrl.startsWith("https://");
        const certBlockedLikely = Boolean(isHttps && !res.hadOpenTab && auth.lastOkViaTab);
        return {
            ok: false,
            networkError: true,
            certBlockedLikely,
            error: certBlockedLikely
                ? "Self-signed HTTPS needs a trusted cert or an open TorLoader tab. Import torloader.crt in Settings → HTTPS / SSL to stay connected without a tab."
                : (isHttps
                    ? `Cannot reach server (${res.error}). If using self-signed HTTPS, import torloader.crt into your OS/browser trust store or open a TorLoader tab.`
                    : `Cannot reach server (${res.error}).`)
        };
    }
    if (res.status === 401) {
        await saveRemoteAuth(null);
        await saveRemoteSnapshot(null);
        setBadge("!", "#ef4444");
        return { ok: false, authExpired: true, error: "Session expired or revoked. Sign in again." };
    }
    if (res.viaTab && !auth.lastOkViaTab) {
        auth.lastOkViaTab = true;
        await saveRemoteAuth(auth);
    } else if (!res.viaTab && auth.lastOkViaTab) {
        auth.lastOkViaTab = false;
        await saveRemoteAuth(auth);
    }
    return Object.assign({ status: res.status }, res.data);
}

async function processStatusTransitions(auth, snap) {
    if (!auth || auth.notificationsEnabled === false || !api.storage || !api.storage.session) return;
    try {
        const prevWrap = await api.storage.session.get(REMOTE_PREV_STATE_KEY);
        const prev = prevWrap && prevWrap[REMOTE_PREV_STATE_KEY];
        const nextPkgStatuses = {};
        for (const p of snap.packages || []) {
            nextPkgStatuses[String(p.id)] = p.status;
        }
        const nextState = {
            pkgStatuses: nextPkgStatuses,
            completedTotal: Number((snap.summary && snap.summary.completed_packages_total) || 0)
        };
        await api.storage.session.set({ [REMOTE_PREV_STATE_KEY]: nextState });
        if (!prev || !prev.pkgStatuses) return;

        for (const p of snap.packages || []) {
            const oldSt = prev.pkgStatuses[String(p.id)];
            if (oldSt !== p.status) {
                if (p.status === "waiting_captcha") {
                    notifyUser("TorLoader • CAPTCHA Required", p.name || `Package #${p.id}`, "tl-cap");
                } else if (p.status === "waiting_password") {
                    notifyUser("TorLoader • Password Required", p.name || `Package #${p.id}`, "tl-pw");
                } else if (p.status === "error") {
                    notifyUser("TorLoader • Download Error", p.name || `Package #${p.id}`, "tl-err");
                }
            }
        }
        const deltaDone = nextState.completedTotal - Number(prev.completedTotal || 0);
        if (deltaDone > 0) {
            notifyUser(
                "TorLoader • Download Complete",
                deltaDone === 1 ? "1 package finished and moved to Vault." : `${deltaDone} packages finished and moved to Vault.`,
                "tl-done"
            );
        }
    } catch (_) {}
}

async function refreshRemoteStatus(emitNotifications = false) {
    const auth = await loadRemoteAuth();
    if (!auth) {
        setBadge("", "#6366f1");
        await saveRemoteSnapshot(null);
        return { ok: false, authRequired: true };
    }
    const res = await remoteFetch("/api/poll", { method: "GET" }, auth);
    if (!res.ok) {
        if (res.certBlockedLikely) {
            setBadge("!", "#f59e0b");
        } else if (res.networkError) {
            setBadge("!", "#ef4444");
        }
        const snap = {
            ok: false,
            fetchedAt: Date.now(),
            serverUrl: auth.serverUrl,
            username: auth.username || "",
            error: res.error || "Connection error",
            authExpired: Boolean(res.authExpired),
            networkError: Boolean(res.networkError),
            certBlockedLikely: Boolean(res.certBlockedLikely)
        };
        await saveRemoteSnapshot(res.authExpired ? null : snap);
        return snap;
    }
    const snap = {
        ok: true,
        fetchedAt: Date.now(),
        serverUrl: auth.serverUrl,
        username: auth.username || "",
        tor: res.tor || {},
        summary: res.summary || {},
        packages: (res.packages || []).map(compactPackage),
        staged_prompts: Array.isArray(res.staged_prompts) ? res.staged_prompts.slice(0, 5) : []
    };
    await saveRemoteSnapshot(snap);
    updateBadgeFromSnapshot(snap);
    if (emitNotifications) {
        await processStatusTransitions(auth, snap);
    }
    return snap;
}

async function submitLinksToRemote({ urls, packageName = "", linkPassword = "", deepScan = false, autoStart = false }) {
    const raw = String(urls || "").trim();
    if (!raw) return { ok: false, error: "No URLs provided." };
    const res = await remoteFetch("/api/linkgrabber/add", {
        method: "POST",
        json: {
            urls: raw,
            package_name: String(packageName || "").trim(),
            link_password: String(linkPassword || ""),
            deep_scan: Boolean(deepScan),
            probe_online: true,
            auto_start: Boolean(autoStart)
        }
    });
    if (res.ok) {
        await refreshRemoteStatus(false);
    }
    return res;
}

async function openCaptchaPopupSession(params, originTabId = null) {
    await rehydrateAllSessions();
    const settings = await loadSettings();
    const hasCustomHost = Boolean(settings.torHost);
    const socksHost = hasCustomHost ? settings.torHost : (params.torSocksHostHint || "");
    const socksPort = (hasCustomHost && settings.torPort > 0)
        ? settings.torPort
        : (params.torSocksPortHint || settings.torPort || 9052);
    const hosterDomain = extractRootDomain(params.sourceUrl);
    const bridgeAvailable = hasCustomHost || params.bridgeRunning !== false;
    let torRouted = false;

    if (settings.torEnabled && bridgeAvailable && socksHost && hosterDomain) {
        if (!getActiveTorDomains().length) {
            await clearScopedTorProxy();
        }
        const tempKey = -Date.now();
        activeSessions.set(tempKey, { hosterDomain, extraDomains: [], torRouted: true, completed: false });
        torRouted = await syncScopedTorProxy(socksHost, socksPort, Date.now());
        activeSessions.delete(tempKey);
    }

    const win = await api.windows.create({
        url: params.sourceUrl,
        type: "popup",
        width: 560,
        height: 680,
        focused: true
    });
    const popupTab = win && win.tabs && win.tabs[0];
    if (!popupTab) {
        if (!getActiveTorDomains().length) await clearScopedTorProxy();
        return { ok: false, error: "Could not open CAPTCHA popup window." };
    }
    saveSessionState(popupTab.id, {
        windowId: win.id,
        originTabId,
        mode: params.mode || "download",
        lgItemId: params.lgItemId || null,
        packageId: params.packageId,
        packageName: params.packageName || `Package #${params.packageId}`,
        token: params.token,
        callbackUrl: params.callbackUrl,
        rotateUrl: params.rotateUrl || "",
        sourceUrl: params.sourceUrl,
        hosterDomain,
        extraDomains: [],
        torRouted,
        strictAllTraffic: Boolean(torRouted),
        socksHost,
        socksPort,
        exitIp: params.currentExitIp || "",
        completed: false
    });
    return { ok: true, tabId: popupTab.id, windowId: win.id, torRouted, strictAllTraffic: Boolean(torRouted) };
}

if (api.runtime && api.runtime.onInstalled) {
    api.runtime.onInstalled.addListener(() => {
        clearScopedTorProxy();
        setupContextMenus();
        ensureStatusAlarm();
        refreshRemoteStatus(false);
    });
}
if (api.runtime && api.runtime.onStartup) {
    api.runtime.onStartup.addListener(() => {
        clearScopedTorProxy();
        setupContextMenus();
        ensureStatusAlarm();
        refreshRemoteStatus(false);
    });
}

if (api.alarms && api.alarms.onAlarm) {
    api.alarms.onAlarm.addListener((alarm) => {
        if (alarm && alarm.name === STATUS_ALARM_NAME) {
            refreshRemoteStatus(true);
        }
    });
}

if (api.notifications && api.notifications.onClicked) {
    api.notifications.onClicked.addListener(async () => {
        const auth = await loadRemoteAuth();
        if (auth && auth.serverUrl && api.tabs && api.tabs.create) {
            api.tabs.create({ url: `${auth.serverUrl}/downloads` }).catch(() => {});
        }
    });
}

if (api.contextMenus && api.contextMenus.onClicked) {
    api.contextMenus.onClicked.addListener(async (info) => {
        const auth = await loadRemoteAuth();
        if (!auth) {
            notifyUser("TorLoader", "Sign in inside the TorLoader extension first.", "tl-ctx");
            return;
        }
        let urls = "";
        let deepScan = false;
        let autoStart = false;
        if (info.menuItemId === MENU_IDS.START_LINK || info.menuItemId === MENU_IDS.STAGE_LINK) {
            urls = info.linkUrl || "";
            autoStart = info.menuItemId === MENU_IDS.START_LINK;
        } else if (info.menuItemId === MENU_IDS.START_SELECTION || info.menuItemId === MENU_IDS.STAGE_SELECTION) {
            urls = info.selectionText || "";
            autoStart = info.menuItemId === MENU_IDS.START_SELECTION;
        } else if (info.menuItemId === MENU_IDS.SCAN_PAGE) {
            urls = info.pageUrl || "";
            deepScan = true;
            autoStart = false;
        } else {
            return;
        }

        const res = await submitLinksToRemote({ urls, deepScan, autoStart });
        if (res.ok) {
            const addedCount = Array.isArray(res.added) ? res.added.length : 0;
            const startedCount = Number(res.auto_started_count || 0);
            if (autoStart && startedCount > 0) {
                notifyUser("TorLoader", `Started ${startedCount} download(s).`, "tl-ctx");
            } else if (res.killswitch_blocked) {
                notifyUser("TorLoader", "Tor Kill-Switch active — link staged in LinkGrabber.", "tl-ctx-err");
            } else if (addedCount > 0) {
                notifyUser("TorLoader", `Added ${addedCount} link(s) to LinkGrabber.`, "tl-ctx");
            } else {
                notifyUser("TorLoader", res.message || "No supported links found.", "tl-ctx-err");
            }
        } else {
            notifyUser("TorLoader", res.error || "Could not send links.", "tl-ctx-err");
        }
    });
}

function isStrictProxyActive() {
    for (const sess of activeSessions.values()) {
        if (!sess.completed && sess.torRouted) {
            return true;
        }
    }
    return false;
}

async function syncScopedTorProxy(socksHost, socksPort, nonce = 0) {
    if (!api.proxy || !api.proxy.settings) return false;
    const domains = getActiveTorDomains();
    if (!domains.length || !socksHost) {
        await clearScopedTorProxy();
        return false;
    }
    const safeHost = String(socksHost).replace(/[^a-z0-9.\-:]/gi, "");
    const safePort = Math.max(1, Math.min(65535, parseInt(socksPort, 10) || 9052));
    // Always-on zero-subleak mode while any CAPTCHA popup is open:
    // Routes ALL external browser traffic (hoster, gstatic.com, google.com, third-party CAPTCHA
    // images, CDNs, trackers, and .onion) through Tor SOCKS5 with remote DNS (never calling dnsResolve!).
    // Only loopback, private RFC1918/Tailscale IPv4 literals, and the proxy host stay DIRECT.
    const pacScript = `
        // tl_strict_all_nonce=${nonce || Date.now()}
        function FindProxyForURL(url, host) {
            host = (host || "").toLowerCase();
            if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]" || host === "${safeHost}" || dnsDomainIs(host, ".local")) {
                return "DIRECT";
            }
            if (/^\\d{1,3}(?:\\.\\d{1,3}){3}$/.test(host)) {
                if (isInNet(host, "10.0.0.0", "255.0.0.0") ||
                    isInNet(host, "172.16.0.0", "255.240.0.0") ||
                    isInNet(host, "192.168.0.0", "255.255.0.0") ||
                    isInNet(host, "100.64.0.0", "255.192.0.0") ||
                    isInNet(host, "127.0.0.0", "255.0.0.0")) {
                    return "DIRECT";
                }
            }
            return "SOCKS5 ${safeHost}:${safePort}; PROXY ${safeHost}:${safePort}";
        }
    `;
    try {
        await api.proxy.settings.set({
            value: { mode: "pac_script", pacScript: { data: pacScript } },
            scope: "regular"
        });
        return true;
    } catch (_) {
        return false;
    }
}

async function clearCookiesForUrl(targetUrl) {
    if (!api.cookies || !targetUrl) return;
    try {
        const u = new URL(targetUrl);
        const list = await api.cookies.getAll({ url: targetUrl });
        for (const c of list || []) {
            const cookieOrigin = `${u.protocol}//${(c.domain || u.hostname).replace(/^\./, "")}${c.path || "/"}`;
            await api.cookies.remove({ url: cookieOrigin, name: c.name }).catch(() => {});
        }
    } catch (_) {}
}

async function getCookieHeaderForUrl(targetUrl) {
    if (!api.cookies || !targetUrl) return "";
    try {
        const list = await api.cookies.getAll({ url: targetUrl });
        if (!list || !list.length) return "";
        return list.map((c) => `${c.name}=${c.value}`).join("; ");
    } catch (_) {
        return "";
    }
}

function sendToOriginTab(originTabId, message) {
    return new Promise((resolve) => {
        if (!originTabId) {
            resolve(null);
            return;
        }
        try {
            api.tabs.sendMessage(originTabId, message, (resp) => {
                if (api.runtime && api.runtime.lastError) {
                    resolve(null);
                    return;
                }
                resolve(resp || null);
            });
        } catch (_) {
            resolve(null);
        }
    });
}

async function completeChallengeSession(tabId, payload) {
    const session = await getSessionState(tabId);
    if (!session || session.completed) return { ok: false, error: "No active session." };
    session.completed = true;
    saveSessionState(tabId, session);

    const cookieHeader = payload.cookies || (await getCookieHeaderForUrl(payload.page_url || payload.unlocked_url || session.sourceUrl));
    const body = {
        token: session.token,
        unlocked_url: payload.unlocked_url || "",
        captcha_token: payload.captcha_token || "",
        captcha_field: payload.captcha_field || "",
        page_html: typeof payload.page_html === "string" ? payload.page_html.slice(0, 2 * 1024 * 1024) : "",
        page_url: payload.page_url || "",
        cookies: cookieHeader,
        user_agent: navigator.userAgent || "",
        referer: payload.referer || session.sourceUrl || ""
    };

    // 1. Primary path: relay through the already-open TorLoader tab (works even on self-signed HTTPS LAN!)
    let delivered = false;
    let lastErr = "";
    if (session.originTabId) {
        const tabAck = await sendToOriginTab(session.originTabId, {
            type: "TL_EXT_COMPLETE_VIA_TAB",
            mode: session.mode || "download",
            lgItemId: session.lgItemId || null,
            packageId: session.packageId,
            callbackUrl: session.callbackUrl,
            payload: body
        });
        if (tabAck && tabAck.ok) {
            delivered = true;
        } else if (tabAck && tabAck.error) {
            lastErr = tabAck.error;
        }
    }

    // 2. Fallback path: direct fetch from background service worker (works when origin tab was closed)
    if (!delivered) {
        try {
            const resp = await fetch(session.callbackUrl, {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify(body)
            });
            const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
            if (data.ok) {
                delivered = true;
                if (session.originTabId) {
                    await sendToOriginTab(session.originTabId, {
                        type: "TL_EXT_CAPTCHA_DONE",
                        mode: session.mode || "download",
                        lgItemId: session.lgItemId || null,
                        packageId: session.packageId,
                        message: data.message || "CAPTCHA verified — starting download in TorLoader!"
                    });
                }
            } else {
                lastErr = data.error || `HTTP ${resp.status}`;
            }
        } catch (err) {
            lastErr = lastErr || err.message || "Could not reach TorLoader server.";
        }
    }

    if (delivered) {
        if (session.windowId) {
            api.windows.remove(session.windowId).catch(() => {});
        }
        clearSessionState(tabId);
        if (!getActiveTorDomains().length) {
            await clearScopedTorProxy();
        }
        refreshRemoteStatus(false);
        return { ok: true };
    }

    session.completed = false;
    saveSessionState(tabId, session);
    return { ok: false, error: lastErr || "Could not deliver download link to TorLoader." };
}

// Intercept file downloads started inside an active TorLoader CAPTCHA popup!
// Always rehydrates from chrome.storage.session first so MV3 service-worker sleep never loses a session!
if (api.downloads && api.downloads.onCreated) {
    api.downloads.onCreated.addListener(async (dlItem) => {
        await rehydrateAllSessions();
        if (!activeSessions.size) return;
        const dlUrl = dlItem.finalUrl || dlItem.url || "";
        if (!dlUrl.startsWith("http://") && !dlUrl.startsWith("https://")) return;

        let matchedTabId = null;
        for (const [tid, sess] of activeSessions.entries()) {
            if (sess.completed || sess.mode === "linkgrabber_crawl") continue;
            if (dlItem.referrer && sess.sourceUrl) {
                try {
                    const refHost = new URL(dlItem.referrer).hostname.replace(/^www\./, "");
                    const srcHost = new URL(sess.sourceUrl).hostname.replace(/^www\./, "");
                    if (refHost === srcHost || refHost.endsWith("." + srcHost) || srcHost.endsWith("." + refHost)) {
                        matchedTabId = tid;
                        break;
                    }
                } catch (_) {}
            }
            if (matchedTabId === null) matchedTabId = tid;
        }
        if (matchedTabId === null) return;

        // Cancel local browser download so TorLoader downloads it cleanly over Tor instead
        try {
            api.downloads.cancel(dlItem.id);
            api.downloads.erase({ id: dlItem.id });
        } catch (_) {}

        await completeChallengeSession(matchedTabId, {
            unlocked_url: dlUrl,
            referer: dlItem.referrer || ""
        });
    });
}

if (api.tabs && api.tabs.onUpdated) {
    api.tabs.onUpdated.addListener(async (tabId, changeInfo) => {
        if (!changeInfo || !changeInfo.url) return;
        const sess = await getSessionState(tabId);
        if (!sess || sess.completed || !sess.torRouted || !sess.socksHost) return;
        const nextDomain = extractRootDomain(changeInfo.url);
        if (!nextDomain || nextDomain === sess.hosterDomain || nextDomain === String(sess.socksHost).toLowerCase()) return;
        const extra = Array.isArray(sess.extraDomains) ? sess.extraDomains : [];
        if (!extra.includes(nextDomain)) {
            extra.push(nextDomain);
            sess.extraDomains = extra;
            saveSessionState(tabId, sess);
            await syncScopedTorProxy(sess.socksHost, sess.socksPort, Date.now());
        }
    });
}

if (api.tabs && api.tabs.onRemoved) {
    api.tabs.onRemoved.addListener(async (tabId) => {
        await rehydrateAllSessions();
        if (!activeSessions.has(tabId)) return;
        clearSessionState(tabId);
        if (!getActiveTorDomains().length) {
            await clearScopedTorProxy();
        }
    });
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || !msg.type) return false;

    if (msg.type === "TL_EXT_PING") {
        sendResponse({ ok: true, version: EXT_VERSION });
        return false;
    }

    if (msg.type === "TL_EXT_REMOTE_GET_STATE") {
        (async () => {
            await rehydrateAllSessions();
            const [auth, snapshot, settings] = await Promise.all([
                loadRemoteAuth(),
                loadRemoteSnapshot(),
                loadSettings()
            ]);
            sendResponse({
                ok: true,
                auth: auth ? {
                    serverUrl: auth.serverUrl,
                    username: auth.username,
                    serverVersion: auth.serverVersion || "",
                    notificationsEnabled: auth.notificationsEnabled !== false
                } : null,
                snapshot,
                settings,
                activeProxyDomains: getActiveTorDomains(),
                strictProxyActive: isStrictProxyActive()
            });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_REMOTE_LOGIN") {
        (async () => {
            const norm = normalizeServerUrl(msg.serverUrl);
            if (!norm.ok) {
                sendResponse(norm);
                return;
            }
            const username = String(msg.username || "").trim();
            const password = String(msg.password || "");
            if (!username || !password) {
                sendResponse({ ok: false, error: "Username and password are required." });
                return;
            }
            const ua = navigator.userAgent || "";
            const browserName = ua.includes("Firefox") ? "Firefox"
                : (ua.includes("Edg/") ? "Edge" : "Chrome");
            const deviceLabel = String(msg.deviceLabel || `${browserName} Extension`).slice(0, 80);
            const res = await fetchJsonWithTabFallback(`${norm.url}/api/auth/extension-login`, {
                method: "POST",
                headers: { "Content-Type": "application/json", Accept: "application/json" },
                body: JSON.stringify({ username, password, device_label: deviceLabel })
            });
            if (!res.ok) {
                const isHttps = norm.url.startsWith("https://");
                sendResponse({
                    ok: false,
                    networkError: true,
                    serverUrl: norm.url,
                    error: isHttps
                        ? `Cannot reach server (${res.error}). For self-signed HTTPS, import torloader.crt into your OS/browser trust store or open a trusted TorLoader tab and reload it.`
                        : `Cannot reach server (${res.error}).`
                });
                return;
            }
            const data = res.data || {};
            if (res.status === 404) {
                sendResponse({
                    ok: false,
                    error: "Endpoint /api/auth/extension-login not found (deploy/restart TorLoader backend)."
                });
                return;
            }
            if (res.status < 200 || res.status >= 300 || !data.ok || !data.token) {
                sendResponse({ ok: false, error: data.error || `Login failed (HTTP ${res.status}).` });
                return;
            }
            const auth = {
                serverUrl: norm.url,
                token: data.token,
                tokenId: data.token_id || null,
                username: (data.user && data.user.username) || username,
                serverVersion: data.server_version || "",
                notificationsEnabled: true,
                lastOkViaTab: Boolean(res.viaTab)
            };
            await saveRemoteAuth(auth);
            ensureStatusAlarm();
            const snapshot = await refreshRemoteStatus(false);
            sendResponse({
                ok: true,
                auth: {
                    serverUrl: auth.serverUrl,
                    username: auth.username,
                    serverVersion: auth.serverVersion,
                    notificationsEnabled: true
                },
                snapshot
            });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_REMOTE_LOGOUT") {
        (async () => {
            const auth = await loadRemoteAuth();
            if (auth) {
                await remoteFetch("/api/auth/extension-logout", { method: "POST" }, auth);
            }
            await saveRemoteAuth(null);
            await saveRemoteSnapshot(null);
            setBadge("", "#6366f1");
            sendResponse({ ok: true });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_REMOTE_SET_NOTIFS") {
        (async () => {
            const auth = await loadRemoteAuth();
            if (auth) {
                auth.notificationsEnabled = msg.enabled !== false;
                await saveRemoteAuth(auth);
            }
            sendResponse({ ok: true, notificationsEnabled: msg.enabled !== false });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_REMOTE_REFRESH") {
        (async () => {
            const snapshot = await refreshRemoteStatus(Boolean(msg.notify));
            sendResponse({ ok: Boolean(snapshot && snapshot.ok), snapshot });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_REMOTE_ADD_LINKS") {
        (async () => {
            const res = await submitLinksToRemote({
                urls: msg.urls,
                packageName: msg.packageName,
                linkPassword: msg.linkPassword,
                deepScan: msg.deepScan,
                autoStart: msg.autoStart
            });
            sendResponse(res);
        })();
        return true;
    }

    if (msg.type === "TL_EXT_REMOTE_PKG_ACTION") {
        (async () => {
            const pkgId = parseInt(msg.packageId, 10);
            const action = String(msg.action || "").trim().toLowerCase();
            if (!pkgId || !["pause", "resume", "start", "cancel", "delete"].includes(action)) {
                sendResponse({ ok: false, error: "Invalid package action." });
                return;
            }
            const res = await remoteFetch(`/api/downloads/package/${pkgId}/action`, {
                method: "POST",
                json: { action }
            });
            const snapshot = await refreshRemoteStatus(false);
            sendResponse({ ok: Boolean(res.ok), error: res.error || "", snapshot });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_REMOTE_OPEN_CAPTCHA") {
        (async () => {
            const pkgId = parseInt(msg.packageId, 10);
            const itemId = parseInt(msg.itemId, 10) || 0;
            if (!pkgId) {
                sendResponse({ ok: false, error: "Invalid package ID." });
                return;
            }
            const qs = itemId ? `?item_id=${itemId}` : "";
            const res = await remoteFetch(`/api/downloads/package/${pkgId}/challenge${qs}`, { method: "GET" });
            if (!res.ok || !res.challenge || !res.challenge.source_url) {
                sendResponse({ ok: false, error: res.error || "Challenge unavailable." });
                return;
            }
            const ch = res.challenge;
            if (ch.challenge_type === "image_text" && ch.image_data_uri) {
                const auth = await loadRemoteAuth();
                if (auth && auth.serverUrl && api.tabs && api.tabs.create) {
                    await api.tabs.create({ url: `${auth.serverUrl}/downloads` });
                }
                sendResponse({ ok: true, openedWebUi: true });
                return;
            }
            try {
                const opened = await openCaptchaPopupSession({
                    mode: "download",
                    packageId: pkgId,
                    packageName: ch.package_name || `Package #${pkgId}`,
                    sourceUrl: ch.source_url,
                    token: ch.extension_token,
                    callbackUrl: ch.callback_url,
                    rotateUrl: ch.rotate_url || "",
                    torSocksHostHint: ch.tor_socks_host_hint || "",
                    torSocksPortHint: ch.tor_socks_port_hint || 9052,
                    bridgeRunning: ch.bridge_running !== false,
                    currentExitIp: ch.current_exit_ip || ""
                }, null);
                sendResponse(opened);
            } catch (err) {
                if (!getActiveTorDomains().length) await clearScopedTorProxy();
                sendResponse({ ok: false, error: err.message || "Failed to open popup." });
            }
        })();
        return true;
    }

    if (msg.type === "TL_EXT_GET_SETTINGS") {
        (async () => {
            await rehydrateAllSessions();
            const settings = await loadSettings();
            sendResponse({
                ok: true,
                settings,
                activeProxyDomains: getActiveTorDomains(),
                strictProxyActive: isStrictProxyActive()
            });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_SAVE_SETTINGS") {
        (async () => {
            const saved = await saveSettings(msg.settings || {});
            sendResponse({ ok: true, settings: saved });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_CLEAR_PROXY") {
        (async () => {
            await clearScopedTorProxy();
            sendResponse({ ok: true });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_OPEN_CAPTCHA") {
        (async () => {
            try {
                const opened = await openCaptchaPopupSession(msg, sender && sender.tab ? sender.tab.id : null);
                sendResponse(opened);
            } catch (err) {
                if (!getActiveTorDomains().length) await clearScopedTorProxy();
                sendResponse({ ok: false, error: err.message || "Failed to open popup." });
            }
        })();
        return true;
    }

    if (msg.type === "TL_EXT_CHECK_TAB") {
        (async () => {
            const tabId = sender && sender.tab ? sender.tab.id : null;
            if (!tabId) {
                sendResponse({ active: false });
                return;
            }
            const sess = await getSessionState(tabId);
            if (!sess || sess.completed) {
                sendResponse({ active: false });
                return;
            }
            sendResponse({
                active: true,
                mode: sess.mode || "download",
                lgItemId: sess.lgItemId || null,
                packageName: sess.packageName,
                packageId: sess.packageId,
                torRouted: Boolean(sess.torRouted),
                strictAllTraffic: Boolean(sess.torRouted),
                exitIp: sess.exitIp || "",
                canRotateTor: Boolean(sess.rotateUrl)
            });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_ROTATE_TOR") {
        (async () => {
            const tabId = sender && sender.tab ? sender.tab.id : null;
            if (!tabId) {
                sendResponse({ ok: false, error: "Unknown tab." });
                return;
            }
            const sess = await getSessionState(tabId);
            if (!sess || !sess.rotateUrl) {
                sendResponse({ ok: false, error: "Tor rotation endpoint unavailable." });
                return;
            }
            // 1. Park popup on about:blank so Chrome closes active HTTP/2 streams on the old circuit
            await api.tabs.update(tabId, { url: "about:blank" }).catch(() => {});

            // 2. Request hard circuit rotation on TorLoader (closes GENERAL circuits + NEWNYM + probes new Exit IP)
            let ok = false;
            let newExitIp = "";
            let message = "New Tor circuit active — reloading...";
            let errMsg = "";
            if (sess.originTabId) {
                const tabRes = await sendToOriginTab(sess.originTabId, {
                    type: "TL_EXT_ROTATE_VIA_TAB",
                    rotateUrl: sess.rotateUrl,
                    token: sess.token
                });
                if (tabRes && tabRes.ok) {
                    ok = true;
                    newExitIp = tabRes.exit_ip || "";
                    message = tabRes.message || message;
                } else if (tabRes && tabRes.error) {
                    errMsg = tabRes.error;
                }
            }
            if (!ok) {
                try {
                    const resp = await fetch(sess.rotateUrl, {
                        method: "POST",
                        headers: { "Content-Type": "application/json", "Accept": "application/json" },
                        body: JSON.stringify({ token: sess.token })
                    });
                    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
                    if (data.ok) {
                        ok = true;
                        newExitIp = data.exit_ip || "";
                        message = data.message || message;
                    } else {
                        errMsg = data.error || `HTTP ${resp.status}`;
                    }
                } catch (err) {
                    errMsg = errMsg || err.message || "Could not reach TorLoader server.";
                }
            }
            if (!ok) {
                // Restore original page if rotation failed
                await api.tabs.update(tabId, { url: sess.sourceUrl }).catch(() => {});
                sendResponse({ ok: false, error: errMsg || "Tor circuit rotation failed." });
                return;
            }

            // 3. Clear hoster cookies + bounce Chrome's proxy config with a fresh nonce to flush Chromium's socket pool!
            await clearCookiesForUrl(sess.sourceUrl);
            if (sess.torRouted && sess.socksHost) {
                await clearScopedTorProxy();
                await new Promise((r) => setTimeout(r, 150));
                await syncScopedTorProxy(sess.socksHost, sess.socksPort, Date.now());
            }
            if (newExitIp) {
                sess.exitIp = newExitIp;
                saveSessionState(tabId, sess);
            }

            // 4. Navigate back to the hoster URL over a 100% fresh TCP connection & new Tor exit node!
            setTimeout(() => {
                api.tabs.update(tabId, { url: sess.sourceUrl }).catch(() => {});
            }, 350);
            sendResponse({ ok: true, message, exitIp: newExitIp });
        })();
        return true;
    }

    if (msg.type === "TL_EXT_SOLVED") {
        (async () => {
            const tabId = sender && sender.tab ? sender.tab.id : null;
            if (!tabId) {
                sendResponse({ ok: false, error: "Unknown tab." });
                return;
            }
            const res = await completeChallengeSession(tabId, {
                unlocked_url: msg.unlockedUrl || "",
                captcha_token: msg.captchaToken || "",
                captcha_field: msg.captchaField || "",
                page_html: msg.pageHtml || "",
                page_url: msg.pageUrl || "",
                cookies: msg.cookies || "",
                referer: msg.referer || ""
            });
            sendResponse(res);
        })();
        return true;
    }

    return false;
});
