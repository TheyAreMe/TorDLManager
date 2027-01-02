const api = typeof browser !== "undefined" ? browser : chrome;

const pillEl = document.getElementById("statusPill");
const pillTextEl = document.getElementById("statusPillText");
const themeToggleBtn = document.getElementById("btnThemeToggle");
const THEME_KEY = "tl_ext_theme";

function normalizeTheme(val) {
    return val === "bright" ? "bright" : "dark";
}

function applyTheme(theme, persist = false) {
    const next = normalizeTheme(theme);
    document.documentElement.setAttribute("data-theme", next);
    if (themeToggleBtn) {
        const label = next === "bright" ? "Switch to dark mode" : "Switch to bright mode";
        themeToggleBtn.setAttribute("title", label);
        themeToggleBtn.setAttribute("aria-label", label);
    }
    if (persist) {
        try { localStorage.setItem(THEME_KEY, next); } catch (_) {}
        try {
            if (api.storage && api.storage.local && api.storage.local.set) {
                api.storage.local.set({ [THEME_KEY]: next });
            }
        } catch (_) {}
    }
}

let savedTheme = null;
try { savedTheme = localStorage.getItem(THEME_KEY); } catch (_) {}
applyTheme(savedTheme || "dark", false);

if (themeToggleBtn) {
    themeToggleBtn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme");
        applyTheme(current === "bright" ? "dark" : "bright", true);
    });
}
const loggedOutView = document.getElementById("loggedOutView");
const loggedInView = document.getElementById("loggedInView");
const proxyControlsNode = document.getElementById("proxyControlsNode");
const proxyMountOut = document.getElementById("proxyMountOut");
const proxyMountIn = document.getElementById("proxyMountIn");
const proxySummaryMini = document.getElementById("proxySummaryMini");

const enabledEl = document.getElementById("torEnabled");
const hostEl = document.getElementById("torHost");
const portEl = document.getElementById("torPort");
const proxyStatusEl = document.getElementById("statusMsg");
const notifsEl = document.getElementById("notifsEnabled");

const loginServerEl = document.getElementById("loginServerUrl");
const loginUserEl = document.getElementById("loginUsername");
const loginPassEl = document.getElementById("loginPassword");
const loginMsgEl = document.getElementById("loginStatusMsg");
const loginSubmitBtn = document.getElementById("btnLoginSubmit");
const openLoginServerBtn = document.getElementById("btnOpenLoginServer");

const remoteIdentityEl = document.getElementById("remoteIdentity");
const torBarTextEl = document.getElementById("torBarText");
const torBarMetaEl = document.getElementById("torBarMeta");
const queueListEl = document.getElementById("queueList");
const stagedFooterEl = document.getElementById("stagedFooter");

const addUrlsEl = document.getElementById("addUrlsInput");
const addPkgEl = document.getElementById("addPkgInput");
const addPwEl = document.getElementById("addPwInput");
const addDeepEl = document.getElementById("addDeepScan");
const addMsgEl = document.getElementById("addStatusMsg");
const stageBtn = document.getElementById("btnStageLinks");
const startBtn = document.getElementById("btnStartLinks");

let currentAuth = null;
let lastAttemptedUrl = "";
let pollTimer = null;

function esc(str) {
    return String(str === null || str === undefined ? "" : str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function fmtBytes(bytes) {
    const b = Number(bytes || 0);
    if (b <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.min(units.length - 1, Math.floor(Math.log(b) / Math.log(1024)));
    return `${(b / Math.pow(1024, i)).toFixed(i >= 2 ? 1 : 0)} ${units[i]}`;
}

function fmtSpeed(bps) {
    return Number(bps || 0) > 0 ? `${fmtBytes(bps)}/s` : "0 B/s";
}

function fmtEta(sec) {
    if (sec === null || sec === undefined || sec < 0) return "—";
    if (sec === 0) return "Done";
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = Math.floor(sec % 60);
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
}

function sendMsg(msg) {
    return new Promise((resolve) => {
        try {
            api.runtime.sendMessage(msg, (resp) => {
                if (api.runtime && api.runtime.lastError) {
                    resolve({ ok: false, error: api.runtime.lastError.message });
                    return;
                }
                resolve(resp || { ok: false, error: "No response." });
            });
        } catch (err) {
            resolve({ ok: false, error: err.message || "Extension error." });
        }
    });
}

function setPill(label, tone = "") {
    pillEl.className = `status-pill${tone ? " is-" + tone : ""}`;
    pillTextEl.textContent = label;
}

function setLine(el, msg, kind = "") {
    if (!el) return;
    el.textContent = msg || "";
    el.style.display = msg ? "block" : "none";
    el.className = `status-line${el === proxyStatusEl ? " proxy-status" : ""}${kind ? " is-" + kind : ""}`;
}

function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.classList.toggle("active", btn.getAttribute("data-tab") === tabName);
    });
    document.getElementById("tabStatus").style.display = tabName === "status" ? "block" : "none";
    document.getElementById("tabAdd").style.display = tabName === "add" ? "block" : "none";
    document.getElementById("tabProxy").style.display = tabName === "proxy" ? "block" : "none";
}

function mountProxyNode(loggedIn) {
    const target = loggedIn ? proxyMountIn : proxyMountOut;
    if (target && proxyControlsNode.parentElement !== target) {
        target.appendChild(proxyControlsNode);
    }
    proxyControlsNode.style.display = "block";
}

function applyProxyState(settings, strictProxyActive, domains) {
    if (settings) {
        enabledEl.checked = settings.torEnabled !== false;
        hostEl.value = settings.torHost || "";
        portEl.value = settings.torPort > 0 ? settings.torPort : "";
    }
    if (strictProxyActive && domains && domains.length) {
        setLine(proxyStatusEl, `Tor active: ${domains.join(", ")}`, "ok");
        if (proxySummaryMini) proxySummaryMini.textContent = "Tor Active";
    } else if (strictProxyActive) {
        setLine(proxyStatusEl, "Tor active (LAN direct)", "ok");
        if (proxySummaryMini) proxySummaryMini.textContent = "Tor Active";
    } else {
        setLine(proxyStatusEl, "Direct browsing active", "");
        if (proxySummaryMini) proxySummaryMini.textContent = "Direct";
    }
}

function stopPopupPoller() {
    if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
    }
}

function startPopupPoller() {
    stopPopupPoller();
    pollTimer = setInterval(async () => {
        if (!currentAuth) {
            stopPopupPoller();
            return;
        }
        const res = await sendMsg({ type: "TL_EXT_REMOTE_REFRESH", notify: false });
        if (res.snapshot) {
            if (res.snapshot.authExpired) {
                setSignedOut(res.snapshot.error || "Session expired.");
                return;
            }
            renderSnapshot(res.snapshot);
        }
    }, 2500);
}

function setSignedOut(errMsg = "", showOpenBtn = false) {
    currentAuth = null;
    stopPopupPoller();
    loggedOutView.style.display = "block";
    loggedInView.style.display = "none";
    mountProxyNode(false);
    setPill("Signed Out", "");
    setLine(loginMsgEl, errMsg, errMsg ? "err" : "");
    openLoginServerBtn.style.display = showOpenBtn && lastAttemptedUrl ? "inline-block" : "none";
}

function setSignedIn(auth, snapshot) {
    currentAuth = auth;
    loggedOutView.style.display = "none";
    loggedInView.style.display = "block";
    mountProxyNode(true);
    notifsEl.checked = auth.notificationsEnabled !== false;
    let host = auth.serverUrl;
    try { host = new URL(auth.serverUrl).host; } catch (_) {}
    remoteIdentityEl.textContent = `@${auth.username} • ${host}`;
    renderSnapshot(snapshot);
    startPopupPoller();
}

function renderSnapshot(snap) {
    if (!currentAuth) return;
    if (!snap) {
        torBarTextEl.textContent = "Connecting…";
        torBarTextEl.style.color = "";
        torBarMetaEl.textContent = "";
        queueListEl.innerHTML = `<div class="empty-box">Loading status…</div>`;
        setPill("Connecting", "");
        return;
    }
    if (!snap.ok) {
        const isCertBlock = Boolean(snap.certBlockedLikely);
        torBarTextEl.textContent = isCertBlock ? "HTTPS cert not trusted" : "Offline";
        torBarTextEl.style.color = isCertBlock ? "var(--tone-amber-text)" : "var(--tone-red-text)";
        torBarMetaEl.textContent = "";
        const actionRow = isCertBlock
            ? `<div class="row" style="justify-content:center;gap:6px;margin-top:8px;">
                <button type="button" class="btn btn-xs btn-amber" data-open-path="/">Open Tab</button>
                <button type="button" class="btn btn-xs" data-open-path="/settings">Trust Cert</button>
               </div>`
            : "";
        queueListEl.innerHTML = `<div class="empty-box${isCertBlock ? "" : " is-err"}">${esc(snap.error || "Server unreachable.")}${actionRow}</div>`;
        setPill(isCertBlock ? "Cert / Tab" : "Offline", isCertBlock ? "amber" : "red");
        return;
    }

    const tor = snap.tor || {};
    const rag = String(tor.rag_status || "UNKNOWN").toUpperCase();
    const sum = snap.summary || {};
    const pkgs = Array.isArray(snap.packages) ? snap.packages : [];
    const attnCount = pkgs.filter((p) => p.status === "waiting_captcha" || p.status === "waiting_password").length;
    const dlCount = Number(sum.downloading_packages || 0);

    const exitBit = [tor.exit_country_code, tor.outbound_ip].filter(Boolean).join(" • ");
    torBarTextEl.textContent = `Tor: ${rag}${exitBit ? " • " + exitBit : ""}`;
    torBarTextEl.style.color = rag === "GREEN"
        ? "var(--tone-green-text)"
        : (rag === "AMBER" ? "var(--tone-amber-text)" : "var(--tone-red-text)");
    torBarMetaEl.textContent = fmtSpeed(sum.aggregate_speed_bps || 0);

    if (attnCount > 0) setPill(`${attnCount} CAPTCHA`, "amber");
    else if (dlCount > 0) setPill(`${dlCount} Active`, "indigo");
    else if (rag === "RED") setPill("Tor Off", "red");
    else setPill("Idle", "green");

    const staged = Number(sum.staged_links || 0);
    stagedFooterEl.textContent = `${staged} staged`;

    if (!pkgs.length) {
        queueListEl.innerHTML = `<div class="empty-box">No active downloads.</div>`;
        return;
    }

    queueListEl.innerHTML = pkgs.slice(0, 12).map((p) => {
        const isCap = p.status === "waiting_captcha";
        const isPw = p.status === "waiting_password";
        const isAttn = isCap || isPw;
        const pct = Math.max(0, Math.min(100, Number(p.progress_pct || 0)));
        const tagCls = p.status === "downloading" ? "tag-green"
            : (p.status === "error" ? "tag-red"
                : ((isAttn || p.status === "paused" || p.status === "waiting_cooldown") ? "tag-amber" : "tag-blue"));
        const label = isCap ? "CAPTCHA" : (isPw ? "PASSWORD" : String(p.status || "").toUpperCase());

        const actionButtons = [];
        if (isCap) {
            actionButtons.push(`<button type="button" class="btn btn-xs btn-amber" data-cap-pkg="${p.id}">Solve</button>`);
        } else if (p.status === "downloading" || p.status === "queued") {
            actionButtons.push(`<button type="button" class="btn btn-xs" data-pkg-act="pause" data-pkg-id="${p.id}" title="Pause">❚❚</button>`);
        } else if (p.status === "paused" || p.status === "error" || p.status === "waiting_cooldown") {
            actionButtons.push(`<button type="button" class="btn btn-xs btn-green" data-pkg-act="resume" data-pkg-id="${p.id}" title="Resume">▶</button>`);
        }
        actionButtons.push(`<button type="button" class="btn btn-xs btn-danger" data-pkg-act="cancel" data-pkg-id="${p.id}" title="Cancel">&times;</button>`);

        return `<div class="pkg-card${isAttn ? " is-attn" : ""}">
            <div class="row">
                <span class="pkg-name" title="${esc(p.name)}">${esc(p.name)}</span>
                <span class="pkg-tag ${tagCls}">${esc(label)}</span>
            </div>
            <div class="progress-track"><div class="progress-fill" style="width:${pct.toFixed(1)}%"></div></div>
            <div class="row">
                <span class="pkg-meta">${pct.toFixed(0)}% • ${esc(fmtSpeed(p.speed_bps))} • ${esc(fmtEta(p.eta_seconds))}</span>
                <div class="pkg-actions">${actionButtons.join("")}</div>
            </div>
        </div>`;
    }).join("");
}

// Tabs
document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
});

// Login / Logout
document.getElementById("loginForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const serverUrl = loginServerEl.value.trim();
    const username = loginUserEl.value.trim();
    const password = loginPassEl.value;
    lastAttemptedUrl = /^https?:\/\//i.test(serverUrl) ? serverUrl : `http://${serverUrl}`;
    loginSubmitBtn.disabled = true;
    setLine(loginMsgEl, "Signing in…", "");
    openLoginServerBtn.style.display = "none";

    const res = await sendMsg({ type: "TL_EXT_REMOTE_LOGIN", serverUrl, username, password });
    loginSubmitBtn.disabled = false;
    if (!res.ok) {
        setLine(loginMsgEl, res.error || "Sign-in failed.", "err");
        if (res.networkError && res.serverUrl) {
            lastAttemptedUrl = res.serverUrl;
            openLoginServerBtn.style.display = "inline-block";
        }
        return;
    }
    loginPassEl.value = "";
    setSignedIn(res.auth, res.snapshot);
    switchTab("status");
});

openLoginServerBtn.addEventListener("click", () => {
    if (lastAttemptedUrl && api.tabs && api.tabs.create) {
        api.tabs.create({ url: lastAttemptedUrl }).catch(() => {});
    }
});

document.getElementById("btnLogout").addEventListener("click", async () => {
    await sendMsg({ type: "TL_EXT_REMOTE_LOGOUT" });
    setSignedOut("");
});

document.getElementById("btnRefreshStatus").addEventListener("click", async () => {
    const res = await sendMsg({ type: "TL_EXT_REMOTE_REFRESH", notify: false });
    if (res.snapshot) {
        if (res.snapshot.authExpired) setSignedOut(res.snapshot.error || "Session expired.");
        else renderSnapshot(res.snapshot);
    }
});

document.getElementById("btnOpenWebUi").addEventListener("click", () => {
    if (currentAuth && currentAuth.serverUrl && api.tabs && api.tabs.create) {
        api.tabs.create({ url: `${currentAuth.serverUrl}/downloads` }).catch(() => {});
    }
});

// Queue inline actions (delegated)
queueListEl.addEventListener("click", async (ev) => {
    const openBtn = ev.target.closest("button[data-open-path]");
    if (openBtn) {
        const p = openBtn.getAttribute("data-open-path") || "/";
        if (currentAuth && currentAuth.serverUrl && api.tabs && api.tabs.create) {
            api.tabs.create({ url: `${currentAuth.serverUrl}${p}` }).catch(() => {});
        }
        return;
    }
    const capBtn = ev.target.closest("button[data-cap-pkg]");
    if (capBtn) {
        const pkgId = parseInt(capBtn.getAttribute("data-cap-pkg"), 10);
        capBtn.disabled = true;
        const res = await sendMsg({ type: "TL_EXT_REMOTE_OPEN_CAPTCHA", packageId: pkgId });
        capBtn.disabled = false;
        if (!res.ok) {
            torBarTextEl.textContent = res.error || "CAPTCHA popup failed";
            torBarTextEl.style.color = "var(--tone-red-text)";
        }
        return;
    }
    const actBtn = ev.target.closest("button[data-pkg-act]");
    if (!actBtn) return;
    const pkgId = parseInt(actBtn.getAttribute("data-pkg-id"), 10);
    const action = actBtn.getAttribute("data-pkg-act");
    actBtn.disabled = true;
    const res = await sendMsg({ type: "TL_EXT_REMOTE_PKG_ACTION", packageId: pkgId, action });
    if (res.snapshot) {
        if (res.snapshot.authExpired) setSignedOut(res.snapshot.error || "Session expired.");
        else renderSnapshot(res.snapshot);
    }
});

// Add links
async function submitAdd(autoStart) {
    const urls = addUrlsEl.value.trim();
    if (!urls) {
        setLine(addMsgEl, "Paste one or more URLs first.", "err");
        return;
    }
    stageBtn.disabled = true;
    startBtn.disabled = true;
    setLine(addMsgEl, autoStart ? "Starting download…" : "Staging links…", "");
    const res = await sendMsg({
        type: "TL_EXT_REMOTE_ADD_LINKS",
        urls,
        packageName: addPkgEl.value.trim(),
        linkPassword: addPwEl.value,
        deepScan: addDeepEl.checked,
        autoStart
    });
    stageBtn.disabled = false;
    startBtn.disabled = false;
    if (res.authExpired) {
        setSignedOut(res.error || "Session expired.");
        return;
    }
    if (!res.ok) {
        setLine(addMsgEl, res.error || "Could not add links.", "err");
        return;
    }
    const added = Array.isArray(res.added) ? res.added.length : 0;
    const started = Number(res.auto_started_count || 0);
    if (added > 0 || started > 0) {
        addUrlsEl.value = "";
        addPwEl.value = "";
    }
    if (autoStart && started > 0) {
        setLine(addMsgEl, `Started ${started} download(s).`, "ok");
    } else if (res.killswitch_blocked) {
        setLine(addMsgEl, "Tor Kill-Switch blocked start (staged safely).", "err");
    } else if (added > 0) {
        setLine(addMsgEl, `Staged ${added} link(s).`, "ok");
    } else {
        setLine(addMsgEl, res.message || "Nothing downloadable found.", "err");
    }
    const ref = await sendMsg({ type: "TL_EXT_REMOTE_REFRESH", notify: false });
    if (ref.snapshot) renderSnapshot(ref.snapshot);
}

stageBtn.addEventListener("click", () => submitAdd(false));
startBtn.addEventListener("click", () => submitAdd(true));

// Proxy & notifications settings
document.getElementById("btnSave").addEventListener("click", async () => {
    const rawPort = parseInt(portEl.value, 10);
    const settings = {
        torEnabled: enabledEl.checked,
        torHost: hostEl.value.trim(),
        torPort: !Number.isNaN(rawPort) && rawPort > 0 ? Math.min(65535, rawPort) : 0
    };
    const res = await sendMsg({ type: "TL_EXT_SAVE_SETTINGS", settings });
    setLine(proxyStatusEl, res.ok ? "Settings saved" : "Save failed", res.ok ? "ok" : "err");
});

document.getElementById("btnResetProxy").addEventListener("click", async () => {
    const res = await sendMsg({ type: "TL_EXT_CLEAR_PROXY" });
    if (res.ok) {
        setLine(proxyStatusEl, "Proxy reset to Direct", "");
        if (proxySummaryMini) proxySummaryMini.textContent = "Direct";
    }
});

notifsEl.addEventListener("change", async () => {
    await sendMsg({ type: "TL_EXT_REMOTE_SET_NOTIFS", enabled: notifsEl.checked });
});

// Boot
(async () => {
    if (!savedTheme && api.storage && api.storage.local && api.storage.local.get) {
        try {
            api.storage.local.get([THEME_KEY], (items) => {
                if (items && (items[THEME_KEY] === "bright" || items[THEME_KEY] === "dark")) {
                    applyTheme(items[THEME_KEY], false);
                    try { localStorage.setItem(THEME_KEY, items[THEME_KEY]); } catch (_) {}
                }
            });
        } catch (_) {}
    }
    const state = await sendMsg({ type: "TL_EXT_REMOTE_GET_STATE" });
    if (!state || !state.ok) {
        setSignedOut("Extension unavailable");
        setPill("Offline", "red");
        return;
    }
    applyProxyState(state.settings, state.strictProxyActive, state.activeProxyDomains);
    if (state.auth) {
        setSignedIn(state.auth, state.snapshot);
        const fresh = await sendMsg({ type: "TL_EXT_REMOTE_REFRESH", notify: false });
        if (fresh.snapshot) {
            if (fresh.snapshot.authExpired) setSignedOut(fresh.snapshot.error || "Session expired.");
            else renderSnapshot(fresh.snapshot);
        }
    } else {
        setSignedOut("");
    }
})();
