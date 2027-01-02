/**
 * TorLoader - Single-Shell SPA Controller & Adaptive Telemetry Poller
 */
(function () {
    const VIEWS = ["home", "downloads", "linkgrabber", "browser", "transfers", "settings", "plugins"];
    const PATH_TO_VIEW = {
        "/": "home",
        "/downloads": "downloads",
        "/linkgrabber": "linkgrabber",
        "/browser": "browser",
        "/transfers": "transfers",
        "/settings": "settings",
        "/plugins": "plugins"
    };
    const VIEW_TO_PATH = {
        home: "/",
        downloads: "/downloads",
        linkgrabber: "/linkgrabber",
        browser: "/browser",
        transfers: "/transfers",
        settings: "/settings",
        plugins: "/plugins"
    };

    window.TL = {
        authenticated: Boolean(window.__INITIAL_AUTH__),
        user: window.__INITIAL_USER__ || null,
        currentView: "home",
        adminUserFilter: "self",
        expandedPackages: {},
        vaultPath: "",
        sftpProfiles: [],
        pluginsCache: [],
        editingPluginId: null,
        pollTimer: null,
        pollIntervalMs: 5000,
        lastKnownActiveIds: new Set(),
        lastKnownActiveTransfers: 0,
        transferRules: [],
        transferRuleLogsFilter: "all",
        remoteConnected: false,
        remoteConnState: { status: "offline", protocol: "", host: "", port: null, path: "", viaTor: null, error: "" },
        lastSftpSummary: null,
        clipboardMonitor: false,
        clipboardAutostart: false,
        clipboardTimer: null,
        clipboardBusy: false,
        clipboardAbortController: null,
        clipboardReqSeq: 0,
        lgUrlsFromClipboard: false,
        lgUrlsLastAutoValue: "",
        lastClipboardSignature: "",
        seenClipboardUrls: new Set(),
        localOsClipboardSupported: null,
        lastStagedCount: 0,
        updateStatus: null,
        updateInstallStatus: null,
        updateInstallTimer: null,
        updateAwaitingRestart: false,
        updateRestartTargetVer: ""
    };

    /* =========================================================================
       UTILITIES & FORMATTING
       ========================================================================= */
    function esc(str) {
        if (str === null || str === undefined) return "";
        return String(str)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function fmtBytes(bytes) {
        if (bytes === null || bytes === undefined || isNaN(bytes)) return "—";
        const b = Number(bytes);
        if (b === 0) return "0 B";
        const units = ["B", "KB", "MB", "GB", "TB"];
        const i = Math.min(units.length - 1, Math.floor(Math.log(b) / Math.log(1024)));
        const decimals = i === 0 ? 0 : (i >= 2 ? 2 : 1);
        return (b / Math.pow(1024, i)).toFixed(decimals) + " " + units[i];
    }

    function fmtSpeed(bps) {
        if (!bps || bps <= 0) return "0 B/s";
        return fmtBytes(bps) + "/s";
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

    function renderTransportBadge(viaTor, label, compact = false) {
        const text = label || (viaTor ? "Secured by Tor" : "Traffic is not protected by Tor");
        if (compact) {
            const tip = viaTor ? "Secured by Tor" : text;
            const cls = viaTor ? "transport-icon-badge transport-tor" : "transport-icon-badge transport-clearnet";
            const icon = viaTor ? "🧅" : "⚠️";
            return `<span class="${cls}" title="${esc(tip)}" aria-label="${esc(tip)}">${icon}</span>`;
        }
        if (viaTor) {
            return `<span class="transport-badge transport-tor">🧅 ${esc(text)}</span>`;
        }
        return `<span class="transport-badge transport-clearnet">⚠️ ${esc(text)}</span>`;
    }

    /* =========================================================================
       REUSABLE GLASSMORPHISM CONFIRM & PROMPT DIALOG MODAL
       ========================================================================= */
    let activeDialogState = null;

    function openAppDialog(opts) {
        const modal = document.getElementById("appDialogModal");
        if (!modal) {
            return Promise.resolve(opts.mode === "confirm" ? false : null);
        }
        if (activeDialogState) {
            const prev = activeDialogState;
            activeDialogState = null;
            prev.resolve(prev.mode === "confirm" ? false : null);
        }

        const iconBadge = document.getElementById("appDialogIconBadge");
        const titleEl = document.getElementById("appDialogTitle");
        const subEl = document.getElementById("appDialogSubtitle");
        const msgEl = document.getElementById("appDialogMessage");
        const targetEl = document.getElementById("appDialogTargetBox");
        const inputWrap = document.getElementById("appDialogInputWrap");
        const inputLabel = document.getElementById("appDialogInputLabel");
        const inputEl = document.getElementById("appDialogInput");
        const textareaEl = document.getElementById("appDialogTextarea");
        const cancelBtn = document.getElementById("appDialogCancelBtn");
        const confirmBtn = document.getElementById("appDialogConfirmBtn");

        const tone = opts.danger ? "red" : (opts.tone || "purple");
        const iconName = opts.icon || (opts.danger ? "trash-2" : (opts.mode === "prompt" ? "edit" : "alert-triangle"));
        iconBadge.className = `dialog-icon-badge badge-${tone}`;
        iconBadge.innerHTML = `<i data-icon="${esc(iconName)}" data-size="18"></i>`;
        if (window.renderIcons) window.renderIcons(iconBadge);

        titleEl.textContent = opts.title || (opts.mode === "confirm" ? "Confirm Action" : "Enter Value");
        if (opts.subtitle) {
            subEl.textContent = opts.subtitle;
            subEl.style.display = "block";
        } else {
            subEl.textContent = "";
            subEl.style.display = "none";
        }

        if (opts.message) {
            msgEl.textContent = opts.message;
            msgEl.style.display = "block";
        } else {
            msgEl.textContent = "";
            msgEl.style.display = "none";
        }

        if (opts.target) {
            targetEl.textContent = opts.target;
            targetEl.style.display = "block";
        } else {
            targetEl.textContent = "";
            targetEl.style.display = "none";
        }

        const isPrompt = opts.mode === "prompt";
        const isTextarea = isPrompt && opts.inputType === "textarea";
        inputWrap.style.display = isPrompt ? "block" : "none";
        if (isPrompt) {
            if (opts.label) {
                inputLabel.textContent = opts.label;
                inputLabel.setAttribute("for", isTextarea ? "appDialogTextarea" : "appDialogInput");
                inputLabel.style.display = "block";
            } else {
                inputLabel.style.display = "none";
            }
            if (isTextarea) {
                inputEl.style.display = "none";
                inputEl.required = false;
                textareaEl.style.display = "block";
                textareaEl.value = opts.defaultValue !== undefined && opts.defaultValue !== null ? String(opts.defaultValue) : "";
                textareaEl.placeholder = opts.placeholder || "";
            } else {
                textareaEl.style.display = "none";
                inputEl.style.display = "block";
                inputEl.type = opts.inputType || "text";
                inputEl.value = opts.defaultValue !== undefined && opts.defaultValue !== null ? String(opts.defaultValue) : "";
                inputEl.placeholder = opts.placeholder || "";
                if (opts.min !== undefined) inputEl.min = String(opts.min);
                else inputEl.removeAttribute("min");
                inputEl.className = "form-input" + (opts.mono ? " mono" : "");
                inputEl.required = Boolean(opts.required);
            }
        } else {
            inputEl.required = false;
        }

        cancelBtn.textContent = opts.cancelText || "Cancel";
        confirmBtn.textContent = opts.confirmText || (opts.danger ? "Delete" : "Confirm");
        confirmBtn.className = "btn btn-sm " + (opts.danger ? "btn-danger" : "btn-primary");

        modal.style.display = "flex";

        return new Promise((resolve) => {
            activeDialogState = { mode: opts.mode, isTextarea, resolve };
            setTimeout(() => {
                if (isTextarea) {
                    textareaEl.focus();
                } else if (isPrompt) {
                    inputEl.focus();
                    if (inputEl.type === "text" || inputEl.type === "number") inputEl.select();
                } else {
                    confirmBtn.focus();
                }
            }, 20);
        });
    }

    window.showConfirmDialog = function (opts) {
        return openAppDialog(Object.assign({ mode: "confirm" }, opts || {}));
    };

    window.showPromptDialog = function (opts) {
        return openAppDialog(Object.assign({ mode: "prompt" }, opts || {}));
    };

    window.confirmAppDialog = function () {
        const modal = document.getElementById("appDialogModal");
        if (modal) modal.style.display = "none";
        if (!activeDialogState) return;
        const st = activeDialogState;
        activeDialogState = null;
        if (st.mode === "confirm") {
            st.resolve(true);
        } else {
            const val = st.isTextarea
                ? document.getElementById("appDialogTextarea").value
                : document.getElementById("appDialogInput").value;
            st.resolve(val);
        }
    };

    window.cancelAppDialog = function () {
        const modal = document.getElementById("appDialogModal");
        if (modal) modal.style.display = "none";
        if (!activeDialogState) return;
        const st = activeDialogState;
        activeDialogState = null;
        st.resolve(st.mode === "confirm" ? false : null);
    };

    window.showToast = function (msg, kind = "info", durationMs = null) {
        const box = document.getElementById("toastContainer");
        if (!box) return;
        const el = document.createElement("div");
        el.className = `toast toast-${kind}`;
        el.textContent = msg;
        box.appendChild(el);
        const ttl = durationMs !== null ? durationMs : (kind === "error" ? 5200 : 3800);
        setTimeout(() => {
            el.style.opacity = "0";
            setTimeout(() => el.remove(), 220);
        }, ttl);
    };

    window.showProgressToast = function (msg, opts = {}) {
        const box = document.getElementById("toastContainer");
        if (!box) {
            return {
                update: () => {},
                resolve: (finalMsg, kind = "info") => showToast(finalMsg, kind),
                dismiss: () => {}
            };
        }
        const el = document.createElement("div");
        el.className = "toast toast-loading";
        if (opts && opts.tag) el.dataset.tlToastTag = String(opts.tag);
        const spinner = document.createElement("span");
        spinner.className = "toast-spinner";
        spinner.setAttribute("aria-hidden", "true");
        const txt = document.createElement("span");
        txt.className = "toast-text";
        txt.textContent = msg;
        el.appendChild(spinner);
        el.appendChild(txt);

        let closed = false;
        let cancelBtn = null;
        const handle = {
            update(nextMsg) {
                if (closed) return;
                txt.textContent = nextMsg;
            },
            resolve(finalMsg, kind = "success", durationMs = null) {
                if (closed) return;
                closed = true;
                if (spinner.parentNode) spinner.remove();
                if (cancelBtn && cancelBtn.parentNode) cancelBtn.remove();
                el.className = `toast toast-${kind}`;
                txt.textContent = finalMsg;
                const ttl = durationMs !== null ? durationMs : (kind === "error" ? 5500 : 4200);
                setTimeout(() => {
                    el.style.opacity = "0";
                    setTimeout(() => el.remove(), 220);
                }, ttl);
            },
            dismiss() {
                if (closed) return;
                closed = true;
                el.style.opacity = "0";
                setTimeout(() => el.remove(), 220);
            }
        };

        if (opts && typeof opts.onCancel === "function") {
            cancelBtn = document.createElement("button");
            cancelBtn.type = "button";
            cancelBtn.className = "toast-cancel-btn";
            cancelBtn.innerHTML = "&times;";
            cancelBtn.setAttribute("aria-label", opts.cancelTitle || "Cancel");
            cancelBtn.title = opts.cancelTitle || "Cancel";
            cancelBtn.addEventListener("click", (ev) => {
                ev.stopPropagation();
                if (closed || cancelBtn.disabled) return;
                cancelBtn.disabled = true;
                try { opts.onCancel(); } catch (_) { }
                // Always dismiss immediately so clicking X never leaves a stuck/orphaned toast behind
                handle.dismiss();
            });
            el.appendChild(cancelBtn);
        }

        box.appendChild(el);
        return handle;
    };

    async function apiFetch(url, opts = {}) {
        const headers = Object.assign({ "Accept": "application/json" }, opts.headers || {});
        if (opts.json !== undefined) {
            headers["Content-Type"] = "application/json";
            opts.body = JSON.stringify(opts.json);
            delete opts.json;
        }
        const resp = await fetch(url, Object.assign({ credentials: "same-origin" }, opts, { headers }));
        if (resp.status === 401 && !url.includes("/api/auth/login")) {
            setAuthenticatedState(false, null);
            throw new Error("Session expired. Please sign in.");
        }
        const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
        return { status: resp.status, data };
    }

    /* =========================================================================
       AUTHENTICATION & THEME
       ========================================================================= */
    function setAuthenticatedState(isAuth, userObj) {
        window.TL.authenticated = isAuth;
        window.TL.user = userObj;
        document.getElementById("authScreen").style.display = isAuth ? "none" : "flex";
        document.getElementById("appShell").style.display = isAuth ? "flex" : "none";

        if (isAuth && userObj) {
            const activeTheme = userObj.theme || "dark";
            document.documentElement.setAttribute("data-theme", activeTheme);
            syncThemeMenuLabel(activeTheme);
            document.getElementById("navUsernameLabel").textContent = userObj.username;

            document.getElementById("adminScopeWrap").style.display = userObj.is_admin ? "inline-flex" : "none";
            document.getElementById("adminSettingsSection").style.display = userObj.is_admin ? "block" : "none";
            document.getElementById("btnReloadPlugins").style.display = userObj.is_admin ? "inline-flex" : "none";
            const btnCreateTpl = document.getElementById("btnCreateTemplate");
            if (btnCreateTpl) btnCreateTpl.style.display = userObj.is_admin ? "inline-flex" : "none";
            const btnImportTpl = document.getElementById("btnImportTemplateWrap");
            if (btnImportTpl) btnImportTpl.style.display = userObj.is_admin ? "inline-flex" : "none";
            const btnSyncDebrid = document.getElementById("btnSyncDebridHosts");
            if (btnSyncDebrid) btnSyncDebrid.style.display = userObj.is_admin ? "inline-flex" : "none";
            document.getElementById("btnModalNewnym").style.display = userObj.is_admin ? "inline-flex" : "none";
            const btnHomeNewnym = document.getElementById("btnHomeNewnym");
            if (btnHomeNewnym) btnHomeNewnym.style.display = userObj.is_admin ? "inline-flex" : "none";

            loadAnalyzedClipboardUrls();
            initAdjustableTables();
            applyClipboardMonitorState(Boolean(userObj.clipboard_monitor), Boolean(userObj.clipboard_autostart), false);
            syncFooterVersionControl(Boolean(userObj.is_admin));

            const initialView = PATH_TO_VIEW[window.location.pathname] || "home";
            switchView(initialView, false);
            startAdaptivePoller(true);
        } else {
            window.TL.seenClipboardUrls = new Set();
            window.TL.lastClipboardSignature = "";
            window.TL.clipboardBusy = false;
            window.TL.updateStatus = null;
            window.TL.updateInstallStatus = null;
            stopUpdateInstallPoller();
            syncFooterVersionControl(false);
            closeUpdateModal();
            closeUserMenu();
            stopAdaptivePoller();
            stopClipboardTimer();
        }
        if (window.renderIcons) window.renderIcons();
    }

    window.submitLogin = async function () {
        const username = document.getElementById("loginUsername").value.trim();
        const password = document.getElementById("loginPassword").value;
        const errBox = document.getElementById("loginErrorBox");
        errBox.style.display = "none";

        try {
            const { data } = await apiFetch("/api/auth/login", {
                method: "POST",
                json: { username, password }
            });
            if (!data.ok) {
                errBox.textContent = data.error || "Sign-in failed.";
                errBox.style.display = "block";
                return;
            }
            document.getElementById("loginPassword").value = "";
            setAuthenticatedState(true, data.user);
            showToast(`Welcome back, ${data.user.username}!`, "success");
        } catch (err) {
            errBox.textContent = err.message || "Network error during login.";
            errBox.style.display = "block";
        }
    };

    window.handleLogout = async function () {
        clearPersistedSftpSession();
        window.TL.remoteConnected = false;
        window.TL.remoteConnState = { status: "offline", protocol: "", host: "", port: null, path: "", viaTor: null, error: "" };
        window.TL.lastSftpSummary = null;
        renderHomeRemoteStatus();
        try {
            await apiFetch("/api/auth/logout", { method: "POST" });
        } catch (_) { }
        setAuthenticatedState(false, null);
        showToast("Signed out cleanly.", "info");
    };

    function syncThemeMenuLabel(theme) {
        const lbl = document.getElementById("menuThemeLabel");
        if (lbl) {
            lbl.textContent = theme === "dark" ? "Bright Mode" : "Dark Mode";
        }
        const iconWrap = document.getElementById("menuThemeIconWrap");
        if (iconWrap) {
            const iconName = theme === "dark" ? "sun" : "moon";
            iconWrap.innerHTML = `<i data-icon="${iconName}" data-size="15"></i>`;
            if (window.renderIcons) window.renderIcons(iconWrap);
        }
    }

    window.toggleUserMenu = function (ev) {
        if (ev) ev.stopPropagation();
        const menu = document.getElementById("userDropdownMenu");
        const trig = document.getElementById("userMenuTrigger");
        if (!menu || !trig) return;
        const isOpen = menu.classList.toggle("open");
        trig.classList.toggle("open", isOpen);
        trig.setAttribute("aria-expanded", isOpen ? "true" : "false");
    };

    window.closeUserMenu = function () {
        const menu = document.getElementById("userDropdownMenu");
        const trig = document.getElementById("userMenuTrigger");
        if (menu) menu.classList.remove("open");
        if (trig) {
            trig.classList.remove("open");
            trig.setAttribute("aria-expanded", "false");
        }
    };

    document.addEventListener("click", (ev) => {
        const wrap = document.getElementById("userMenuWrap");
        if (wrap && !wrap.contains(ev.target)) {
            closeUserMenu();
        }
        const ctxMenu = document.getElementById("browserContextMenu");
        if (ctxMenu && ctxMenu.style.display !== "none" && !ctxMenu.contains(ev.target)) {
            closeBrowserContextMenu();
        }
    });

    document.addEventListener("keydown", (ev) => {
        if (ev.key === "Escape") {
            closeUserMenu();
            closeBrowserContextMenu();
            if (activeDialogState) cancelAppDialog();
            closeCaptchaSolveModal();
            closeTemplateBuilderModal();
            closeLgRulesModal();
            closeUpdateModal();
            closeTorModal();
            closeTransferRulesModal();
        }
    });

    window.toggleTheme = async function () {
        const cur = document.documentElement.getAttribute("data-theme") || "dark";
        const next = cur === "dark" ? "bright" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        syncThemeMenuLabel(next);
        const prefSel = document.getElementById("prefTheme");
        if (prefSel) prefSel.value = next;
        closeUserMenu();
        if (window.TL.authenticated) {
            try {
                await apiFetch("/api/settings/personal", { method: "PUT", json: { theme: next } });
            } catch (_) { }
        }
    };

    /* =========================================================================
       SINGLE-SHELL SPA ROUTER
       ========================================================================= */
    window.switchView = function (viewName, pushHistory = true) {
        if (!VIEWS.includes(viewName)) viewName = "home";
        window.TL.currentView = viewName;
        document.body.classList.toggle("browser-view-active", viewName === "browser");
        document.body.classList.toggle("home-view-active", viewName === "home");

        VIEWS.forEach((v) => {
            const sec = document.getElementById(`view-${v}`);
            if (sec) sec.classList.toggle("active", v === viewName);
        });

        document.getElementById("navBtnHome").classList.toggle("active", viewName === "home");
        ["downloads", "linkgrabber", "browser", "transfers", "settings", "plugins"].forEach((v) => {
            const btn = document.getElementById("navBtn" + v.charAt(0).toUpperCase() + v.slice(1));
            if (btn) btn.classList.toggle("active", v === viewName);
        });
        ["home", "downloads", "linkgrabber", "browser", "transfers"].forEach((v) => {
            const mBtn = document.getElementById("mobileNavBtn" + v.charAt(0).toUpperCase() + v.slice(1));
            if (mBtn) mBtn.classList.toggle("active", v === viewName);
        });
        const userTrig = document.getElementById("userMenuTrigger");
        if (userTrig) {
            userTrig.classList.toggle("has-active-view", viewName === "settings" || viewName === "plugins");
        }

        if (pushHistory && window.location.pathname !== VIEW_TO_PATH[viewName]) {
            window.history.pushState({ view: viewName }, "", VIEW_TO_PATH[viewName]);
        }

        if (window.TL.authenticated) {
            if (viewName === "linkgrabber") {
                if (!window.TL._lgMobileSidebarInit && window.innerWidth <= 768) {
                    window.TL._lgMobileSidebarInit = true;
                    const grid = document.getElementById("lgWorkspaceGrid");
                    const fBtn = document.getElementById("btnLgSidebarToggle");
                    if (grid) grid.classList.add("sidebar-hidden");
                    if (fBtn) fBtn.classList.remove("btn-primary");
                }
                loadLinkGrabberItems();
            }
            else if (viewName === "browser") initBrowserView();
            else if (viewName === "transfers") {
                loadVaultDirectory(window.TL.vaultPath);
                initTransfersSftpPane();
                loadTransferRules();
                loadTransferRuleLogs();
            } else if (viewName === "settings") {
                loadSettingsView();
            } else if (viewName === "plugins") {
                loadPluginsView();
            }
        }
    };

    window.addEventListener("popstate", () => {
        const view = PATH_TO_VIEW[window.location.pathname] || "home";
        switchView(view, false);
    });

    window.onAdminUserFilterChange = function () {
        window.TL.adminUserFilter = document.getElementById("adminUserFilterSelect").value;
        window.TL.vaultPath = "";
        runSinglePoll();
        if (window.TL.currentView === "transfers") loadVaultDirectory("");
    };

    function getAdminQuerySuffix() {
        if (!window.TL.user || !window.TL.user.is_admin) return "";
        const f = window.TL.adminUserFilter;
        if (!f || f === "self") return "";
        return `user_id=${encodeURIComponent(f)}`;
    }

    /* =========================================================================
       ADAPTIVE JSON POLLER (1.5s ACTIVE / 8s IDLE)
       ========================================================================= */
    function stopAdaptivePoller() {
        if (window.TL.pollTimer) {
            clearTimeout(window.TL.pollTimer);
            window.TL.pollTimer = null;
        }
    }

    function scheduleNextPoll(ms) {
        stopAdaptivePoller();
        const delay = document.visibilityState === "hidden" ? Math.max(ms, 12000) : ms;
        window.TL.pollTimer = setTimeout(runSinglePoll, delay);
    }

    function startAdaptivePoller(immediate = true) {
        stopAdaptivePoller();
        if (immediate) runSinglePoll();
        else scheduleNextPoll(3000);
    }

    document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible" && window.TL.authenticated) {
            runSinglePoll();
        }
    });

    async function runSinglePoll() {
        if (!window.TL.authenticated) return;
        try {
            const q = getAdminQuerySuffix();
            const url = "/api/poll" + (q ? `?${q}` : "");
            const { data } = await apiFetch(url);
            if (!data.ok) return;

            renderTorStatusEverywhere(data.tor);
            renderSummaryAndHome(data);
            renderActiveDownloadsTable(data.packages || []);
            renderTransferJobsTable(data.transfer_jobs || []);
            evaluateTopInteractionPopup(data.packages || [], data.staged_prompts || []);
            if (data.crawl_status) renderLgCrawlStatus(data.crawl_status);

            if (data.users_filter_list) populateAdminFilterDropdown(data.users_filter_list);
            if (window.TL.user && window.TL.user.is_admin && data.update_status) {
                renderUpdateStatus(data.update_status);
            }

            // Detect packages that just completed & vanished from Downloads -> toast + refresh vault if open
            const currentIds = new Set((data.packages || []).map((p) => p.id));
            let vanishedCount = 0;
            window.TL.lastKnownActiveIds.forEach((oldId) => {
                if (!currentIds.has(oldId)) vanishedCount++;
            });
            window.TL.lastKnownActiveIds = currentIds;
            const stagedNow = (data.summary && data.summary.staged_links) || 0;
            if (stagedNow !== window.TL.lastStagedCount && window.TL.currentView === "linkgrabber") {
                loadLinkGrabberItems();
            }
            window.TL.lastStagedCount = stagedNow;

            if (vanishedCount > 0 && window.TL.currentView === "transfers") {
                loadVaultDirectory(window.TL.vaultPath);
            }

            const activeTransfersNow = (data.summary && data.summary.active_remote_transfers) || 0;
            if (window.TL.lastKnownActiveTransfers > 0 && activeTransfersNow === 0) {
                if (window.TL.currentView === "transfers") {
                    loadVaultDirectory(window.TL.vaultPath);
                    loadTransferRules();
                    loadTransferRuleLogs();
                    if (window.TL.remoteConnected) {
                        connectAndListRemote(document.getElementById("sftpRemotePath").value, true);
                    }
                }
            }
            window.TL.lastKnownActiveTransfers = activeTransfersNow;

            window.TL.pollIntervalMs = data.recommended_interval_ms || 8000;
        } catch (_) {
            window.TL.pollIntervalMs = 8000;
        } finally {
            if (window.TL.authenticated) scheduleNextPoll(window.TL.pollIntervalMs);
        }
    }

    function populateAdminFilterDropdown(usersList) {
        const sel = document.getElementById("adminUserFilterSelect");
        if (!sel) return;
        const prev = window.TL.adminUserFilter;
        let html = `<option value="self">My Queue &amp; Vault (${esc(window.TL.user.username)})</option>`;
        html += `<option value="all">All Users (Combined Queue)</option>`;
        usersList.forEach((u) => {
            if (u.id !== window.TL.user.id) {
                html += `<option value="${u.id}">User: ${esc(u.username)} (${esc(u.role)})</option>`;
            }
        });
        if (sel.innerHTML !== html) {
            sel.innerHTML = html;
            sel.value = prev;
        }
    }

    /* =========================================================================
       TOR RAG TELEMETRY & DIAGNOSTICS MODAL
       ========================================================================= */
    function renderTorStatusEverywhere(tor) {
        if (!tor) return;
        const rag = tor.rag_status || "RED";
        const pill = document.getElementById("navTorPill");
        pill.className = `tor-rag-pill rag-${rag}`;

        const labelMap = {
            GREEN: "TOR: SECURED",
            AMBER: tor.admin_clearnet_override ? "TOR: OVERRIDE (UNPROTECTED)" : "TOR: DEGRADED",
            RED: "TOR: BLOCKED / OFFLINE"
        };
        const cc = (tor.exit_country || "").toUpperCase();
        const flagEmoji = (window.TorWorldMap && cc) ? window.TorWorldMap.ccToFlag(cc) : "";
        const locLabel = tor.exit_location_label || (cc ? cc : "");
        const coordLabel = (window.TorWorldMap && typeof tor.exit_lat === "number" && typeof tor.exit_lon === "number")
            ? window.TorWorldMap.formatCoord(tor.exit_lat, tor.exit_lon)
            : "";

        document.getElementById("navTorStatusText").textContent = labelMap[rag] || `TOR: ${rag}`;
        const navIpEl = document.getElementById("navTorIpText");
        if (navIpEl) navIpEl.textContent = "";

        // Unified Home "Tor Transport Security" Card (Header badges + World Map + Policy Grid)
        const homeState = document.getElementById("homeTorState");
        if (homeState) {
            homeState.textContent = rag === "GREEN" ? "Secured" : (rag === "AMBER" ? "Warning" : "Blocked");
            homeState.className = "badge-pill " + (rag === "GREEN" ? "badge-green" : (rag === "AMBER" ? "badge-amber" : "badge-red"));
        }

        const geoBadge = document.getElementById("homeTorGeoBadge");
        if (geoBadge) {
            if (tor.outbound_ip) {
                const geoText = [tor.outbound_ip, locLabel].filter(Boolean).join(" • ");
                geoBadge.textContent = `${flagEmoji ? flagEmoji + " " : ""}${geoText}`;
                geoBadge.className = `tor-stat-geo-badge mono rag-${rag}`;
                geoBadge.style.display = "inline-flex";
                geoBadge.title = coordLabel ? `${geoText} (${coordLabel})` : geoText;
            } else {
                geoBadge.style.display = "none";
            }
        }

        if (window.TorWorldMap) {
            window.TorWorldMap.render("homeTorMapContainer", tor);
        }

        const locationDetailHtml = locLabel
            ? `${flagEmoji ? esc(flagEmoji) + " " : ""}${esc(locLabel)}${coordLabel ? ` <span class="mono" style="font-size:0.75rem; color:var(--text-muted);">(${esc(coordLabel)})</span>` : ""}`
            : `<span style="color:var(--text-muted);">Unresolved</span>`;

        const relayParts = [];
        relayParts.push(esc(tor.exit_nickname || "—"));
        if (tor.exit_fingerprint) relayParts.push(`(${esc(tor.exit_fingerprint)})`);
        if (tor.latency_ms) relayParts.push(`• ${esc(tor.latency_ms)} ms`);

        let outboundStatusText = "TOR BLOCKED";
        let outboundStatusColor = "var(--accent-red)";
        if (tor.admin_clearnet_override) {
            outboundStatusText = "TOR DISABLED (OVERRIDE)";
            outboundStatusColor = "var(--accent-amber)";
        } else if (tor.transport_via_tor && rag === "GREEN") {
            outboundStatusText = "TOR ACTIVE";
            outboundStatusColor = "var(--accent-green)";
        } else if (tor.transport_via_tor && rag === "AMBER") {
            outboundStatusText = "TOR DEGRADED";
            outboundStatusColor = "var(--accent-amber)";
        } else if (!tor.socks_reachable) {
            outboundStatusText = "TOR OFFLINE";
            outboundStatusColor = "var(--accent-red)";
        }

        document.getElementById("homeTorCardBody").innerHTML = `
            <div class="tor-unified-grid">
                <div class="tor-unified-item">
                    <div class="tor-unified-label">Outbound Protection</div>
                    <div class="tor-unified-val">
                        <strong style="color:${outboundStatusColor}; letter-spacing:0.03em;">${outboundStatusText}</strong>
                    </div>
                </div>
                <div class="tor-unified-item">
                    <div class="tor-unified-label">Kill-Switch &amp; Stream Isolation</div>
                    <div class="tor-unified-val">
                        Kill-Switch: <strong style="color:${tor.strict_killswitch ? "var(--accent-green)" : "var(--accent-amber)"};">${tor.strict_killswitch ? "ON" : "OFF"}</strong>
                        &bull; Isolation: <strong style="color:${tor.stream_isolation ? "var(--accent-green)" : "var(--accent-amber)"};">${tor.stream_isolation ? "ON" : "OFF"}</strong>
                    </div>
                </div>
                <div class="tor-unified-item">
                    <div class="tor-unified-label">Geolocated Exit IP</div>
                    <div class="tor-unified-val">
                        <span class="mono">${esc(tor.outbound_ip || "None (Blocked)")}</span>
                        <div style="font-size:0.77rem; color:var(--text-secondary); font-weight:500;">${locationDetailHtml}</div>
                    </div>
                </div>
                <div class="tor-unified-item">
                    <div class="tor-unified-label">Exit Relay &amp; Latency</div>
                    <div class="tor-unified-val">
                        <span class="mono">${relayParts.join(" ")}</span>
                        ${tor.exit_asn ? `<div class="mono" style="font-size:0.73rem; color:var(--text-muted); font-weight:500;">${esc(tor.exit_asn)}</div>` : ""}
                    </div>
                </div>
            </div>
        `;

        // Modal fields
        const mBadge = document.getElementById("torModalRagBadge");
        mBadge.textContent = `${rag} • ${tor.is_tor ? "VERIFIED TOR CIRCUIT" : "NOT ROUTED OVER TOR"}`;
        mBadge.className = "badge-pill " + (rag === "GREEN" ? "badge-green" : (rag === "AMBER" ? "badge-amber" : "badge-red"));
        document.getElementById("torModalMessage").textContent = tor.message || "";
        document.getElementById("torDiagIp").textContent = tor.outbound_ip || "None (Blocked)";
        document.getElementById("torDiagNode").textContent =
            [tor.exit_nickname || "—", locLabel || (cc ? `[${cc}]` : "")].filter(Boolean).join(" • ");
        document.getElementById("torDiagLatency").textContent = tor.latency_ms ? `${tor.latency_ms} ms` : "—";
        document.getElementById("torDiagPolicy").textContent =
            `Kill-Switch: ${tor.strict_killswitch ? "ACTIVE" : "OFF"} • Isolation: ${tor.stream_isolation ? "ON" : "OFF"}`;

        const ctrlBadge = document.getElementById("torDiagCtrlBadge");
        const ctrlDetail = document.getElementById("torDiagCtrlDetail");
        const hopsRow = document.getElementById("torDiagHopsRow");
        if (ctrlBadge && ctrlDetail && hopsRow) {
            const ctrlOk = Boolean(tor.control_reachable);
            const ctrlErr = (tor.control_error || "").trim();
            const hopStatus = (tor.hop_status || "").trim();
            const hops = Array.isArray(tor.circuit_hops) ? tor.circuit_hops : [];

            if (ctrlOk) {
                const resolvedCount = hops.filter((h) => typeof h.lat === "number" && typeof h.lon === "number").length;
                const partial = hops.length > 0 && resolvedCount < hops.length;
                ctrlBadge.textContent = partial ? "CONNECTED (PARTIAL GEO)" : "CONNECTED";
                ctrlBadge.className = "badge-pill " + (partial ? "badge-amber" : "badge-green");
                ctrlDetail.style.color = partial ? "var(--accent-amber)" : "var(--text-secondary)";
                ctrlDetail.textContent = `${tor.circuit_count || 0} built circuit(s) • ${hopStatus || "Circuit data available."}`;
            } else {
                ctrlBadge.textContent = ctrlErr.includes("auth") ? "AUTH ERROR" : "UNREACHABLE";
                ctrlBadge.className = "badge-pill badge-red";
                ctrlDetail.style.color = "var(--accent-red)";
                ctrlDetail.textContent = ctrlErr || hopStatus || "ControlPort unreachable — enable ControlPort 9051 & CookieAuthFileGroupReadable 1 in /etc/tor/torrc.";
            }

            if (hops.length) {
                hopsRow.innerHTML = hops.map((h) => {
                    const mapped = typeof h.lat === "number" && typeof h.lon === "number";
                    const hcc = (h.country || "??").toUpperCase();
                    const src = h.geo_source || (mapped ? "resolved" : "unresolved");
                    const pCls = mapped ? "badge-green" : "badge-amber";
                    const tip = [
                        `Role: ${h.role || "Hop"}`,
                        `Relay: ${h.nickname || "—"}`,
                        h.fingerprint ? `FP: ${h.fingerprint}` : "",
                        h.ip ? `IP: ${h.ip}` : "IP: unavailable",
                        `Geo: ${src}`,
                    ].filter(Boolean).join(" • ");
                    return `<span class="badge-pill ${pCls} mono" style="font-size:0.69rem;" title="${esc(tip)}">${esc(h.role || "Hop")}: ${esc(h.nickname || "—")} [${esc(hcc)}] ${mapped ? "✓" : "⚠"}</span>`;
                }).join("");
            } else {
                hopsRow.innerHTML = "";
            }
        }

        renderTorSubsystems(tor.subsystems || []);
    }

    function renderTorSubsystems(list) {
        const grid = document.getElementById("torDiagSubsystemsGrid");
        if (!grid) return;
        if (!Array.isArray(list) || !list.length) {
            grid.innerHTML = `<div style="font-size:0.78rem; color:var(--text-muted);">No subsystem telemetry available yet.</div>`;
            return;
        }
        const statusMeta = {
            GREEN: ["ROUTED", "badge-green", "is-green"],
            DIRECT_LAN: ["DIRECT LAN", "badge-blue", "is-lan"],
            AMBER: ["DEGRADED", "badge-amber", "is-amber"],
            RED: ["ERROR", "badge-red", "is-red"],
            BYPASSED: ["BYPASSED", "badge-red", "is-red"],
            IDLE: ["IDLE", "", "is-idle"]
        };
        grid.innerHTML = list.map((s) => {
            const [lbl, pillCls, cardCls] = statusMeta[s.status] || [String(s.status || "IDLE"), "", "is-idle"];
            const isoLbl = s.isolation_mode === "bridge" ? "Bridge :9052" : (s.isolation_mode === "shared" ? "Shared" : "Isolated");
            const metaBits = [];
            if (s.last_exit_ip) metaBits.push(`Exit ${s.last_exit_ip}`);
            if (s.last_latency_ms !== null && s.last_latency_ms !== undefined) metaBits.push(`${s.last_latency_ms} ms`);
            const keyTip = s.last_isolation_key || s.iso_pattern || "";
            const errHtml = s.last_error
                ? `<div class="tor-subsys-err">${esc(s.last_error)}</div>`
                : `<div class="tor-subsys-detail">${esc(s.detail || "")}</div>`;
            return `<div class="tor-subsys-card ${cardCls}">
                <div class="tor-subsys-hdr">
                    <strong class="tor-subsys-name">${esc(s.label)}</strong>
                    <span class="badge-pill ${pillCls}" style="font-size:0.64rem; padding:2px 7px;">${esc(lbl)}</span>
                </div>
                <div class="tor-subsys-meta">
                    <span class="badge-pill mono" style="font-size:0.62rem; padding:1px 6px;" title="Circuit key: ${esc(keyTip)}">${esc(isoLbl)}</span>
                    ${metaBits.length ? `<span class="mono">${esc(metaBits.join(" • "))}</span>` : `<span class="mono" style="color:var(--text-muted);">${esc(s.iso_pattern || "")}</span>`}
                </div>
                ${errHtml}
                <div class="tor-subsys-foot">
                    <span class="tor-subsys-ts">${s.last_ok_at ? "OK " + esc(new Date(s.last_ok_at).toLocaleTimeString()) : (s.last_error_at ? "Err " + esc(new Date(s.last_error_at).toLocaleTimeString()) : "Untested")}</span>
                    <button type="button" class="btn btn-xs" onclick="triggerSubsystemTest('${esc(s.id)}', this)">Test</button>
                </div>
            </div>`;
        }).join("");
    }

    window.triggerSubsystemTest = async function (subsystem, btnEl) {
        const origText = btnEl ? btnEl.textContent : "";
        if (btnEl) {
            btnEl.disabled = true;
            btnEl.textContent = "Testing…";
        }
        try {
            const { data } = await apiFetch("/api/tor/test-subsystem", {
                method: "POST",
                json: { subsystem }
            });
            if (data.ok && data.tor) {
                renderTorStatusEverywhere(data.tor);
                const tested = Array.isArray(data.tested) ? data.tested : [];
                const failed = tested.filter((t) => t.status === "RED" || t.status === "BYPASSED");
                if (subsystem === "all") {
                    showToast(
                        failed.length
                            ? `${failed.length} section(s) need attention: ${failed.map((f) => f.label).join(", ")}`
                            : `All ${tested.length} section(s) verified.`,
                        failed.length ? "error" : "success"
                    );
                } else if (tested[0]) {
                    const t = tested[0];
                    showToast(
                        `${t.label}: ${t.status === "GREEN" ? (t.detail || "OK") : (t.last_error || t.detail || t.status)}`,
                        t.status === "GREEN" ? "success" : (t.status === "DIRECT_LAN" ? "info" : "error")
                    );
                }
            } else {
                showToast((data && data.error) || "Subsystem test failed.", "error");
            }
        } catch (err) {
            showToast(err.message || "Subsystem test failed.", "error");
        } finally {
            if (btnEl) {
                btnEl.disabled = false;
                btnEl.textContent = origText || "Test";
            }
        }
    };

    window.triggerTorTest = async function (ev) {
        if (ev) ev.stopPropagation();
        showToast("Probing live Tor circuit via check.torproject.org...", "info");
        try {
            const { data } = await apiFetch("/api/tor/test", { method: "POST" });
            if (data.ok && data.tor) {
                renderTorStatusEverywhere(data.tor);
                loadTorAudits();
                const kind = data.tor.rag_status === "GREEN" ? "success" : (data.tor.rag_status === "AMBER" ? "info" : "error");
                showToast(`Tor Check [${data.tor.rag_status}]: ${data.tor.message}`, kind);
            }
        } catch (err) {
            showToast(err.message || "Tor connection test failed.", "error");
        }
    };

    window.triggerTorNewnym = async function () {
        showToast("Requesting fresh Tor exit circuit (NEWNYM)...", "info");
        try {
            const { data } = await apiFetch("/api/tor/newnym", { method: "POST" });
            if (data.ok && data.tor) {
                renderTorStatusEverywhere(data.tor);
                loadTorAudits();
                showToast(data.tor.rotation_note || "Rotated Tor circuit.", "success");
            } else {
                showToast(data.error || "NEWNYM failed.", "error");
            }
        } catch (err) {
            showToast(err.message, "error");
        }
    };

    async function loadTorAudits() {
        try {
            const { data } = await apiFetch("/api/tor/audits");
            const tbody = document.getElementById("torAuditTableBody");
            if (!tbody) return;
            if (!data.ok || !data.audits || !data.audits.length) {
                tbody.innerHTML = `<tr><td colspan="7" class="empty-state" style="padding: 14px;">No audit records yet.</td></tr>`;
                renderHomeTorHistory([]);
                return;
            }
            renderHomeTorHistory(data.audits);
            tbody.innerHTML = data.audits.map((a) => {
                const cls = a.rag_status === "GREEN" ? "badge-green" : (a.rag_status === "AMBER" ? "badge-amber" : "badge-red");
                const ts = a.created_at ? new Date(a.created_at).toLocaleTimeString() : "—";
                let reason = (a.message || "").trim();
                if (!reason) {
                    if (a.rag_status === "AMBER" && a.latency_ms && a.latency_ms > 5000) {
                        reason = `Sustained high relay latency (${a.latency_ms} ms)`;
                    } else if (a.rag_status === "AMBER" && a.bootstrap_pct !== null && a.bootstrap_pct !== undefined && a.bootstrap_pct < 100) {
                        reason = `Tor bootstrapping (${a.bootstrap_pct}%)`;
                    } else if (a.rag_status === "RED") {
                        reason = "Tor unverified or unreachable";
                    } else {
                        reason = "—";
                    }
                }
                const reasonColor = a.rag_status === "RED"
                    ? "var(--accent-red)"
                    : (a.rag_status === "AMBER" ? "var(--accent-amber)" : "var(--text-secondary)");
                return `<tr>
                    <td class="mono" style="white-space: nowrap;">${esc(ts)}</td>
                    <td style="white-space: nowrap;"><span class="badge-pill ${cls}">${esc(a.rag_status)}</span></td>
                    <td class="mono" style="white-space: nowrap;">${esc(a.outbound_ip || "—")}</td>
                    <td class="mono" style="white-space: nowrap;">${esc(a.exit_nickname || "—")} ${a.exit_country ? "[" + esc(a.exit_country) + "]" : ""}</td>
                    <td class="mono" style="white-space: nowrap;">${a.latency_ms ? a.latency_ms + " ms" : "—"}</td>
                    <td style="white-space: nowrap;">${esc(a.trigger)}</td>
                    <td style="font-size: 0.78rem; color: ${reasonColor}; min-width: 240px; max-width: 380px; white-space: normal; line-height: 1.35;" title="${esc(reason)}">${esc(reason)}</td>
                </tr>`;
            }).join("");
        } catch (_) { }
    }

    function renderHomeTorHistory(audits) {
        const box = document.getElementById("homeTorHistoryList");
        if (!box) return;
        const rows = Array.isArray(audits) ? audits : [];
        if (!rows.length) {
            box.innerHTML = `<div class="empty-state" style="padding: 12px;">No Tor circuit checks logged yet.</div>`;
            return;
        }
        box.innerHTML = rows.map((a) => {
            const rag = a.rag_status || "RED";
            const ts = a.created_at ? new Date(a.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "—";
            const cc = (a.exit_country || "").toUpperCase();
            const exitName = a.exit_nickname || a.outbound_ip || (rag === "RED" ? "Unreachable" : "Unknown Exit");
            const exitLabel = cc ? `${cc} • ${exitName}` : exitName;
            const metaParts = [];
            if (a.latency_ms) metaParts.push(`${a.latency_ms} ms`);
            metaParts.push(ts);
            const msg = (a.message || "").trim();
            const showNote = rag !== "GREEN" && msg;
            const msgColor = rag === "RED" ? "var(--accent-red)" : "var(--accent-amber)";
            const tip = [rag, exitLabel, a.outbound_ip || "", a.trigger || "", msg].filter(Boolean).join(" • ");
            return `<div class="tor-hist-row" role="button" tabindex="0" onclick="openTorModal()"
                onkeydown="if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); openTorModal(); }"
                title="${esc(tip)}">
                <div class="tor-hist-top">
                    <span class="tor-hist-main">
                        <span class="tor-hist-dot rag-${esc(rag)}"></span>
                        <span class="tor-hist-exit mono">${esc(exitLabel)}</span>
                    </span>
                    <span class="tor-hist-meta mono">${esc(metaParts.join(" • "))}</span>
                </div>
                ${showNote ? `<div class="tor-hist-msg" style="color:${msgColor};">${esc(msg)}</div>` : ""}
            </div>`;
        }).join("");
    }

    window.openTorModal = function () {
        document.getElementById("torModal").style.display = "flex";
        loadTorAudits();
    };
    window.closeTorModal = function () {
        document.getElementById("torModal").style.display = "none";
    };

    /* =========================================================================
       HOME & ACTIVE DOWNLOADS QUEUE (AUTO-VANISH ON COMPLETION)
       ========================================================================= */
    function renderSummaryAndHome(data) {
        const s = data.summary || {};
        const activePkgs = s.active_packages || 0;
        const stagedLinks = s.staged_links || 0;
        document.getElementById("navBadgeDownloads").textContent = activePkgs;
        document.getElementById("navBadgeLinkgrabber").textContent = stagedLinks;
        const mDlBadge = document.getElementById("mobileNavBadgeDownloads");
        if (mDlBadge) {
            mDlBadge.textContent = activePkgs > 99 ? "99+" : String(activePkgs);
            mDlBadge.style.display = activePkgs > 0 ? "inline-flex" : "none";
        }
        const mLgBadge = document.getElementById("mobileNavBadgeLinkgrabber");
        if (mLgBadge) {
            mLgBadge.textContent = stagedLinks > 99 ? "99+" : String(stagedLinks);
            mLgBadge.style.display = stagedLinks > 0 ? "inline-flex" : "none";
        }

        document.getElementById("homeSpeedVal").textContent = fmtSpeed(s.aggregate_speed_bps || 0);
        const pkgCountEl = document.getElementById("homeActivePkgCount");
        if (pkgCountEl) pkgCountEl.textContent = `${activePkgs} pkg${activePkgs === 1 ? "" : "s"}`;
        const stagedCountEl = document.getElementById("homeStagedCount");
        if (stagedCountEl) stagedCountEl.textContent = `${stagedLinks} link${stagedLinks === 1 ? "" : "s"}`;
        const legacyActiveEl = document.getElementById("homeActiveCount");
        if (legacyActiveEl) {
            legacyActiveEl.textContent = `${activePkgs} active package(s) • ${stagedLinks} staged in LinkGrabber`;
        }

        // Live Active Queue Preview in Downloads & LinkGrabber Overview card
        const queuePreview = document.getElementById("homeActiveQueuePreview");
        if (queuePreview) {
            const pkgs = data.packages || [];
            if (!pkgs.length) {
                queuePreview.innerHTML = `<div class="empty-state" style="padding: 15px;">No active downloads running. Paste a URL above or stage bulk links in <strong>LinkGrabber</strong>.</div>`;
            } else {
                queuePreview.innerHTML = pkgs.slice(0, 4).map((p) => {
                    const pct = Math.min(100, Math.max(0, Number(p.progress_pct || 0)));
                    const stCls = p.status === "downloading" ? "badge-green" : (p.status === "error" ? "badge-red" : "badge-amber");
                    return `
                        <div style="padding: 8px 10px; background: var(--bg-input); border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); display: flex; flex-direction: column; gap: 5px; cursor: pointer;" onclick="switchView('downloads')">
                            <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px;">
                                <strong style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${esc(p.name)}</strong>
                                <span class="badge-pill ${stCls}">${esc((p.status || "queued").toUpperCase())}</span>
                            </div>
                            <div class="progress-track" style="height: 6px;">
                                <div class="progress-fill" style="width: ${pct}%;"></div>
                            </div>
                            <div class="mono" style="display: flex; justify-content: space-between; font-size: 0.72rem; color: var(--text-muted);">
                                <span>${pct.toFixed(1)}% • ${fmtBytes(p.downloaded_bytes)}${p.total_bytes ? " / " + fmtBytes(p.total_bytes) : ""}</span>
                                <span>${p.speed_bps > 0 ? fmtSpeed(p.speed_bps) : ""}</span>
                            </div>
                        </div>
                    `;
                }).join("");
            }
        }

        const DONUT_CIRC = 188.496; // 2 * Math.PI * 30
        function updateStorageDonut(fillId, labelId, rawPct) {
            const fillEl = document.getElementById(fillId);
            const labelEl = document.getElementById(labelId);
            const num = Number(rawPct);
            const clamped = Number.isFinite(num) ? Math.min(100, Math.max(0, num)) : 0;
            if (fillEl) {
                fillEl.style.strokeDashoffset = (DONUT_CIRC * (1 - clamped / 100)).toFixed(2);
                fillEl.classList.remove("is-warn", "is-crit");
                if (clamped >= 95) fillEl.classList.add("is-crit");
                else if (clamped >= 85) fillEl.classList.add("is-warn");
            }
            if (labelEl) {
                labelEl.textContent = (clamped > 0 && clamped < 1) ? "<1%" : `${Math.round(clamped)}%`;
            }
        }

        if (data.quota) {
            const q = data.quota;
            document.getElementById("homeQuotaVal").textContent = fmtBytes(q.used_bytes);
            const quotaLabel = q.quota_mb > 0
                ? `${fmtBytes(q.used_bytes)} of ${q.quota_mb} MB (${q.quota_pct}%)`
                : `${fmtBytes(q.used_bytes)} used (Unlimited quota)`;
            document.getElementById("homeQuotaMeta").textContent = quotaLabel;
            document.getElementById("vaultQuotaPill").textContent = `Vault: ${quotaLabel}`;

            let vaultPct = 0;
            if (q.quota_mb > 0) {
                vaultPct = Number(q.quota_pct || 0);
            } else if (data.host_disk && Number(data.host_disk.total_bytes) > 0) {
                vaultPct = (Number(q.used_bytes || 0) / Number(data.host_disk.total_bytes)) * 100;
            }
            updateStorageDonut("homeQuotaDonutFill", "homeQuotaDonutPct", vaultPct);
        }

        if (data.host_disk) {
            document.getElementById("homeDiskFreeVal").textContent = fmtBytes(data.host_disk.free_bytes);
            document.getElementById("homeDiskMeta").textContent =
                `${data.host_disk.used_pct}% used of ${fmtBytes(data.host_disk.total_bytes)}`;
            updateStorageDonut("homeDiskDonutFill", "homeDiskDonutPct", data.host_disk.used_pct);
        }

        if (data.sftp_summary) {
            window.TL.lastSftpSummary = data.sftp_summary;
        }
        renderHomeRemoteStatus(data.sftp_summary || window.TL.lastSftpSummary, s.active_remote_transfers || 0);
        if (Array.isArray(data.tor_audits)) {
            renderHomeTorHistory(data.tor_audits);
        }

        const recentBox = document.getElementById("homeRecentCompletedList");
        const recent = data.recent_completed || [];
        if (!recent.length) {
            recentBox.innerHTML = `<div class="empty-state" style="padding: 15px;">No completed transfers in Vault yet. Finished packages move automatically into <strong>Transfers / SFTP</strong>.</div>`;
        } else {
            recentBox.innerHTML = recent.map((p) => `
                <div style="display:flex;justify-content:space-between;align-items:center;padding:7px 10px;background:var(--bg-input);border-radius:var(--radius-sm);gap:8px;">
                    <div style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
                        <strong>${esc(p.name)}</strong>
                        <span style="font-size:0.74rem;color:var(--text-muted);"> • ${fmtBytes(p.total_bytes)}</span>
                    </div>
                </div>
            `).join("");
        }
    }

    window.submitQuickAdd = async function () {
        const urlInput = document.getElementById("quickAddUrl");
        const pwInput = document.getElementById("quickAddPassword");
        const url = urlInput.value.trim();
        if (!url) return;
        const btn = document.getElementById("btnQuickAddStart");
        btn.disabled = true;
        try {
            const { data } = await apiFetch("/api/downloads/quick-add", {
                method: "POST",
                json: { url, link_password: pwInput.value }
            });
            if (!data.ok) {
                showToast(data.error || "Could not start download.", "error");
                return;
            }
            urlInput.value = "";
            pwInput.value = "";
            markUrlsAnalyzed(extractClipboardUrls(url));
            const promPkgs = data.promoted_packages || [];
            if (promPkgs.some((p) => p.status === "waiting_password")) {
                showToast("🔒 Password required for this link — enter it in the popup at the top of the page.", "info");
                runSinglePoll();
                return;
            }
            if (promPkgs.some((p) => p.status === "waiting_captcha")) {
                showToast("🛡️ Human verification (CAPTCHA) required — check the notification at the top of the page.", "info");
                runSinglePoll();
                return;
            }
            if (data.killswitch_blocked) {
                showToast("Tor Kill-Switch active: link staged safely in LinkGrabber until Tor is GREEN.", "info");
                switchView("linkgrabber");
            } else {
                showToast("Package added to active Downloads queue!", "success");
                switchView("downloads");
                runSinglePoll();
            }
        } catch (err) {
            showToast(err.message, "error");
        } finally {
            btn.disabled = false;
        }
    };

    /* =========================================================================
       ADJUSTABLE TABLE COLUMNS (DOWNLOADS & LINKGRABBER)
       ========================================================================= */
    const ADJUSTABLE_TABLES = {
        downloads: {
            tableId: "downloadsTable",
            menuId: "dlColumnsMenu",
            btnId: "btnDlColumns",
            nameMinWidth: 180,
            columns: [
                { key: "name", label: "Package / File", defaultVisible: true, locked: true, defaultWidth: null, minWidth: 160 },
                { key: "tor", label: "Tor", defaultVisible: true, locked: false, defaultWidth: 52, minWidth: 44 },
                { key: "progress", label: "Progress", defaultVisible: true, locked: false, defaultWidth: 180, minWidth: 110 },
                { key: "size", label: "Size", defaultVisible: true, locked: false, defaultWidth: 98, minWidth: 74 },
                { key: "speed", label: "Speed", defaultVisible: true, locked: false, defaultWidth: 104, minWidth: 76 },
                { key: "eta", label: "ETA", defaultVisible: true, locked: false, defaultWidth: 78, minWidth: 62 },
                { key: "status", label: "Status", defaultVisible: true, locked: false, defaultWidth: 142, minWidth: 96 },
                { key: "controls", label: "Controls", defaultVisible: true, locked: true, defaultWidth: 196, minWidth: 130 }
            ]
        },
        linkgrabber: {
            tableId: "lgTable",
            menuId: "lgColumnsMenu",
            btnId: "btnLgColumns",
            nameMinWidth: 200,
            columns: [
                { key: "check", label: "Select", defaultVisible: true, locked: true, defaultWidth: 38, minWidth: 34 },
                { key: "name", label: "Package / Filename", defaultVisible: true, locked: true, defaultWidth: null, minWidth: 180 },
                { key: "size", label: "Size", defaultVisible: true, locked: false, defaultWidth: 98, minWidth: 74 },
                { key: "hoster", label: "Hoster", defaultVisible: true, locked: false, defaultWidth: 152, minWidth: 90 },
                { key: "subfolder", label: "Subfolder", defaultVisible: false, locked: false, defaultWidth: 148, minWidth: 90 },
                { key: "status", label: "Status", defaultVisible: true, locked: false, defaultWidth: 124, minWidth: 84 },
                { key: "actions", label: "Actions", defaultVisible: true, locked: true, defaultWidth: 212, minWidth: 130 }
            ]
        }
    };

    function getAdjustableTableStorageKey(tableKey) {
        const uid = (window.TL.user && window.TL.user.id) ? String(window.TL.user.id) : "anon";
        return `tl_table_cols_${tableKey}_${uid}`;
    }

    function getDefaultTableColState(tableKey) {
        const cfg = ADJUSTABLE_TABLES[tableKey];
        const hidden = cfg ? cfg.columns.filter((c) => !c.defaultVisible && !c.locked).map((c) => c.key) : [];
        return { hidden, widths: {} };
    }

    function loadTableColState(tableKey) {
        const cfg = ADJUSTABLE_TABLES[tableKey];
        const fallback = getDefaultTableColState(tableKey);
        if (!cfg) return fallback;
        try {
            const raw = localStorage.getItem(getAdjustableTableStorageKey(tableKey));
            if (!raw) return fallback;
            const parsed = JSON.parse(raw);
            if (!parsed || typeof parsed !== "object") return fallback;
            const validToggleKeys = new Set(cfg.columns.filter((c) => !c.locked).map((c) => c.key));
            const hidden = Array.isArray(parsed.hidden)
                ? Array.from(new Set(parsed.hidden.filter((k) => validToggleKeys.has(k))))
                : fallback.hidden;
            const widths = {};
            if (parsed.widths && typeof parsed.widths === "object") {
                cfg.columns.forEach((c) => {
                    const val = Number(parsed.widths[c.key]);
                    if (Number.isFinite(val) && val >= c.minWidth && val <= 680) {
                        widths[c.key] = Math.round(val);
                    }
                });
            }
            return { hidden, widths };
        } catch (_) {
            return fallback;
        }
    }

    function saveTableColState(tableKey, state) {
        try {
            localStorage.setItem(getAdjustableTableStorageKey(tableKey), JSON.stringify(state));
        } catch (_) { }
    }

    function getTableVisibleColCount(tableKey) {
        const cfg = ADJUSTABLE_TABLES[tableKey];
        if (!cfg) return 1;
        const hiddenSet = new Set(loadTableColState(tableKey).hidden);
        return Math.max(1, cfg.columns.filter((c) => c.locked || !hiddenSet.has(c.key)).length);
    }

    function applyTableColumnState(tableKey) {
        const cfg = ADJUSTABLE_TABLES[tableKey];
        if (!cfg) return;
        const table = document.getElementById(cfg.tableId);
        if (!table) return;
        const state = loadTableColState(tableKey);
        const hiddenSet = new Set(state.hidden);
        const defaultHiddenSet = new Set(getDefaultTableColState(tableKey).hidden);

        let isCustomized = Object.keys(state.widths).length > 0 || hiddenSet.size !== defaultHiddenSet.size;
        if (!isCustomized) {
            for (const k of hiddenSet) {
                if (!defaultHiddenSet.has(k)) {
                    isCustomized = true;
                    break;
                }
            }
        }

        let fixedSum = 0;
        let nameExplicitWidth = null;
        cfg.columns.forEach((col) => {
            const hide = !col.locked && hiddenSet.has(col.key);
            table.classList.toggle(`hide-col-${col.key}`, hide);
            const colEl = table.querySelector(`colgroup col[data-col="${col.key}"]`);
            const customW = state.widths[col.key];
            if (colEl) {
                if (customW) colEl.style.width = `${customW}px`;
                else colEl.style.removeProperty("width");
            }
            if (!hide) {
                if (col.key === "name") {
                    if (customW) nameExplicitWidth = customW;
                } else {
                    fixedSum += customW || col.defaultWidth || col.minWidth || 90;
                }
            }
        });

        if (isCustomized) {
            const minTotal = fixedSum + (nameExplicitWidth || cfg.nameMinWidth);
            table.style.minWidth = `${minTotal}px`;
        } else {
            table.style.removeProperty("min-width");
        }

        const emptyCell = table.querySelector("tbody td.empty-state");
        if (emptyCell) {
            emptyCell.setAttribute("colspan", String(getTableVisibleColCount(tableKey)));
        }

        const btn = document.getElementById(cfg.btnId);
        if (btn) {
            const visibleCount = cfg.columns.filter((c) => !c.locked && !hiddenSet.has(c.key)).length;
            const totalToggle = cfg.columns.filter((c) => !c.locked).length;
            const hasHidden = visibleCount !== totalToggle;
            const small = tableKey === "linkgrabber";
            btn.innerHTML = `<i data-icon="columns" data-size="${small ? "12" : "14"}"></i> Columns${isCustomized ? ` <span class="col-picker-count">${visibleCount}/${totalToggle}</span>` : ""}`;
            btn.setAttribute("title", `Columns (${visibleCount}/${totalToggle} optional shown${hasHidden ? "" : " — all visible"}). Drag header edges to resize.`);
            if (window.renderIcons) window.renderIcons(btn);
        }
    }

    function renderTableColumnMenu(tableKey) {
        const cfg = ADJUSTABLE_TABLES[tableKey];
        if (!cfg) return;
        const menu = document.getElementById(cfg.menuId);
        if (!menu) return;
        const state = loadTableColState(tableKey);
        const hiddenSet = new Set(state.hidden);
        const title = tableKey === "downloads" ? "Downloads Columns" : "LinkGrabber Columns";

        const itemsHtml = cfg.columns.filter((c) => c.key !== "check").map((col) => {
            const checked = col.locked || !hiddenSet.has(col.key);
            return `<label class="col-picker-item${col.locked ? " is-locked" : ""}">
                <span class="col-picker-item-left">
                    <input type="checkbox" ${checked ? "checked" : ""} ${col.locked ? "disabled" : ""} data-col-toggle-table="${esc(tableKey)}" data-col-toggle-key="${esc(col.key)}">
                    <span>${esc(col.label)}</span>
                </span>
                ${col.locked ? `<span class="col-picker-lock">Locked</span>` : ""}
            </label>`;
        }).join("");

        menu.innerHTML = `
            <div class="col-picker-title">${esc(title)}</div>
            ${itemsHtml}
            <div class="col-picker-footer">
                <span class="col-picker-hint">Drag edges to resize</span>
                <button type="button" class="btn btn-xs" onclick="resetTableColumns('${esc(tableKey)}')">Reset</button>
            </div>
        `;

        menu.querySelectorAll("input[data-col-toggle-key]").forEach((chk) => {
            chk.addEventListener("change", () => {
                const tk = chk.getAttribute("data-col-toggle-table");
                const ck = chk.getAttribute("data-col-toggle-key");
                const next = loadTableColState(tk);
                const set = new Set(next.hidden);
                if (chk.checked) set.delete(ck);
                else set.add(ck);
                next.hidden = Array.from(set);
                saveTableColState(tk, next);
                applyTableColumnState(tk);
            });
        });
    }

    function closeAllTableColumnMenus() {
        Object.keys(ADJUSTABLE_TABLES).forEach((tk) => {
            const cfg = ADJUSTABLE_TABLES[tk];
            const menu = document.getElementById(cfg.menuId);
            const btn = document.getElementById(cfg.btnId);
            if (menu) menu.style.display = "none";
            if (btn) btn.setAttribute("aria-expanded", "false");
        });
    }

    window.toggleTableColumnMenu = function (tableKey, ev) {
        if (ev) ev.stopPropagation();
        const cfg = ADJUSTABLE_TABLES[tableKey];
        if (!cfg) return;
        const menu = document.getElementById(cfg.menuId);
        const btn = document.getElementById(cfg.btnId);
        if (!menu || !btn) return;
        const isOpen = menu.style.display !== "none";
        closeAllTableColumnMenus();
        if (!isOpen) {
            renderTableColumnMenu(tableKey);
            menu.style.display = "flex";
            btn.setAttribute("aria-expanded", "true");
        }
    };

    window.resetTableColumns = function (tableKey) {
        const defaults = getDefaultTableColState(tableKey);
        saveTableColState(tableKey, defaults);
        applyTableColumnState(tableKey);
        renderTableColumnMenu(tableKey);
        showToast("Column layout reset to defaults.", "info");
    };

    function bindTableColumnResizers(tableKey) {
        const cfg = ADJUSTABLE_TABLES[tableKey];
        if (!cfg) return;
        const table = document.getElementById(cfg.tableId);
        if (!table) return;
        const lastKey = cfg.columns[cfg.columns.length - 1].key;

        cfg.columns.forEach((col) => {
            if (col.key === "check" || col.key === lastKey) return;
            const th = table.querySelector(`thead th[data-col="${col.key}"]`);
            if (!th || th.dataset.resizerBound === "1") return;
            th.dataset.resizerBound = "1";

            const handle = document.createElement("span");
            handle.className = "col-resizer";
            handle.title = `Drag to resize ${col.label} (double-click to reset)`;
            handle.setAttribute("aria-hidden", "true");

            handle.addEventListener("dblclick", (ev) => {
                ev.preventDefault();
                ev.stopPropagation();
                const state = loadTableColState(tableKey);
                if (state.widths[col.key] !== undefined) {
                    delete state.widths[col.key];
                    saveTableColState(tableKey, state);
                    applyTableColumnState(tableKey);
                }
            });

            handle.addEventListener("pointerdown", (ev) => {
                if (ev.button !== 0) return;
                ev.preventDefault();
                ev.stopPropagation();
                const startX = ev.clientX;
                const startW = Math.round(th.getBoundingClientRect().width);
                handle.classList.add("is-resizing");
                document.body.classList.add("is-resizing-col");
                try { handle.setPointerCapture(ev.pointerId); } catch (_) { }

                let lastW = startW;
                const onMove = (moveEv) => {
                    lastW = Math.max(col.minWidth, Math.min(680, Math.round(startW + (moveEv.clientX - startX))));
                    const colEl = table.querySelector(`colgroup col[data-col="${col.key}"]`);
                    if (colEl) colEl.style.width = `${lastW}px`;
                };
                const onUp = () => {
                    handle.classList.remove("is-resizing");
                    document.body.classList.remove("is-resizing-col");
                    handle.removeEventListener("pointermove", onMove);
                    handle.removeEventListener("pointerup", onUp);
                    handle.removeEventListener("pointercancel", onUp);
                    if (lastW !== startW) {
                        const state = loadTableColState(tableKey);
                        state.widths[col.key] = lastW;
                        saveTableColState(tableKey, state);
                        applyTableColumnState(tableKey);
                    }
                };
                handle.addEventListener("pointermove", onMove);
                handle.addEventListener("pointerup", onUp);
                handle.addEventListener("pointercancel", onUp);
            });

            th.appendChild(handle);
        });
    }

    function initAdjustableTables() {
        Object.keys(ADJUSTABLE_TABLES).forEach((tk) => {
            applyTableColumnState(tk);
            bindTableColumnResizers(tk);
        });
        if (!window.TL._colMenusBound) {
            window.TL._colMenusBound = true;
            document.addEventListener("click", (ev) => {
                if (!ev.target.closest || !ev.target.closest(".col-picker-wrap")) {
                    closeAllTableColumnMenus();
                }
            });
            document.addEventListener("keydown", (ev) => {
                if (ev.key === "Escape") closeAllTableColumnMenus();
            });
        }
    }

    window.togglePackageExpand = function (pkgId) {
        window.TL.expandedPackages[pkgId] = window.TL.expandedPackages[pkgId] === false;
        if (Array.isArray(window.TL.lastPackagesCache) && window.TL.lastPackagesCache.length) {
            renderActiveDownloadsTable(window.TL.lastPackagesCache);
        } else {
            runSinglePoll();
        }
    };

    function renderActiveDownloadsTable(packages) {
        const tbody = document.getElementById("downloadsTableBody");
        if (!tbody) return;
        // Avoid replacing the DOM mid-drag so browser drag operations stay smooth
        if (window.TL._isDraggingDlPkg) return;
        applyTableColumnState("downloads");
        if (!packages.length) {
            tbody.innerHTML = `<tr><td colspan="${getTableVisibleColCount("downloads")}" class="empty-state">No active downloads in queue. Completed packages automatically vanish from here and are browsable in <strong>Transfers / SFTP</strong>.</td></tr>`;
            return;
        }

        const showOwner = window.TL.user && window.TL.user.is_admin && window.TL.adminUserFilter !== "self";
        let html = "";

        packages.forEach((pkg) => {
            const expanded = window.TL.expandedPackages[pkg.id] !== false;
            const statusCls = pkg.status === "downloading" ? "badge-green"
                : (pkg.status === "error" ? "badge-red"
                    : ((pkg.status === "paused" || pkg.status === "waiting_password" || pkg.status === "waiting_captcha" || pkg.status === "waiting_cooldown") ? "badge-amber" : "badge-blue"));
            const statusDisplay = pkg.status === "waiting_password" ? "PASSWORD NEEDED"
                : (pkg.status === "waiting_captcha" ? "CAPTCHA NEEDED"
                    : (pkg.status === "waiting_cooldown"
                        ? (pkg.cooldown_seconds > 0 ? `WAIT ${pkg.cooldown_seconds}s` : "COOLDOWN")
                        : pkg.status.toUpperCase()));

            const pkgEtaText = fmtEta(pkg.eta_seconds);
            html += `<tr class="dl-pkg-row" draggable="true" data-dl-pkg-id="${pkg.id}">
                <td class="dl-cell-name" data-col="name">
                    <div style="display:flex;align-items:center;gap:6px;min-width:0;">
                        <span class="pkg-drag-handle" title="Drag top/bottom edge to reorder, or drop onto center of another package to merge">⋮⋮</span>
                        <button type="button" class="btn btn-xs" style="padding:2px 6px;" onclick="togglePackageExpand(${pkg.id})">${expanded ? "▾" : "▸"}</button>
                        <div style="min-width:0;flex:1;">
                            <div style="font-weight:700;display:flex;align-items:center;gap:6px;min-width:0;">
                                <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;" title="${esc(pkg.name)}">${esc(pkg.name)}</span>
                                <span class="badge-pill" style="flex-shrink:0;font-size:0.65rem;padding:1px 6px;">${pkg.item_count} file(s)</span>
                                ${showOwner ? `<span class="badge-pill badge-purple" style="flex-shrink:0;font-size:0.65rem;padding:1px 6px;">@${esc(pkg.owner_username)}</span>` : ""}
                            </div>
                            ${pkg.error_message ? `<div style="font-size:0.71rem;line-height:1.25;color:${(pkg.status === "waiting_password" || pkg.status === "waiting_captcha" || pkg.status === "waiting_cooldown") ? "var(--accent-amber)" : "var(--accent-red)"};margin-top:1px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(pkg.error_message)}">${esc(pkg.error_message)}</div>` : ""}
                        </div>
                    </div>
                </td>
                <td class="dl-cell-tor" data-col="tor" data-label="Tor" style="text-align:center;">${renderTransportBadge(pkg.transport_via_tor, pkg.transport_label, true)}</td>
                <td class="dl-cell-progress" data-col="progress" data-label="Progress">
                    <div style="display:flex;justify-content:space-between;font-size:0.7rem;line-height:1.15;margin-bottom:2px;gap:6px;">
                        <span style="font-weight:700;">${pkg.progress_pct.toFixed(1)}%</span>
                        <span class="mono">${fmtBytes(pkg.downloaded_bytes)}${pkg.total_bytes > 0 ? " / " + fmtBytes(pkg.total_bytes) : ""}</span>
                    </div>
                    <div class="progress-track" style="height:4px;"><div class="progress-fill" style="width:${pkg.progress_pct}%"></div></div>
                </td>
                <td class="dl-cell-size mono" data-col="size" data-label="Size">${pkg.total_bytes > 0 ? fmtBytes(pkg.total_bytes) : fmtBytes(pkg.downloaded_bytes) + " (Stream)"}</td>
                <td class="dl-cell-speed mono" data-col="speed" data-label="Speed">${fmtSpeed(pkg.speed_bps)}</td>
                <td class="dl-cell-eta mono" data-col="eta" data-label="ETA" title="${esc("ETA: " + pkgEtaText)}">${esc(pkgEtaText)}</td>
                <td class="dl-cell-status" data-col="status" data-label="Status"><span class="badge-pill ${statusCls}">${esc(statusDisplay)}</span></td>
                <td class="dl-cell-controls" data-col="controls" data-label="Controls" style="text-align:right;white-space:nowrap;">
                    ${pkg.status === "waiting_password"
                        ? `<button type="button" class="btn btn-xs btn-primary" data-pkg-prompt-pw="${pkg.id}">🔑 Password</button>`
                        : (pkg.status === "waiting_captcha"
                            ? `<button type="button" class="btn btn-xs btn-primary" data-pkg-solve-cap="${pkg.id}">🛡️ Solve Captcha</button>`
                            : ((pkg.status === "downloading" || pkg.status === "queued")
                                ? `<button class="btn btn-xs" onclick="pkgAction(${pkg.id},'pause')" title="Pause">Pause</button>`
                                : (pkg.status === "extracting"
                                    ? `<button class="btn btn-xs" disabled title="Extracting archive...">Extracting...</button>`
                                    : `<button class="btn btn-xs btn-success" onclick="pkgAction(${pkg.id},'resume')" title="Start / Resume">Resume</button>`)))}
                    <button type="button" class="btn btn-xs" onclick="restartDownloadPkg(${pkg.id})" title="Restart package from scratch (0%)" ${pkg.status === "extracting" ? "disabled" : ""}>↺</button>
                    <button class="btn btn-xs" onclick="pkgAction(${pkg.id},'priority_up')" title="Higher Priority">&uarr;</button>
                    <button class="btn btn-xs btn-danger" onclick="pkgAction(${pkg.id},'delete')" title="Cancel &amp; Remove">Cancel</button>
                </td>
            </tr>`;

            if (expanded && pkg.items) {
                pkg.items.forEach((it) => {
                    const resumeBadge = it.resumable === true
                        ? `<span class="badge-pill badge-green" style="font-size:0.65rem;padding:1px 6px;" title="Hoster supports HTTP Range resume across Tor interruptions">↻ Resumable</span>`
                        : (it.resumable === false
                            ? `<span class="badge-pill" style="font-size:0.65rem;padding:1px 6px;opacity:0.75;" title="Hoster does not support HTTP Range resume (restarts from 0% on interruption)">↺ Restart-only</span>`
                            : "");
                    const itStatusCls = it.status === "downloading" ? "badge-green"
                        : (it.status === "error" ? "badge-red"
                            : ((it.status === "paused" || it.status === "waiting_password" || it.status === "waiting_captcha" || it.status === "waiting_cooldown") ? "badge-amber" : "badge-blue"));
                    const itStatusDisplay = it.status === "waiting_password" ? "PASSWORD NEEDED"
                        : (it.status === "waiting_captcha" ? "CAPTCHA NEEDED"
                            : (it.status === "waiting_cooldown" ? "COOLDOWN" : it.status.toUpperCase()));
                    const itErrColor = (it.status === "waiting_password" || it.status === "waiting_captcha" || it.status === "waiting_cooldown")
                        ? "var(--accent-amber)"
                        : "var(--accent-red)";
                    const itEtaText = fmtEta(it.eta_seconds);
                    const itTitle = [it.filename, it.plugin_id, it.resumable === true ? "Resumable" : (it.resumable === false ? "Restart-only" : "")].filter(Boolean).join(" • ");
                    html += `<tr class="pkg-child-row" draggable="true" data-dl-item-id="${it.id}" data-dl-parent-pkg-id="${pkg.id}">
                        <td class="dl-cell-name" data-col="name">
                            <div style="display:flex;align-items:center;gap:5px;flex-wrap:nowrap;min-width:0;">
                                <span class="pkg-drag-handle" title="Drag up/down to reorder in this package, or drop onto another package to move">⋮⋮</span>
                                <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;" title="${esc(itTitle)}">${esc(it.filename)}</span>
                                <span class="badge-pill" style="flex-shrink:0;font-size:0.64rem;padding:1px 6px;">${esc(it.plugin_id)}</span>
                                ${resumeBadge ? resumeBadge.replace('style="font-size:0.65rem;padding:1px 6px;"', 'style="flex-shrink:0;font-size:0.63rem;padding:1px 6px;"') : ""}
                            </div>
                            ${it.error_message ? `<div style="font-size:0.7rem;line-height:1.2;color:${itErrColor};margin-top:1px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(it.error_message)}">${esc(it.error_message)}</div>` : ""}
                        </td>
                        <td class="dl-cell-tor" data-col="tor" data-label="Tor" style="text-align:center;">${renderTransportBadge(it.transport_via_tor, it.transport_label, true)}</td>
                        <td class="dl-cell-progress" data-col="progress" data-label="Progress">
                            <div style="display:flex;justify-content:space-between;font-size:0.68rem;line-height:1.15;margin-bottom:2px;color:var(--text-secondary);gap:6px;">
                                <span>${it.progress_pct.toFixed(1)}%</span>
                                <span class="mono">${fmtBytes(it.downloaded_bytes)}${it.total_bytes > 0 ? " / " + fmtBytes(it.total_bytes) : ""}</span>
                            </div>
                            <div class="progress-track" style="height:4px;"><div class="progress-fill" style="width:${it.progress_pct}%"></div></div>
                        </td>
                        <td class="dl-cell-size mono" data-col="size" data-label="Size">${it.total_bytes > 0 ? fmtBytes(it.total_bytes) : "—"}</td>
                        <td class="dl-cell-speed mono" data-col="speed" data-label="Speed">${fmtSpeed(it.speed_bps)}</td>
                        <td class="dl-cell-eta mono" data-col="eta" data-label="ETA" title="${esc("ETA: " + itEtaText)}">${esc(itEtaText)}</td>
                        <td class="dl-cell-status" data-col="status" data-label="Status"><span class="badge-pill ${itStatusCls}">${esc(itStatusDisplay)}</span></td>
                        <td class="dl-cell-controls" data-col="controls" data-label="Controls" style="text-align:right;white-space:nowrap;">
                            ${it.status === "waiting_captcha"
                                ? `<button type="button" class="btn btn-xs btn-primary" data-pkg-solve-cap="${pkg.id}" data-item-solve-cap="${it.id}">🛡️ Solve</button>`
                                : ((it.status === "downloading" || it.status === "queued")
                                    ? `<button class="btn btn-xs" onclick="itemAction(${it.id},'pause')" title="Pause item">Pause</button>`
                                    : ((it.status === "paused" || it.status === "error")
                                        ? `<button class="btn btn-xs btn-success" onclick="itemAction(${it.id},'retry')" title="Resume / Retry">${it.status === "error" ? "Retry" : "Resume"}</button>`
                                        : ""))}
                            <button type="button" class="btn btn-xs" onclick="restartDownloadItem(${it.id})" title="Restart file from scratch (0%)">↺</button>
                            <button class="btn btn-xs btn-danger" onclick="itemAction(${it.id},'delete')" title="Remove item">&times;</button>
                        </td>
                    </tr>`;
                });
            }
        });

        tbody.innerHTML = html;
        bindDownloadsDragAndDrop(tbody);
    }

    function clearDragMarkers(root) {
        if (!root) return;
        root.querySelectorAll("tr.is-dragging, tr.drop-before, tr.drop-after, tr.drop-merge").forEach((el) => {
            el.classList.remove("is-dragging", "drop-before", "drop-after", "drop-merge");
        });
    }

    function getDropZone(row, clientY) {
        const rect = row.getBoundingClientRect();
        const ratio = rect.height > 0 ? (clientY - rect.top) / rect.height : 0.5;
        if (ratio < 0.28) return "before";
        if (ratio > 0.72) return "after";
        return "merge";
    }

    function bindDownloadsDragAndDrop(tbody) {
        let draggedPkgId = null;
        let draggedItemId = null;
        let draggedItemParentPkgId = null;

        // Allow dragging single child download items onto another package row
        tbody.querySelectorAll("tr.pkg-child-row").forEach((row) => {
            const itemId = Number(row.getAttribute("data-dl-item-id"));
            const parentPkgId = Number(row.getAttribute("data-dl-parent-pkg-id"));
            row.addEventListener("dragstart", (ev) => {
                if (ev.target && ev.target.closest && ev.target.closest("button, input, select, a")) {
                    ev.preventDefault();
                    return;
                }
                draggedPkgId = null;
                draggedItemId = itemId;
                draggedItemParentPkgId = parentPkgId;
                window.TL._isDraggingDlPkg = true;
                row.classList.add("is-dragging");
                try {
                    ev.dataTransfer.effectAllowed = "move";
                    ev.dataTransfer.setData("text/plain", `item:${itemId}`);
                } catch (_) { }
            });
            row.addEventListener("dragend", () => {
                window.TL._isDraggingDlPkg = false;
                draggedItemId = null;
                draggedItemParentPkgId = null;
                clearDragMarkers(tbody);
            });
            row.addEventListener("dragover", (ev) => {
                if (!draggedItemId) return;
                ev.preventDefault();
                clearDragMarkers(tbody);
                const src = tbody.querySelector(`tr.pkg-child-row[data-dl-item-id="${draggedItemId}"]`);
                if (src) src.classList.add("is-dragging");
                if (parentPkgId === draggedItemParentPkgId) {
                    if (itemId === draggedItemId) return;
                    const rect = row.getBoundingClientRect();
                    const isAfter = rect.height > 0 && (ev.clientY - rect.top) > rect.height / 2;
                    row.classList.add(isAfter ? "drop-after" : "drop-before");
                } else {
                    const tgtPkg = tbody.querySelector(`tr.dl-pkg-row[data-dl-pkg-id="${parentPkgId}"]`);
                    if (tgtPkg) tgtPkg.classList.add("drop-merge");
                }
            });
            row.addEventListener("dragleave", () => {
                row.classList.remove("drop-before", "drop-after", "drop-merge");
            });
            row.addEventListener("drop", async (ev) => {
                if (!draggedItemId) return;
                ev.preventDefault();
                const moveId = draggedItemId;
                const fromPkgId = draggedItemParentPkgId;
                const rect = row.getBoundingClientRect();
                const isAfter = rect.height > 0 && (ev.clientY - rect.top) > rect.height / 2;
                window.TL._isDraggingDlPkg = false;
                draggedItemId = null;
                draggedItemParentPkgId = null;
                clearDragMarkers(tbody);

                if (parentPkgId === fromPkgId) {
                    if (itemId === moveId) return;
                    const siblingIds = Array.from(
                        tbody.querySelectorAll(`tr.pkg-child-row[data-dl-parent-pkg-id="${parentPkgId}"]`)
                    )
                        .map((r) => Number(r.getAttribute("data-dl-item-id")))
                        .filter((id) => Number.isFinite(id) && id !== moveId);
                    const tgtIdx = siblingIds.indexOf(itemId);
                    if (tgtIdx === -1) return;
                    siblingIds.splice(isAfter ? tgtIdx + 1 : tgtIdx, 0, moveId);
                    try {
                        const { data } = await apiFetch(`/api/downloads/package/${parentPkgId}/items/reorder`, {
                            method: "POST",
                            json: { item_ids: siblingIds }
                        });
                        if (data.ok) showToast("Download order updated.", "success");
                        else showToast(data.error || "Could not reorder downloads", "error");
                    } catch (err) {
                        showToast(err.message || "Reorder failed", "error");
                    }
                    runSinglePoll();
                    return;
                }

                try {
                    const { data } = await apiFetch(`/api/downloads/item/${moveId}/move`, {
                        method: "POST",
                        json: { target_package_id: parentPkgId }
                    });
                    if (data.ok) showToast(`Moved download into "${data.target_package_name}".`, "success");
                    else showToast(data.error || "Could not move download", "error");
                } catch (err) {
                    showToast(err.message || "Move failed", "error");
                }
                runSinglePoll();
            });
        });

        tbody.querySelectorAll("tr.dl-pkg-row").forEach((row) => {
            const pkgId = Number(row.getAttribute("data-dl-pkg-id"));
            row.addEventListener("dragstart", (ev) => {
                if (ev.target && ev.target.closest && ev.target.closest("button, input, select, a")) {
                    ev.preventDefault();
                    return;
                }
                draggedItemId = null;
                draggedItemParentPkgId = null;
                draggedPkgId = pkgId;
                window.TL._isDraggingDlPkg = true;
                row.classList.add("is-dragging");
                try {
                    ev.dataTransfer.effectAllowed = "move";
                    ev.dataTransfer.setData("text/plain", String(pkgId));
                } catch (_) { }
            });
            row.addEventListener("dragend", () => {
                window.TL._isDraggingDlPkg = false;
                draggedPkgId = null;
                clearDragMarkers(tbody);
            });
            row.addEventListener("dragover", (ev) => {
                if (draggedItemId) {
                    if (draggedItemParentPkgId === pkgId) return;
                    ev.preventDefault();
                    clearDragMarkers(tbody);
                    row.classList.add("drop-merge");
                    return;
                }
                if (!draggedPkgId || draggedPkgId === pkgId) return;
                ev.preventDefault();
                clearDragMarkers(tbody);
                const src = tbody.querySelector(`tr.dl-pkg-row[data-dl-pkg-id="${draggedPkgId}"]`);
                if (src) src.classList.add("is-dragging");
                const zone = getDropZone(row, ev.clientY);
                row.classList.add(zone === "before" ? "drop-before" : (zone === "after" ? "drop-after" : "drop-merge"));
            });
            row.addEventListener("dragleave", () => {
                row.classList.remove("drop-before", "drop-after", "drop-merge");
            });
            row.addEventListener("drop", async (ev) => {
                ev.preventDefault();
                if (draggedItemId) {
                    const moveId = draggedItemId;
                    const fromPkg = draggedItemParentPkgId;
                    window.TL._isDraggingDlPkg = false;
                    draggedItemId = null;
                    draggedItemParentPkgId = null;
                    clearDragMarkers(tbody);
                    if (fromPkg === pkgId) return;
                    try {
                        const { data } = await apiFetch(`/api/downloads/item/${moveId}/move`, {
                            method: "POST",
                            json: { target_package_id: pkgId }
                        });
                        if (data.ok) showToast(`Moved download into "${data.target_package_name}".`, "success");
                        else showToast(data.error || "Could not move download", "error");
                    } catch (err) {
                        showToast(err.message || "Move failed", "error");
                    }
                    runSinglePoll();
                    return;
                }

                const srcId = draggedPkgId;
                window.TL._isDraggingDlPkg = false;
                draggedPkgId = null;
                const zone = getDropZone(row, ev.clientY);
                clearDragMarkers(tbody);
                if (!srcId || srcId === pkgId) return;

                if (zone === "merge") {
                    try {
                        const { data } = await apiFetch("/api/downloads/packages/merge", {
                            method: "POST",
                            json: { package_ids: [srcId, pkgId], target_package_id: pkgId }
                        });
                        if (data.ok) {
                            showToast(`Merged ${data.moved_items || 0} file(s) into "${data.target_package_name}"`, "success");
                        } else {
                            showToast(data.error || "Could not merge packages", "error");
                        }
                    } catch (err) {
                        showToast(err.message || "Merge failed", "error");
                    }
                    runSinglePoll();
                    return;
                }

                const orderedIds = Array.from(tbody.querySelectorAll("tr.dl-pkg-row"))
                    .map((r) => Number(r.getAttribute("data-dl-pkg-id")))
                    .filter((id) => Number.isFinite(id) && id !== srcId);
                const targetIdx = orderedIds.indexOf(pkgId);
                if (targetIdx === -1) return;
                orderedIds.splice(zone === "after" ? targetIdx + 1 : targetIdx, 0, srcId);
                try {
                    const { data } = await apiFetch("/api/downloads/packages/reorder", {
                        method: "POST",
                        json: { package_ids: orderedIds }
                    });
                    if (data.ok) {
                        showToast("Download queue order updated.", "success");
                    } else {
                        showToast(data.error || "Could not reorder packages", "error");
                    }
                } catch (err) {
                    showToast(err.message || "Reorder failed", "error");
                }
                runSinglePoll();
            });
        });
    }

    window.pkgAction = async function (pkgId, action) {
        try {
            const { data } = await apiFetch(`/api/downloads/package/${pkgId}/action`, {
                method: "POST",
                json: { action }
            });
            if (!data.ok) showToast(data.error || "Action failed", "error");
            runSinglePoll();
        } catch (err) {
            showToast(err.message, "error");
        }
    };

    window.itemAction = async function (itemId, action) {
        try {
            const { data } = await apiFetch(`/api/downloads/item/${itemId}/action`, {
                method: "POST",
                json: { action }
            });
            if (!data.ok) showToast(data.error || "Action failed", "error");
            runSinglePoll();
        } catch (err) {
            showToast(err.message, "error");
        }
    };

    window.restartDownloadPkg = async function (pkgId) {
        const pkg = (window.TL.lastPackagesCache || []).find((p) => p.id === pkgId);
        const hasProgress = pkg && Number(pkg.downloaded_bytes || 0) > 0;
        if (hasProgress) {
            const ok = await showConfirmDialog({
                title: "Restart Package from Scratch?",
                subtitle: pkg.name || `Package #${pkgId}`,
                message: "This deletes any partial .part file(s), clears cached download URLs, and resets progress to 0%.",
                confirmText: "Restart from 0%",
                danger: true
            });
            if (!ok) return;
        }
        await pkgAction(pkgId, "restart");
        showToast("↺ Package reset — restarting from scratch.", "info");
    };

    window.restartDownloadItem = async function (itemId) {
        let foundItem = null;
        for (const pkg of (window.TL.lastPackagesCache || [])) {
            const hit = (pkg.items || []).find((i) => i.id === itemId);
            if (hit) { foundItem = hit; break; }
        }
        if (foundItem && Number(foundItem.downloaded_bytes || 0) > 0) {
            const ok = await showConfirmDialog({
                title: "Restart File from Scratch?",
                subtitle: foundItem.filename || `Item #${itemId}`,
                message: "This deletes the partial .part file, clears any cached download link, and resets progress to 0%.",
                confirmText: "Restart from 0%",
                danger: true
            });
            if (!ok) return;
        }
        await itemAction(itemId, "restart");
        showToast("↺ Download reset — restarting from scratch.", "info");
    };

    window.bulkDownloadAction = async function (action) {
        try {
            const allUsers = Boolean(window.TL.user && window.TL.user.is_admin && window.TL.adminUserFilter === "all");
            const { data } = await apiFetch("/api/downloads/all/action", {
                method: "POST",
                json: { action, all_users: allUsers }
            });
            if (!data.ok) showToast(data.error || "Bulk action failed", "error");
            runSinglePoll();
        } catch (err) {
            showToast(err.message, "error");
        }
    };

    /* =========================================================================
       LINKGRABBER VIEW (COLLAPSIBLE PACKAGE TREE + QUICK-FILTER SIDEBAR)
       ========================================================================= */
    window.TL.lgItemsCache = [];
    window.TL.lgExpandedPackages = {};
    window.TL.lgFilters = { type: "", hoster: "", status: "" };
    window.TL.lgLastCrawlJobNotified = 0;
    window.TL.lgWasCrawling = false;

    const LG_CATEGORY_META = {
        archive: { icon: "🗜️", label: "Archives" },
        video: { icon: "🎬", label: "Video" },
        audio: { icon: "🎵", label: "Audio" },
        image: { icon: "🖼️", label: "Images" },
        document: { icon: "📄", label: "Documents" },
        executable: { icon: "⚙️", label: "Executables & ISOs" },
        other: { icon: "📦", label: "Other" }
    };

    function setActiveLgCrawlToast(nextToast) {
        if (window.TL.lgCrawlToast && window.TL.lgCrawlToast !== nextToast) {
            try { window.TL.lgCrawlToast.dismiss(); } catch (_) { }
        }
        window.TL.lgCrawlToast = nextToast || null;
    }

    function clearStrayLgCrawlToasts() {
        const box = document.getElementById("toastContainer");
        if (!box) return;
        box.querySelectorAll('.toast-loading[data-tl-toast-tag="lg-crawl"]').forEach((el) => {
            el.style.opacity = "0";
            setTimeout(() => el.remove(), 220);
        });
    }

    function renderLgCrawlStatus(st) {
        const banner = document.getElementById("lgCrawlBanner");
        const txt = document.getElementById("lgCrawlStatusText");
        if (!banner || !txt) return;

        if (st && st.active) {
            window.TL.lgWasCrawling = true;
            banner.style.display = "flex";
            const liveMsg = st.message || `Crawling ${st.processed_urls}/${st.total_urls} URLs over Tor (${st.discovered_count} found)...`;
            txt.textContent = liveMsg;
            if (window.TL.lgCrawlToast) {
                window.TL.lgCrawlToast.update(liveMsg);
            } else {
                setActiveLgCrawlToast(showProgressToast(liveMsg, {
                    tag: "lg-crawl",
                    onCancel: () => stopLgCrawl(),
                    cancelTitle: "Cancel LinkGrabber crawl"
                }));
            }
            if (window.TL.currentView === "linkgrabber") {
                const disc = Number(st.discovered_count || 0);
                if (window.TL.lgLastDiscoveredCount !== disc) {
                    window.TL.lgLastDiscoveredCount = disc;
                    loadLinkGrabberItems();
                }
            }
        } else {
            banner.style.display = "none";
            if (window.TL.lgWasCrawling && st && st.job_id && st.job_id !== window.TL.lgLastCrawlJobNotified) {
                window.TL.lgLastCrawlJobNotified = st.job_id;
                window.TL.lgWasCrawling = false;
                window.TL.lgLastDiscoveredCount = -1;
                const activeToast = window.TL.lgCrawlToast;
                window.TL.lgCrawlToast = null;
                clearStrayLgCrawlToasts();
                const finishToast = (msg, kind) => {
                    if (activeToast) activeToast.resolve(msg, kind);
                    else showToast(msg, kind);
                };
                if (st.cancelled) {
                    finishToast(st.message || "LinkGrabber crawl cancelled.", "info");
                } else if (st.auto_started) {
                    clearLgUrlsIfUnchangedClipboard();
                    finishToast(st.message || `📋 Clipboard Monitor: Auto-started ${st.auto_started_count || st.discovered_count} link(s) in Downloads!`, "success");
                    runSinglePoll();
                } else if (st.nothing_found) {
                    finishToast(st.message || "Nothing downloadable found under this link.", "error");
                } else if (st.discovered_count > 0) {
                    clearLgUrlsIfUnchangedClipboard();
                    finishToast(st.message || `Crawl finished: ${st.discovered_count} link(s) staged!`, "success");
                } else if (st.message) {
                    finishToast(st.message, st.message.toLowerCase().includes("error") ? "error" : "info");
                } else if (activeToast) {
                    activeToast.dismiss();
                }
                if (window.TL.currentView === "linkgrabber") {
                    loadLinkGrabberItems();
                }
            } else if (window.TL.lgCrawlToast && (!st || !st.active)) {
                window.TL.lgCrawlToast.dismiss();
                window.TL.lgCrawlToast = null;
                clearStrayLgCrawlToasts();
            } else if (!st || !st.active) {
                clearStrayLgCrawlToasts();
            }
        }
    }

    window.stopLgCrawl = async function () {
        if (window.TL.lgCrawlToast) {
            try { window.TL.lgCrawlToast.dismiss(); } catch (_) { }
            window.TL.lgCrawlToast = null;
        }
        clearStrayLgCrawlToasts();
        try {
            await apiFetch("/api/linkgrabber/crawl/stop", { method: "POST" });
            showToast("Stopping LinkGrabber crawl...", "info");
            runSinglePoll();
        } catch (_) { }
    };

    window.loadLinkGrabberItems = async function () {
        try {
            const { data } = await apiFetch("/api/linkgrabber/");
            if (!data.ok) return;
            const items = data.items || [];
            window.TL.lgItemsCache = items;
            const existingUrls = [];
            items.forEach((it) => {
                if (it.url) existingUrls.push(it.url);
                if (it.source_url) existingUrls.push(it.source_url);
            });
            if (existingUrls.length) markUrlsAnalyzed(existingUrls);
            renderLinkGrabberTable(items);
            document.getElementById("navBadgeLinkgrabber").textContent = items.length;
        } catch (_) { }
    };

    window.onLgFilterChanged = function () {
        renderLinkGrabberTable(window.TL.lgItemsCache || []);
    };

    window.toggleLgSidebar = function () {
        const grid = document.getElementById("lgWorkspaceGrid");
        const btn = document.getElementById("btnLgSidebarToggle");
        if (!grid) return;
        const hidden = grid.classList.toggle("sidebar-hidden");
        if (btn) btn.classList.toggle("btn-primary", !hidden);
    };

    window.resetLgQuickFilters = function () {
        window.TL.lgFilters = { type: "", hoster: "", status: "" };
        const s = document.getElementById("lgSearchInput");
        if (s) s.value = "";
        renderLinkGrabberTable(window.TL.lgItemsCache || []);
    };

    window.lgExpandAllPackages = function (expand) {
        const items = window.TL.lgItemsCache || [];
        items.forEach((it) => {
            window.TL.lgExpandedPackages[it.package_name] = Boolean(expand);
        });
        renderLinkGrabberTable(items);
    };

    function isLgProtectedWebpage(it) {
        return Boolean(it) && it.availability === "captcha_required" && (
            it.plugin_id === "generic_page_scraper" ||
            it.plugin_name === "Protected Download" ||
            it.plugin_name === "Protected Webpage"
        );
    }

    function isLgItemOnline(it) {
        return Boolean(it) && (it.availability === "online" || (it.availability === "captcha_required" && !isLgProtectedWebpage(it)));
    }

    function getFilteredLgItems(items) {
        const f = window.TL.lgFilters || { type: "", hoster: "", status: "" };
        const q = ((document.getElementById("lgSearchInput") && document.getElementById("lgSearchInput").value) || "").trim().toLowerCase();

        return (items || []).filter((it) => {
            if (f.type && (it.file_category || "other") !== f.type) return false;
            if (f.hoster && (it.hoster_domain || it.plugin_id) !== f.hoster) return false;
            if (f.status) {
                if (f.status === "duplicates" && !it.is_duplicate_in_downloads) return false;
                else if (f.status === "online" && !isLgItemOnline(it)) return false;
                else if (f.status === "challenge" && !["password_required", "captcha_required"].includes(it.availability)) return false;
                else if (f.status !== "duplicates" && f.status !== "online" && f.status !== "challenge" && it.availability !== f.status) return false;
            }
            if (q) {
                const hay = `${it.package_name} ${it.filename} ${it.hoster_domain || ""} ${it.plugin_name} ${it.url}`.toLowerCase();
                if (!hay.includes(q)) return false;
            }
            return true;
        });
    }

    function renderLgQuickFilterSidebar(allItems) {
        const f = window.TL.lgFilters || { type: "", hoster: "", status: "" };
        const hasSearch = Boolean((document.getElementById("lgSearchInput") && document.getElementById("lgSearchInput").value || "").trim());
        const anyFilter = Boolean(f.type || f.hoster || f.status || hasSearch);
        const resetBtn = document.getElementById("btnLgResetFilters");
        if (resetBtn) resetBtn.style.display = anyFilter ? "inline-flex" : "none";

        // Overview counts
        const pkgSet = new Set(allItems.map((i) => i.package_name));
        const totalBytes = allItems.reduce((a, i) => a + Math.max(0, Number(i.file_size_bytes || 0)), 0);
        const selBytes = allItems.filter((i) => i.selected).reduce((a, i) => a + Math.max(0, Number(i.file_size_bytes || 0)), 0);
        const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
        setTxt("lgOvPkgs", String(pkgSet.size));
        setTxt("lgOvFiles", String(allItems.length));
        setTxt("lgOvTotalSize", fmtBytes(totalBytes));
        setTxt("lgOvSelSize", fmtBytes(selBytes));

        // 1. File Type counts
        const typeCounts = {};
        allItems.forEach((i) => {
            const c = i.file_category || "other";
            typeCounts[c] = (typeCounts[c] || 0) + 1;
        });
        const typeList = document.getElementById("lgFilterTypesList");
        if (typeList) {
            const keys = Object.keys(LG_CATEGORY_META).filter((k) => typeCounts[k] > 0 || f.type === k);
            typeList.innerHTML = keys.length
                ? keys.map((k) => {
                    const meta = LG_CATEGORY_META[k] || LG_CATEGORY_META.other;
                    const active = f.type === k ? " active" : "";
                    return `<button type="button" class="lg-filter-pill${active}" data-lg-filter-kind="type" data-lg-filter-val="${esc(k)}">
                        <span>${meta.icon} ${esc(meta.label)}</span>
                        <span class="badge-pill mono">${typeCounts[k] || 0}</span>
                    </button>`;
                }).join("")
                : `<div style="font-size:0.74rem;color:var(--text-muted);padding:4px 6px;">No files staged</div>`;
        }

        // 2. Hoster / Domain counts
        const hostCounts = {};
        allItems.forEach((i) => {
            const h = i.hoster_domain || i.plugin_id || "direct";
            hostCounts[h] = (hostCounts[h] || 0) + 1;
        });
        const hostList = document.getElementById("lgFilterHostersList");
        if (hostList) {
            const hosts = Object.keys(hostCounts).sort((a, b) => hostCounts[b] - hostCounts[a]);
            hostList.innerHTML = hosts.length
                ? hosts.map((h) => {
                    const active = f.hoster === h ? " active" : "";
                    return `<button type="button" class="lg-filter-pill${active}" data-lg-filter-kind="hoster" data-lg-filter-val="${esc(h)}">
                        <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(h)}</span>
                        <span class="badge-pill mono">${hostCounts[h]}</span>
                    </button>`;
                }).join("")
                : `<div style="font-size:0.74rem;color:var(--text-muted);padding:4px 6px;">No hosters yet</div>`;
        }

        // 3. Status & Views counts
        const stCounts = {
            online: allItems.filter((i) => isLgItemOnline(i)).length,
            offline: allItems.filter((i) => i.availability === "offline").length,
            unverified: allItems.filter((i) => i.availability === "unverified" || i.availability === "blocked_killswitch").length,
            challenge: allItems.filter((i) => i.availability === "password_required" || i.availability === "captcha_required").length,
            duplicates: allItems.filter((i) => Boolean(i.is_duplicate_in_downloads)).length
        };
        const stList = document.getElementById("lgFilterStatusList");
        if (stList) {
            const defs = [
                { k: "online", label: "🟢 Online", c: stCounts.online },
                { k: "offline", label: "🔴 Offline", c: stCounts.offline },
                { k: "unverified", label: "🟡 Unverified", c: stCounts.unverified },
                { k: "challenge", label: "🛡️ Password / Captcha", c: stCounts.challenge },
                { k: "duplicates", label: "📋 In Downloads / Vault", c: stCounts.duplicates }
            ].filter((x) => x.c > 0 || f.status === x.k);
            stList.innerHTML = defs.length
                ? defs.map((x) => {
                    const active = f.status === x.k ? " active" : "";
                    return `<button type="button" class="lg-filter-pill${active}" data-lg-filter-kind="status" data-lg-filter-val="${esc(x.k)}">
                        <span>${x.label}</span>
                        <span class="badge-pill mono">${x.c}</span>
                    </button>`;
                }).join("")
                : `<div style="font-size:0.74rem;color:var(--text-muted);padding:4px 6px;">No status views</div>`;
        }
    }

    function syncLgSelectionToolbar(items, visibleCount) {
        const total = items.length;
        const selectedItems = items.filter((i) => Boolean(i.selected));
        const selCount = selectedItems.length;
        const selBytes = selectedItems.reduce((acc, i) => acc + Math.max(0, Number(i.file_size_bytes || 0)), 0);
        const offlineCount = items.filter((i) => i.availability === "offline").length;
        const dupeCount = items.filter((i) => Boolean(i.is_duplicate_in_downloads)).length;

        const summaryEl = document.getElementById("lgSelectionSummary");
        if (summaryEl) {
            if (!total) {
                summaryEl.textContent = "0 staged links";
            } else {
                const sizePart = selBytes > 0 ? ` • ${fmtBytes(selBytes)}` : "";
                const visPart = (visibleCount !== undefined && visibleCount !== total) ? ` (showing ${visibleCount})` : "";
                summaryEl.textContent = `${selCount} of ${total} selected${sizePart}${visPart}`;
            }
        }

        const selAllChk = document.getElementById("lgSelectAll");
        if (selAllChk) {
            selAllChk.disabled = total === 0;
            selAllChk.checked = total > 0 && selCount === total;
            selAllChk.indeterminate = selCount > 0 && selCount < total;
        }

        const btnStartSel = document.getElementById("btnLgStartSelected");
        const lblStartSel = document.getElementById("lblLgStartSelected");
        if (btnStartSel) btnStartSel.disabled = selCount === 0;
        if (lblStartSel) lblStartSel.textContent = selCount > 0 ? `Start Selected (${selCount})` : "Start Selected";

        const btnMerge = document.getElementById("btnLgMergeSelected");
        if (btnMerge) btnMerge.disabled = selCount < 2;

        const btnBatch = document.getElementById("btnLgBatchModify");
        if (btnBatch) btnBatch.disabled = selCount === 0;

        const btnDelSel = document.getElementById("btnLgDeleteSelected");
        const lblDelSel = document.getElementById("lblLgDeleteSelected");
        if (btnDelSel) btnDelSel.disabled = selCount === 0;
        if (lblDelSel) lblDelSel.textContent = selCount > 0 ? `Delete Selected (${selCount})` : "Delete Selected";

        const btnStartAll = document.getElementById("btnLgStartAll");
        if (btnStartAll) btnStartAll.disabled = total === 0;

        const btnOffline = document.getElementById("btnLgClearOffline");
        if (btnOffline) btnOffline.style.display = offlineCount > 0 ? "inline-flex" : "none";

        const btnDupes = document.getElementById("btnLgClearDupes");
        if (btnDupes) btnDupes.style.display = dupeCount > 0 ? "inline-flex" : "none";
    }

    function renderLinkGrabberTable(allItems) {
        renderLgQuickFilterSidebar(allItems);
        const filtered = getFilteredLgItems(allItems);
        syncLgSelectionToolbar(allItems, filtered.length);

        const tbody = document.getElementById("lgTableBody");
        applyTableColumnState("linkgrabber");
        const lgColSpan = getTableVisibleColCount("linkgrabber");
        if (!allItems.length) {
            tbody.innerHTML = `<tr><td colspan="${lgColSpan}" class="empty-state">No links staged yet. Paste URLs above to probe availability via Tor.</td></tr>`;
            return;
        }
        if (!filtered.length) {
            tbody.innerHTML = `<tr><td colspan="${lgColSpan}" class="empty-state">No staged links match your active search or Quick-Filter selection. <button type="button" class="btn btn-xs" onclick="resetLgQuickFilters()">Reset Filters</button></td></tr>`;
            return;
        }

        // Group filtered items into collapsible packages
        const pkgMap = new Map();
        filtered.forEach((it) => {
            const key = it.package_name || "Default Package";
            if (!pkgMap.has(key)) {
                pkgMap.set(key, {
                    name: key,
                    subfolder: it.target_subfolder || key,
                    items: [],
                    totalBytes: 0,
                    onlineCount: 0,
                    offlineCount: 0,
                    hosters: new Set(),
                    newestId: 0
                });
            }
            const grp = pkgMap.get(key);
            grp.items.push(it);
            grp.totalBytes += Math.max(0, Number(it.file_size_bytes || 0));
            if (isLgItemOnline(it)) grp.onlineCount++;
            if (it.availability === "offline") grp.offlineCount++;
            if (it.hoster_domain) grp.hosters.add(it.hoster_domain);
            if (it.id > grp.newestId) grp.newestId = it.id;
        });

        const LG_PKG_ORDER_KEY = "tl_lg_package_order";
        let customOrder = [];
        try {
            const parsed = JSON.parse(localStorage.getItem(LG_PKG_ORDER_KEY) || "[]");
            if (Array.isArray(parsed)) customOrder = parsed;
        } catch (_) { }

        const sortMode = (document.getElementById("lgSortSelect") && document.getElementById("lgSortSelect").value) || "package_asc";
        const packages = Array.from(pkgMap.values());
        packages.sort((a, b) => {
            if (sortMode === "custom") {
                const ia = customOrder.indexOf(a.name);
                const ib = customOrder.indexOf(b.name);
                if (ia !== -1 && ib !== -1) return ia - ib;
                if (ia !== -1) return -1;
                if (ib !== -1) return 1;
                return a.name.localeCompare(b.name);
            }
            if (sortMode === "size_desc") return b.totalBytes - a.totalBytes;
            if (sortMode === "newest") return b.newestId - a.newestId;
            if (sortMode === "hoster_asc") return (Array.from(a.hosters)[0] || "").localeCompare(Array.from(b.hosters)[0] || "");
            if (sortMode === "status") return (b.onlineCount / b.items.length) - (a.onlineCount / a.items.length);
            return a.name.localeCompare(b.name);
        });

        let html = "";
        packages.forEach((pkg) => {
            const expanded = window.TL.lgExpandedPackages[pkg.name] !== false;
            const allSel = pkg.items.every((i) => i.selected);
            const someSel = pkg.items.some((i) => i.selected);
            const allHosters = Array.from(pkg.hosters);
            const hostChips = allHosters.slice(0, 1).map((h) => `<span class="badge-pill mono" style="font-size:0.66rem;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:inline-block;" title="${esc(allHosters.join(", "))}">${esc(h)}</span>`).join("");
            const moreHosts = allHosters.length > 1 ? `<span class="badge-pill" style="font-size:0.65rem;padding:1px 5px;flex-shrink:0;" title="${esc(allHosters.join(", "))}">+${allHosters.length - 1}</span>` : "";
            const statusCls = pkg.offlineCount === pkg.items.length ? "badge-red" : (pkg.onlineCount === pkg.items.length ? "badge-green" : "badge-amber");

            html += `<tr class="lg-pkg-row" draggable="true" data-lg-pkg-name="${esc(pkg.name)}">
                <td class="lg-cell-check" data-col="check"><input type="checkbox" data-lg-pkg-select="${esc(pkg.name)}" ${allSel ? "checked" : ""} ${(!allSel && someSel) ? 'data-indeterminate="1"' : ""}></td>
                <td class="lg-cell-name" data-col="name">
                    <div style="display:flex;align-items:center;gap:7px;min-width:0;">
                        <span class="pkg-drag-handle" title="Drag top/bottom edge to reorder, or drop onto center of another package to merge">⋮⋮</span>
                        <button type="button" class="btn btn-xs" style="flex-shrink:0;" data-lg-pkg-toggle="${esc(pkg.name)}" title="${expanded ? "Collapse package" : "Expand package"}">${expanded ? "▾" : "▸"}</button>
                        <div style="min-width:0;flex:1;display:flex;align-items:center;gap:6px;flex-wrap:nowrap;overflow:hidden;" title="${esc(pkg.name)} • Subfolder: ${esc(pkg.subfolder)}">
                            <span style="font-weight:800;font-size:0.84rem;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">📦 ${esc(pkg.name)}</span>
                            <span class="badge-pill" style="flex-shrink:0;">${pkg.items.length} file(s)</span>
                        </div>
                    </div>
                </td>
                <td class="lg-cell-size mono" data-col="size" style="font-weight:700;white-space:nowrap;">${pkg.totalBytes > 0 ? fmtBytes(pkg.totalBytes) : "—"}</td>
                <td class="lg-cell-hoster" data-col="hoster"><div style="display:flex;gap:3px;align-items:center;flex-wrap:nowrap;overflow:hidden;min-width:0;">${hostChips}${moreHosts}</div></td>
                <td class="lg-cell-subfolder mono" data-col="subfolder" title="${esc(pkg.subfolder)}">${esc(pkg.subfolder || "—")}</td>
                <td class="lg-cell-status" data-col="status" style="white-space:nowrap;"><span class="badge-pill ${statusCls}">${pkg.onlineCount}/${pkg.items.length} ONLINE</span></td>
                <td class="lg-cell-actions" data-col="actions" style="text-align:right;white-space:nowrap;">
                    <div style="display:inline-flex;gap:4px;align-items:center;">
                        <button type="button" class="btn btn-xs btn-success" data-lg-pkg-start="${esc(pkg.name)}" title="Start all downloads in this package">Start</button>
                        <button type="button" class="btn btn-xs" data-lg-pkg-rename="${esc(pkg.name)}" title="Rename package &amp; subfolder">Rename</button>
                        ${pkg.hosters.size > 1 ? `<button type="button" class="btn btn-xs" data-lg-pkg-split="${esc(pkg.name)}" title="Split package by hoster">Split</button>` : ""}
                        <button type="button" class="btn btn-xs btn-danger" data-lg-pkg-delete="${esc(pkg.name)}" title="Delete entire package">&times;</button>
                    </div>
                </td>
            </tr>`;

            if (expanded) {
                const sortedItems = [...pkg.items].sort((a, b) => {
                    if (sortMode === "size_desc") return (b.file_size_bytes || 0) - (a.file_size_bytes || 0);
                    if (sortMode === "newest") return b.id - a.id;
                    return (a.filename || "").localeCompare(b.filename || "");
                });
                const LG_AVAILABILITY_LABELS = {
                    online: "ONLINE",
                    offline: "OFFLINE",
                    checking: "CHECKING",
                    unverified: "UNVERIFIED",
                    captcha_required: "CAPTCHA",
                    password_required: "PASSWORD",
                    blocked_killswitch: "BLOCKED"
                };
                sortedItems.forEach((it) => {
                    const isProtectedPage = isLgProtectedWebpage(it);
                    const avKey = String(it.availability || "unverified").toLowerCase();
                    const isOnlineDisplay = isLgItemOnline(it);
                    const avLabel = isOnlineDisplay
                        ? "ONLINE"
                        : (isProtectedPage ? "VERIFY" : (LG_AVAILABILITY_LABELS[avKey] || avKey.toUpperCase()));
                    const avCls = isOnlineDisplay ? "badge-green"
                        : ((avKey === "offline" || avKey === "blocked_killswitch") ? "badge-red" : "badge-amber");
                    const statusTooltip = [
                        it.transport_label || (it.transport_via_tor ? "Traffic is routed through Tor" : "Traffic is NOT protected by Tor"),
                        it.status_note || ""
                    ].filter(Boolean).join(" — ");
                    const hosterLabel = it.hoster_domain || it.plugin_name || "—";
                    const hosterTooltip = [it.plugin_name, it.hoster_domain].filter(Boolean).join(" • ");
                    const catMeta = LG_CATEGORY_META[it.file_category] || LG_CATEGORY_META.other;
                    html += `<tr class="lg-child-row" draggable="true" data-lg-item-id="${it.id}" data-lg-parent-pkg="${esc(pkg.name)}">
                        <td class="lg-cell-check" data-col="check"><input type="checkbox" data-lg-select="${it.id}" ${it.selected ? "checked" : ""}></td>
                        <td class="lg-cell-name lg-child-indent" data-col="name">
                            <div style="display:flex;align-items:center;gap:6px;flex-wrap:nowrap;min-width:0;">
                                <span class="pkg-drag-handle" title="Drag onto another package to move this file">⋮⋮</span>
                                <span title="${esc(catMeta.label)}" style="flex-shrink:0;">${catMeta.icon}</span>
                                <input type="text" class="form-input mono" style="padding:2px 6px;font-size:0.76rem;flex:1 1 0;min-width:0;height:26px;" value="${esc(it.filename)}"
                                       data-lg-inline-fname="${it.id}" title="${esc(it.url)} — Edit target filename">
                                ${(it.plugin_id === "ytdlp_media" && Array.isArray(it.quality_options) && it.quality_options.length)
                                    ? `<select class="form-select lg-quality-select" data-lg-quality="${it.id}" title="Select video resolution or audio format before downloading">${it.quality_options.map((opt) => {
                                        const sz = opt.size_bytes ? ` • ~${fmtBytes(opt.size_bytes)}` : "";
                                        return `<option value="${esc(opt.id)}" ${opt.id === it.selected_quality ? "selected" : ""}>${esc(opt.label)}${esc(sz)}</option>`;
                                    }).join("")}</select>`
                                    : ""}
                                ${it.has_password ? `<span class="badge-pill badge-green" style="font-size:0.63rem;padding:1px 5px;flex-shrink:0;">🔑 PW</span>` : ""}
                                ${it.is_duplicate_in_downloads ? `<span class="badge-pill badge-amber" style="font-size:0.63rem;padding:1px 5px;flex-shrink:0;" title="Already in Downloads or Completed Vault">DUPE</span>` : ""}
                            </div>
                        </td>
                        <td class="lg-cell-size mono" data-col="size" style="white-space:nowrap;">${it.file_size_bytes ? fmtBytes(it.file_size_bytes) : "—"}</td>
                        <td class="lg-cell-hoster" data-col="hoster">
                            <span class="badge-pill badge-purple" style="max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:inline-block;" title="${esc(hosterTooltip)}">${esc(hosterLabel)}</span>
                        </td>
                        <td class="lg-cell-subfolder mono" data-col="subfolder" title="${esc(it.target_subfolder || pkg.subfolder || "")}">${esc(it.target_subfolder || pkg.subfolder || "—")}</td>
                        <td class="lg-cell-status" data-col="status" style="white-space:nowrap;">
                            <span class="badge-pill ${avCls}" title="${esc(statusTooltip)}" style="cursor:${statusTooltip ? "help" : "default"};">${esc(avLabel)}</span>
                        </td>
                        <td class="lg-cell-actions" data-col="actions" style="text-align:right;white-space:nowrap;">
                            <div style="display:inline-flex;gap:4px;align-items:center;">
                                ${it.availability === "captcha_required" && (it.plugin_id === "generic_page_scraper" || it.plugin_name === "Protected Download" || it.plugin_name === "Protected Webpage")
                                    ? `<button type="button" class="btn btn-xs btn-primary" data-lg-verify="${it.id}" title="Verify webpage security check in Tor popup to extract all links">🛡️ Verify &amp; Scan</button>`
                                    : `<button type="button" class="btn btn-xs btn-success" data-lg-start="${it.id}" title="Start only this single download">Start</button>`}
                                <button type="button" class="btn btn-xs" data-lg-edit="${it.id}" title="Modify filename, package, subfolder, URL or password">Edit</button>
                                <button type="button" class="btn btn-xs" data-lg-open-browser="${esc(it.url)}" title="Open in Tor Browser">🌐</button>
                                <button type="button" class="btn btn-xs btn-danger" data-lg-delete="${it.id}" title="Delete this scan result">&times;</button>
                            </div>
                        </td>
                    </tr>`;
                });
            }
        });

        tbody.innerHTML = html;
        tbody.querySelectorAll('input[data-indeterminate="1"]').forEach((chk) => { chk.indeterminate = true; });
        bindLinkGrabberDragAndDrop(tbody, packages);
    }

    function bindLinkGrabberDragAndDrop(tbody, packages) {
        const LG_PKG_ORDER_KEY = "tl_lg_package_order";
        const pkgByName = new Map((packages || []).map((p) => [p.name, p]));
        let draggedName = null;
        let draggedItemId = null;
        let draggedItemParentPkg = null;

        async function moveLgItemsToPackage(itemIds, targetPkgName, successMsg) {
            try {
                const { data } = await apiFetch("/api/linkgrabber/packages/merge", {
                    method: "POST",
                    json: { item_ids: itemIds, target_package_name: targetPkgName }
                });
                if (data.ok) {
                    showToast(successMsg, "success");
                    await loadLinkGrabberItems();
                } else {
                    showToast(data.error || "Could not merge packages", "error");
                }
            } catch (err) {
                showToast(err.message || "Merge failed", "error");
            }
        }

        // Allow dragging single child link items into another package
        tbody.querySelectorAll("tr.lg-child-row").forEach((row) => {
            const itemId = Number(row.getAttribute("data-lg-item-id"));
            const parentPkg = row.getAttribute("data-lg-parent-pkg") || "";
            row.addEventListener("dragstart", (ev) => {
                if (ev.target && ev.target.closest && ev.target.closest("button, input, select, a")) {
                    ev.preventDefault();
                    return;
                }
                draggedName = null;
                draggedItemId = itemId;
                draggedItemParentPkg = parentPkg;
                row.classList.add("is-dragging");
                try {
                    ev.dataTransfer.effectAllowed = "move";
                    ev.dataTransfer.setData("text/plain", `lgitem:${itemId}`);
                } catch (_) { }
            });
            row.addEventListener("dragend", () => {
                draggedItemId = null;
                draggedItemParentPkg = null;
                clearDragMarkers(tbody);
            });
            row.addEventListener("dragover", (ev) => {
                if (!draggedItemId || parentPkg === draggedItemParentPkg) return;
                ev.preventDefault();
                clearDragMarkers(tbody);
                const escName = CSS.escape ? CSS.escape(parentPkg) : parentPkg;
                const tgtPkg = tbody.querySelector(`tr.lg-pkg-row[data-lg-pkg-name="${escName}"]`);
                if (tgtPkg) tgtPkg.classList.add("drop-merge");
            });
            row.addEventListener("drop", async (ev) => {
                if (!draggedItemId || parentPkg === draggedItemParentPkg) return;
                ev.preventDefault();
                const moveId = draggedItemId;
                draggedItemId = null;
                draggedItemParentPkg = null;
                clearDragMarkers(tbody);
                await moveLgItemsToPackage([moveId], parentPkg, `Moved file into "${parentPkg}".`);
            });
        });

        tbody.querySelectorAll("tr.lg-pkg-row").forEach((row) => {
            const pkgName = row.getAttribute("data-lg-pkg-name") || "";
            row.addEventListener("dragstart", (ev) => {
                if (ev.target && ev.target.closest && ev.target.closest("button, input, select, a")) {
                    ev.preventDefault();
                    return;
                }
                draggedItemId = null;
                draggedItemParentPkg = null;
                draggedName = pkgName;
                row.classList.add("is-dragging");
                try {
                    ev.dataTransfer.effectAllowed = "move";
                    ev.dataTransfer.setData("text/plain", pkgName);
                } catch (_) { }
            });
            row.addEventListener("dragend", () => {
                draggedName = null;
                clearDragMarkers(tbody);
            });
            row.addEventListener("dragover", (ev) => {
                if (draggedItemId) {
                    if (draggedItemParentPkg === pkgName) return;
                    ev.preventDefault();
                    clearDragMarkers(tbody);
                    row.classList.add("drop-merge");
                    return;
                }
                if (!draggedName || draggedName === pkgName) return;
                ev.preventDefault();
                clearDragMarkers(tbody);
                const src = tbody.querySelector(`tr.lg-pkg-row[data-lg-pkg-name="${CSS.escape ? CSS.escape(draggedName) : draggedName}"]`);
                if (src) src.classList.add("is-dragging");
                const zone = getDropZone(row, ev.clientY);
                row.classList.add(zone === "before" ? "drop-before" : (zone === "after" ? "drop-after" : "drop-merge"));
            });
            row.addEventListener("dragleave", () => {
                row.classList.remove("drop-before", "drop-after", "drop-merge");
            });
            row.addEventListener("drop", async (ev) => {
                ev.preventDefault();
                if (draggedItemId) {
                    const moveId = draggedItemId;
                    const fromPkg = draggedItemParentPkg;
                    draggedItemId = null;
                    draggedItemParentPkg = null;
                    clearDragMarkers(tbody);
                    if (fromPkg === pkgName) return;
                    await moveLgItemsToPackage([moveId], pkgName, `Moved file into "${pkgName}".`);
                    return;
                }

                const srcName = draggedName;
                draggedName = null;
                const zone = getDropZone(row, ev.clientY);
                clearDragMarkers(tbody);
                if (!srcName || srcName === pkgName) return;

                if (zone === "merge") {
                    const srcPkg = pkgByName.get(srcName);
                    const itemIds = srcPkg ? srcPkg.items.map((i) => i.id) : [];
                    if (!itemIds.length) return;
                    await moveLgItemsToPackage(itemIds, pkgName, `Merged "${srcName}" into "${pkgName}".`);
                    return;
                }

                const orderedNames = (packages || []).map((p) => p.name).filter((n) => n !== srcName);
                const targetIdx = orderedNames.indexOf(pkgName);
                if (targetIdx === -1) return;
                orderedNames.splice(zone === "after" ? targetIdx + 1 : targetIdx, 0, srcName);
                try {
                    localStorage.setItem(LG_PKG_ORDER_KEY, JSON.stringify(orderedNames));
                } catch (_) { }
                const sortSel = document.getElementById("lgSortSelect");
                if (sortSel) sortSel.value = "custom";
                showToast("LinkGrabber package order updated.", "success");
                renderLinkGrabberTable();
            });
        });
    }

    window.mergeSelectedLgPackage = async function () {
        const selectedIds = (window.TL.lgItemsCache || []).filter((i) => i.selected).map((i) => i.id);
        if (selectedIds.length < 2) {
            showToast("Select at least 2 items to merge into one package.", "info");
            return;
        }
        const name = await showPromptDialog({
            title: "Merge Selected into One Package",
            subtitle: `${selectedIds.length} checked item(s)`,
            label: "Merged Package Name",
            placeholder: "e.g. Complete Release Bundle",
            confirmText: "Merge Package",
            icon: "package",
            tone: "purple",
            required: true
        });
        if (!name || !name.trim()) return;
        const { data } = await apiFetch("/api/linkgrabber/packages/merge", {
            method: "POST",
            json: { item_ids: selectedIds, target_package_name: name.trim() }
        });
        if (!data.ok) showToast(data.error || "Merge failed.", "error");
        else {
            showToast(`Merged ${data.merged_count} item(s) into '${data.package_name}'.`, "success");
            loadLinkGrabberItems();
        }
    };

    window.renameLgPackage = async function (oldName) {
        const next = await showPromptDialog({
            title: "Rename Package",
            subtitle: `Current: ${oldName}`,
            label: "New Package Name",
            defaultValue: oldName,
            confirmText: "Rename Package",
            icon: "edit",
            tone: "blue",
            required: true
        });
        if (!next || !next.trim() || next.trim() === oldName) return;
        const { data } = await apiFetch("/api/linkgrabber/packages/rename", {
            method: "POST",
            json: { old_package_name: oldName, new_package_name: next.trim() }
        });
        if (!data.ok) showToast(data.error || "Rename failed.", "error");
        else {
            showToast(`Renamed package to '${data.package_name}'.`, "success");
            loadLinkGrabberItems();
        }
    };

    window.splitLgPackageByHoster = async function (pkgName) {
        const { data } = await apiFetch("/api/linkgrabber/packages/split-hoster", {
            method: "POST",
            json: { package_name: pkgName }
        });
        if (!data.ok) showToast(data.error || "Split failed.", "error");
        else {
            showToast(data.message || "Split package by hoster.", "success");
            loadLinkGrabberItems();
        }
    };

    window.deleteLgPackage = async function (pkgName) {
        const ok = await showConfirmDialog({
            title: "Delete Package from LinkGrabber",
            message: "Remove all staged links in this package?",
            target: pkgName,
            confirmText: "Delete Package",
            danger: true,
            icon: "trash-2"
        });
        if (!ok) return;
        const { data } = await apiFetch("/api/linkgrabber/packages/delete", {
            method: "POST",
            json: { package_name: pkgName }
        });
        if (data.ok) {
            showToast(`Removed ${data.deleted_count} staged item(s).`, "info");
            loadLinkGrabberItems();
            runSinglePoll();
        }
    };

    window.startSingleLgPackage = async function (pkgName) {
        await flushPendingLgPatches();
        const { data } = await apiFetch("/api/linkgrabber/promote", {
            method: "POST",
            json: { package_name: pkgName }
        });
        if (!data.ok) {
            showToast(data.error || "Could not start package.", "error");
            return;
        }
        showToast(`Started package '${pkgName}' in Downloads!`, "success");
        await loadLinkGrabberItems();
        runSinglePoll();
    };

    window.clearDuplicateLgItems = async function () {
        const { data } = await apiFetch("/api/linkgrabber/clear-duplicates", { method: "POST" });
        if (data.ok) {
            showToast(`Removed ${data.deleted_count} duplicate link(s) already in Downloads/Vault.`, "info");
            loadLinkGrabberItems();
            runSinglePoll();
        }
    };

    /* --- LinkFilter & Packagizer Rules Modal --- */
    window.syncLgRuleFormMode = function () {
        const t = (document.getElementById("lgRuleType") && document.getElementById("lgRuleType").value) || "filter";
        const fRow = document.getElementById("lgRuleFilterActionRow");
        const pRow = document.getElementById("lgRulePackagizerActionRow");
        if (fRow) fRow.style.display = t === "filter" ? "grid" : "none";
        if (pRow) pRow.style.display = t === "packagizer" ? "grid" : "none";
    };

    window.openLgRulesModal = async function () {
        const modal = document.getElementById("lgRulesModal");
        if (!modal) return;
        modal.style.display = "flex";
        syncLgRuleFormMode();
        if (window.renderIcons) window.renderIcons(modal);
        await loadLgRulesList();
    };

    window.closeLgRulesModal = function () {
        const modal = document.getElementById("lgRulesModal");
        if (modal) modal.style.display = "none";
    };

    async function loadLgRulesList() {
        const box = document.getElementById("lgRulesList");
        if (!box) return;
        try {
            const { data } = await apiFetch("/api/linkgrabber/rules");
            if (!data.ok) return;
            const rules = data.rules || [];
            if (!rules.length) {
                box.innerHTML = `<div class="empty-state" style="padding:14px;">No custom rules configured yet.</div>`;
                return;
            }
            box.innerHTML = rules.map((r) => {
                const conds = [];
                if (r.filename_pattern) conds.push(`file~/${r.filename_pattern}/`);
                if (r.hoster_pattern) conds.push(`host~/${r.hoster_pattern}/`);
                if (r.file_category) conds.push(`type=${r.file_category}`);
                if (r.min_size_bytes) conds.push(`>=${fmtBytes(r.min_size_bytes)}`);
                if (r.max_size_bytes) conds.push(`<=${fmtBytes(r.max_size_bytes)}`);
                const actionDesc = r.rule_type === "filter"
                    ? (r.filter_action === "ignore" ? "DROP" : "UNCHECK")
                    : [
                        r.set_package_name ? `pkg="${r.set_package_name}"` : "",
                        r.set_subfolder ? `sub="${r.set_subfolder}"` : "",
                        r.set_selected === false ? "UNCHECK" : "",
                        r.set_priority !== null ? `prio=${r.set_priority}` : ""
                    ].filter(Boolean).join(", ");
                return `<div class="lg-rule-row">
                    <div style="min-width:0;">
                        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                            <span class="badge-pill ${r.rule_type === "filter" ? "badge-amber" : "badge-purple"}">${esc(r.rule_type.toUpperCase())}</span>
                            <strong style="font-size:0.83rem;">${esc(r.name)}</strong>
                        </div>
                        <div class="mono" style="font-size:0.71rem;color:var(--text-muted);margin-top:2px;">
                            IF ${esc(conds.join(" AND ") || "always")} &rarr; ${esc(actionDesc || "no-op")}
                        </div>
                    </div>
                    <div style="display:flex;gap:6px;align-items:center;">
                        <button type="button" class="btn btn-xs ${r.enabled ? "btn-success" : ""}" data-lg-rule-toggle="${r.id}" data-next-enabled="${!r.enabled}">${r.enabled ? "ON" : "OFF"}</button>
                        <button type="button" class="btn btn-xs btn-danger" data-lg-rule-delete="${r.id}">&times;</button>
                    </div>
                </div>`;
            }).join("");
        } catch (_) { }
    }

    window.createLgRuleFromModal = async function () {
        const rtype = document.getElementById("lgRuleType").value;
        const minKb = document.getElementById("lgRuleMinKb").value;
        const maxKb = document.getElementById("lgRuleMaxKb").value;
        const prio = document.getElementById("lgRuleSetPrio").value;
        const payload = {
            name: document.getElementById("lgRuleName").value.trim(),
            rule_type: rtype,
            file_category: document.getElementById("lgRuleCategory").value,
            filename_pattern: document.getElementById("lgRuleFilenamePat").value.trim(),
            hoster_pattern: document.getElementById("lgRuleHosterPat").value.trim(),
            min_size_bytes: minKb !== "" ? Math.max(0, Number(minKb)) * 1024 : null,
            max_size_bytes: maxKb !== "" ? Math.max(0, Number(maxKb)) * 1024 : null,
            filter_action: document.getElementById("lgRuleFilterAction").value,
            set_package_name: document.getElementById("lgRuleSetPkg").value.trim(),
            set_subfolder: document.getElementById("lgRuleSetSub").value.trim(),
            set_priority: prio !== "" ? Number(prio) : null
        };
        const { data } = await apiFetch("/api/linkgrabber/rules", { method: "POST", json: payload });
        if (!data.ok) {
            showToast(data.error || "Could not create rule.", "error");
            return;
        }
        document.getElementById("lgAddRuleForm").reset();
        syncLgRuleFormMode();
        showToast(`Saved rule '${data.rule.name}'.`, "success");
        await loadLgRulesList();
    };

    window.submitLinkGrabberAdd = async function () {
        const urls = document.getElementById("lgUrlsInput").value;
        const package_name = document.getElementById("lgPackageName").value;
        const link_password = document.getElementById("lgLinkPassword").value;
        const deepEl = document.getElementById("lgDeepScan");
        const forceEl = document.getElementById("lgForceMedia");
        const deep_scan = deepEl ? deepEl.checked : false;
        const force_media_extract = forceEl ? forceEl.checked : false;
        const btn = document.getElementById("btnLgAnalyze");
        btn.disabled = true;
        window.TL.lgUrlsFromClipboard = false;
        const submittedUrls = extractClipboardUrls(urls);
        if (submittedUrls.length) markUrlsAnalyzed(submittedUrls);
        const progressToast = showProgressToast("🔍 Analyzing & probing links via Tor...", {
            onCancel: () => stopLgCrawl(),
            cancelTitle: "Cancel LinkGrabber analysis"
        });
        try {
            const { data } = await apiFetch("/api/linkgrabber/add", {
                method: "POST",
                json: { urls, package_name, link_password, deep_scan, force_media_extract, async_crawl: true }
            });
            if (!data.ok) {
                progressToast.resolve(data.error || "Failed to stage links.", "error");
                return;
            }
            document.getElementById("lgUrlsInput").value = "";
            window.TL.lgUrlsLastAutoValue = "";
            if (data.crawling) {
                // Hand off the persistent toast to the background crawl poller until it finishes
                setActiveLgCrawlToast(progressToast);
                progressToast.update(data.message || "Crawling links in background over Tor...");
                if (data.crawl_status) renderLgCrawlStatus(data.crawl_status);
                runSinglePoll();
                return;
            }
            const addedList = data.added || [];
            if (data.cancelled) {
                progressToast.resolve(data.message || "LinkGrabber analysis cancelled.", "info");
            } else if (!data.added_count && data.filtered_count > 0) {
                progressToast.resolve(data.message || "Discovered links were filtered out by your LinkFilter rules.", "info");
            } else if (data.nothing_found || (!data.added_count && !data.skipped_duplicates && !data.killswitch_blocked)) {
                progressToast.resolve(data.message || "Nothing downloadable found under this link.", "error");
            } else if (addedList.length > 0 && addedList.every((a) => a.availability === "offline")) {
                progressToast.resolve("Nothing found: link appears offline (404 / removed).", "error");
            } else if (addedList.some((a) => a.availability === "password_required")) {
                progressToast.resolve("🔒 Password-protected link detected — enter the password in the popup at the top of the page.", "info");
            } else if (addedList.some((a) => a.availability === "captcha_required")) {
                progressToast.resolve("🛡️ CAPTCHA challenge detected — see the notification at the top of the page.", "info");
            } else if (!data.added_count && data.skipped_duplicates > 0) {
                progressToast.resolve(data.message || "All pasted links are already staged in LinkGrabber.", "info");
            } else {
                progressToast.resolve(data.message || "Links staged!", data.killswitch_blocked ? "info" : "success");
            }
            await loadLinkGrabberItems();
            runSinglePoll();
        } catch (err) {
            progressToast.resolve(err.message || "Link analysis failed.", "error");
        } finally {
            btn.disabled = false;
        }
    };

    window.uploadContainerFile = async function (inputEl) {
        if (!inputEl.files || !inputEl.files[0]) return;
        const fd = new FormData();
        fd.append("file", inputEl.files[0]);
        fd.append("package_name", document.getElementById("lgPackageName").value);
        fd.append("link_password", document.getElementById("lgLinkPassword").value);
        try {
            const resp = await fetch("/api/linkgrabber/upload", { method: "POST", body: fd, credentials: "same-origin" });
            const data = await resp.json();
            showToast(data.message || data.error || "Container processed", data.ok ? "success" : "error");
            loadLinkGrabberItems();
        } catch (err) {
            showToast(err.message, "error");
        } finally {
            inputEl.value = "";
        }
    };

    async function flushPendingLgPatches() {
        const pending = window.TL.pendingLgPatches;
        if (pending && pending.size > 0) {
            await Promise.allSettled(Array.from(pending));
        }
    }

    window.updateLgItem = async function (id, patch, reloadAfter = false, toastMsg = "") {
        if (!(window.TL.pendingLgPatches instanceof Set)) {
            window.TL.pendingLgPatches = new Set();
        }
        const task = (async () => {
            const { data } = await apiFetch(`/api/linkgrabber/${id}`, { method: "PATCH", json: patch });
            if (!data.ok) {
                showToast(data.error || "Could not modify staged item.", "error");
                return false;
            }
            const idx = window.TL.lgItemsCache.findIndex((x) => x.id === id);
            if (idx !== -1 && data.item) {
                window.TL.lgItemsCache[idx] = data.item;
            }
            syncLgSelectionToolbar(window.TL.lgItemsCache);
            if (reloadAfter) {
                renderLinkGrabberTable(window.TL.lgItemsCache);
            }
            if (toastMsg) showToast(toastMsg, "success");
            return true;
        })();
        window.TL.pendingLgPatches.add(task);
        try {
            return await task;
        } finally {
            window.TL.pendingLgPatches.delete(task);
        }
    };

    window.deleteLgItem = async function (id) {
        await apiFetch(`/api/linkgrabber/${id}`, { method: "DELETE" });
        loadLinkGrabberItems();
        runSinglePoll();
    };

    window.deleteSelectedLgItems = async function () {
        const selectedIds = (window.TL.lgItemsCache || []).filter((i) => i.selected).map((i) => i.id);
        if (!selectedIds.length) {
            showToast("No staged items selected to delete.", "info");
            return;
        }
        const { data } = await apiFetch("/api/linkgrabber/bulk-delete", {
            method: "POST",
            json: { item_ids: selectedIds }
        });
        if (!data.ok) {
            showToast(data.error || "Could not delete selected items.", "error");
            return;
        }
        showToast(`Deleted ${data.deleted_count} selected item(s) from LinkGrabber.`, "info");
        loadLinkGrabberItems();
        runSinglePoll();
    };

    window.batchModifySelectedLg = async function () {
        const selectedItems = (window.TL.lgItemsCache || []).filter((i) => i.selected);
        if (!selectedItems.length) {
            showToast("Select at least one staged item first.", "info");
            return;
        }
        const currentPkg = selectedItems[0].package_name || "Downloads";
        const newPkg = await showPromptDialog({
            title: "Set Package Name",
            subtitle: `${selectedItems.length} selected LinkGrabber item(s)`,
            label: "Package Name",
            defaultValue: currentPkg,
            placeholder: "e.g. Linux ISOs",
            confirmText: "Apply Package",
            icon: "edit",
            required: true
        });
        if (newPkg === null || !newPkg.trim()) return;
        const { data } = await apiFetch("/api/linkgrabber/bulk-update", {
            method: "POST",
            json: { item_ids: selectedItems.map((i) => i.id), package_name: newPkg.trim() }
        });
        if (!data.ok) {
            showToast(data.error || "Batch update failed.", "error");
            return;
        }
        showToast(`Updated package name on ${data.updated_count} item(s).`, "success");
        loadLinkGrabberItems();
    };

    window.openLgEditModal = function (id) {
        const item = (window.TL.lgItemsCache || []).find((x) => x.id === id);
        if (!item) return;
        document.getElementById("lgEditItemId").value = String(item.id);
        document.getElementById("lgEditFilename").value = item.filename || "";
        document.getElementById("lgEditPackage").value = item.package_name || "";
        document.getElementById("lgEditSubfolder").value = item.target_subfolder || "";
        document.getElementById("lgEditUrl").value = item.url || "";
        document.getElementById("lgEditChecksum").value = item.checksum_expected || "";
        document.getElementById("lgEditPassword").value = "";
        const clearChk = document.getElementById("lgEditClearPassword");
        if (clearChk) clearChk.checked = false;
        const pwBadge = document.getElementById("lgEditPwBadge");
        const clearWrap = document.getElementById("lgEditClearPwWrap");
        if (pwBadge) pwBadge.style.display = item.has_password ? "inline-flex" : "none";
        if (clearWrap) clearWrap.style.display = item.has_password ? "inline-flex" : "none";
        document.getElementById("lgEditModal").style.display = "flex";
    };

    window.closeLgEditModal = function () {
        document.getElementById("lgEditModal").style.display = "none";
    };

    window.saveLgEditModal = async function (reprobeNow = false) {
        const id = Number(document.getElementById("lgEditItemId").value);
        if (!id) return;
        const payload = {
            filename: document.getElementById("lgEditFilename").value.trim(),
            package_name: document.getElementById("lgEditPackage").value.trim(),
            target_subfolder: document.getElementById("lgEditSubfolder").value.trim(),
            url: document.getElementById("lgEditUrl").value.trim(),
            checksum_expected: document.getElementById("lgEditChecksum").value.trim(),
            reprobe_now: Boolean(reprobeNow)
        };
        const pwVal = document.getElementById("lgEditPassword").value;
        const clearChk = document.getElementById("lgEditClearPassword");
        if (clearChk && clearChk.checked) {
            payload.clear_password = true;
        } else if (pwVal) {
            payload.link_password = pwVal;
        }

        const progressToast = reprobeNow ? showProgressToast("Saving & re-probing over Tor...") : null;
        try {
            const { data } = await apiFetch(`/api/linkgrabber/${id}`, { method: "PATCH", json: payload });
            if (!data.ok) {
                if (progressToast) progressToast.resolve(data.error || "Could not save changes.", "error");
                else showToast(data.error || "Could not save changes.", "error");
                return;
            }
            closeLgEditModal();
            if (data.reprobe_error) {
                const msg = `Saved changes (Tor re-probe blocked: ${data.reprobe_error})`;
                if (progressToast) progressToast.resolve(msg, "info");
                else showToast(msg, "info");
            } else {
                const msg = reprobeNow ? "Modified & re-probed staged download!" : "Staged download updated.";
                if (progressToast) progressToast.resolve(msg, "success");
                else showToast(msg, "success");
            }
            loadLinkGrabberItems();
        } catch (err) {
            if (progressToast) progressToast.resolve(err.message || "Could not save changes.", "error");
            else showToast(err.message || "Could not save changes.", "error");
        }
    };

    window.toggleSelectAllLg = async function (checked) {
        await apiFetch("/api/linkgrabber/select-all", { method: "POST", json: { selected: checked } });
        loadLinkGrabberItems();
    };

    window.reprobeStagedLinks = async function () {
        const progressToast = showProgressToast("Re-probing staged links via Tor...");
        try {
            const { data } = await apiFetch("/api/linkgrabber/reprobe", { method: "POST", json: {} });
            if (!data.ok) progressToast.resolve(data.error || "Re-probe blocked.", "error");
            else progressToast.resolve(`Updated ${data.updated_count} link(s).`, "success");
            loadLinkGrabberItems();
        } catch (err) {
            progressToast.resolve(err.message || "Re-probe failed.", "error");
        }
    };

    window.clearLinkGrabber = async function (onlyOffline) {
        await apiFetch("/api/linkgrabber/clear", { method: "POST", json: { only_offline: onlyOffline } });
        loadLinkGrabberItems();
        runSinglePoll();
    };

    /* =========================================================================
       CLIPBOARD MONITOR (OBSERVER + GLOBAL PASTE FALLBACK)
       ========================================================================= */
    const CLIPBOARD_URL_RE = /https?:\/\/[^\s<>"'`]+/gi;
    const MAX_ANALYZED_CLIPBOARD_URLS = 500;

    function normalizeClipboardUrl(u) {
        return String(u || "").trim().replace(/#+$/, "");
    }

    function getAnalyzedUrlsStorageKey() {
        const uid = (window.TL.user && window.TL.user.id) ? window.TL.user.id : "anon";
        return `tl_analyzed_clip_u${uid}`;
    }

    function loadAnalyzedClipboardUrls() {
        const loaded = new Set();
        try {
            const raw = localStorage.getItem(getAnalyzedUrlsStorageKey());
            if (raw) {
                const arr = JSON.parse(raw);
                if (Array.isArray(arr)) {
                    arr.forEach((u) => {
                        const norm = normalizeClipboardUrl(u);
                        if (norm) loaded.add(norm);
                    });
                }
            }
        } catch (_) { }
        window.TL.seenClipboardUrls = loaded;
    }

    function saveAnalyzedClipboardUrls() {
        try {
            const arr = Array.from(window.TL.seenClipboardUrls || []);
            const trimmed = arr.length > MAX_ANALYZED_CLIPBOARD_URLS
                ? arr.slice(arr.length - MAX_ANALYZED_CLIPBOARD_URLS)
                : arr;
            localStorage.setItem(getAnalyzedUrlsStorageKey(), JSON.stringify(trimmed));
        } catch (_) { }
    }

    function markUrlsAnalyzed(urls) {
        if (!Array.isArray(urls) || !urls.length) return;
        if (!(window.TL.seenClipboardUrls instanceof Set)) {
            window.TL.seenClipboardUrls = new Set();
        }
        let changed = false;
        urls.forEach((u) => {
            const norm = normalizeClipboardUrl(u);
            if (!norm) return;
            if (!window.TL.seenClipboardUrls.has(norm)) {
                window.TL.seenClipboardUrls.add(norm);
                changed = true;
            }
        });
        while (window.TL.seenClipboardUrls.size > MAX_ANALYZED_CLIPBOARD_URLS) {
            const oldest = window.TL.seenClipboardUrls.values().next().value;
            window.TL.seenClipboardUrls.delete(oldest);
            changed = true;
        }
        if (changed) saveAnalyzedClipboardUrls();
    }

    function isUrlAlreadyAnalyzed(url) {
        if (!(window.TL.seenClipboardUrls instanceof Set)) return false;
        return window.TL.seenClipboardUrls.has(normalizeClipboardUrl(url));
    }

    function populateLgUrlsFromClipboard(urls) {
        const inputEl = document.getElementById("lgUrlsInput");
        if (!inputEl || !Array.isArray(urls) || !urls.length) return;
        const incoming = urls.join("\n");
        const existingRaw = (inputEl.value || "").trim();
        if (!existingRaw || window.TL.lgUrlsFromClipboard) {
            inputEl.value = incoming;
        } else {
            const existingLines = extractClipboardUrls(existingRaw);
            const merged = [...existingLines];
            urls.forEach((u) => {
                if (!merged.includes(u)) merged.push(u);
            });
            inputEl.value = `${existingRaw}\n${urls.filter((u) => !existingLines.includes(u)).join("\n")}`.trim();
        }
        window.TL.lgUrlsFromClipboard = true;
        window.TL.lgUrlsLastAutoValue = inputEl.value;
    }

    function clearLgUrlsIfUnchangedClipboard() {
        const inputEl = document.getElementById("lgUrlsInput");
        if (!inputEl) return;
        if (window.TL.lgUrlsFromClipboard && inputEl.value === window.TL.lgUrlsLastAutoValue) {
            inputEl.value = "";
            window.TL.lgUrlsFromClipboard = false;
            window.TL.lgUrlsLastAutoValue = "";
        }
    }

    function extractClipboardUrls(rawText) {
        if (!rawText || typeof rawText !== "string") return [];
        const matches = rawText.match(CLIPBOARD_URL_RE) || [];
        const unique = [];
        const seen = new Set();
        matches.forEach((m) => {
            const clean = m.replace(/[.,;)\]}]+$/, "");
            if (clean.length > 10 && !seen.has(clean)) {
                seen.add(clean);
                unique.push(clean);
            }
        });
        return unique;
    }

    function canAutoReadBrowserClipboard() {
        return Boolean(window.isSecureContext && navigator.clipboard && typeof navigator.clipboard.readText === "function");
    }

    function stopClipboardTimer() {
        if (window.TL.clipboardTimer) {
            clearInterval(window.TL.clipboardTimer);
            window.TL.clipboardTimer = null;
        }
    }

    function syncClipboardUiControls(statusNote) {
        const on = Boolean(window.TL.clipboardMonitor);
        const auto = Boolean(window.TL.clipboardAutostart);

        const lgChk = document.getElementById("lgClipboardMonitorChk");
        const lgAuto = document.getElementById("lgClipboardAutostartChk");
        const prefChk = document.getElementById("prefClipboardMonitor");
        const prefAuto = document.getElementById("prefClipboardAutostart");
        const navBtn = document.getElementById("btnNavClipboard");
        const navTxt = document.getElementById("navClipboardText");
        const bar = document.getElementById("lgClipboardBar");
        const badge = document.getElementById("lgClipboardStatusBadge");
        const httpsBtn = document.getElementById("btnSwitchHttpsClipboard");

        if (lgChk) lgChk.checked = on;
        if (lgAuto) lgAuto.checked = auto;
        if (prefChk) prefChk.checked = on;
        if (prefAuto) prefAuto.checked = auto;

        if (navBtn) navBtn.classList.toggle("btn-clipboard-on", on);
        if (navTxt) navTxt.textContent = on ? "Clipboard: ON" : "Clipboard: OFF";
        if (bar) bar.classList.toggle("active", on);

        const isLoopbackHost = ["127.0.0.1", "localhost", "::1"].includes(window.location.hostname);
        if (httpsBtn) {
            httpsBtn.style.display = (!window.isSecureContext && !isLoopbackHost) ? "inline-flex" : "none";
        }

        if (badge) {
            if (!on) {
                badge.className = "badge-pill";
                badge.textContent = "⚪ Clipboard Monitor Off";
            } else if (statusNote) {
                badge.className = "badge-pill badge-amber";
                badge.textContent = statusNote;
            } else if (window.TL.localOsClipboardSupported === true) {
                badge.className = "badge-pill badge-green";
                badge.textContent = "🟢 Watching Native OS Clipboard (Background Active)";
            } else if (canAutoReadBrowserClipboard()) {
                badge.className = "badge-pill badge-green";
                badge.textContent = "🟢 Watching Browser Clipboard";
            } else {
                badge.className = "badge-pill badge-amber";
                badge.textContent = "🟡 HTTP LAN blocks silent read — switch to HTTPS (:5443), run .ps1 watcher, or press Ctrl+V";
            }
        }
    }

    window.switchToHttpsForClipboard = function () {
        const target = `https://${window.location.hostname}:5443${window.location.pathname}`;
        window.location.href = target;
    };

    async function ingestClipboardText(rawText, isManualClick = false) {
        const urls = extractClipboardUrls(rawText);
        if (!urls.length) {
            if (isManualClick) showToast("No HTTP/HTTPS links found in clipboard.", "info");
            return;
        }

        const freshUrls = urls.filter((u) => !isUrlAlreadyAnalyzed(u));
        if (!freshUrls.length) {
            if (isManualClick) {
                populateLgUrlsFromClipboard(urls);
                showToast("📋 Link(s) already analyzed — click 'Analyze & Stage via Tor' to re-analyze.", "info");
            }
            return;
        }
        if (window.TL.clipboardBusy) return;

        window.TL.clipboardBusy = true;
        window.TL.clipboardReqSeq = (window.TL.clipboardReqSeq || 0) + 1;
        const reqState = { id: window.TL.clipboardReqSeq, cancelled: false, handedOff: false };
        const abortController = new AbortController();
        window.TL.clipboardAbortController = abortController;

        // Mark immediately (persisted per user in localStorage) so clipboard polling never re-analyzes them automatically;
        // clicking 'Analyze & Stage via Tor' always re-analyzes whatever is in #lgUrlsInput.
        markUrlsAnalyzed(freshUrls);
        populateLgUrlsFromClipboard(freshUrls);

        const progressToast = showProgressToast(`📋 Clipboard URL detected (${freshUrls.length}) — probing via Tor...`, {
            cancelTitle: "Cancel clipboard LinkGrabber analysis",
            onCancel: () => {
                if (reqState.cancelled) return;
                reqState.cancelled = true;
                if (reqState.handedOff) {
                    stopLgCrawl();
                    return;
                }
                if (window.TL.clipboardAbortController === abortController) {
                    abortController.abort();
                    window.TL.clipboardAbortController = null;
                }
                window.TL.clipboardBusy = false;
                apiFetch("/api/linkgrabber/crawl/stop", { method: "POST" }).catch(() => { });
                progressToast.resolve("📋 Clipboard LinkGrabber analysis cancelled.", "info");
            }
        });

        try {
            const link_password = (document.getElementById("lgLinkPassword") && document.getElementById("lgLinkPassword").value) || "";
            const package_name = (document.getElementById("lgPackageName") && document.getElementById("lgPackageName").value) || "";
            const deepEl = document.getElementById("lgDeepScan");
            const deep_scan = deepEl ? deepEl.checked : true;

            const { data } = await apiFetch("/api/linkgrabber/add", {
                method: "POST",
                signal: abortController.signal,
                json: {
                    urls: freshUrls.join("\n"),
                    package_name,
                    link_password,
                    deep_scan,
                    async_crawl: true,
                    auto_start: Boolean(window.TL.clipboardAutostart)
                }
            });

            if (reqState.cancelled) return;

            if (!data.ok) {
                progressToast.resolve(data.error || "Clipboard URL probe failed.", "error");
                return;
            }

            if (data.crawling) {
                reqState.handedOff = true;
                setActiveLgCrawlToast(progressToast);
                progressToast.update(data.message || `📋 Crawling ${freshUrls.length} clipboard URL(s) over Tor...`);
                if (data.crawl_status) renderLgCrawlStatus(data.crawl_status);
                runSinglePoll();
                return;
            }

            if (data.cancelled) {
                progressToast.resolve(data.message || "📋 Clipboard LinkGrabber analysis cancelled.", "info");
                return;
            }

            if (!data.added_count) {
                if (data.filtered_count > 0) {
                    progressToast.resolve(data.message || "Clipboard link filtered by LinkFilter rules.", "info");
                } else if (data.nothing_found || !data.skipped_duplicates) {
                    progressToast.resolve(data.message || "Nothing downloadable found under this link.", "error");
                } else if (data.skipped_duplicates > 0) {
                    clearLgUrlsIfUnchangedClipboard();
                    progressToast.resolve("📋 Clipboard link is already staged in LinkGrabber.", "info");
                } else {
                    progressToast.dismiss();
                }
                return;
            }

            clearLgUrlsIfUnchangedClipboard();
            if (data.auto_started) {
                progressToast.resolve(data.message || `📋 Clipboard Monitor: Auto-started ${data.auto_started_count || data.added_count} link(s) in Downloads!`, "success");
                runSinglePoll();
                if (window.TL.currentView === "linkgrabber") loadLinkGrabberItems();
                return;
            }
            if (window.TL.clipboardAutostart && !data.killswitch_blocked) {
                const addedIds = (data.added || []).map((item) => item.id);
                const prom = await apiFetch("/api/linkgrabber/promote", {
                    method: "POST",
                    json: { item_ids: addedIds }
                });
                if (prom.data && prom.data.ok) {
                    progressToast.resolve(`📋 Clipboard Monitor: Auto-started ${data.added_count} link(s) in Downloads!`, "success");
                    runSinglePoll();
                    if (window.TL.currentView === "linkgrabber") loadLinkGrabberItems();
                    return;
                }
            }

            progressToast.resolve(`📋 Clipboard Monitor: Staged ${data.added_count} link(s) in LinkGrabber!`, "success");
            loadLinkGrabberItems();
            runSinglePoll();
        } catch (err) {
            if (reqState.cancelled || (err && err.name === "AbortError")) return;
            progressToast.resolve(err.message || "Clipboard probe failed.", "error");
        } finally {
            if (window.TL.clipboardAbortController === abortController) {
                window.TL.clipboardAbortController = null;
            }
            if (!reqState.cancelled) {
                window.TL.clipboardBusy = false;
            }
        }
    }

    async function pollBrowserClipboardOnce(isManualClick = false) {
        if (!window.TL.authenticated) return;
        if (!isManualClick && !window.TL.clipboardMonitor) return;
        if (window.TL.clipboardBusy) return;

        // 1. Try native localhost OS clipboard first (works silently even unfocused & in Firefox when running locally)
        if (window.TL.localOsClipboardSupported !== false) {
            try {
                const { data } = await apiFetch("/api/linkgrabber/local-clipboard");
                if (data && data.supported) {
                    window.TL.localOsClipboardSupported = true;
                    syncClipboardUiControls();
                    const osText = data.text || "";
                    if (osText && (isManualClick || osText !== window.TL.lastClipboardSignature)) {
                        window.TL.lastClipboardSignature = osText;
                        await ingestClipboardText(osText, isManualClick);
                    } else if (isManualClick && !osText) {
                        showToast("Clipboard is currently empty.", "info");
                    }
                    return;
                } else {
                    window.TL.localOsClipboardSupported = false;
                }
            } catch (_) {
                window.TL.localOsClipboardSupported = false;
            }
        }

        // 2. Remote server mode: use Browser Async Clipboard API (requires HTTPS or localhost)
        if (!canAutoReadBrowserClipboard()) {
            syncClipboardUiControls();
            if (isManualClick) {
                const pasted = await showPromptDialog({
                    title: "Paste Links from Clipboard",
                    subtitle: "Plain HTTP LAN blocks silent clipboard reads",
                    message: "Tip: Click 'Switch to HTTPS (:5443)' for automatic clipboard monitoring, or press Ctrl+V below:",
                    inputType: "textarea",
                    placeholder: "Paste one or more URLs here (Ctrl+V)...",
                    confirmText: "Stage Links",
                    icon: "clipboard",
                    tone: "blue"
                });
                if (pasted && pasted.trim()) await ingestClipboardText(pasted, true);
            }
            return;
        }

        if (!isManualClick && !document.hasFocus()) return;

        try {
            const text = await navigator.clipboard.readText();
            syncClipboardUiControls();
            if (!text) {
                if (isManualClick) showToast("Clipboard is empty.", "info");
                return;
            }
            if (!isManualClick && text === window.TL.lastClipboardSignature) return;
            window.TL.lastClipboardSignature = text;
            await ingestClipboardText(text, isManualClick);
        } catch (err) {
            if (isManualClick) {
                const pasted = await showPromptDialog({
                    title: "Paste Links from Clipboard",
                    subtitle: "Direct browser clipboard access was denied",
                    message: "Press Ctrl+V below to stage copied URLs into LinkGrabber:",
                    inputType: "textarea",
                    placeholder: "Paste one or more URLs here (Ctrl+V)...",
                    confirmText: "Stage Links",
                    icon: "clipboard",
                    tone: "blue"
                });
                if (pasted && pasted.trim()) await ingestClipboardText(pasted, true);
            } else {
                syncClipboardUiControls("🟡 Allow browser clipboard permission (or run Win Background Watcher .ps1)");
            }
        }
    }

    function applyClipboardMonitorState(enabled, autostart, persistToServer = true) {
        const wasOn = Boolean(window.TL.clipboardMonitor);
        window.TL.clipboardMonitor = Boolean(enabled);
        if (window.TL.clipboardMonitor && !wasOn) {
            window.TL.lastClipboardSignature = "";
        }
        if (autostart !== undefined) window.TL.clipboardAutostart = Boolean(autostart);
        stopClipboardTimer();
        syncClipboardUiControls();

        if (window.TL.clipboardMonitor) {
            // Run immediately AND schedule 1.2s watcher (works for both localhost OS reader and HTTPS browser API)
            pollBrowserClipboardOnce(false);
            window.TL.clipboardTimer = setInterval(() => pollBrowserClipboardOnce(false), 1200);
        }

        if (persistToServer && window.TL.authenticated) {
            apiFetch("/api/settings/personal", {
                method: "PUT",
                json: {
                    clipboard_monitor: window.TL.clipboardMonitor,
                    clipboard_autostart: window.TL.clipboardAutostart
                }
            }).catch(() => { });
        }
    }

    window.toggleClipboardMonitor = function (explicitVal) {
        const next = typeof explicitVal === "boolean" ? explicitVal : !window.TL.clipboardMonitor;
        // Reset signature when turning ON so any fresh URL currently on the clipboard is picked up immediately
        if (next) window.TL.lastClipboardSignature = "";
        applyClipboardMonitorState(next, window.TL.clipboardAutostart, true);
        if (next && window.TL.localOsClipboardSupported !== true && canAutoReadBrowserClipboard()) {
            // Trigger read inside user click gesture so Chrome/Edge prompts permission immediately
            navigator.clipboard.readText().then((txt) => {
                if (txt) {
                    window.TL.lastClipboardSignature = txt;
                    ingestClipboardText(txt, false);
                }
            }).catch(() => { });
        }
    };

    window.setClipboardAutostart = function (checked) {
        const next = Boolean(checked);
        applyClipboardMonitorState(window.TL.clipboardMonitor, next, true);
        if (next && !window.TL.clipboardMonitor) {
            showToast("Auto-start saved — enable Clipboard Monitor to capture copied URLs.", "info");
        }
    };

    window.grabClipboardManually = function () {
        pollBrowserClipboardOnce(true);
    };

    window.addEventListener("focus", () => {
        if (window.TL.authenticated && window.TL.clipboardMonitor) {
            pollBrowserClipboardOnce(false);
            setTimeout(() => pollBrowserClipboardOnce(false), 160);
        }
    });

    document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible" && window.TL.authenticated && window.TL.clipboardMonitor) {
            setTimeout(() => pollBrowserClipboardOnce(false), 120);
        }
    });

    let lastPointerCheck = 0;
    document.addEventListener("pointermove", () => {
        if (!window.TL.authenticated || !window.TL.clipboardMonitor) return;
        const now = Date.now();
        if (now - lastPointerCheck > 1500) {
            lastPointerCheck = now;
            pollBrowserClipboardOnce(false);
        }
    });

    document.addEventListener("paste", (ev) => {
        if (!window.TL.authenticated || !window.TL.clipboardMonitor) return;
        const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toLowerCase() : "";
        if (tag === "input" || tag === "textarea" || (ev.target && ev.target.isContentEditable)) return;
        const text = (ev.clipboardData || window.clipboardData).getData("text");
        if (text) {
            ev.preventDefault();
            ingestClipboardText(text, true);
        }
    });

    window.startAllStagedDownloads = async function () {
        await flushPendingLgPatches();
        const { data } = await apiFetch("/api/linkgrabber/promote", {
            method: "POST",
            json: { promote_all: true }
        });
        if (!data.ok) {
            showToast(data.error || "Could not start downloads.", "error");
            return;
        }
        showToast(`Started all downloads (${data.package_count} package(s))!`, "success");
        await loadLinkGrabberItems();
        switchView("downloads");
        runSinglePoll();
    };

    window.startSelectedStagedDownloads = async function () {
        await flushPendingLgPatches();
        const selectedIds = (window.TL.lgItemsCache || []).filter((i) => i.selected).map((i) => i.id);
        if (!selectedIds.length) {
            showToast("Select at least one download to start.", "info");
            return;
        }
        const { data } = await apiFetch("/api/linkgrabber/promote", {
            method: "POST",
            json: { item_ids: selectedIds }
        });
        if (!data.ok) {
            showToast(data.error || "Could not start selected downloads.", "error");
            return;
        }
        showToast(`Started ${selectedIds.length} selected download(s) in ${data.package_count} package(s)!`, "success");
        await loadLinkGrabberItems();
        if (!window.TL.lgItemsCache.length) {
            switchView("downloads");
        }
        runSinglePoll();
    };

    window.startSingleLgItem = async function (id) {
        await flushPendingLgPatches();
        const item = (window.TL.lgItemsCache || []).find((x) => x.id === id);
        const { data } = await apiFetch("/api/linkgrabber/promote", {
            method: "POST",
            json: { item_ids: [id] }
        });
        if (!data.ok) {
            showToast(data.error || "Could not start download.", "error");
            return;
        }
        showToast(`Started '${item ? item.filename : "download"}' in Downloads!`, "success");
        await loadLinkGrabberItems();
        if (!window.TL.lgItemsCache.length) {
            switchView("downloads");
        }
        runSinglePoll();
    };

    // Backwards-compatible alias
    window.promoteStagedToDownloads = window.startAllStagedDownloads;

    /* =========================================================================
       TRANSFERS / SFTP DUAL-PANE COMMANDER & LOCAL VAULT
       ========================================================================= */
    function getVaultOwnerQuery() {
        if (window.TL.user && window.TL.user.is_admin && /^\d+$/.test(window.TL.adminUserFilter)) {
            return `&user_id=${window.TL.adminUserFilter}`;
        }
        return "";
    }

    window.loadVaultDirectory = async function (relPath = "") {
        window.TL.vaultPath = relPath || "";
        try {
            const { data } = await apiFetch(`/api/transfers/vault?path=${encodeURIComponent(window.TL.vaultPath)}${getVaultOwnerQuery()}`);
            if (!data.ok) {
                showToast(data.error || "Could not open vault folder.", "error");
                return;
            }
            const v = data.vault;
            document.getElementById("vaultPaneTitle").textContent = `Completed Vault (${v.owner_username})`;
            if (v.quota) {
                const q = v.quota;
                document.getElementById("vaultQuotaPill").textContent = q.quota_mb > 0
                    ? `Vault (${v.owner_username}): ${fmtBytes(q.used_bytes)} / ${q.quota_mb} MB`
                    : `Vault (${v.owner_username}): ${fmtBytes(q.used_bytes)} used`;
            }

            const bc = document.getElementById("vaultBreadcrumbs");
            bc.innerHTML = (v.breadcrumbs || []).map((b, idx) =>
                `${idx > 0 ? "<span>/</span>" : ""}<button type="button" class="crumb-btn" data-vault-nav="${esc(b.path)}">${esc(b.name)}</button>`
            ).join("");

            window.TL.vaultEntriesCache = v.entries || [];
            window.TL.vaultSelected = new Set(
                Array.from(window.TL.vaultSelected || []).filter((p) => window.TL.vaultEntriesCache.some((e) => e.rel_path === p))
            );
            window.TL.vaultLastSelectedIdx = -1;

            const tbody = document.getElementById("vaultTableBody");
            const vaultCountsEl = document.getElementById("vaultPaneCounts");
            const formatDirFileCounts = (list) => {
                const dirs = list.filter((x) => x.is_dir).length;
                const files = list.length - dirs;
                return `${dirs} folder${dirs === 1 ? "" : "s"} • ${files} file${files === 1 ? "" : "s"}`;
            };
            if (vaultCountsEl) {
                vaultCountsEl.textContent = formatDirFileCounts(v.entries || []);
            }
            if (!v.entries || !v.entries.length) {
                tbody.innerHTML = `<tr><td colspan="3" class="empty-state">No completed files in this folder yet.</td></tr>`;
                syncVaultSelectionBar();
                return;
            }

            const uQuery = getVaultOwnerQuery();
            tbody.innerHTML = v.entries.map((e, idx) => {
                const isSel = window.TL.vaultSelected.has(e.rel_path);
                const icon = e.is_dir ? "📁" : (e.category === "archive" ? "🗜️" : (e.category === "video" ? "🎬" : "📄"));
                const nameHtml = e.is_dir
                    ? `<button type="button" class="crumb-btn" style="font-size:0.83rem;" data-vault-nav="${esc(e.rel_path)}">${icon} ${esc(e.name)}</button>`
                    : `<span class="mono" style="font-size:0.8rem;">${icon} ${esc(e.name)}</span>`;

                const saveHref = e.is_dir
                    ? `/api/transfers/vault/download-zip?path=${encodeURIComponent(e.rel_path)}${uQuery}`
                    : `/api/transfers/vault/download?path=${encodeURIComponent(e.rel_path)}${uQuery}`;
                const saveLabel = e.is_dir ? "ZIP" : "Save";
                const extractBtn = (!e.is_dir && e.category === "archive")
                    ? `<button type="button" class="btn btn-xs" data-vault-extract="${esc(e.rel_path)}" title="Extract Archive">Unpack</button>`
                    : "";

                return `<tr class="${isSel ? "is-selected" : ""}" data-sel-key="${esc(e.rel_path)}" data-sel-idx="${idx}">
                    <td>${nameHtml}</td>
                    <td class="mono">${fmtBytes(e.size_bytes)}</td>
                    <td style="text-align:right;white-space:nowrap;">
                        <a class="btn btn-xs" href="${saveHref}" title="Save to Device">${saveLabel}</a>
                        ${extractBtn}
                        <button type="button" class="btn btn-xs btn-primary" data-vault-send="${esc(e.rel_path)}" title="Transfer to connected SFTP/FTP folder">Send &rarr;</button>
                        <button type="button" class="btn btn-xs btn-danger" data-vault-delete="${esc(e.rel_path)}" title="Delete from disk">&times;</button>
                    </td>
                </tr>`;
            }).join("");
            bindCommanderMultiSelect(tbody, "vault");
            syncVaultSelectionBar();
        } catch (err) {
            showToast(err.message, "error");
        }
    };

    function bindCommanderMultiSelect(tbody, pane) {
        const isVault = pane === "vault";
        const getSet = () => {
            if (isVault) {
                if (!window.TL.vaultSelected) window.TL.vaultSelected = new Set();
                return window.TL.vaultSelected;
            }
            if (!window.TL.remoteSelected) window.TL.remoteSelected = new Set();
            return window.TL.remoteSelected;
        };
        const getLastIdx = () => (isVault ? (window.TL.vaultLastSelectedIdx ?? -1) : (window.TL.remoteLastSelectedIdx ?? -1));
        const setLastIdx = (i) => {
            if (isVault) window.TL.vaultLastSelectedIdx = i;
            else window.TL.remoteLastSelectedIdx = i;
        };
        const syncBar = isVault ? syncVaultSelectionBar : syncRemoteSelectionBar;

        const rows = Array.from(tbody.querySelectorAll("tr[data-sel-key]"));
        rows.forEach((row, rowIdx) => {
            row.addEventListener("click", (ev) => {
                // Keep normal buttons/links/folder navigation working directly
                if (ev.target && ev.target.closest && ev.target.closest("button, a, input, select")) {
                    return;
                }
                const key = row.getAttribute("data-sel-key") || "";
                if (!key) return;
                const selSet = getSet();
                const multi = ev.ctrlKey || ev.metaKey;

                if (ev.shiftKey && getLastIdx() >= 0) {
                    const start = Math.min(getLastIdx(), rowIdx);
                    const end = Math.max(getLastIdx(), rowIdx);
                    if (!multi) selSet.clear();
                    for (let i = start; i <= end; i++) {
                        const k = rows[i] && rows[i].getAttribute("data-sel-key");
                        if (k) selSet.add(k);
                    }
                } else if (multi) {
                    if (selSet.has(key)) selSet.delete(key);
                    else selSet.add(key);
                    setLastIdx(rowIdx);
                } else {
                    if (selSet.size === 1 && selSet.has(key)) {
                        selSet.clear();
                        setLastIdx(-1);
                    } else {
                        selSet.clear();
                        selSet.add(key);
                        setLastIdx(rowIdx);
                    }
                }

                rows.forEach((r) => {
                    const k = r.getAttribute("data-sel-key") || "";
                    r.classList.toggle("is-selected", selSet.has(k));
                });
                syncBar();
            });
        });
    }

    function syncVaultSelectionBar() {
        const bar = document.getElementById("vaultSelectionBar");
        const cnt = document.getElementById("vaultSelCount");
        const size = (window.TL.vaultSelected && window.TL.vaultSelected.size) || 0;
        if (bar) bar.style.display = size > 0 ? "flex" : "none";
        if (cnt) cnt.textContent = `${size} selected (Ctrl+Click to toggle)`;
    }

    function syncRemoteSelectionBar() {
        const bar = document.getElementById("remoteSelectionBar");
        const cnt = document.getElementById("remoteSelCount");
        const size = (window.TL.remoteSelected && window.TL.remoteSelected.size) || 0;
        if (bar) bar.style.display = size > 0 ? "flex" : "none";
        if (cnt) cnt.textContent = `${size} selected (Ctrl+Click to toggle)`;
    }

    window.clearVaultSelection = function () {
        if (window.TL.vaultSelected) window.TL.vaultSelected.clear();
        window.TL.vaultLastSelectedIdx = -1;
        document.querySelectorAll("#vaultTableBody tr.is-selected").forEach((r) => r.classList.remove("is-selected"));
        syncVaultSelectionBar();
    };

    window.clearRemoteSelection = function () {
        if (window.TL.remoteSelected) window.TL.remoteSelected.clear();
        window.TL.remoteLastSelectedIdx = -1;
        document.querySelectorAll("#remoteTableBody tr.is-selected").forEach((r) => r.classList.remove("is-selected"));
        syncRemoteSelectionBar();
    };

    window.copySelectedRemotePaths = function () {
        const paths = Array.from(window.TL.remoteSelected || []);
        if (!paths.length) return;
        copyTextToClipboard(paths.join("\n"), { toastMsg: `Copied ${paths.length} remote path(s)!` });
    };

    window.sendSelectedVaultItems = async function () {
        const paths = Array.from(window.TL.vaultSelected || []);
        if (!paths.length) return;
        let sent = 0;
        let failed = 0;
        for (const relPath of paths) {
            try {
                const payload = collectSftpConnectionPayload();
                payload.local_rel_path = relPath;
                payload.remote_dest_dir = window.TL.remoteCurrentPath || payload.remote_path || "/";
                if (window.TL.user && window.TL.user.is_admin && /^\d+$/.test(window.TL.adminUserFilter)) {
                    payload.user_id = Number(window.TL.adminUserFilter);
                }
                const { data } = await apiFetch("/api/transfers/remote/upload", { method: "POST", json: payload });
                if (data.ok) {
                    sent++;
                    window.TL.lastKnownActiveTransfers = (window.TL.lastKnownActiveTransfers || 0) + 1;
                } else {
                    failed++;
                }
            } catch (_) {
                failed++;
            }
        }
        if (sent > 0) {
            showToast(`Queued ${sent} item(s) for remote transfer${failed ? ` (${failed} failed)` : ""}.`, "success");
            clearVaultSelection();
            runSinglePoll();
        } else {
            showToast("Could not queue selected transfers — check remote connection.", "error");
        }
    };

    window.downloadSelectedVaultItems = function () {
        const paths = Array.from(window.TL.vaultSelected || []);
        if (!paths.length) return;
        const uQuery = getVaultOwnerQuery();
        const byPath = new Map((window.TL.vaultEntriesCache || []).map((e) => [e.rel_path, e]));
        paths.forEach((relPath, idx) => {
            const entry = byPath.get(relPath);
            const href = (entry && entry.is_dir)
                ? `/api/transfers/vault/download-zip?path=${encodeURIComponent(relPath)}${uQuery}`
                : `/api/transfers/vault/download?path=${encodeURIComponent(relPath)}${uQuery}`;
            setTimeout(() => {
                const a = document.createElement("a");
                a.href = href;
                a.download = "";
                document.body.appendChild(a);
                a.click();
                a.remove();
            }, idx * 250);
        });
        showToast(`Starting download of ${paths.length} item(s)...`, "info");
    };

    window.deleteSelectedVaultItems = async function () {
        const paths = Array.from(window.TL.vaultSelected || []);
        if (!paths.length) return;
        const confirmed = await showConfirmDialog({
            title: `Delete ${paths.length} Vault Item(s)`,
            subtitle: "This action cannot be undone",
            message: `Permanently delete ${paths.length} selected file(s)/folder(s) from disk?`,
            target: paths.slice(0, 5).join(", ") + (paths.length > 5 ? ` … (+${paths.length - 5} more)` : ""),
            confirmText: `Delete ${paths.length} Item(s)`,
            danger: true,
            icon: "trash-2"
        });
        if (!confirmed) return;
        let deleted = 0;
        for (const relPath of paths) {
            const body = { rel_path: relPath };
            let uParam = "";
            if (window.TL.user && window.TL.user.is_admin && /^\d+$/.test(window.TL.adminUserFilter)) {
                body.user_id = Number(window.TL.adminUserFilter);
                uParam = `&user_id=${window.TL.adminUserFilter}`;
            }
            try {
                const { data } = await apiFetch(`/api/transfers/vault/delete?path=${encodeURIComponent(relPath)}${uParam}`, {
                    method: "POST",
                    json: body
                });
                if (data.ok) deleted++;
            } catch (_) { }
        }
        clearVaultSelection();
        showToast(`Deleted ${deleted}/${paths.length} item(s) from Vault.`, deleted > 0 ? "info" : "error");
        loadVaultDirectory(window.TL.vaultPath);
        runSinglePoll();
    };

    window.refreshRemoteDirectory = function () {
        const cur = window.TL.remoteCurrentPath || undefined;
        connectAndListRemote(cur);
    };

    window.promptVaultMkdir = async function () {
        const folderName = await showPromptDialog({
            title: "Create Vault Folder",
            subtitle: window.TL.vaultPath ? `Inside /${window.TL.vaultPath}` : "Inside Vault root",
            label: "New Subfolder Name",
            placeholder: "e.g. Archives",
            confirmText: "Create Folder",
            icon: "folder-plus",
            required: true
        });
        if (!folderName || !folderName.trim()) return;
        const body = { parent_path: window.TL.vaultPath, folder_name: folderName.trim() };
        if (window.TL.user.is_admin && /^\d+$/.test(window.TL.adminUserFilter)) body.user_id = Number(window.TL.adminUserFilter);
        const { data } = await apiFetch("/api/transfers/vault/mkdir", { method: "POST", json: body });
        if (!data.ok) showToast(data.error, "error");
        else loadVaultDirectory(window.TL.vaultPath);
    };

    window.deleteVaultItem = async function (relPath) {
        const confirmed = await showConfirmDialog({
            title: "Delete from Completed Vault",
            subtitle: "This action cannot be undone",
            message: "Permanently delete this file or folder from disk?",
            target: relPath,
            confirmText: "Delete Permanently",
            danger: true,
            icon: "trash-2"
        });
        if (!confirmed) return;
        const body = { rel_path: relPath };
        let uParam = "";
        if (window.TL.user && window.TL.user.is_admin && /^\d+$/.test(window.TL.adminUserFilter)) {
            body.user_id = Number(window.TL.adminUserFilter);
            uParam = `&user_id=${window.TL.adminUserFilter}`;
        }
        try {
            const { data } = await apiFetch(`/api/transfers/vault/delete?path=${encodeURIComponent(relPath)}${uParam}`, {
                method: "POST",
                json: body
            });
            if (!data.ok) showToast(data.error || "Delete failed.", "error");
            else {
                showToast(`Removed ${data.deleted}`, "info");
                loadVaultDirectory(window.TL.vaultPath);
                runSinglePoll();
            }
        } catch (err) {
            showToast(err.message || "Could not delete item.", "error");
        }
    };

    window.extractVaultItem = async function (relPath) {
        showToast("Extracting archive...", "info");
        const { data } = await apiFetch("/api/transfers/vault/extract", { method: "POST", json: { rel_path: relPath } });
        if (!data.ok) showToast(data.error || "Extraction failed.", "error");
        else {
            showToast("Archive extracted successfully!", "success");
            loadVaultDirectory(window.TL.vaultPath);
        }
    };

    /* SFTP / FTPS / FTP Remote Pane */
    window.onSftpProtocolChange = function () {
        const proto = document.getElementById("sftpProtocol").value;
        const portEl = document.getElementById("sftpPort");
        if (proto === "sftp" && portEl.value === "21") portEl.value = "22";
        if ((proto === "ftp" || proto === "ftps") && portEl.value === "22") portEl.value = "21";
        toggleSftpKeyField();
    };

    window.toggleSftpKeyField = function () {
        const proto = document.getElementById("sftpProtocol").value;
        const auth = document.getElementById("sftpAuthType").value;
        document.getElementById("sftpKeyWrap").style.display = (proto === "sftp" && auth === "private_key") ? "block" : "none";
    };

    let routingPreviewTimer = null;
    window.previewSftpRouting = function (hostVal) {
        clearTimeout(routingPreviewTimer);
        routingPreviewTimer = setTimeout(async () => {
            const badge = document.getElementById("sftpRoutingBadge");
            if (!hostVal || !hostVal.trim()) {
                badge.className = "transport-badge transport-tor";
                badge.textContent = "🧅 Traffic is routed through Tor";
                return;
            }
            try {
                const { data } = await apiFetch(`/api/transfers/routing-preview?host=${encodeURIComponent(hostVal.trim())}`);
                if (data.blocked) {
                    badge.className = "transport-badge transport-blocked";
                    badge.textContent = `🛑 ${data.transport_label}`;
                } else if (data.via_tor) {
                    badge.className = "transport-badge transport-tor";
                    badge.textContent = `🧅 ${data.transport_label}`;
                } else {
                    badge.className = "transport-badge transport-clearnet";
                    badge.textContent = `⚠️ ${data.transport_label}`;
                }
            } catch (_) { }
        }, 220);
    };

    function getSftpSessionStorageKey() {
        const uid = (window.TL.user && window.TL.user.id) || "anon";
        return `tl_sftp_active_u${uid}`;
    }

    function persistActiveSftpSession(payload, currentPath) {
        try {
            const record = {
                connected: true,
                profile_id: payload.profile_id || null,
                protocol: payload.protocol,
                host: payload.host,
                port: payload.port,
                username: payload.username,
                auth_type: payload.auth_type,
                remote_path: currentPath || payload.remote_path || "."
            };
            // Only keep transient credentials in tab-scoped sessionStorage for unsaved ad-hoc connections;
            // saved Favourite Targets store encrypted credentials server-side via profile_id.
            if (!payload.profile_id) {
                record.password = payload.password || "";
                record.private_key = payload.private_key || "";
            }
            sessionStorage.setItem(getSftpSessionStorageKey(), JSON.stringify(record));
        } catch (_) { }
    }

    function clearPersistedSftpSession() {
        try {
            sessionStorage.removeItem(getSftpSessionStorageKey());
        } catch (_) { }
    }

    function collectSftpConnectionPayload() {
        const profId = document.getElementById("sftpProfileSelect").value;
        return {
            profile_id: profId ? Number(profId) : null,
            protocol: document.getElementById("sftpProtocol").value,
            host: document.getElementById("sftpHost").value.trim(),
            port: Number(document.getElementById("sftpPort").value || 22),
            username: document.getElementById("sftpUsername").value.trim(),
            auth_type: document.getElementById("sftpAuthType").value,
            password: document.getElementById("sftpPassword").value,
            private_key: document.getElementById("sftpPrivateKey").value,
            remote_path: document.getElementById("sftpRemotePath").value.trim() || "."
        };
    }

    function renderFavouriteTargetChips() {
        const box = document.getElementById("sftpFavouritesChips");
        if (!box) return;
        const activeId = Number(document.getElementById("sftpProfileSelect").value || 0);
        const favs = (window.TL.sftpProfiles || []).filter((p) => p.is_favorite !== false);
        if (!favs.length) {
            box.innerHTML = `<span style="font-size: 0.74rem; color: var(--text-muted);">None saved yet — enter host below &amp; click ★ Save Favourite</span>`;
            return;
        }
        box.innerHTML = favs.map((p) => {
            const isSel = p.id === activeId;
            return `<span class="fav-chip ${isSel ? "active" : ""}">
                <button type="button" style="background:none;border:none;color:inherit;font:inherit;cursor:pointer;display:inline-flex;align-items:center;gap:5px;"
                        data-fav-connect="${p.id}" title="Connect to ${esc(p.protocol.toUpperCase())}://${esc(p.host)}:${p.port}">
                    <span>★ ${esc(p.name)}</span>
                    <span class="mono" style="opacity:0.75;font-size:0.7rem;">(${esc(p.protocol.toUpperCase())})</span>
                    ${p.auto_connect ? `<span title="Auto-connect enabled">📌</span>` : ""}
                </button>
                <button type="button" class="fav-chip-action" data-fav-delete="${p.id}" title="Remove favourite">&times;</button>
            </span>`;
        }).join("");
    }

    window.loadTransferProfiles = async function () {
        const { data } = await apiFetch("/api/transfers/profiles");
        if (!data.ok) return;
        window.TL.sftpProfiles = data.profiles || [];
        const sel = document.getElementById("sftpProfileSelect");
        const cur = sel.value;
        sel.innerHTML = `<option value="">-- Ad-Hoc Connection (or Select Favourite Target) --</option>` +
            window.TL.sftpProfiles.map((p) => `<option value="${p.id}">★ ${esc(p.name)} (${esc(p.protocol.toUpperCase())}://${esc(p.host)}:${p.port})</option>`).join("");
        if (cur && window.TL.sftpProfiles.some((p) => String(p.id) === String(cur))) {
            sel.value = cur;
        }
        document.getElementById("btnDeleteProfile").style.display = sel.value ? "inline-flex" : "none";
        renderFavouriteTargetChips();
        syncTransferRuleProfileSelect();
    };

    window.initTransfersSftpPane = async function () {
        await loadTransferProfiles();
        if (window.TL.remoteConnected) {
            previewSftpRouting(document.getElementById("sftpHost").value);
            return;
        }

        // 1. Restore active SFTP connection from sessionStorage across page refreshes (F5)
        try {
            const raw = sessionStorage.getItem(getSftpSessionStorageKey());
            if (raw) {
                const saved = JSON.parse(raw);
                if (saved && saved.connected) {
                    if (saved.profile_id && window.TL.sftpProfiles.some((p) => p.id === Number(saved.profile_id))) {
                        document.getElementById("sftpProfileSelect").value = String(saved.profile_id);
                        onSelectTransferProfile();
                        if (saved.remote_path) {
                            document.getElementById("sftpRemotePath").value = saved.remote_path;
                        }
                        await connectAndListRemote(saved.remote_path || undefined, true);
                        return;
                    } else if (saved.host) {
                        document.getElementById("sftpProfileSelect").value = "";
                        document.getElementById("sftpProtocol").value = saved.protocol || "sftp";
                        document.getElementById("sftpHost").value = saved.host;
                        document.getElementById("sftpPort").value = saved.port || 22;
                        document.getElementById("sftpUsername").value = saved.username || "";
                        document.getElementById("sftpAuthType").value = saved.auth_type || "password";
                        document.getElementById("sftpPassword").value = saved.password || "";
                        document.getElementById("sftpPrivateKey").value = saved.private_key || "";
                        document.getElementById("sftpRemotePath").value = saved.remote_path || ".";
                        toggleSftpKeyField();
                        previewSftpRouting(saved.host);
                        await connectAndListRemote(saved.remote_path || ".", true);
                        return;
                    }
                }
            }
        } catch (_) { }

        // 2. Otherwise, auto-connect to pinned Favourite Target if one has auto_connect=true
        const autoProf = (window.TL.sftpProfiles || []).find((p) => p.auto_connect);
        if (autoProf) {
            document.getElementById("sftpProfileSelect").value = String(autoProf.id);
            onSelectTransferProfile();
            await connectAndListRemote(autoProf.last_remote_path || autoProf.remote_base_path || ".", true);
            return;
        }

        previewSftpRouting(document.getElementById("sftpHost").value);
    };

    window.onSelectTransferProfile = function () {
        const rawVal = document.getElementById("sftpProfileSelect").value;
        const id = Number(rawVal);
        document.getElementById("btnDeleteProfile").style.display = id ? "inline-flex" : "none";
        renderFavouriteTargetChips();
        const pwInput = document.getElementById("sftpPassword");
        if (!id) {
            pwInput.placeholder = "Password / Key Passphrase";
            document.getElementById("sftpAutoConnectChk").checked = false;
            return;
        }
        const prof = window.TL.sftpProfiles.find((p) => p.id === id);
        if (!prof) return;
        document.getElementById("sftpProtocol").value = prof.protocol;
        document.getElementById("sftpHost").value = prof.host;
        document.getElementById("sftpPort").value = prof.port;
        document.getElementById("sftpUsername").value = prof.username;
        document.getElementById("sftpAuthType").value = prof.auth_type;
        document.getElementById("sftpRemotePath").value = prof.last_remote_path || prof.remote_base_path || ".";
        document.getElementById("sftpAutoConnectChk").checked = Boolean(prof.auto_connect);
        pwInput.value = "";
        pwInput.placeholder = (prof.has_password || prof.has_private_key)
            ? "Saved in Favourite (leave blank to use)"
            : "Password / Key Passphrase";
        toggleSftpKeyField();
        previewSftpRouting(prof.host);
    };

    window.quickConnectFavourite = async function (profId) {
        document.getElementById("sftpProfileSelect").value = String(profId);
        onSelectTransferProfile();
        const prof = window.TL.sftpProfiles.find((p) => p.id === Number(profId));
        const targetPath = (prof && (prof.last_remote_path || prof.remote_base_path)) || ".";
        await connectAndListRemote(targetPath, false);
    };

    window.saveCurrentTransferProfile = async function () {
        const payload = collectSftpConnectionPayload();
        if (!payload.host) {
            showToast("Enter a remote host first.", "error");
            return;
        }
        const existing = window.TL.sftpProfiles.find((p) => p.id === payload.profile_id);
        const defaultName = existing ? existing.name : `${payload.protocol.toUpperCase()} - ${payload.host}`;
        const name = await showPromptDialog({
            title: existing ? "Update Favourite Target" : "Save Favourite SFTP Target",
            subtitle: `${payload.protocol.toUpperCase()}://${payload.host}:${payload.port}`,
            label: "Favourite Name",
            defaultValue: defaultName,
            placeholder: "e.g. Home NAS SFTP",
            confirmText: "Save Favourite",
            icon: "star",
            tone: "amber",
            required: true
        });
        if (!name || !name.trim()) return;
        const cleanName = name.trim();
        const auto_connect = document.getElementById("sftpAutoConnectChk").checked;
        const { data } = await apiFetch("/api/transfers/profiles", {
            method: "POST",
            json: Object.assign({}, payload, {
                id: payload.profile_id,
                name: cleanName,
                remote_base_path: payload.remote_path || ".",
                is_favorite: true,
                auto_connect
            })
        });
        if (!data.ok) showToast(data.error, "error");
        else {
            showToast(`Saved Favourite Target '★ ${data.profile.name}'.`, "success");
            await loadTransferProfiles();
            document.getElementById("sftpProfileSelect").value = String(data.profile.id);
            onSelectTransferProfile();
            if (window.TL.remoteConnected) {
                persistActiveSftpSession({ profile_id: data.profile.id, remote_path: payload.remote_path }, payload.remote_path);
            }
        }
    };

    window.deleteSelectedTransferProfile = async function (explicitId) {
        const id = explicitId || document.getElementById("sftpProfileSelect").value;
        if (!id) return;
        const prof = (window.TL.sftpProfiles || []).find((p) => String(p.id) === String(id));
        const confirmed = await showConfirmDialog({
            title: "Remove Favourite SFTP Target",
            subtitle: "Saved encrypted credentials for this target will be removed",
            message: "Are you sure you want to remove this saved remote server target?",
            target: prof ? `${prof.name} (${prof.protocol.toUpperCase()}://${prof.host}:${prof.port})` : `Target #${id}`,
            confirmText: "Remove Favourite",
            danger: true,
            icon: "trash-2"
        });
        if (!confirmed) return;
        await apiFetch(`/api/transfers/profiles/${id}`, { method: "DELETE" });
        if (String(document.getElementById("sftpProfileSelect").value) === String(id)) {
            document.getElementById("sftpProfileSelect").value = "";
            onSelectTransferProfile();
        }
        await loadTransferProfiles();
    };

    window.clearRemoteFilter = function () {
        const inp = document.getElementById("remoteSearchFilter");
        const sel = document.getElementById("remoteEntryTypeFilter");
        if (inp) inp.value = "";
        if (sel) sel.value = "all";
        renderRemoteEntries();
    };

    window.renderRemoteEntries = function () {
        const tbody = document.getElementById("remoteTableBody");
        const countEl = document.getElementById("remoteFilterCount");
        const clearBtn = document.getElementById("btnRemoteFilterClear");
        if (!tbody) return;

        const entries = window.TL.remoteEntriesCache || [];
        const parentPath = window.TL.remoteParentPath || null;
        const inp = document.getElementById("remoteSearchFilter");
        const sel = document.getElementById("remoteEntryTypeFilter");
        const query = (inp ? inp.value : "").trim().toLowerCase();
        const typeFilter = (sel ? sel.value : "all") || "all";
        const filtering = Boolean(query || typeFilter !== "all");

        const filtered = entries.filter((e) => {
            if (typeFilter === "dirs" && !e.is_dir) return false;
            if (typeFilter === "files" && e.is_dir) return false;
            if (query && !String(e.name || "").toLowerCase().includes(query)) return false;
            return true;
        });

        if (clearBtn) clearBtn.style.display = filtering ? "inline-flex" : "none";
        if (countEl) {
            if (window.TL.remoteConnected && entries.length && filtering) {
                countEl.textContent = `${filtered.length}/${entries.length}`;
                countEl.style.display = "inline-flex";
            } else {
                countEl.style.display = "none";
            }
        }

        const remoteCountsEl = document.getElementById("remotePaneCounts");
        if (!window.TL.remoteConnected) {
            if (remoteCountsEl) remoteCountsEl.textContent = "Offline";
            return;
        }
        if (remoteCountsEl) {
            const dirs = filtered.filter((x) => x.is_dir).length;
            const files = filtered.length - dirs;
            const totalDirs = entries.filter((x) => x.is_dir).length;
            const totalFiles = entries.length - totalDirs;
            remoteCountsEl.textContent = filtering
                ? `${dirs} folder${dirs === 1 ? "" : "s"} • ${files} file${files === 1 ? "" : "s"} (of ${totalDirs}f / ${totalFiles} file${totalFiles === 1 ? "" : "s"})`
                : `${dirs} folder${dirs === 1 ? "" : "s"} • ${files} file${files === 1 ? "" : "s"}`;
        }

        let rows = "";
        if (!window.TL.remoteSelected) window.TL.remoteSelected = new Set();
        if (parentPath) {
            rows += `<tr><td colspan="2"><button type="button" class="crumb-btn" data-remote-nav="${esc(parentPath)}">&larr; .. (Parent Directory)</button></td></tr>`;
        }
        filtered.forEach((e, idx) => {
            const isSel = window.TL.remoteSelected.has(e.remote_path);
            if (e.is_dir) {
                rows += `<tr class="${isSel ? "is-selected" : ""}" data-sel-key="${esc(e.remote_path)}" data-sel-idx="${idx}">
                    <td><button type="button" class="crumb-btn" data-remote-nav="${esc(e.remote_path)}">📁 ${esc(e.name)}</button></td>
                    <td class="mono" style="text-align:right;">DIR</td>
                </tr>`;
            } else {
                rows += `<tr class="${isSel ? "is-selected" : ""}" data-sel-key="${esc(e.remote_path)}" data-sel-idx="${idx}">
                    <td class="mono" style="font-size:0.8rem;" title="${esc(e.name)}">📄 ${esc(e.name)}</td>
                    <td class="mono" style="text-align:right;">${fmtBytes(e.size_bytes)}</td>
                </tr>`;
            }
        });

        if (!filtered.length) {
            if (entries.length && filtering) {
                rows += `<tr><td colspan="2" class="empty-state">No remote entries match your filter. <button type="button" class="btn btn-xs" onclick="clearRemoteFilter()">Clear Filter</button></td></tr>`;
            } else {
                rows += `<tr><td colspan="2" class="empty-state">Remote folder is empty.</td></tr>`;
            }
        }
        tbody.innerHTML = rows;
        bindCommanderMultiSelect(tbody, "remote");
        syncRemoteSelectionBar();
    };

    function renderHomeRemoteStatus(summaryOverride, activeTransfersOverride) {
        const badgeEl = document.getElementById("homeRemoteConnBadge");
        const routeEl = document.getElementById("homeRemoteRouteBadge");
        const activeEl = document.getElementById("homeRemoteActiveBadge");
        const detailEl = document.getElementById("homeRemoteStatusDetail");
        if (!badgeEl || !detailEl) return;

        const st = window.TL.remoteConnState || { status: "offline" };
        const summary = summaryOverride || window.TL.lastSftpSummary || {};
        const activeTransfers = typeof activeTransfersOverride === "number"
            ? activeTransfersOverride
            : Number(summary.active_transfers || 0);

        if (activeEl) {
            if (activeTransfers > 0) {
                activeEl.style.display = "inline-flex";
                activeEl.textContent = `${activeTransfers} transfer${activeTransfers === 1 ? "" : "s"}`;
            } else {
                activeEl.style.display = "none";
            }
        }

        const formatEndpoint = (proto, host, port) => {
            const p = String(proto || "sftp").toUpperCase();
            if (!host) return p;
            return `${p} • ${host}${port ? ":" + port : ""}`;
        };

        let routeLabel = "";
        let routeCls = "";
        let detail = "";
        let detailColor = "var(--text-secondary)";

        if (st.status === "connected") {
            badgeEl.textContent = "Connected";
            badgeEl.className = "badge-pill badge-green";
            const endpoint = formatEndpoint(st.protocol, st.host, st.port);
            detail = st.path ? `${endpoint} • ${st.path}` : endpoint;
            if (typeof st.viaTor === "boolean") {
                routeLabel = st.viaTor ? "Tor" : "LAN / Direct";
                routeCls = st.viaTor ? "badge-pill badge-green" : "badge-pill badge-amber";
            }
        } else if (st.status === "connecting") {
            badgeEl.textContent = "Connecting…";
            badgeEl.className = "badge-pill badge-amber";
            detail = `${formatEndpoint(st.protocol, st.host, st.port)} • Establishing session…`;
        } else if (st.status === "error") {
            badgeEl.textContent = "Error";
            badgeEl.className = "badge-pill badge-red";
            const endpoint = st.host ? `${formatEndpoint(st.protocol, st.host, st.port)} • ` : "";
            detail = `${endpoint}${st.error || "Connection failed"}`;
            detailColor = "var(--accent-red)";
        } else {
            // Check persisted tab session or server-side auto-connect favourite target
            let savedSession = null;
            try {
                const raw = sessionStorage.getItem(getSftpSessionStorageKey());
                if (raw) {
                    const parsed = JSON.parse(raw);
                    if (parsed && parsed.connected && parsed.host) savedSession = parsed;
                }
            } catch (_) { }

            const autoProf = summary.auto_connect_profile || null;
            const lastJob = summary.last_job || null;
            if (savedSession) {
                badgeEl.textContent = "Standby";
                badgeEl.className = "badge-pill badge-blue";
                detail = `${formatEndpoint(savedSession.protocol, savedSession.host, savedSession.port)} • Saved session (click to reconnect)`;
            } else if (autoProf) {
                badgeEl.textContent = "Auto-Connect";
                badgeEl.className = "badge-pill badge-blue";
                detail = `${formatEndpoint(autoProf.protocol, autoProf.host, autoProf.port)} • ${autoProf.name} (click to connect)`;
            } else if (lastJob && lastJob.status === "error" && lastJob.host) {
                badgeEl.textContent = "Offline";
                badgeEl.className = "badge-pill badge-amber";
                detail = `Last transfer error: ${formatEndpoint(lastJob.protocol, lastJob.host, lastJob.port)}${lastJob.error_message ? " • " + lastJob.error_message : ""}`;
            } else if (summary.favorites_count > 0) {
                badgeEl.textContent = "Offline";
                badgeEl.className = "badge-pill";
                detail = `Not connected • ${summary.favorites_count} saved target${summary.favorites_count === 1 ? "" : "s"}`;
            } else {
                badgeEl.textContent = "Offline";
                badgeEl.className = "badge-pill";
                detail = "Not connected — click to configure SFTP / FTPS / FTP";
            }
        }

        if (routeEl) {
            if (routeLabel) {
                routeEl.style.display = "inline-flex";
                routeEl.className = routeCls;
                routeEl.textContent = routeLabel;
            } else {
                routeEl.style.display = "none";
            }
        }
        detailEl.textContent = detail;
        detailEl.title = detail;
        detailEl.style.color = detailColor;
    }

    window.disconnectRemoteSession = function () {
        window.TL.remoteConnected = false;
        window.TL.remoteConnState = { status: "offline", protocol: "", host: "", port: null, path: "", viaTor: null, error: "" };
        window.TL.remoteEntriesCache = [];
        window.TL.remoteParentPath = null;
        window.TL.remoteCurrentPath = "";
        clearPersistedSftpSession();
        renderHomeRemoteStatus();
        const inp = document.getElementById("remoteSearchFilter");
        const sel = document.getElementById("remoteEntryTypeFilter");
        const countEl = document.getElementById("remoteFilterCount");
        const clearBtn = document.getElementById("btnRemoteFilterClear");
        if (inp) inp.value = "";
        if (sel) sel.value = "all";
        if (countEl) countEl.style.display = "none";
        if (clearBtn) clearBtn.style.display = "none";
        document.getElementById("btnSftpDisconnect").style.display = "none";
        const rPathDisp = document.getElementById("remotePathDisplay");
        if (rPathDisp) rPathDisp.textContent = "Not connected";
        const rStatusDot = document.getElementById("remoteConnStatusDot");
        if (rStatusDot) {
            rStatusDot.textContent = "Offline";
            rStatusDot.className = "badge-pill";
        }
        const remoteCountsEl = document.getElementById("remotePaneCounts");
        if (remoteCountsEl) remoteCountsEl.textContent = "Offline";
        document.getElementById("remoteTableBody").innerHTML =
            `<tr><td colspan="2" class="empty-state">Disconnected. Click a <strong>★ Favourite</strong> above or click <strong>Connect</strong>.</td></tr>`;
        showToast("Disconnected from remote server.", "info");
    };

    window.connectAndListRemote = async function (overridePath, silentRefresh = false) {
        const payload = collectSftpConnectionPayload();
        const matchedProf = payload.profile_id
            ? (window.TL.sftpProfiles || []).find((p) => p.id === Number(payload.profile_id))
            : null;
        const connProto = payload.protocol || (matchedProf && matchedProf.protocol) || "sftp";
        const connHost = payload.host || (matchedProf && matchedProf.host) || "";
        const connPort = payload.port || (matchedProf && matchedProf.port) || null;
        if (overridePath !== undefined && typeof overridePath === "string") {
            payload.remote_path = overridePath;
            document.getElementById("sftpRemotePath").value = overridePath;
        }
        if (!silentRefresh) {
            window.TL.remoteConnState = {
                status: "connecting",
                protocol: connProto,
                host: connHost,
                port: connPort,
                path: "",
                viaTor: null,
                error: ""
            };
            renderHomeRemoteStatus();
        }
        const tbody = document.getElementById("remoteTableBody");
        if (!silentRefresh) {
            tbody.innerHTML = `<tr><td colspan="2" class="empty-state">Connecting to ${esc(connHost || "saved favourite")}...</td></tr>`;
        }
        try {
            const { data } = await apiFetch("/api/transfers/remote/list", { method: "POST", json: payload });
            if (!data.ok) {
                window.TL.remoteConnected = false;
                window.TL.remoteConnState = {
                    status: "error",
                    protocol: connProto,
                    host: connHost,
                    port: connPort,
                    path: "",
                    viaTor: null,
                    error: data.error || "Connection failed"
                };
                window.TL.remoteEntriesCache = [];
                window.TL.remoteParentPath = null;
                window.TL.remoteCurrentPath = "";
                const countEl = document.getElementById("remoteFilterCount");
                if (countEl) countEl.style.display = "none";
                document.getElementById("btnSftpDisconnect").style.display = "none";
                const rStatusDot = document.getElementById("remoteConnStatusDot");
                if (rStatusDot) {
                    rStatusDot.textContent = "Error";
                    rStatusDot.className = "badge-pill badge-red";
                }
                renderHomeRemoteStatus();
                tbody.innerHTML = `<tr><td colspan="2" class="empty-state" style="color:var(--accent-red);">${esc(data.error)}</td></tr>`;
                if (!silentRefresh) showToast(data.error, "error");
                return;
            }
            const prevPath = window.TL.remoteCurrentPath || "";
            window.TL.remoteConnected = true;
            window.TL.remoteConnState = {
                status: "connected",
                protocol: connProto,
                host: connHost,
                port: connPort,
                path: data.current_path || "",
                viaTor: Boolean(data.via_tor),
                error: ""
            };
            window.TL.remoteCurrentPath = data.current_path || "";
            window.TL.remoteParentPath = data.parent_path || null;
            window.TL.remoteEntriesCache = data.entries || [];
            if (prevPath && prevPath !== window.TL.remoteCurrentPath) {
                const inp = document.getElementById("remoteSearchFilter");
                if (inp) inp.value = "";
            }
            document.getElementById("btnSftpDisconnect").style.display = "inline-flex";
            document.getElementById("sftpRemotePath").value = data.current_path;
            const rPathDisp = document.getElementById("remotePathDisplay");
            if (rPathDisp) {
                rPathDisp.textContent = `${connHost ? connHost + ":" : ""}${data.current_path}`;
            }
            const rStatusDot = document.getElementById("remoteConnStatusDot");
            if (rStatusDot) {
                rStatusDot.textContent = "Connected";
                rStatusDot.className = "badge-pill badge-green";
            }
            persistActiveSftpSession(payload, data.current_path);
            renderFavouriteTargetChips();
            renderHomeRemoteStatus();

            const badge = document.getElementById("sftpRoutingBadge");
            badge.className = "transport-badge " + (data.via_tor ? "transport-tor" : "transport-clearnet");
            badge.textContent = (data.via_tor ? "🧅 " : "⚠️ ") + data.transport_label;

            renderRemoteEntries();
        } catch (err) {
            window.TL.remoteConnected = false;
            window.TL.remoteConnState = {
                status: "error",
                protocol: connProto,
                host: connHost,
                port: connPort,
                path: "",
                viaTor: null,
                error: (err && err.message) || "Connection error"
            };
            const rStatusDot = document.getElementById("remoteConnStatusDot");
            if (rStatusDot) {
                rStatusDot.textContent = "Error";
                rStatusDot.className = "badge-pill badge-red";
            }
            renderHomeRemoteStatus();
            if (!silentRefresh) showToast(err.message, "error");
        }
    };

    window.promptRemoteMkdir = async function () {
        const payload = collectSftpConnectionPayload();
        const sub = await showPromptDialog({
            title: "Create Remote Folder",
            subtitle: `Inside ${payload.remote_path || "/"}`,
            label: "New Remote Folder Name",
            placeholder: "e.g. Incoming",
            confirmText: "Create Folder",
            icon: "folder-plus",
            required: true
        });
        if (!sub || !sub.trim()) return;
        const base = (payload.remote_path || "/").replace(/\/+$/, "");
        payload.remote_dir_path = `${base}/${sub.trim()}`;
        const { data } = await apiFetch("/api/transfers/remote/mkdir", { method: "POST", json: payload });
        if (!data.ok) showToast(data.error, "error");
        else connectAndListRemote(payload.remote_path);
    };

    window.pushVaultItemToRemote = async function (localRelPath) {
        const payload = collectSftpConnectionPayload();
        if (!payload.host && !payload.profile_id) {
            showToast("Configure or select a remote SFTP/FTP server in the right pane first.", "error");
            return;
        }
        payload.local_rel_path = localRelPath;
        payload.remote_dest_dir = payload.remote_path || "/";
        if (window.TL.user && window.TL.user.is_admin && /^\d+$/.test(window.TL.adminUserFilter)) {
            payload.user_id = Number(window.TL.adminUserFilter);
        }

        try {
            showToast(`Starting remote transfer of '${localRelPath}'...`, "info");
            const { data } = await apiFetch("/api/transfers/remote/upload", { method: "POST", json: payload });
            if (!data.ok) {
                showToast(data.error || "Could not start remote transfer.", "error");
                return;
            }
            window.TL.lastKnownActiveTransfers = (window.TL.lastKnownActiveTransfers || 0) + 1;
            showToast(`Transferring '${localRelPath}' (${data.job.transport_label})`, "success");
            runSinglePoll();
        } catch (err) {
            showToast(err.message || "Remote transfer request failed.", "error");
        }
    };

    function renderTransferJobsTable(jobs) {
        const tbody = document.getElementById("transferJobsTableBody");
        if (!tbody) return;
        if (!jobs.length) {
            tbody.innerHTML = `<tr><td colspan="6" class="empty-state" style="padding:14px;">No remote transfers queued.</td></tr>`;
            return;
        }
        tbody.innerHTML = jobs.map((j) => {
            const cls = j.status === "completed" ? "badge-green" : (j.status === "error" ? "badge-red" : "badge-blue");
            const autoPill = j.rule_name
                ? ` <span class="badge-pill badge-blue" style="font-size:0.65rem;" title="${esc("Automation rule: " + j.rule_name)}">AUTO</span>`
                : "";
            const delPill = j.delete_local_on_complete
                ? ` <span class="badge-pill badge-amber" style="font-size:0.65rem;" title="Deletes Vault copy once all matching transfers verify">DEL AFTER OK</span>`
                : "";
            return `<tr>
                <td class="mono">${esc(j.local_rel_path)}${autoPill}${delPill}</td>
                <td class="mono">${esc(j.protocol.toUpperCase())}://${esc(j.host)}:${j.port}${esc(j.remote_path)}</td>
                <td>${renderTransportBadge(j.transport_via_tor, j.transport_label)}</td>
                <td style="min-width:130px;">
                    <div class="progress-track"><div class="progress-fill" style="width:${j.progress_pct}%"></div></div>
                    <div style="font-size:0.71rem;color:var(--text-muted);margin-top:2px;">${j.progress_pct}% • ${fmtSpeed(j.speed_bps)}</div>
                </td>
                <td>
                    <span class="badge-pill ${cls}">${esc(j.status.toUpperCase())}</span>
                    ${j.error_message ? `<div class="tr-rule-err-inline">${esc(j.error_message)}</div>` : ""}
                </td>
                <td style="text-align:right;">
                    ${(j.status === "queued" || j.status === "transferring")
                    ? `<button type="button" class="btn btn-xs btn-danger" onclick="cancelTransferJob(${j.id})">Cancel</button>`
                    : ""}
                </td>
            </tr>`;
        }).join("");
    }

    window.cancelTransferJob = async function (jobId) {
        await apiFetch(`/api/transfers/jobs/${jobId}/cancel`, { method: "POST" });
        runSinglePoll();
        if (window.TL.currentView === "transfers") {
            loadTransferRuleLogs();
        }
    };

    window.clearFinishedTransferJobs = async function () {
        await apiFetch("/api/transfers/jobs/clear", { method: "POST" });
        runSinglePoll();
    };

    /* =========================================================================
       POST-DOWNLOAD SFTP / FTP AUTOMATION RULES & PERSISTENT LOG
       ========================================================================= */
    function fmtShortTime(isoStr) {
        if (!isoStr) return "Never";
        try {
            const d = new Date(isoStr);
            if (isNaN(d.getTime())) return isoStr;
            return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
        } catch (_) {
            return isoStr;
        }
    }

    function syncTransferRuleProfileSelect() {
        const sel = document.getElementById("trRuleProfileSelect");
        const hint = document.getElementById("trRuleNoProfilesHint");
        if (!sel) return;
        const profiles = window.TL.sftpProfiles || [];
        const cur = sel.value;
        sel.innerHTML = `<option value="">-- Select Saved Favourite --</option>` +
            profiles.map((p) => `<option value="${p.id}">★ ${esc(p.name)} (${esc(p.protocol.toUpperCase())}://${esc(p.host)}:${p.port})</option>`).join("");
        if (cur && profiles.some((p) => String(p.id) === String(cur))) {
            sel.value = cur;
        }
        if (hint) {
            hint.style.display = profiles.length ? "none" : "inline-flex";
        }
    }

    window.syncTransferRuleScopeFields = function () {
        const scopeEl = document.getElementById("trRuleScope");
        const isPkg = scopeEl && scopeEl.value === "package";
        ["trRuleCategory", "trRuleFilenamePattern", "trRulePreserveSubfolder"].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.disabled = Boolean(isPkg);
        });
    };

    window.useCurrentRemoteDirForRule = function () {
        const pathEl = document.getElementById("trRuleRemoteDir");
        if (!pathEl) return;
        const curRemote = (window.TL.remoteCurrentPath || document.getElementById("sftpRemotePath")?.value || "/").trim();
        pathEl.value = curRemote || "/";
    };

    function formatRuleConditions(r) {
        const chips = [];
        const scopeCls = r.trigger_scope === "package" ? "badge-blue" : "badge-green";
        chips.push(`<span class="badge-pill ${scopeCls}" style="font-size:0.65rem;">${r.trigger_scope === "package" ? "PACKAGE" : "ITEM"}</span>`);
        if (r.trigger_scope !== "package" && r.file_category) {
            chips.push(`<span class="badge-pill" style="font-size:0.65rem;">type=${esc(r.file_category)}</span>`);
        }
        if (r.trigger_scope !== "package" && r.filename_pattern) {
            chips.push(`<span class="badge-pill mono" style="font-size:0.65rem;">file~${esc(r.filename_pattern)}</span>`);
        }
        if (r.package_pattern) {
            chips.push(`<span class="badge-pill mono" style="font-size:0.65rem;">pkg~${esc(r.package_pattern)}</span>`);
        }
        if (r.min_size_bytes !== null && r.min_size_bytes !== undefined) {
            chips.push(`<span class="badge-pill mono" style="font-size:0.65rem;">&ge;${Math.round(r.min_size_bytes / (1024 * 1024))} MB</span>`);
        }
        if (r.max_size_bytes !== null && r.max_size_bytes !== undefined) {
            chips.push(`<span class="badge-pill mono" style="font-size:0.65rem;">&le;${Math.round(r.max_size_bytes / (1024 * 1024))} MB</span>`);
        }
        if (chips.length === 1) {
            chips.push(`<span style="font-size:0.74rem;color:var(--text-muted);">Any completed ${r.trigger_scope === "package" ? "package" : "file"}</span>`);
        }
        return `<div style="display:flex;gap:4px;flex-wrap:wrap;align-items:center;">${chips.join("")}</div>`;
    }

    function renderTransferRulesTable() {
        const tbody = document.getElementById("transferRulesTableBody");
        const rules = window.TL.transferRules || [];
        const cntBadge = document.getElementById("trRulesBtnCount");
        if (cntBadge) cntBadge.textContent = String(rules.length);
        if (!tbody) return;
        if (!rules.length) {
            tbody.innerHTML = `<tr><td colspan="6" class="empty-state" style="padding:14px;">No automation rules configured yet.</td></tr>`;
            return;
        }
        tbody.innerHTML = rules.map((r) => {
            const profLabel = r.profile_name
                ? `${esc(r.profile_name)} (${esc((r.protocol || "").toUpperCase())})`
                : `<span style="color:var(--accent-red);">Missing profile</span>`;
            const flags = [];
            if (r.preserve_subfolder && r.trigger_scope !== "package") {
                flags.push(`<span class="badge-pill" style="font-size:0.64rem;">Keep Subfolder</span>`);
            }
            if (r.delete_local_after_transfer) {
                flags.push(`<span class="badge-pill badge-amber" style="font-size:0.64rem;" title="Deletes local Vault copy only after all matching transfers verify">Delete Vault Copy</span>`);
            }
            const errNote = r.last_error
                ? `<div class="tr-rule-err-inline" title="${esc(fmtShortTime(r.last_error_at))}">&#9888; ${esc(r.last_error)}</div>`
                : "";
            return `<tr>
                <td>
                    <div style="font-weight:700;">${esc(r.name)} <span class="mono" style="font-size:0.68rem;color:var(--text-muted);">P${r.priority}</span></div>
                    ${errNote}
                </td>
                <td>${formatRuleConditions(r)}</td>
                <td>
                    <div class="mono" style="font-size:0.75rem;">${profLabel} &rarr; ${esc(r.remote_dest_dir || "/")}</div>
                    ${flags.length ? `<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:3px;">${flags.join("")}</div>` : ""}
                </td>
                <td class="mono" style="font-size:0.74rem;">
                    <div>${r.trigger_count || 0}</div>
                    <div style="color:var(--text-muted);font-size:0.68rem;">${esc(fmtShortTime(r.last_triggered_at))}</div>
                </td>
                <td>
                    <button type="button" class="badge-pill ${r.enabled ? "badge-green" : ""}" style="cursor:pointer;"
                        onclick="toggleTransferRule(${r.id}, ${r.enabled ? "false" : "true"})">${r.enabled ? "ON" : "OFF"}</button>
                </td>
                <td style="text-align:right;white-space:nowrap;">
                    <button type="button" class="btn btn-xs" onclick="editTransferRule(${r.id})">Edit</button>
                    <button type="button" class="btn btn-xs btn-danger" onclick="deleteTransferRule(${r.id})">Delete</button>
                </td>
            </tr>`;
        }).join("");
    }

    window.openTransferRulesModal = function () {
        const modal = document.getElementById("transferRulesModal");
        if (!modal) return;
        modal.style.display = "flex";
        if (window.renderIcons) window.renderIcons(modal);
        syncTransferRuleProfileSelect();
        syncTransferRuleScopeFields();
        loadTransferRules();
        loadTransferRuleLogs();
    };

    window.closeTransferRulesModal = function () {
        const modal = document.getElementById("transferRulesModal");
        if (modal) modal.style.display = "none";
    };

    window.loadTransferRules = async function () {
        try {
            const { data } = await apiFetch("/api/transfers/rules");
            if (!data.ok) return;
            window.TL.transferRules = data.rules || [];
            syncTransferRuleProfileSelect();
            syncTransferRuleScopeFields();
            renderTransferRulesTable();
        } catch (_) {}
    };

    window.resetTransferRuleForm = function () {
        const form = document.getElementById("trRuleForm");
        if (form) form.reset();
        document.getElementById("trRuleEditId").value = "";
        document.getElementById("trRuleRemoteDir").value = "/";
        document.getElementById("trRulePriority").value = "100";
        document.getElementById("trRuleCleanupEmpty").checked = true;
        document.getElementById("trRuleEnabled").checked = true;
        document.getElementById("trRuleFormTitle").textContent = "Add Automation Rule";
        document.getElementById("btnTrRuleSubmit").textContent = "+ Add Automation Rule";
        document.getElementById("btnTrRuleCancel").style.display = "none";
        syncTransferRuleScopeFields();
    };

    window.editTransferRule = function (ruleId) {
        const r = (window.TL.transferRules || []).find((x) => x.id === ruleId);
        if (!r) return;
        syncTransferRuleProfileSelect();
        document.getElementById("trRuleEditId").value = String(r.id);
        document.getElementById("trRuleName").value = r.name || "";
        document.getElementById("trRuleScope").value = r.trigger_scope || "item";
        document.getElementById("trRuleProfileSelect").value = String(r.profile_id || "");
        document.getElementById("trRuleRemoteDir").value = r.remote_dest_dir || "/";
        document.getElementById("trRulePriority").value = String(r.priority ?? 100);
        document.getElementById("trRuleCategory").value = r.file_category || "";
        document.getElementById("trRuleFilenamePattern").value = r.filename_pattern || "";
        document.getElementById("trRulePackagePattern").value = r.package_pattern || "";
        document.getElementById("trRuleMinMb").value = (r.min_size_bytes !== null && r.min_size_bytes !== undefined) ? String(Math.round(r.min_size_bytes / (1024 * 1024))) : "";
        document.getElementById("trRuleMaxMb").value = (r.max_size_bytes !== null && r.max_size_bytes !== undefined) ? String(Math.round(r.max_size_bytes / (1024 * 1024))) : "";
        document.getElementById("trRulePreserveSubfolder").checked = Boolean(r.preserve_subfolder);
        document.getElementById("trRuleDeleteAfter").checked = Boolean(r.delete_local_after_transfer);
        document.getElementById("trRuleCleanupEmpty").checked = r.cleanup_empty_parent !== false;
        document.getElementById("trRuleEnabled").checked = r.enabled !== false;
        document.getElementById("trRuleFormTitle").textContent = `Editing Rule: ${r.name}`;
        document.getElementById("btnTrRuleSubmit").textContent = "Save Changes";
        document.getElementById("btnTrRuleCancel").style.display = "inline-flex";
        syncTransferRuleScopeFields();
        document.getElementById("trRuleForm").scrollIntoView({ behavior: "smooth", block: "nearest" });
    };

    window.submitTransferRuleForm = async function (evt) {
        if (evt) evt.preventDefault();
        const editId = document.getElementById("trRuleEditId").value;
        const rawMinMb = document.getElementById("trRuleMinMb").value.trim();
        const rawMaxMb = document.getElementById("trRuleMaxMb").value.trim();
        const payload = {
            name: document.getElementById("trRuleName").value.trim(),
            trigger_scope: document.getElementById("trRuleScope").value,
            profile_id: Number(document.getElementById("trRuleProfileSelect").value || 0),
            remote_dest_dir: document.getElementById("trRuleRemoteDir").value.trim() || "/",
            priority: Number(document.getElementById("trRulePriority").value || 100),
            file_category: document.getElementById("trRuleCategory").value,
            filename_pattern: document.getElementById("trRuleFilenamePattern").value.trim(),
            package_pattern: document.getElementById("trRulePackagePattern").value.trim(),
            min_size_bytes: rawMinMb === "" ? null : Math.max(0, Math.round(Number(rawMinMb) * 1024 * 1024)),
            max_size_bytes: rawMaxMb === "" ? null : Math.max(0, Math.round(Number(rawMaxMb) * 1024 * 1024)),
            preserve_subfolder: document.getElementById("trRulePreserveSubfolder").checked,
            delete_local_after_transfer: document.getElementById("trRuleDeleteAfter").checked,
            cleanup_empty_parent: document.getElementById("trRuleCleanupEmpty").checked,
            enabled: document.getElementById("trRuleEnabled").checked,
        };
        if (!payload.profile_id) {
            showToast("Save and select a Favourite remote server profile first.", "error");
            return;
        }
        try {
            const url = editId ? `/api/transfers/rules/${editId}` : "/api/transfers/rules";
            const method = editId ? "PUT" : "POST";
            const { data } = await apiFetch(url, { method, json: payload });
            if (!data.ok) {
                showToast(data.error || "Could not save automation rule.", "error");
                return;
            }
            showToast(editId ? `Updated rule '${data.rule.name}'.` : `Created automation rule '${data.rule.name}'.`, "success");
            resetTransferRuleForm();
            await loadTransferRules();
        } catch (err) {
            showToast(err.message || "Failed to save automation rule.", "error");
        }
    };

    window.toggleTransferRule = async function (ruleId, nextEnabled) {
        try {
            const { data } = await apiFetch(`/api/transfers/rules/${ruleId}`, {
                method: "PUT",
                json: { enabled: Boolean(nextEnabled) },
            });
            if (!data.ok) {
                showToast(data.error || "Failed to toggle rule.", "error");
                return;
            }
            await loadTransferRules();
        } catch (err) {
            showToast(err.message || "Failed to toggle rule.", "error");
        }
    };

    window.deleteTransferRule = async function (ruleId) {
        const r = (window.TL.transferRules || []).find((x) => x.id === ruleId);
        const confirmed = await showConfirmDialog({
            title: "Delete Automation Rule",
            subtitle: "Existing queued transfers will continue uninterrupted",
            message: "Are you sure you want to delete this post-download automation rule?",
            target: r ? r.name : `Rule #${ruleId}`,
            confirmText: "Delete Rule",
            danger: true,
            icon: "trash-2",
        });
        if (!confirmed) return;
        const { data } = await apiFetch(`/api/transfers/rules/${ruleId}`, { method: "DELETE" });
        if (!data.ok) {
            showToast(data.error || "Failed to delete rule.", "error");
            return;
        }
        if (String(document.getElementById("trRuleEditId").value) === String(ruleId)) {
            resetTransferRuleForm();
        }
        await loadTransferRules();
        await loadTransferRuleLogs();
    };

    window.filterTransferRuleLogs = function (mode) {
        window.TL.transferRuleLogsFilter = mode === "error" ? "error" : "all";
        const btnAll = document.getElementById("btnTrLogAll");
        const btnErr = document.getElementById("btnTrLogErrors");
        if (btnAll) btnAll.classList.toggle("btn-primary", window.TL.transferRuleLogsFilter === "all");
        if (btnErr) btnErr.classList.toggle("btn-primary", window.TL.transferRuleLogsFilter === "error");
        loadTransferRuleLogs();
        if (mode === "error") {
            document.getElementById("trRuleLogPanel")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
    };

    window.loadTransferRuleLogs = async function () {
        const tbody = document.getElementById("trRuleLogsTableBody");
        if (!tbody) return;
        try {
            const level = window.TL.transferRuleLogsFilter === "error" ? "?level=error" : "";
            const { data } = await apiFetch(`/api/transfers/rules/logs${level}`);
            if (!data.ok) return;
            const logs = data.logs || [];
            const errCount = Number(data.error_count || 0);
            const totalBadge = document.getElementById("trRuleLogTotalBadge");
            if (totalBadge) totalBadge.textContent = String(logs.length);
            const errBadge = document.getElementById("trRulesErrorCountBadge");
            if (errBadge) {
                errBadge.style.display = errCount > 0 ? "inline-flex" : "none";
                errBadge.textContent = `${errCount} Error${errCount === 1 ? "" : "s"}`;
            }
            const btnErrBadge = document.getElementById("trRulesBtnErrBadge");
            if (btnErrBadge) {
                btnErrBadge.style.display = errCount > 0 ? "inline-flex" : "none";
                btnErrBadge.textContent = `${errCount} Err`;
            }
            if (!logs.length) {
                tbody.innerHTML = `<tr><td colspan="4" class="empty-state" style="padding:12px;">${window.TL.transferRuleLogsFilter === "error" ? "No automation errors logged." : "No automation activity logged yet."}</td></tr>`;
                return;
            }
            tbody.innerHTML = logs.map((entry) => {
                const lvlCls = entry.level === "error" ? "badge-red" : (entry.level === "warning" ? "badge-amber" : "badge-green");
                const meta = [entry.local_rel_path, entry.target_label].filter(Boolean).join(" → ");
                return `<tr>
                    <td class="mono" style="white-space:nowrap;color:var(--text-muted);">${esc(fmtShortTime(entry.created_at))}</td>
                    <td><span class="badge-pill ${lvlCls}" style="font-size:0.64rem;">${esc((entry.level || "info").toUpperCase())}</span></td>
                    <td style="font-weight:700;">${esc(entry.rule_name || "—")}</td>
                    <td>
                        <div style="word-break:break-word;">${esc(entry.message)}</div>
                        ${meta ? `<div class="mono" style="font-size:0.68rem;color:var(--text-muted);margin-top:2px;word-break:break-all;">${esc(meta)}</div>` : ""}
                    </td>
                </tr>`;
            }).join("");
        } catch (_) {}
    };

    window.clearTransferRuleLogs = async function () {
        await apiFetch("/api/transfers/rules/logs", { method: "DELETE" });
        await loadTransferRuleLogs();
        await loadTransferRules();
    };

    /* =========================================================================
       SETTINGS, CREDENTIAL VAULT & ADMIN USER DIRECTORY
       ========================================================================= */
    function updateSettingsTorBadge() {
        const badge = document.getElementById("settingsNavBadgeTor");
        if (!badge) return;
        const ks = document.getElementById("sysKillSwitch");
        const bypass = document.getElementById("sysClearnetOverride");
        if (bypass && bypass.checked) {
            badge.className = "badge-pill badge-amber settings-nav-count";
            badge.textContent = "BYPASS";
        } else if (ks && !ks.checked) {
            badge.className = "badge-pill badge-red settings-nav-count";
            badge.textContent = "OFF";
        } else {
            badge.className = "badge-pill badge-green settings-nav-count";
            badge.textContent = "ON";
        }
    }

    window.selectSettingsCategory = function (catId) {
        const isAdmin = Boolean(window.TL.user && window.TL.user.is_admin);
        const targetPanel = document.querySelector(`.settings-panel[data-settings-panel="${catId}"]`);
        if (!targetPanel) return;
        if (targetPanel.getAttribute("data-admin-only") === "1" && !isAdmin) {
            catId = "preferences";
        }
        const searchEl = document.getElementById("settingsSearchInput");
        if (searchEl && searchEl.value.trim()) {
            searchEl.value = "";
            onSettingsSearchInput("");
        }
        window.TL.activeSettingsCat = catId;
        document.querySelectorAll(".settings-nav-item[data-settings-nav]").forEach((btn) => {
            btn.classList.toggle("active", btn.getAttribute("data-settings-nav") === catId);
        });
        document.querySelectorAll(".settings-panel[data-settings-panel]").forEach((panel) => {
            panel.classList.toggle("is-active", panel.getAttribute("data-settings-panel") === catId);
        });
    };

    window.clearSettingsSearch = function () {
        const searchEl = document.getElementById("settingsSearchInput");
        if (searchEl) {
            searchEl.value = "";
            searchEl.focus();
        }
        onSettingsSearchInput("");
    };

    window.onSettingsSearchInput = function (rawQuery) {
        const layout = document.getElementById("settingsLayout");
        const metaEl = document.getElementById("settingsSearchMeta");
        const clearBtn = document.getElementById("btnSettingsSearchClear");
        const emptyCard = document.getElementById("settingsSearchEmpty");
        if (!layout) return;

        const tokens = String(rawQuery || "").trim().toLowerCase().split(/\s+/).filter(Boolean);
        if (!tokens.length) {
            layout.classList.remove("is-searching");
            document.querySelectorAll(".settings-nav-item[data-settings-nav]").forEach((btn) => {
                btn.classList.remove("has-match", "no-match");
            });
            document.querySelectorAll(".settings-nav-match").forEach((m) => { m.textContent = ""; });
            document.querySelectorAll(".settings-panel").forEach((p) => { p.classList.remove("search-hit"); });
            document.querySelectorAll("[data-setting-item]").forEach((it) => { it.classList.remove("search-hit"); });
            if (metaEl) metaEl.style.display = "none";
            if (clearBtn) clearBtn.style.display = "none";
            if (emptyCard) emptyCard.style.display = "none";
            return;
        }

        const isAdmin = Boolean(window.TL.user && window.TL.user.is_admin);
        layout.classList.add("is-searching");

        let matchedCats = 0;
        let totalMatches = 0;

        document.querySelectorAll(".settings-panel[data-settings-panel]").forEach((panel) => {
            const cat = panel.getAttribute("data-settings-panel");
            const isAdminPanel = panel.getAttribute("data-admin-only") === "1";
            const navBtn = document.querySelector(`.settings-nav-item[data-settings-nav="${cat}"]`);
            const matchBadge = document.querySelector(`.settings-nav-match[data-match-for="${cat}"]`);

            if (isAdminPanel && !isAdmin) {
                panel.classList.remove("search-hit");
                return;
            }

            const hdrText = (panel.querySelector(".settings-panel-hdr")?.textContent || "").toLowerCase();
            const items = Array.from(panel.querySelectorAll("[data-setting-item]"));
            let panelHits = 0;

            items.forEach((item) => {
                const hay = [
                    item.getAttribute("data-setting-keywords") || "",
                    item.textContent || "",
                    hdrText
                ].join(" ").toLowerCase();
                const hit = tokens.every((tk) => hay.includes(tk));
                item.classList.toggle("search-hit", hit);
                if (hit) panelHits += 1;
            });

            if (panelHits > 0) {
                panel.classList.add("search-hit");
                matchedCats += 1;
                totalMatches += panelHits;
                if (navBtn) {
                    navBtn.classList.add("has-match");
                    navBtn.classList.remove("no-match");
                }
                if (matchBadge) matchBadge.textContent = String(panelHits);
            } else {
                panel.classList.remove("search-hit");
                if (navBtn) {
                    navBtn.classList.remove("has-match");
                    navBtn.classList.add("no-match");
                }
                if (matchBadge) matchBadge.textContent = "";
            }
        });

        if (metaEl) {
            metaEl.style.display = "inline";
            metaEl.textContent = matchedCats > 0
                ? `${matchedCats} categor${matchedCats === 1 ? "y" : "ies"} • ${totalMatches} match${totalMatches === 1 ? "" : "es"}`
                : "0 matches";
        }
        if (clearBtn) clearBtn.style.display = "inline-flex";
        if (emptyCard) emptyCard.style.display = matchedCats === 0 ? "block" : "none";
    };

    window.loadSettingsView = async function () {
        const { data } = await apiFetch("/api/settings/");
        if (!data.ok) return;

        const p = data.personal || {};
        const prefThemeEl = document.getElementById("prefTheme");
        if (prefThemeEl) prefThemeEl.value = p.theme || "dark";
        const renameEl = document.getElementById("personalRenameInput");
        if (renameEl) renameEl.value = p.username || "";
        document.getElementById("prefAutoExtract").checked = p.auto_extract !== false;
        const subChk = document.getElementById("prefCreateSubfolders");
        if (subChk) subChk.checked = p.create_subfolders !== false;
        document.getElementById("prefClipboardMonitor").checked = Boolean(p.clipboard_monitor);
        document.getElementById("prefClipboardAutostart").checked = Boolean(p.clipboard_autostart);
        document.getElementById("prefArchivePasswords").value = (p.archive_passwords || []).join("\n");

        const provSel = document.getElementById("credProvider");
        provSel.innerHTML = (data.credential_providers || []).map((pr) =>
            `<option value="${esc(pr.id)}">${esc(pr.name)}</option>`
        ).join("");
        onCredProviderChange();
        renderUserCredsTable(data.credentials || []);
        loadExtensionTokens();

        if (data.is_admin && data.system) {
            const sys = data.system;
            document.getElementById("sysTorSocksHost").value = sys.tor_socks_host || "127.0.0.1";
            document.getElementById("sysTorSocksPort").value = sys.tor_socks_port || 9050;
            document.getElementById("sysTorCtrlHost").value = sys.tor_control_host || "127.0.0.1";
            document.getElementById("sysTorCtrlPort").value = sys.tor_control_port || 9051;
            document.getElementById("sysMaxConc").value = sys.max_concurrent_downloads || 3;
            document.getElementById("sysSpeedLimit").value = sys.global_speed_limit_kbps ?? 0;
            document.getElementById("sysDefaultQuota").value = sys.default_user_quota_mb ?? 0;
            const latEl = document.getElementById("sysHighLatencyMs");
            if (latEl) latEl.value = sys.tor_high_latency_ms ?? 8000;

            document.getElementById("sysKillSwitch").checked = sys.tor_strict_killswitch !== false;
            document.getElementById("sysStreamIso").checked = sys.tor_stream_isolation !== false;
            document.getElementById("sysAutoRotate").checked = sys.tor_auto_rotate_on_ratelimit !== false;
            document.getElementById("sysAllowLan").checked = sys.allow_lan_direct_transfer !== false;
            document.getElementById("sysClearnetOverride").checked = Boolean(sys.tor_admin_clearnet_override);
            const updEn = document.getElementById("sysUpdateCheckEnabled");
            if (updEn) updEn.checked = sys.update_check_enabled !== false;
            const updPre = document.getElementById("sysUpdatePrereleases");
            if (updPre) updPre.checked = Boolean(sys.update_check_include_prereleases);
            updateSettingsTorBadge();
            if (window.TL.updateStatus) renderUpdateStatus(window.TL.updateStatus);
            await loadAdminUsers();
            await loadTlsSettings();
        }
        const activeCat = window.TL.activeSettingsCat || "preferences";
        const searchEl = document.getElementById("settingsSearchInput");
        if (!searchEl || !searchEl.value.trim()) {
            selectSettingsCategory(activeCat);
        }
    };

    function renderUserCredsTable(creds) {
        const vaultBadge = document.getElementById("settingsNavBadgeVault");
        if (vaultBadge) vaultBadge.textContent = String(creds.length);
        const tbody = document.getElementById("userCredsTableBody");
        if (!creds.length) {
            tbody.innerHTML = `<tr><td colspan="4" class="empty-state" style="padding:12px;">No personal Debrid/Hoster tokens saved.</td></tr>`;
            return;
        }
        tbody.innerHTML = creds.map((c) => `<tr>
            <td><span class="badge-pill badge-purple">${esc(c.provider)}</span></td>
            <td>${esc(c.account_username || "—")}</td>
            <td class="mono">${esc(c.secret_masked)}</td>
            <td style="text-align:right;"><button type="button" class="btn btn-xs btn-danger" onclick="deleteUserCred(${c.id})">&times;</button></td>
        </tr>`).join("");
    }

    async function loadExtensionTokens() {
        const tbody = document.getElementById("extTokensTableBody");
        if (!tbody) return;
        try {
            const { data } = await apiFetch("/api/auth/extension-tokens");
            if (!data || !data.ok) return;
            const tokens = data.tokens || [];
            const extBadge = document.getElementById("settingsNavBadgeExt");
            if (extBadge) {
                extBadge.textContent = String(tokens.length);
                extBadge.style.display = tokens.length > 0 ? "inline-flex" : "none";
            }
            if (!tokens.length) {
                tbody.innerHTML = `<tr><td colspan="4" class="empty-state" style="padding:12px;">No browser extensions connected.</td></tr>`;
                return;
            }
            tbody.innerHTML = tokens.map((t) => {
                const used = t.last_used_at ? new Date(t.last_used_at).toLocaleString() : "Never";
                return `<tr>
                    <td>${esc(t.label || "Browser Extension")}</td>
                    <td class="mono" style="font-size:0.75rem;color:var(--text-muted);">${esc(t.token_prefix || "tl_ext_…")}</td>
                    <td style="font-size:0.75rem;color:var(--text-secondary);white-space:nowrap;">${esc(used)}</td>
                    <td style="text-align:right;"><button type="button" class="btn btn-xs btn-danger" onclick="revokeExtensionToken(${t.id})">Revoke</button></td>
                </tr>`;
            }).join("");
        } catch (_) { }
    }

    window.revokeExtensionToken = async function (tokenId) {
        const ok = await showConfirmDialog({
            title: "Revoke Extension Session",
            message: "This browser extension will be signed out on its next refresh. Continue?",
            confirmText: "Revoke",
            danger: true
        });
        if (!ok) return;
        const { data } = await apiFetch(`/api/auth/extension-tokens/${tokenId}`, { method: "DELETE" });
        if (data && data.ok) {
            showToast("Browser extension session revoked.", "success");
            loadExtensionTokens();
        } else {
            showToast((data && data.error) || "Could not revoke session.", "error");
        }
    };

    /* =========================================================================
       ADMIN: HTTPS / SSL CERTIFICATE & LET'S ENCRYPT
       ========================================================================= */
    window.switchTlsTab = function (tabName) {
        document.querySelectorAll(".tls-tab-btn").forEach((btn) => {
            btn.classList.toggle("btn-primary", btn.getAttribute("data-tls-tab") === tabName);
        });
        const pLe = document.getElementById("tlsPanelLetsEncrypt");
        const pUp = document.getElementById("tlsPanelUpload");
        const pSs = document.getElementById("tlsPanelSelfSigned");
        if (pLe) pLe.style.display = tabName === "letsencrypt" ? "block" : "none";
        if (pUp) pUp.style.display = tabName === "upload" ? "block" : "none";
        if (pSs) pSs.style.display = tabName === "selfsigned" ? "block" : "none";
    };

    function renderTlsStatus(tls) {
        if (!tls) return;
        const badge = document.getElementById("tlsHealthBadge");
        const helperBadge = document.getElementById("tlsHelperBadge");
        const dlBtn = document.getElementById("btnTlsDownloadCert");
        const modeEl = document.getElementById("tlsMetaMode");
        const cnEl = document.getElementById("tlsMetaCn");
        const issuerEl = document.getElementById("tlsMetaIssuer");
        const expiryEl = document.getElementById("tlsMetaExpiry");
        const domInput = document.getElementById("tlsLeDomain");
        const emailInput = document.getElementById("tlsLeEmail");
        const selfHostsInput = document.getElementById("tlsSelfHosts");

        const cert = tls.certificate;
        const tlsDot = document.getElementById("settingsNavDotTls");
        if (tlsDot) {
            tlsDot.className = "settings-nav-dot " + (
                !cert || cert.health === "expired" ? "is-red"
                    : ((cert.health === "self_signed" || cert.health === "expiring") ? "is-amber" : "is-green")
            );
        }
        if (dlBtn) dlBtn.style.display = tls.has_certificate ? "inline-flex" : "none";
        if (helperBadge) {
            helperBadge.className = `badge-pill ${tls.helper_ready ? "badge-green" : "badge-amber"}`;
            helperBadge.textContent = tls.helper_ready ? "Helper: Ready" : "Helper: Manual Apply";
        }

        if (badge) {
            if (!cert) {
                badge.className = "badge-pill badge-red";
                badge.textContent = "NO CERTIFICATE";
            } else if (cert.health === "expired") {
                badge.className = "badge-pill badge-red";
                badge.textContent = "EXPIRED";
            } else if (cert.health === "expiring") {
                badge.className = "badge-pill badge-amber";
                badge.textContent = `EXPIRING (${cert.days_remaining}d)`;
            } else if (cert.health === "self_signed") {
                badge.className = "badge-pill badge-amber";
                badge.textContent = "SELF-SIGNED";
            } else {
                badge.className = "badge-pill badge-green";
                badge.textContent = "VALID TLS";
            }
        }

        const modeLabels = { letsencrypt: "Let's Encrypt", custom: "Custom Uploaded", self_signed: "Self-Signed (LAN)" };
        if (modeEl) modeEl.textContent = modeLabels[tls.mode] || tls.mode || "—";
        if (cnEl) {
            const parts = [];
            if (cert && cert.common_name) parts.push(cert.common_name);
            if (cert && Array.isArray(cert.sans) && cert.sans.length) {
                const extra = cert.sans.filter((s) => s !== cert.common_name);
                if (extra.length) parts.push(`+${extra.slice(0, 3).join(", ")}`);
            }
            cnEl.textContent = parts.length ? parts.join(" ") : (tls.domain || "—");
            cnEl.title = cert && Array.isArray(cert.sans) ? cert.sans.join(", ") : "";
        }
        if (issuerEl) issuerEl.textContent = (cert && cert.issuer) || "—";
        if (expiryEl) {
            if (cert && cert.not_after) {
                const d = cert.not_after.slice(0, 10);
                expiryEl.textContent = `${d} (${cert.days_remaining}d)`;
            } else {
                expiryEl.textContent = tls.cert_error || "—";
            }
        }

        if (domInput && !domInput.value && tls.domain && tls.domain.includes(".") && !/^\d+\.\d+\.\d+\.\d+$/.test(tls.domain)) {
            domInput.value = tls.domain;
        }
        if (emailInput && !emailInput.value && tls.email) emailInput.value = tls.email;
        if (selfHostsInput && !selfHostsInput.value) {
            selfHostsInput.value = (window.location.hostname || "127.0.0.1") + ", localhost";
        }
    }

    function showTlsResult(ok, text, manualCmd) {
        const box = document.getElementById("tlsResultBox");
        if (!box) return;
        box.style.display = "block";
        box.className = `tls-result-box ${ok ? "is-ok" : "is-err"}`;
        let html = `<div>${esc(text)}</div>`;
        if (manualCmd) {
            html += `<div class="tls-cmd-wrap"><code class="mono">${esc(manualCmd)}</code><button type="button" class="btn btn-xs" onclick="navigator.clipboard && navigator.clipboard.writeText(this.previousElementSibling.textContent).then(()=>showToast('Command copied.','info'))">Copy</button></div>`;
        }
        box.innerHTML = html;
    }

    window.loadTlsSettings = async function () {
        const badge = document.getElementById("tlsHealthBadge");
        if (!badge) return;
        try {
            const { data } = await apiFetch("/api/settings/tls");
            if (data && data.ok) renderTlsStatus(data.tls);
        } catch (_) { }
    };

    window.onTlsFilePicked = function (inputEl, labelId) {
        const lbl = document.getElementById(labelId);
        if (!lbl) return;
        const f = inputEl && inputEl.files && inputEl.files[0];
        lbl.textContent = f ? f.name : "No file chosen";
        lbl.classList.toggle("has-file", Boolean(f));
    };

    window.uploadTlsCertificate = async function () {
        const btn = document.getElementById("btnTlsUploadSubmit");
        const certFile = document.getElementById("tlsUploadCertFile").files[0];
        const keyFile = document.getElementById("tlsUploadKeyFile").files[0];
        const certPem = document.getElementById("tlsUploadCertPem").value.trim();
        const keyPem = document.getElementById("tlsUploadKeyPem").value.trim();

        if (btn) btn.disabled = true;
        try {
            let res;
            if (certFile && keyFile) {
                const fd = new FormData();
                fd.append("cert_file", certFile);
                fd.append("key_file", keyFile);
                const r = await fetch("/api/settings/tls/upload", { method: "POST", body: fd });
                res = { data: await r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` })) };
            } else {
                res = await apiFetch("/api/settings/tls/upload", {
                    method: "POST",
                    json: { cert_pem: certPem, key_pem: keyPem }
                });
            }
            const d = res.data || {};
            if (d.tls) renderTlsStatus(d.tls);
            showTlsResult(Boolean(d.ok), d.message || d.error || "Done.", d.manual_command);
            showToast(d.ok ? "Certificate validated." : (d.error || "Certificate upload failed."), d.ok ? "success" : "error");
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    window.generateSelfSignedTls = async function () {
        const btn = document.getElementById("btnTlsSelfSubmit");
        const hosts = document.getElementById("tlsSelfHosts").value.trim();
        const validity_days = parseInt(document.getElementById("tlsSelfDays").value, 10) || 3650;
        if (btn) btn.disabled = true;
        try {
            const { data } = await apiFetch("/api/settings/tls/self-signed", {
                method: "POST",
                json: { hosts, validity_days }
            });
            if (data.tls) renderTlsStatus(data.tls);
            showTlsResult(Boolean(data.ok), data.message || data.error || "Done.", data.manual_command);
            showToast(data.ok ? "Self-signed certificate generated." : (data.error || "Generation failed."), data.ok ? "success" : "error");
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    window.issueLetsEncryptTls = async function () {
        const btn = document.getElementById("btnTlsIssueLe");
        const domain = document.getElementById("tlsLeDomain").value.trim();
        const email = document.getElementById("tlsLeEmail").value.trim();
        const method = document.getElementById("tlsLeMethod").value;
        const staging = document.getElementById("tlsLeStaging").checked;
        if (btn) btn.disabled = true;
        try {
            const { data } = await apiFetch("/api/settings/tls/letsencrypt", {
                method: "POST",
                json: { domain, email, method, staging }
            });
            if (data.tls) renderTlsStatus(data.tls);
            showTlsResult(Boolean(data.ok), data.message || data.error || "Done.", data.manual_command);
            showToast(data.ok ? "Let's Encrypt certificate issued." : (data.error || "Issuance failed."), data.ok ? "success" : "error");
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    window.renewLetsEncryptTls = async function () {
        const btn = document.getElementById("btnTlsRenew");
        if (btn) btn.disabled = true;
        try {
            const { data } = await apiFetch("/api/settings/tls/renew", { method: "POST" });
            if (data.tls) renderTlsStatus(data.tls);
            showTlsResult(Boolean(data.ok), data.message || data.error || "Done.", data.manual_command);
            showToast(data.ok ? "Certificate renewal completed." : (data.error || "Renewal failed."), data.ok ? "success" : "error");
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    window.savePersonalSettings = async function () {
        const prefThemeEl = document.getElementById("prefTheme");
        const theme = prefThemeEl ? prefThemeEl.value : (document.documentElement.getAttribute("data-theme") || "dark");
        const auto_extract = document.getElementById("prefAutoExtract").checked;
        const subChk = document.getElementById("prefCreateSubfolders");
        const create_subfolders = subChk ? subChk.checked : true;
        const clipboard_monitor = document.getElementById("prefClipboardMonitor").checked;
        const clipboard_autostart = document.getElementById("prefClipboardAutostart").checked;
        const archive_passwords = document.getElementById("prefArchivePasswords").value;
        const { data } = await apiFetch("/api/settings/personal", {
            method: "PUT",
            json: { theme, auto_extract, create_subfolders, clipboard_monitor, clipboard_autostart, archive_passwords }
        });
        if (data.ok) {
            document.documentElement.setAttribute("data-theme", theme);
            syncThemeMenuLabel(theme);
            applyClipboardMonitorState(clipboard_monitor, clipboard_autostart, false);
            showToast("Personal preferences saved.", "success");
        } else {
            showToast(data.error || "Could not save personal preferences.", "error");
        }
    };

    window.submitSelfRename = async function () {
        const input = document.getElementById("personalRenameInput");
        const newUsername = (input ? input.value : "").trim();
        if (!newUsername) {
            showToast("Enter a new username.", "error");
            return;
        }
        const { data } = await apiFetch("/api/auth/rename", {
            method: "POST",
            json: { username: newUsername }
        });
        if (!data.ok) {
            showToast(data.error || "Could not rename account.", "error");
            return;
        }
        window.TL.user = data.user;
        document.getElementById("navUsernameLabel").textContent = data.user.username;
        showToast(`Account renamed to '${data.user.username}'.`, "success");
        if (data.user.is_admin) loadAdminUsers();
        runSinglePoll();
    };

    window.submitPasswordChange = async function () {
        const current_password = document.getElementById("pwCurrent").value;
        const new_password = document.getElementById("pwNew").value;
        const { data } = await apiFetch("/api/auth/password", {
            method: "POST",
            json: { current_password, new_password }
        });
        if (!data.ok) showToast(data.error, "error");
        else {
            document.getElementById("pwCurrent").value = "";
            document.getElementById("pwNew").value = "";
            showToast("Password updated!", "success");
        }
    };

    window.onCredProviderChange = function () {
        const prov = (document.getElementById("credProvider") && document.getElementById("credProvider").value) || "";
        const isCookies = prov === "youtube_cookies";
        const singleWrap = document.getElementById("credSingleLineWrap");
        const multiWrap = document.getElementById("credMultilineWrap");
        if (singleWrap) singleWrap.style.display = isCookies ? "none" : "flex";
        if (multiWrap) multiWrap.style.display = isCookies ? "flex" : "none";
    };

    window.loadCookiesTxtIntoVault = async function (inputEl) {
        if (!inputEl.files || !inputEl.files[0]) return;
        try {
            const txt = await inputEl.files[0].text();
            const area = document.getElementById("credCookiesText");
            if (area) area.value = txt;
            showToast(`Loaded '${inputEl.files[0].name}' — click 'Save Encrypted Cookies' to store.`, "info");
        } catch (err) {
            showToast("Could not read cookies.txt file.", "error");
        } finally {
            inputEl.value = "";
        }
    };

    window.saveUserCredential = async function () {
        const provider = document.getElementById("credProvider").value;
        const account_username = document.getElementById("credUsername").value.trim();
        const isCookies = provider === "youtube_cookies";
        const secret = isCookies
            ? (document.getElementById("credCookiesText").value || "").trim()
            : document.getElementById("credSecret").value.trim();
        const { data } = await apiFetch("/api/settings/credentials", {
            method: "POST",
            json: { provider, account_username, secret }
        });
        if (!data.ok) showToast(data.error, "error");
        else {
            document.getElementById("credSecret").value = "";
            const area = document.getElementById("credCookiesText");
            if (area) area.value = "";
            renderUserCredsTable(data.credentials || []);
            showToast("Encrypted credential saved to your personal vault.", "success");
        }
    };

    window.deleteUserCred = async function (id) {
        await apiFetch(`/api/settings/credentials/${id}`, { method: "DELETE" });
        loadSettingsView();
    };

    window.saveSystemSettings = async function () {
        const payload = {
            tor_socks_host: document.getElementById("sysTorSocksHost").value.trim(),
            tor_socks_port: Number(document.getElementById("sysTorSocksPort").value),
            tor_control_host: document.getElementById("sysTorCtrlHost").value.trim(),
            tor_control_port: Number(document.getElementById("sysTorCtrlPort").value),
            max_concurrent_downloads: Number(document.getElementById("sysMaxConc").value),
            global_speed_limit_kbps: Number(document.getElementById("sysSpeedLimit").value),
            default_user_quota_mb: Number(document.getElementById("sysDefaultQuota").value),
            tor_strict_killswitch: document.getElementById("sysKillSwitch").checked,
            tor_stream_isolation: document.getElementById("sysStreamIso").checked,
            tor_auto_rotate_on_ratelimit: document.getElementById("sysAutoRotate").checked,
            allow_lan_direct_transfer: document.getElementById("sysAllowLan").checked,
            tor_admin_clearnet_override: document.getElementById("sysClearnetOverride").checked
        };
        const updEn = document.getElementById("sysUpdateCheckEnabled");
        if (updEn) payload.update_check_enabled = updEn.checked;
        const updPre = document.getElementById("sysUpdatePrereleases");
        if (updPre) payload.update_check_include_prereleases = updPre.checked;
        const latEl = document.getElementById("sysHighLatencyMs");
        if (latEl) payload.tor_high_latency_ms = Number(latEl.value || 0);
        const ctrlPw = document.getElementById("sysTorCtrlPass").value;
        if (ctrlPw) payload.tor_control_password = ctrlPw;

        const { data } = await apiFetch("/api/settings/system", { method: "PUT", json: payload });
        if (!data.ok) showToast(data.error, "error");
        else {
            document.getElementById("sysTorCtrlPass").value = "";
            updateSettingsTorBadge();
            showToast("Global Tor & Engine policy updated.", "success");
            runSinglePoll();
        }
    };

    async function loadAdminUsers() {
        const { data } = await apiFetch("/api/settings/users");
        if (!data.ok) return;
        const tbody = document.getElementById("adminUsersTableBody");
        const users = data.users || [];
        const usersBadge = document.getElementById("settingsNavBadgeUsers");
        if (usersBadge) usersBadge.textContent = String(users.length);
        if (!users.length) {
            tbody.innerHTML = `<tr><td colspan="4" class="empty-state" style="padding:12px;">No user accounts found.</td></tr>`;
            return;
        }
        tbody.innerHTML = users.map((u) => {
            const st = u.storage || {};
            const quotaTxt = u.quota_mb > 0 ? `${fmtBytes(st.used_bytes || 0)} / ${u.quota_mb} MB` : `${fmtBytes(st.used_bytes || 0)} (Default)`;
            const isSelf = window.TL.user && u.id === window.TL.user.id;
            return `<tr>
                <td>
                    <strong>${esc(u.username)}</strong>
                    ${isSelf ? `<span class="badge-pill badge-green" style="font-size:0.65rem;">YOU</span>` : ""}
                    ${!u.is_active ? `<span class="badge-pill badge-red">DISABLED</span>` : ""}
                </td>
                <td><span class="badge-pill ${u.is_admin ? "badge-purple" : "badge-blue"}">${esc(u.role.toUpperCase())}</span></td>
                <td class="mono">${esc(quotaTxt)}</td>
                <td style="text-align:right;white-space:nowrap;">
                    <button type="button" class="btn btn-xs" data-user-rename="${u.id}" data-username="${esc(u.username)}">Rename</button>
                    <button type="button" class="btn btn-xs" data-user-quota="${u.id}" data-cur-quota="${u.quota_mb}">Quota</button>
                    <button type="button" class="btn btn-xs" data-user-reset="${u.id}" data-username="${esc(u.username)}">Reset PW</button>
                    ${!isSelf ? `<button type="button" class="btn btn-xs btn-danger" data-user-delete="${u.id}" data-username="${esc(u.username)}">Delete</button>` : ""}
                </td>
            </tr>`;
        }).join("");
    }

    window.adminRenameUser = async function (uid, curName) {
        const nextName = await showPromptDialog({
            title: "Rename User Account",
            subtitle: "Vault folder will be migrated automatically",
            message: `Enter a new username for account '${curName}':`,
            label: "New Username",
            defaultValue: curName,
            placeholder: "2-64 characters",
            confirmText: "Rename Account",
            icon: "edit",
            required: true
        });
        if (nextName === null || !nextName.trim() || nextName.trim() === curName) return;
        const { data } = await apiFetch(`/api/settings/users/${uid}`, {
            method: "PUT",
            json: { username: nextName.trim() }
        });
        if (!data.ok) {
            showToast(data.error || "Could not rename user.", "error");
            return;
        }
        if (window.TL.user && window.TL.user.id === uid && data.user) {
            window.TL.user = data.user;
            document.getElementById("navUsernameLabel").textContent = data.user.username;
            const renameEl = document.getElementById("personalRenameInput");
            if (renameEl) renameEl.value = data.user.username;
        }
        showToast(`Renamed '${curName}' to '${data.user.username}'.`, "success");
        loadAdminUsers();
        runSinglePoll();
    };

    window.adminCreateUser = async function () {
        const username = document.getElementById("newUserUsername").value.trim();
        const password = document.getElementById("newUserPassword").value;
        const role = document.getElementById("newUserRole").value;
        const quota_mb = Number(document.getElementById("newUserQuota").value || 0);
        const { data } = await apiFetch("/api/settings/users", {
            method: "POST",
            json: { username, password, role, quota_mb }
        });
        if (!data.ok) showToast(data.error, "error");
        else {
            document.getElementById("newUserUsername").value = "";
            document.getElementById("newUserPassword").value = "";
            document.getElementById("newUserQuota").value = "";
            showToast(`Created isolated user '${username}'!`, "success");
            loadAdminUsers();
            runSinglePoll();
        }
    };

    window.adminEditUserQuota = async function (uid, curQuota) {
        const raw = await showPromptDialog({
            title: "Edit User Storage Quota",
            subtitle: "Set 0 for unlimited / global default quota",
            label: "Storage Quota (MB)",
            inputType: "number",
            min: "0",
            mono: true,
            defaultValue: String(curQuota || 0),
            placeholder: "0 = unlimited",
            confirmText: "Save Quota",
            icon: "hard-drive"
        });
        if (raw === null) return;
        const { data } = await apiFetch(`/api/settings/users/${uid}`, {
            method: "PUT",
            json: { quota_mb: Number(raw || 0) }
        });
        if (!data.ok) showToast(data.error, "error");
        else loadAdminUsers();
    };

    window.adminResetUserPw = async function (uid, uname) {
        const pw = await showPromptDialog({
            title: "Reset Account Password",
            subtitle: `Target account: ${uname}`,
            message: `Enter a new password for '${uname}' (minimum 6 characters):`,
            label: "New Password",
            inputType: "password",
            placeholder: "Minimum 6 characters",
            confirmText: "Reset Password",
            icon: "key",
            tone: "amber",
            required: true
        });
        if (!pw) return;
        const { data } = await apiFetch(`/api/settings/users/${uid}`, {
            method: "PUT",
            json: { new_password: pw }
        });
        if (!data.ok) showToast(data.error, "error");
        else showToast(`Password reset for ${uname}.`, "success");
    };

    window.adminDeleteUser = async function (uid, uname) {
        const confirmed = await showConfirmDialog({
            title: "Delete User Account",
            subtitle: "Permanent account & vault removal",
            message: "Delete this user account and permanently purge their isolated vault folder?",
            target: uname,
            confirmText: "Delete User & Vault",
            danger: true,
            icon: "trash-2"
        });
        if (!confirmed) return;
        const { data } = await apiFetch(`/api/settings/users/${uid}?purge_files=true`, { method: "DELETE" });
        if (!data.ok) showToast(data.error, "error");
        else {
            showToast(`Deleted user ${uname}.`, "info");
            loadAdminUsers();
            runSinglePoll();
        }
    };

    /* =========================================================================
       PLUGIN MANAGER VIEW, CONFIG MODAL & COMMUNITY TEMPLATE STUDIO
       ========================================================================= */
    window.TL.templatePresetsCache = null;
    window.TL.tplBuilderTab = "form";

    /* =========================================================================
       HOSTER & CAPTCHA COVERAGE OVERVIEW MODAL (CURRENT VS. PLANNED)
       ========================================================================= */
    window.TL.coverageData = null;
    window.TL.coverageHSort = { key: "s", dir: 1 };
    window.TL.coverageCSort = { key: "tier_num", dir: 1 };

    function covBadgeClass(status, phase) {
        if (phase === "out_of_scope") return "badge-red";
        if (/Native|Family Engine/.test(status) && phase === "current") return "badge-green";
        if (phase === "current") return "badge-amber";
        if (/Expansion/.test(status)) return "badge-blue";
        return "";
    }

    const COV_STATUS_RANK = {
        "Current — Native": 1,
        "Current — Native + Debrid": 2,
        "Current — Family Engine": 3,
        "Current — Partial (CAPTCHA / Debrid)": 4,
        "Current — Debrid Only": 5,
        "Current — Media / Gallery": 6,
        "Planned — Family Expansion": 7,
        "Planned — Dedicated Resolver": 8,
        "Planned — Backlog": 9,
        "Out of Scope": 10,
    };

    window.openCoverageModal = async function () {
        const modal = document.getElementById("coverageModal");
        if (!modal) return;
        modal.style.display = "flex";
        if (window.renderIcons) window.renderIcons(modal);
        if (window.TL.coverageData) {
            return;
        }
        const loading = document.getElementById("covLoadingState");
        const panelH = document.getElementById("covPanelHosters");
        if (loading) loading.style.display = "block";
        if (panelH) panelH.style.display = "none";
        try {
            const { data } = await apiFetch("/api/plugins/coverage");
            if (!data.ok) {
                if (loading) loading.textContent = data.error || "Could not load coverage data.";
                return;
            }
            window.TL.coverageData = data;
            const sum = data.summary || {};
            document.getElementById("covKpiTotal").textContent = String(sum.total_hosters || 0);
            document.getElementById("covKpiDomains").textContent = `${Number(sum.total_domains || 0).toLocaleString()} mirror domains`;
            document.getElementById("covKpiCurrent").textContent = String(sum.current_count || 0);
            document.getElementById("covKpiExpansion").textContent = String(sum.planned_expansion_count || 0);
            const expNote = document.getElementById("covKpiExpansionNote");
            if (expNote) {
                expNote.textContent = (sum.planned_expansion_count || 0) === 0
                    ? "All XFS & YetiShare enabled"
                    : "XFS & YetiShare ready";
            }
            document.getElementById("covKpiBacklog").textContent = String(sum.planned_backlog_count || 0);
            document.getElementById("covKpiCaptchas").textContent = String(sum.captcha_total || 0);
            document.getElementById("covKpiCapNote").textContent = `${sum.captcha_current_count || 0} current • ${sum.captcha_planned_count || 0} planned`;

            // Populate dropdown filters dynamically
            const hosters = data.hosters || [];
            const statuses = [...new Set(hosters.map((x) => x.s))].sort((a, b) => (COV_STATUS_RANK[a] || 99) - (COV_STATUS_RANK[b] || 99));
            const cats = [...new Set(hosters.map((x) => x.c))].sort();
            const caps = [...new Set(hosters.flatMap((x) => x.k || []))].sort();

            const stSel = document.getElementById("covHStatus");
            stSel.innerHTML = `<option value="">All Statuses</option>` + statuses.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
            const catSel = document.getElementById("covHCat");
            catSel.innerHTML = `<option value="">All Categories</option>` + cats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
            const capSel = document.getElementById("covHCap");
            capSel.innerHTML = `<option value="">Any CAPTCHA</option><option value="__none__">No CAPTCHA Detected</option>` + caps.map((k) => `<option value="${esc(k)}">${esc(k)}</option>`).join("");

            const tiers = [...new Set((data.captchas || []).map((x) => x.tier))];
            const tierSel = document.getElementById("covCTier");
            tierSel.innerHTML = `<option value="">All Tiers (Auto → Interaction)</option>` + tiers.map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join("");

            document.getElementById("covTabHosters").textContent = `Filehosters (${hosters.length})`;
            document.getElementById("covTabCaptchas").textContent = `CAPTCHAs & Verification (${(data.captchas || []).length})`;

            if (loading) loading.style.display = "none";
            if (panelH) panelH.style.display = "flex";
            renderCoverageHosters();
            renderCoverageCaptchas();
        } catch (err) {
            if (loading) loading.textContent = err.message || "Failed to load coverage overview.";
        }
    };

    window.closeCoverageModal = function () {
        const modal = document.getElementById("coverageModal");
        if (modal) modal.style.display = "none";
    };

    window.switchCoverageTab = function (tab) {
        const isH = tab !== "captchas";
        const pH = document.getElementById("covPanelHosters");
        const pC = document.getElementById("covPanelCaptchas");
        if (pH) pH.style.display = isH ? "flex" : "none";
        if (pC) pC.style.display = isH ? "none" : "flex";
        document.getElementById("covTabHosters")?.classList.toggle("btn-primary", isH);
        document.getElementById("covTabCaptchas")?.classList.toggle("btn-primary", !isH);
    };

    window.sortCoverageHosters = function (key) {
        const cur = window.TL.coverageHSort;
        window.TL.coverageHSort = cur.key === key ? { key, dir: -cur.dir } : { key, dir: key === "dc" ? -1 : 1 };
        renderCoverageHosters();
    };

    window.sortCoverageCaptchas = function (key) {
        const cur = window.TL.coverageCSort;
        window.TL.coverageCSort = cur.key === key ? { key, dir: -cur.dir } : { key, dir: key === "hoster_count" ? -1 : 1 };
        renderCoverageCaptchas();
    };

    window.resetCoverageHFilters = function () {
        ["covHSearch", "covHPhase", "covHStatus", "covHCat", "covHCap"].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.value = "";
        });
        renderCoverageHosters();
    };

    window.resetCoverageCFilters = function () {
        ["covCSearch", "covCPhase", "covCTier"].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.value = "";
        });
        renderCoverageCaptchas();
    };

    window.renderCoverageHosters = function () {
        const tbody = document.getElementById("covHBody");
        const data = window.TL.coverageData;
        if (!tbody || !data) return;
        const q = (document.getElementById("covHSearch")?.value || "").trim().toLowerCase();
        const phase = document.getElementById("covHPhase")?.value || "";
        const status = document.getElementById("covHStatus")?.value || "";
        const cat = document.getElementById("covHCat")?.value || "";
        const cap = document.getElementById("covHCap")?.value || "";

        const rows = (data.hosters || []).filter((r) => {
            if (phase && r.p !== phase) return false;
            if (status && r.s !== status) return false;
            if (cat && r.c !== cat) return false;
            if (cap === "__none__" && (r.k || []).length > 0) return false;
            if (cap && cap !== "__none__" && !(r.k || []).includes(cap)) return false;
            if (q) {
                const blob = `${r.h} ${r.s} ${r.c} ${r.d} ${(r.k || []).join(" ")} ${r.n}`.toLowerCase();
                if (!blob.includes(q)) return false;
            }
            return true;
        });

        const { key, dir } = window.TL.coverageHSort;
        rows.sort((a, b) => {
            let cmp = 0;
            if (key === "s") cmp = (COV_STATUS_RANK[a.s] || 99) - (COV_STATUS_RANK[b.s] || 99) || a.h.localeCompare(b.h);
            else if (key === "dc") cmp = (a.dc - b.dc) || a.h.localeCompare(b.h);
            else if (key === "k") cmp = ((a.k || []).join(", ")).localeCompare((b.k || []).join(", "));
            else cmp = String(a[key] || "").localeCompare(String(b[key] || ""));
            return cmp * dir;
        });

        ["h", "s", "c", "dc", "k"].forEach((k) => {
            const el = document.getElementById(`covsh_${k}`);
            if (el) el.textContent = key === k ? (dir === 1 ? "▲" : "▼") : "";
        });

        const cnt = document.getElementById("covHCount");
        if (cnt) cnt.textContent = `${rows.length} / ${(data.hosters || []).length}`;
        tbody.innerHTML = rows.length ? rows.map((r) => `<tr>
            <td><strong>${esc(r.h)}</strong></td>
            <td><span class="badge-pill ${covBadgeClass(r.s, r.p)}" style="font-size:0.65rem;">${esc(r.s)}</span><div class="cov-detail">${esc(r.n)}</div></td>
            <td><span class="badge-pill" style="font-size:0.65rem;">${esc(r.c)}</span></td>
            <td><div class="mono cov-domains">${esc(r.d)}</div>${r.dc > 1 ? `<div class="cov-detail">${r.dc} mirror domains</div>` : ""}</td>
            <td>${(r.k || []).length ? r.k.map((c) => `<span class="badge-pill badge-amber" style="font-size:0.63rem;margin:1px 2px 1px 0;">${esc(c)}</span>`).join("") : `<span class="cov-detail">None detected</span>`}</td>
        </tr>`).join("") : `<tr><td colspan="5" class="empty-state" style="padding:18px;">No matching filehosters.</td></tr>`;
    };

    window.renderCoverageCaptchas = function () {
        const tbody = document.getElementById("covCBody");
        const data = window.TL.coverageData;
        if (!tbody || !data) return;
        const q = (document.getElementById("covCSearch")?.value || "").trim().toLowerCase();
        const phase = document.getElementById("covCPhase")?.value || "";
        const tier = document.getElementById("covCTier")?.value || "";

        const rows = (data.captchas || []).filter((r) => {
            if (phase && r.phase !== phase) return false;
            if (tier && r.tier !== tier) return false;
            if (q) {
                const blob = `${r.name} ${r.tier} ${r.status} ${r.mode} ${r.notes}`.toLowerCase();
                if (!blob.includes(q)) return false;
            }
            return true;
        });

        const { key, dir } = window.TL.coverageCSort;
        rows.sort((a, b) => {
            let cmp = 0;
            if (key === "tier_num" || key === "hoster_count") cmp = (a[key] - b[key]) || a.name.localeCompare(b.name);
            else cmp = String(a[key] || "").localeCompare(String(b[key] || ""));
            return cmp * dir;
        });

        ["tier_num", "status", "name", "hoster_count", "mode"].forEach((k) => {
            const el = document.getElementById(`covsc_${k}`);
            if (el) el.textContent = key === k ? (dir === 1 ? "▲" : "▼") : "";
        });

        const cnt = document.getElementById("covCCount");
        if (cnt) cnt.textContent = `${rows.length} / ${(data.captchas || []).length}`;
        tbody.innerHTML = rows.length ? rows.map((r) => {
            const tCls = r.tier_num <= 2 ? "badge-green" : (r.tier_num === 3 ? "badge-blue" : (r.tier_num === 4 ? "badge-amber" : ""));
            return `<tr>
                <td><span class="badge-pill ${tCls}" style="font-size:0.64rem;">${esc(r.tier)}</span></td>
                <td><span class="badge-pill ${covBadgeClass(r.status, r.phase)}" style="font-size:0.65rem;">${esc(r.status)}</span></td>
                <td><strong>${esc(r.name)}</strong></td>
                <td class="mono" style="text-align:right;font-weight:700;">${r.hoster_count || "—"}</td>
                <td><div>${esc(r.mode)}</div><div class="cov-detail">${esc(r.notes)}</div></td>
            </tr>`;
        }).join("") : `<tr><td colspan="5" class="empty-state" style="padding:18px;">No matching verification types.</td></tr>`;
    };

    window.loadPluginsView = async function () {
        const { data } = await apiFetch("/api/plugins/");
        if (!data.ok) return;
        window.TL.pluginsCache = data.plugins || [];
        const canManage = Boolean(data.can_manage);
        const grid = document.getElementById("pluginsGrid");

        grid.innerHTML = window.TL.pluginsCache.map((p) => {
            const domains = (p.supported_domains || []).slice(0, 6).map((d) => `<span class="badge-pill mono">${esc(d)}</span>`).join(" ");
            const more = (p.supported_domains || []).length > 6 ? `<span class="badge-pill">+${p.supported_domains.length - 6} more</span>` : "";
            const hasConfig = (p.config_schema && p.config_schema.length) || (canManage && p.shared_secret_schema && p.shared_secret_schema.length);
            const isTpl = Boolean(p.is_template);
            const tplBadges = isTpl
                ? `<div style="display:flex;gap:5px;flex-wrap:wrap;margin-top:4px;">
                       <span class="badge-pill badge-blue">COMMUNITY TEMPLATE</span>
                       <span class="badge-pill badge-purple mono">${esc(p.template_type || "template")}</span>
                       <span class="badge-pill">by ${esc(p.author || "Community")}</span>
                   </div>`
                : "";

            return `<div class="plugin-card glass-card">
                <div>
                    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:6px;">
                        <div style="min-width:0;">
                            <div style="font-weight:800;font-size:0.95rem;">${esc(p.name)}</div>
                            <div style="font-size:0.72rem;color:var(--text-muted);" class="mono">${esc(p.plugin_id)} • v${esc(p.version)} • Priority ${p.priority}</div>
                            ${tplBadges}
                        </div>
                        <span class="badge-pill ${p.enabled ? "badge-green" : "badge-red"}">${p.enabled ? "ENABLED" : "DISABLED"}</span>
                    </div>
                    <p style="font-size:0.8rem;color:var(--text-secondary);margin-bottom:10px;">${esc(p.description)}</p>
                    <div style="display:flex;gap:4px;flex-wrap:wrap;margin-bottom:8px;">${domains} ${more}</div>
                    <div style="font-size:0.73rem;color:${p.dependency_ok ? "var(--accent-green)" : "var(--accent-amber)"};">● ${esc(p.dependency_note)}</div>
                </div>
                <div style="display:flex;justify-content:flex-end;gap:6px;flex-wrap:wrap;padding-top:10px;border-top:1px solid var(--border-subtle);">
                    ${isTpl
                    ? `<a class="btn btn-xs" href="/api/plugins/templates/${encodeURIComponent(p.plugin_id)}/export" download="${esc(p.plugin_id)}.json" title="Download shareable JSON template">Export .json</a>`
                    : ""}
                    ${isTpl && canManage
                    ? `<button type="button" class="btn btn-xs" data-tpl-edit="${esc(p.plugin_id)}">Edit</button>
                       <button type="button" class="btn btn-xs" data-tpl-clone="${esc(p.plugin_id)}">Clone</button>
                       <button type="button" class="btn btn-xs btn-danger" data-tpl-delete="${esc(p.plugin_id)}" data-tpl-name="${esc(p.name)}">Delete</button>`
                    : ""}
                    ${canManage && p.plugin_id !== "direct_http"
                    ? `<button type="button" class="btn btn-xs" data-plugin-toggle="${esc(p.plugin_id)}" data-next-enabled="${!p.enabled}">${p.enabled ? "Disable" : "Enable"}</button>`
                    : ""}
                    ${canManage && hasConfig
                    ? `<button type="button" class="btn btn-xs btn-primary" data-plugin-config="${esc(p.plugin_id)}">Configure</button>`
                    : ""}
                </div>
            </div>`;
        }).join("");
    };

    window.adminSyncDebridHosts = async function () {
        showToast("Syncing live supported domains from Debrid providers via Tor...", "info");
        try {
            const { data } = await apiFetch("/api/plugins/debrid/sync-hosts", { method: "POST" });
            if (!data.ok) {
                showToast(data.error || "Debrid host sync failed.", "error");
                return;
            }
            showToast(`Debrid Bridge now covers ${data.domain_count} supported hoster domains!`, "success");
            loadPluginsView();
        } catch (err) {
            showToast(err.message || "Debrid sync failed.", "error");
        }
    };

    async function ensureTemplatePresetsLoaded() {
        if (window.TL.templatePresetsCache) return window.TL.templatePresetsCache;
        try {
            const { data } = await apiFetch("/api/plugins/templates/presets");
            if (data.ok && Array.isArray(data.presets)) {
                window.TL.templatePresetsCache = data.presets;
                const sel = document.getElementById("tplPresetSelect");
                if (sel) {
                    sel.innerHTML = `<option value="">Load Starter Blueprint...</option>` +
                        data.presets.map((bp, idx) => `<option value="${idx}">${esc(bp.name)} [${esc(bp.template_type)}]</option>`).join("");
                }
            }
        } catch (_) { }
        return window.TL.templatePresetsCache || [];
    }

    function blankTemplateManifest() {
        return {
            schema_version: 1,
            plugin_id: "tpl_custom_host",
            name: "Custom Hoster (Community)",
            author: (window.TL.user && window.TL.user.username) ? window.TL.user.username : "Community",
            version: "1.0.0",
            category: "och",
            priority: 85,
            template_type: "html_selector",
            description: "Declarative community template routed strictly over Tor.",
            domains: ["example-host.com"],
            url_pattern: "^https?://(?:www\\.)?example-host\\.com/(?P<file_id>[A-Za-z0-9_-]+)",
            auth: { optional: true, provider_id: "", label: "", header_name: "", header_prefix: "" },
            probe: {
                method: "GET",
                url_template: "",
                api_info_endpoint: "",
                filename_path: "",
                size_path: "",
                download_url_path: "",
                filename_selector: "h1, .filename",
                size_selector: ".file-size",
                download_link_selector: "a#downloadButton",
                download_link_regex: "",
                package_title_selector: "",
                link_selector: "",
                link_regex: "",
                offline_status_codes: [404, 410],
                offline_markers: ["File Not Found", "404"],
                password_markers: []
            },
            resolve: {
                mode: "html_selector",
                url_template: "",
                api_download_endpoint: "",
                download_url_path: "",
                download_link_selector: "a#downloadButton",
                download_link_regex: ""
            }
        };
    }

    function populateTemplateFormFromManifest(m) {
        const probe = m.probe || {};
        const resolve = m.resolve || {};
        const auth = m.auth || {};
        const ttype = m.template_type || "html_selector";

        document.getElementById("tplFieldPluginId").value = m.plugin_id || "";
        document.getElementById("tplFieldName").value = m.name || "";
        document.getElementById("tplFieldAuthor").value = m.author || "Community";
        document.getElementById("tplFieldType").value = ttype;
        document.getElementById("tplFieldCategory").value = m.category || (ttype === "folder_crawler" ? "decrypter" : "och");
        document.getElementById("tplFieldPriority").value = m.priority || 85;
        document.getElementById("tplFieldDescription").value = m.description || "";
        document.getElementById("tplFieldDomains").value = Array.isArray(m.domains) ? m.domains.join(", ") : (m.domains || "");
        document.getElementById("tplFieldUrlPattern").value = m.url_pattern || "";

        document.getElementById("tplFieldProbeUrl").value = (ttype === "xfilesharing" ? (probe.api_info_endpoint || probe.url_template) : probe.url_template) || "";
        document.getElementById("tplFieldResolveUrl").value = (ttype === "xfilesharing" ? (resolve.api_download_endpoint || resolve.url_template) : resolve.url_template) || "";

        document.getElementById("tplFieldFilenamePath").value = probe.filename_path || "";
        document.getElementById("tplFieldSizePath").value = probe.size_path || "";
        document.getElementById("tplFieldDownloadPath").value = resolve.download_url_path || probe.download_url_path || "";

        document.getElementById("tplFieldFilenameSel").value = (ttype === "folder_crawler" ? probe.package_title_selector : probe.filename_selector) || "";
        document.getElementById("tplFieldSizeSel").value = probe.size_selector || "";
        document.getElementById("tplFieldDownloadSel").value = (ttype === "folder_crawler" ? probe.link_selector : (resolve.download_link_selector || probe.download_link_selector)) || "";
        document.getElementById("tplFieldDownloadRx").value = (ttype === "folder_crawler" ? probe.link_regex : (resolve.download_link_regex || probe.download_link_regex)) || "";

        document.getElementById("tplFieldOfflineMarkers").value = Array.isArray(probe.offline_markers) ? probe.offline_markers.join(", ") : "";
        document.getElementById("tplFieldPasswordMarkers").value = Array.isArray(probe.password_markers) ? probe.password_markers.join(", ") : "";

        document.getElementById("tplFieldAuthProvider").value = auth.provider_id || "";
        document.getElementById("tplFieldAuthLabel").value = auth.label || "";
        document.getElementById("tplFieldAuthHeader").value = auth.header_name || "";
        document.getElementById("tplFieldAuthPrefix").value = auth.header_prefix || "";

        document.getElementById("tplRawJsonTextarea").value = JSON.stringify(m, null, 2);
        updateTemplateFormHints();
    }

    function buildManifestFromTemplateForm() {
        const ttype = document.getElementById("tplFieldType").value || "html_selector";
        const domains = (document.getElementById("tplFieldDomains").value || "")
            .split(",").map((s) => s.trim()).filter(Boolean);
        const offlineMarkers = (document.getElementById("tplFieldOfflineMarkers").value || "")
            .split(",").map((s) => s.trim()).filter(Boolean);
        const passwordMarkers = (document.getElementById("tplFieldPasswordMarkers").value || "")
            .split(",").map((s) => s.trim()).filter(Boolean);

        const probeUrl = (document.getElementById("tplFieldProbeUrl").value || "").trim();
        const resolveUrl = (document.getElementById("tplFieldResolveUrl").value || "").trim();
        const dlSel = (document.getElementById("tplFieldDownloadSel").value || "").trim();
        const dlRx = (document.getElementById("tplFieldDownloadRx").value || "").trim();
        const fnameSel = (document.getElementById("tplFieldFilenameSel").value || "").trim();
        const dlPath = (document.getElementById("tplFieldDownloadPath").value || "").trim();

        return {
            schema_version: 1,
            plugin_id: (document.getElementById("tplFieldPluginId").value || "").trim().toLowerCase(),
            name: (document.getElementById("tplFieldName").value || "").trim(),
            author: (document.getElementById("tplFieldAuthor").value || "Community").trim(),
            version: "1.0.0",
            category: document.getElementById("tplFieldCategory").value || "och",
            priority: Number(document.getElementById("tplFieldPriority").value || 85),
            template_type: ttype,
            description: (document.getElementById("tplFieldDescription").value || "").trim(),
            domains,
            url_pattern: (document.getElementById("tplFieldUrlPattern").value || "").trim(),
            auth: {
                optional: true,
                provider_id: (document.getElementById("tplFieldAuthProvider").value || "").trim().toLowerCase(),
                label: (document.getElementById("tplFieldAuthLabel").value || "").trim(),
                header_name: (document.getElementById("tplFieldAuthHeader").value || "").trim(),
                header_prefix: (document.getElementById("tplFieldAuthPrefix").value || "")
            },
            probe: {
                method: "GET",
                url_template: ttype === "xfilesharing" ? "" : probeUrl,
                api_info_endpoint: ttype === "xfilesharing" ? probeUrl : "",
                filename_path: (document.getElementById("tplFieldFilenamePath").value || "").trim(),
                size_path: (document.getElementById("tplFieldSizePath").value || "").trim(),
                download_url_path: dlPath,
                filename_selector: ttype === "folder_crawler" ? "" : fnameSel,
                size_selector: (document.getElementById("tplFieldSizeSel").value || "").trim(),
                download_link_selector: ttype === "folder_crawler" ? "" : dlSel,
                download_link_regex: ttype === "folder_crawler" ? "" : dlRx,
                package_title_selector: ttype === "folder_crawler" ? fnameSel : "",
                link_selector: ttype === "folder_crawler" ? dlSel : "",
                link_regex: ttype === "folder_crawler" ? dlRx : "",
                offline_status_codes: [404, 410],
                offline_markers: offlineMarkers,
                password_markers: passwordMarkers
            },
            resolve: {
                mode: ttype,
                url_template: ttype === "xfilesharing" ? "" : resolveUrl,
                api_download_endpoint: ttype === "xfilesharing" ? resolveUrl : "",
                download_url_path: dlPath,
                download_link_selector: ttype === "folder_crawler" ? "" : dlSel,
                download_link_regex: ttype === "folder_crawler" ? "" : dlRx
            }
        };
    }

    function getActiveBuilderManifest() {
        if (window.TL.tplBuilderTab === "json") {
            const raw = document.getElementById("tplRawJsonTextarea").value;
            return JSON.parse(raw);
        }
        return buildManifestFromTemplateForm();
    }

    window.updateTemplateFormHints = function () {
        const ttype = document.getElementById("tplFieldType").value;
        const jsonGrp = document.getElementById("tplGroupJsonPaths");
        const htmlGrp = document.getElementById("tplGroupHtmlSelectors");
        if (jsonGrp) jsonGrp.style.display = ttype === "json_api" ? "grid" : "none";
        if (htmlGrp) htmlGrp.style.display = (ttype === "json_api" || ttype === "direct_regex") ? "none" : "grid";
    };

    window.switchTemplateBuilderTab = function (tab) {
        const errBox = document.getElementById("tplBuilderError");
        if (errBox) errBox.style.display = "none";

        if (tab === "json" && window.TL.tplBuilderTab === "form") {
            const m = buildManifestFromTemplateForm();
            document.getElementById("tplRawJsonTextarea").value = JSON.stringify(m, null, 2);
        } else if (tab === "form" && window.TL.tplBuilderTab === "json") {
            try {
                const parsed = JSON.parse(document.getElementById("tplRawJsonTextarea").value);
                populateTemplateFormFromManifest(parsed);
            } catch (err) {
                if (errBox) {
                    errBox.textContent = `Cannot switch to Guided Form — invalid JSON syntax: ${err.message}`;
                    errBox.style.display = "block";
                }
                return;
            }
        }
        window.TL.tplBuilderTab = tab;
        document.getElementById("tplPane-form").style.display = tab === "form" ? "flex" : "none";
        document.getElementById("tplPane-json").style.display = tab === "json" ? "block" : "none";
        document.getElementById("tplTabBtn-form").classList.toggle("active", tab === "form");
        document.getElementById("tplTabBtn-json").classList.toggle("active", tab === "json");
    };

    window.formatTemplateRawJson = function () {
        const errBox = document.getElementById("tplBuilderError");
        try {
            const parsed = JSON.parse(document.getElementById("tplRawJsonTextarea").value);
            document.getElementById("tplRawJsonTextarea").value = JSON.stringify(parsed, null, 2);
            if (errBox) errBox.style.display = "none";
        } catch (err) {
            if (errBox) {
                errBox.textContent = `JSON syntax error: ${err.message}`;
                errBox.style.display = "block";
            }
        }
    };

    window.applySelectedTemplatePreset = async function () {
        const presets = await ensureTemplatePresetsLoaded();
        const idx = document.getElementById("tplPresetSelect").value;
        if (idx === "" || !presets[Number(idx)]) return;
        const clone = JSON.parse(JSON.stringify(presets[Number(idx)]));
        clone.plugin_id = clone.plugin_id.replace(/_blueprint$/, "_custom");
        clone.name = clone.name.replace(/\s*\(Blueprint\)\s*$/i, " (Custom)");
        populateTemplateFormFromManifest(clone);
        showToast(`Loaded '${clone.template_type}' blueprint — customize domains & save!`, "info");
    };

    window.openTemplateBuilderModal = async function (pluginIdOrNull, isClone = false) {
        await ensureTemplatePresetsLoaded();
        const modal = document.getElementById("templateBuilderModal");
        if (!modal) return;

        let manifest = blankTemplateManifest();
        let title = "Create Community Hoster Template";
        if (pluginIdOrNull) {
            const p = (window.TL.pluginsCache || []).find((x) => x.plugin_id === pluginIdOrNull);
            if (p && p.template_manifest) {
                manifest = JSON.parse(JSON.stringify(p.template_manifest));
                if (isClone) {
                    manifest.plugin_id = `${manifest.plugin_id.replace(/_blueprint$/, "")}_copy`.slice(0, 50);
                    manifest.name = `${manifest.name} (Copy)`;
                    title = `Clone Template: ${p.name}`;
                } else {
                    title = `Edit Template: ${p.name}`;
                }
            }
        }

        document.getElementById("tplModalTitle").textContent = title;
        window.TL.tplBuilderTab = "form";
        document.getElementById("tplPane-form").style.display = "flex";
        document.getElementById("tplPane-json").style.display = "none";
        document.getElementById("tplTabBtn-form").classList.add("active");
        document.getElementById("tplTabBtn-json").classList.remove("active");
        document.getElementById("tplBuilderError").style.display = "none";
        document.getElementById("tplTestResultBox").style.display = "none";
        document.getElementById("tplTestResultBox").innerHTML = "";
        document.getElementById("tplTestUrlInput").value = "";
        document.getElementById("tplPresetSelect").value = "";

        populateTemplateFormFromManifest(manifest);
        modal.style.display = "flex";
        if (window.renderIcons) window.renderIcons(modal);
    };

    window.closeTemplateBuilderModal = function () {
        const modal = document.getElementById("templateBuilderModal");
        if (modal) modal.style.display = "none";
    };

    window.runTemplateDryRunTest = async function () {
        const errBox = document.getElementById("tplBuilderError");
        const resBox = document.getElementById("tplTestResultBox");
        const btn = document.getElementById("btnTplRunTest");
        errBox.style.display = "none";

        let manifest;
        try {
            manifest = getActiveBuilderManifest();
        } catch (err) {
            errBox.textContent = `Invalid JSON: ${err.message}`;
            errBox.style.display = "block";
            return;
        }
        const testUrl = (document.getElementById("tplTestUrlInput").value || "").trim();
        if (!testUrl) {
            errBox.textContent = "Enter a sample URL to dry-run test this template.";
            errBox.style.display = "block";
            return;
        }
        const runProbe = Boolean(document.getElementById("tplTestRunProbe").checked);
        btn.disabled = true;
        resBox.style.display = "block";
        resBox.innerHTML = `<div class="tpl-test-output">Running match &amp; Tor probe...</div>`;
        try {
            const { data } = await apiFetch("/api/plugins/templates/test", {
                method: "POST",
                json: { manifest, test_url: testUrl, run_probe: runProbe }
            });
            if (!data.ok) {
                errBox.textContent = data.error || "Template validation failed.";
                errBox.style.display = "block";
                resBox.style.display = "none";
                return;
            }
            const capPairs = Object.entries(data.captures || {})
                .filter(([k]) => !["url", "scheme"].includes(k))
                .map(([k, v]) => `<span class="badge-pill mono">${esc(k)}=${esc(v)}</span>`)
                .join(" ");
            let probeHtml = "";
            if (data.probe_error) {
                probeHtml = `<div style="margin-top:6px;color:var(--accent-amber);">Tor Probe Notice: ${esc(data.probe_error)}</div>`;
            } else if (data.probed && data.links && data.links.length) {
                probeHtml = `<div style="margin-top:6px;"><strong>Probed Links (${data.links.length}):</strong>` +
                    data.links.slice(0, 5).map((l) =>
                        `<div class="mono" style="margin-top:3px;font-size:0.74rem;color:var(--text-secondary);">• ${esc(l.filename)} [${esc(l.availability)}] ${l.file_size_bytes ? "(" + fmtBytes(l.file_size_bytes) + ")" : ""} ${l.status_note ? "— " + esc(l.status_note) : ""}</div>`
                    ).join("") + `</div>`;
            }
            resBox.innerHTML = `<div class="tpl-test-output">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    <span class="badge-pill ${data.matched ? "badge-green" : "badge-red"}">${data.matched ? "URL MATCHED" : "NOT MATCHED"}</span>
                    ${capPairs}
                </div>
                ${probeHtml}
            </div>`;
        } catch (err) {
            errBox.textContent = err.message || "Dry-run test failed.";
            errBox.style.display = "block";
            resBox.style.display = "none";
        } finally {
            btn.disabled = false;
        }
    };

    window.saveCommunityTemplateFromModal = async function () {
        const errBox = document.getElementById("tplBuilderError");
        const btn = document.getElementById("btnTplSave");
        errBox.style.display = "none";

        let manifest;
        try {
            manifest = getActiveBuilderManifest();
        } catch (err) {
            errBox.textContent = `Invalid JSON manifest: ${err.message}`;
            errBox.style.display = "block";
            return;
        }
        btn.disabled = true;
        try {
            const { data } = await apiFetch("/api/plugins/templates", {
                method: "POST",
                json: { manifest }
            });
            if (!data.ok) {
                errBox.textContent = data.error || "Could not save template.";
                errBox.style.display = "block";
                return;
            }
            showToast(`Saved & hot-reloaded template '${data.manifest.name}'!`, "success");
            closeTemplateBuilderModal();
            loadPluginsView();
        } catch (err) {
            errBox.textContent = err.message || "Save failed.";
            errBox.style.display = "block";
        } finally {
            btn.disabled = false;
        }
    };

    window.importCommunityTemplateFile = async function (inputEl) {
        if (!inputEl.files || !inputEl.files[0]) return;
        const fd = new FormData();
        fd.append("file", inputEl.files[0]);
        try {
            const resp = await fetch("/api/plugins/templates/import", {
                method: "POST",
                body: fd,
                credentials: "same-origin"
            });
            const data = await resp.json();
            if (!data.ok) {
                showToast(data.error || "Template import failed.", "error");
                return;
            }
            showToast(`Imported & hot-reloaded '${data.manifest.name}' (${data.manifest.plugin_id})!`, "success");
            loadPluginsView();
        } catch (err) {
            showToast(err.message || "Import failed.", "error");
        } finally {
            inputEl.value = "";
        }
    };

    window.deleteCommunityTemplate = async function (pluginId, name) {
        const confirmed = await showConfirmDialog({
            title: "Delete Community Template",
            subtitle: "Removes JSON manifest & unloads plugin",
            message: "Permanently delete this community hoster template?",
            target: `${name} (${pluginId})`,
            confirmText: "Delete Template",
            danger: true,
            icon: "trash-2"
        });
        if (!confirmed) return;
        const { data } = await apiFetch(`/api/plugins/templates/${encodeURIComponent(pluginId)}`, { method: "DELETE" });
        if (!data.ok) {
            showToast(data.error || "Could not delete template.", "error");
            return;
        }
        showToast(`Deleted template '${pluginId}'.`, "info");
        loadPluginsView();
    };

    window.togglePluginEnabled = async function (pluginId, enabled) {
        const { data } = await apiFetch(`/api/plugins/${pluginId}`, { method: "PUT", json: { enabled } });
        if (!data.ok) showToast(data.error, "error");
        else loadPluginsView();
    };

    window.adminReloadPlugins = async function () {
        const { data } = await apiFetch("/api/plugins/reload", { method: "POST" });
        if (data.ok) {
            showToast(`Reloaded ${data.summary.loaded_count} plugins.`, "success");
            loadPluginsView();
        }
    };

    window.openPluginModal = function (pluginId) {
        const p = window.TL.pluginsCache.find((x) => x.plugin_id === pluginId);
        if (!p) return;
        window.TL.editingPluginId = pluginId;
        document.getElementById("pluginModalTitle").textContent = `Configure: ${p.name}`;

        let html = "";
        (p.config_schema || []).forEach((f) => {
            const cur = p.config_values && p.config_values[f.key] !== undefined ? p.config_values[f.key] : f.default;
            if (f.type === "bool" || f.type === "boolean") {
                html += `<label style="display:flex;align-items:center;gap:8px;font-size:0.84rem;">
                    <input type="checkbox" data-cfg-key="${esc(f.key)}" data-cfg-type="bool" ${cur ? "checked" : ""}> ${esc(f.label)}
                </label>`;
            } else if (f.type === "select") {
                const opts = (f.options || []).map((o) => `<option value="${esc(o)}" ${cur === o ? "selected" : ""}>${esc(o)}</option>`).join("");
                html += `<div><label class="form-label">${esc(f.label)}</label><select class="form-select" data-cfg-key="${esc(f.key)}" data-cfg-type="str">${opts}</select></div>`;
            } else {
                html += `<div><label class="form-label">${esc(f.label)}</label><input type="${f.type === "int" ? "number" : "text"}" class="form-input" data-cfg-key="${esc(f.key)}" data-cfg-type="${esc(f.type)}" value="${esc(cur ?? "")}"></div>`;
            }
        });

        if (p.shared_secret_schema && p.shared_secret_schema.length) {
            html += `<hr style="border:none;border-top:1px solid var(--border-subtle);margin:4px 0;">
                     <div style="font-size:0.78rem;font-weight:700;color:var(--accent-purple);">Admin Shared Fallback Accounts (Encrypted)</div>`;
            p.shared_secret_schema.forEach((sf) => {
                const masked = (p.shared_secrets_masked || {})[sf.key] || "";
                const fieldHtml = sf.multiline
                    ? `<textarea class="form-textarea mono" rows="3" style="min-height:70px;font-size:0.75rem;" data-sec-key="${esc(sf.key)}" placeholder="Paste Netscape cookies.txt content (or type __CLEAR__ to remove)"></textarea>`
                    : `<input type="password" class="form-input" data-sec-key="${esc(sf.key)}" placeholder="Enter new token (or type __CLEAR__ to remove)">`;
                html += `<div>
                    <label class="form-label">${esc(sf.label)} ${masked ? `<span class="badge-pill badge-green">Stored: ${esc(masked)}</span>` : ""}</label>
                    ${fieldHtml}
                </div>`;
            });
        }

        document.getElementById("pluginModalBody").innerHTML = html;
        document.getElementById("pluginConfigModal").style.display = "flex";
    };

    window.closePluginModal = function () {
        document.getElementById("pluginConfigModal").style.display = "none";
    };

    window.savePluginModalConfig = async function () {
        const pid = window.TL.editingPluginId;
        if (!pid) return;
        const config = {};
        document.querySelectorAll("#pluginModalBody [data-cfg-key]").forEach((el) => {
            const k = el.getAttribute("data-cfg-key");
            const t = el.getAttribute("data-cfg-type");
            if (t === "bool") config[k] = el.checked;
            else if (t === "int") config[k] = Number(el.value || 0);
            else config[k] = el.value;
        });

        const shared_secrets = {};
        document.querySelectorAll("#pluginModalBody [data-sec-key]").forEach((el) => {
            const k = el.getAttribute("data-sec-key");
            if (el.value.trim()) shared_secrets[k] = el.value.trim();
        });

        const { data } = await apiFetch(`/api/plugins/${pid}`, {
            method: "PUT",
            json: { config, shared_secrets }
        });
        if (!data.ok) showToast(data.error, "error");
        else {
            showToast("Plugin configuration saved.", "success");
            closePluginModal();
            loadPluginsView();
        }
    };

    /* =========================================================================
       LEGAL COMPLIANCE MODAL & KO-FI / BUY ME A COFFEE WIDGETS
       ========================================================================= */
    window.openLegalModal = function (tab = "impressum") {
        document.getElementById("legalModal").style.display = "flex";
        switchLegalTab(tab);
    };
    window.closeLegalModal = function () {
        document.getElementById("legalModal").style.display = "none";
    };
    window.switchLegalTab = function (tab) {
        ["impressum", "disclaimer", "privacy", "attributions", "license"].forEach((t) => {
            const pane = document.getElementById(`legalPane-${t}`);
            const btn = document.getElementById(`legalTabBtn-${t}`);
            if (pane) pane.style.display = t === tab ? "block" : "none";
            if (btn) btn.classList.toggle("active", t === tab);
        });
    };

    window.openKofiWidget = function () {
        if (!navigator.onLine) {
            window.open("https://ko-fi.com/theyareme", "_blank", "noopener");
            return;
        }
        const frame = document.getElementById("kofiFrame");
        if (frame.getAttribute("src") === "about:blank") {
            frame.setAttribute("src", frame.getAttribute("data-src"));
        }
        document.getElementById("kofiOverlay").style.display = "flex";
    };
    window.closeKofiWidget = function () {
        document.getElementById("kofiOverlay").style.display = "none";
    };

    window.openBmacWidget = function () {
        if (!navigator.onLine) {
            window.open("https://www.buymeacoffee.com/theyareme", "_blank", "noopener");
            return;
        }
        const frame = document.getElementById("bmacFrame");
        if (frame.getAttribute("src") === "about:blank") {
            frame.setAttribute("src", frame.getAttribute("data-src"));
        }
        document.getElementById("bmacOverlay").style.display = "flex";
    };
    window.closeBmacWidget = function () {
        document.getElementById("bmacOverlay").style.display = "none";
    };

    /* =========================================================================
       TOP-OF-PAGE INTERACTIVE PASSWORD & CAPTCHA NOTIFICATION POPUP
       ========================================================================= */
    window.TL.activeTopPromptKey = "";
    window.TL.dismissedTopPromptKeys = new Set();
    window.TL.lastPackagesCache = [];
    window.TL.lastStagedPromptsCache = [];

    function evaluateTopInteractionPopup(packages, stagedPrompts, forceShowKey = "") {
        window.TL.lastPackagesCache = packages || [];
        window.TL.lastStagedPromptsCache = stagedPrompts || [];

        const banner = document.getElementById("topInteractionPopup");
        if (!banner) return;

        if (forceShowKey) {
            window.TL.dismissedTopPromptKeys.delete(forceShowKey);
        }

        // Priority 1: Active DownloadPackages waiting for password or CAPTCHA
        let candidate = null;
        for (const p of window.TL.lastPackagesCache) {
            if (p.status === "waiting_password" || p.status === "waiting_captcha") {
                const key = `pkg:${p.id}:${p.status}`;
                if (!window.TL.dismissedTopPromptKeys.has(key)) {
                    const firstItem = (p.items && p.items[0]) || {};
                    const firstUrl = firstItem.url || "";
                    candidate = {
                        key,
                        source: "pkg",
                        id: p.id,
                        pluginId: firstItem.plugin_id || "",
                        kind: p.status === "waiting_password" ? "password" : "captcha",
                        title: p.name,
                        url: firstUrl,
                        message: p.error_message || "User interaction required to proceed."
                    };
                    break;
                }
            }
        }

        // Priority 2: Staged LinkGrabber items needing password, YouTube auth, or webpage security verification
        // (Do NOT pop up the global top banner for normal staged filehoster mirrors before the user starts them.)
        if (!candidate) {
            for (const lg of window.TL.lastStagedPromptsCache) {
                const isCrawlBlockedPage =
                    lg.availability === "captcha_required" &&
                    (lg.plugin_id === "generic_page_scraper" ||
                        lg.plugin_name === "Protected Download" ||
                        lg.plugin_name === "Protected Webpage");
                const isLgYoutubeBot =
                    lg.availability === "captcha_required" &&
                    (lg.plugin_id === "ytdlp_media" || /youtube|youtu\.be|cookies\.txt|not a bot/i.test(`${lg.url || ""} ${lg.status_note || ""}`));
                if ((lg.availability === "password_required" && !lg.has_password) || isCrawlBlockedPage || isLgYoutubeBot) {
                    const key = `lg:${lg.id}:${lg.availability}`;
                    if (!window.TL.dismissedTopPromptKeys.has(key)) {
                        candidate = {
                            key,
                            source: "lg",
                            id: lg.id,
                            pluginId: lg.plugin_id || "",
                            isCrawlBlockedPage,
                            kind: lg.availability === "password_required" ? "password" : "captcha",
                            title: `${lg.package_name} (${lg.filename})`,
                            url: lg.url || "",
                            message: lg.status_note || "Password or verification required."
                        };
                        break;
                    }
                }
            }
        }

        if (!candidate) {
            window.TL.activeTopPromptKey = "";
            banner.style.display = "none";
            banner.innerHTML = "";
            return;
        }

        // Preserve focus & user typing if the exact same prompt is already rendered
        if (window.TL.activeTopPromptKey === candidate.key && banner.style.display !== "none") {
            return;
        }

        window.TL.activeTopPromptKey = candidate.key;
        banner.className = `top-interaction-popup kind-${candidate.kind}`;
        banner.style.display = "flex";

        if (candidate.kind === "password") {
            const actionLabel = candidate.source === "pkg" ? "Unlock &amp; Start" : "Unlock Share";
            banner.innerHTML = `
                <div style="display:flex;align-items:center;gap:10px;min-width:220px;flex:1;">
                    <span style="font-size:1.25rem;">🔒</span>
                    <div>
                        <div style="font-weight:800;font-size:0.88rem;color:var(--accent-amber);">
                            Password Required: <span class="mono" style="color:var(--text-primary);">${esc(candidate.title)}</span>
                        </div>
                        <div style="font-size:0.77rem;color:var(--text-secondary);">${esc(candidate.message)}</div>
                    </div>
                </div>
                <form onsubmit="event.preventDefault(); submitTopPopupPassword('${candidate.source}', ${candidate.id}, '${esc(candidate.key)}');"
                      style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    <input type="password" id="topPromptPasswordInput" class="form-input" style="width:220px;padding:6px 10px;font-size:0.82rem;"
                           placeholder="Enter share / link password..." required>
                    <button type="submit" id="btnTopPromptSubmit" class="btn btn-primary btn-sm">${actionLabel}</button>
                    <button type="button" class="btn btn-sm" onclick="dismissTopInteractionPopup('${esc(candidate.key)}')">Dismiss</button>
                </form>
            `;
            setTimeout(() => {
                const inp = document.getElementById("topPromptPasswordInput");
                if (inp) inp.focus();
            }, 30);
        } else {
            const isYoutubeBot = candidate.pluginId === "ytdlp_media" || /youtube|youtu\.be|cookies\.txt|not a bot/i.test(`${candidate.url} ${candidate.message}`);
            const isLgCrawlBlock = candidate.source === "lg" && Boolean(candidate.isCrawlBlockedPage) && !isYoutubeBot;
            const headingLabel = isYoutubeBot
                ? "YouTube Tor Exit Authentication Needed"
                : (isLgCrawlBlock
                    ? "Webpage Security Check Blocked Link Extraction"
                    : "CAPTCHA / Human Verification Needed");
            const subMsg = isLgCrawlBlock
                ? `${candidate.message} Verify this page in the Tor popup to extract all download links, or rotate Tor exit.`
                : candidate.message;
            banner.innerHTML = `
                <div style="display:flex;align-items:center;gap:10px;min-width:220px;flex:1;">
                    <span style="font-size:1.25rem;">${isYoutubeBot ? "🍪" : "🛡️"}</span>
                    <div>
                        <div style="font-weight:800;font-size:0.88rem;color:var(--accent-purple);">
                            ${headingLabel}:
                            <span class="mono" style="color:var(--text-primary);">${esc(candidate.title)}</span>
                        </div>
                        <div style="font-size:0.77rem;color:var(--text-secondary);">${esc(subMsg)}</div>
                    </div>
                </div>
                <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
                    ${candidate.source === "pkg"
                        ? `<button type="button" class="btn btn-sm btn-primary" onclick="openCaptchaSolveModal(${candidate.id}, '${esc(candidate.key)}')">🛡️ Solve Captcha Now</button>`
                        : (isLgCrawlBlock
                            ? `<button type="button" class="btn btn-sm btn-primary" onclick="openLinkGrabberVerifyModal(${candidate.id}, '${esc(candidate.key)}')">🛡️ Verify Page &amp; Extract Links</button>`
                            : (isYoutubeBot
                                ? `<label class="btn btn-sm btn-primary" style="cursor:pointer;" title="Upload Netscape cookies.txt (encrypted in your personal vault) and resume immediately">
                                       🍪 Upload cookies.txt &amp; Resume
                                       <input type="file" accept=".txt" style="display:none;" onchange="uploadYoutubeCookiesAndRetry(this, '${candidate.source}', ${candidate.id}, '${esc(candidate.key)}')">
                                   </label>`
                                : ""))}
                    ${window.TL.user && window.TL.user.is_admin
                        ? `<button type="button" class="btn btn-sm" onclick="rotateCircuitAndRetryPrompt('${candidate.source}', ${candidate.id}, '${esc(candidate.key)}')">⚡ Rotate Tor Exit &amp; Retry</button>`
                        : ""}
                    <button type="button" class="btn btn-sm btn-success" onclick="retryTopCaptchaItem('${candidate.source}', ${candidate.id}, '${esc(candidate.key)}')">${isLgCrawlBlock ? "↻ Re-Crawl" : "↻ Retry"}</button>
                    <button type="button" class="btn btn-sm" onclick="dismissTopInteractionPopup('${esc(candidate.key)}')">Dismiss</button>
                </div>
            `;
        }
    }

    /* =========================================================================
       INTERACTIVE HUMAN-IN-THE-LOOP CAPTCHA SOLVE MODAL
       ========================================================================= */
    window.TL.captchaModalPkgId = null;
    window.TL.captchaModalLgId = null;
    window.TL.captchaModalSource = "pkg";
    window.TL.captchaModalTopKey = "";
    window.TL.captchaExpiryTimer = null;

    function stopCaptchaExpiryTimer() {
        if (window.TL.captchaExpiryTimer) {
            clearInterval(window.TL.captchaExpiryTimer);
            window.TL.captchaExpiryTimer = null;
        }
    }

    function renderCaptchaChallengePayload(challenge) {
        const loadingEl = document.getElementById("captchaModalLoading");
        const imgPane = document.getElementById("captchaImagePane");
        const widgetPane = document.getElementById("captchaWidgetPane");
        const errBox = document.getElementById("captchaModalError");
        if (loadingEl) loadingEl.style.display = "none";
        if (errBox) errBox.style.display = "none";
        stopCaptchaExpiryTimer();

        if ((challenge.challenge_type === "image_text" || challenge.challenge_type === "image") && challenge.image_data_uri) {
            widgetPane.style.display = "none";
            imgPane.style.display = "block";
            document.getElementById("captchaModalImg").src = challenge.image_data_uri;
            document.getElementById("captchaModalPrompt").textContent = challenge.prompt_text || "Type the verification characters shown in the image above:";
            const inp = document.getElementById("captchaAnswerInput");
            if (inp) {
                inp.value = "";
                setTimeout(() => inp.focus(), 30);
            }
            const expBadge = document.getElementById("captchaModalExpiry");
            let remaining = Math.max(0, Number(challenge.expires_in_sec ?? challenge.expires_in_seconds ?? 300));
            const paintExp = () => {
                if (!expBadge) return;
                expBadge.textContent = remaining > 0 ? `Expires in ${remaining}s` : "Expired — Refresh";
                expBadge.className = "badge-pill mono " + (remaining > 45 ? "badge-amber" : "badge-red");
            };
            paintExp();
            window.TL.captchaExpiryTimer = setInterval(() => {
                remaining = Math.max(0, remaining - 1);
                paintExp();
                if (remaining <= 0) stopCaptchaExpiryTimer();
            }, 1000);
        } else {
            imgPane.style.display = "none";
            widgetPane.style.display = "block";
            const isLgCrawl = challenge.mode === "linkgrabber_crawl";
            const titleEl = document.getElementById("captchaModalTitle");
            if (titleEl) titleEl.textContent = isLgCrawl ? "Verify Blocked Webpage to Extract Links" : "Solve Verification Challenge";
            document.getElementById("captchaWidgetProviderBadge").textContent = challenge.provider_label || "Human Verification";
            document.getElementById("captchaWidgetPrompt").textContent = challenge.prompt_text || "This hoster requires browser human verification.";

            const openLink = document.getElementById("captchaWidgetOpenUrl");
            const torBtn = document.getElementById("btnCaptchaOpenTorBrowser");
            const unlockedForm = document.getElementById("captchaUnlockedUrlForm");
            const unlockedInp = document.getElementById("captchaUnlockedUrlInput");
            const extReadyBox = document.getElementById("captchaExtReadyBox");
            const extReadyDesc = document.getElementById("captchaExtReadyDesc");
            const extPopupBtn = document.getElementById("btnCaptchaExtPopup");
            const extInstallBox = document.getElementById("captchaExtInstallBox");
            const settingsVaultBtn = document.getElementById("btnCaptchaSettingsVault");
            const retryBtn = document.getElementById("btnCaptchaRetry");
            if (unlockedInp) unlockedInp.value = "";
            if (unlockedForm) unlockedForm.style.display = isLgCrawl ? "none" : "flex";
            if (settingsVaultBtn) settingsVaultBtn.style.display = isLgCrawl ? "none" : "inline-flex";
            if (retryBtn) retryBtn.textContent = isLgCrawl ? "↻ Re-Crawl Page" : "↻ Retry Download";
            if (extReadyDesc) {
                extReadyDesc.textContent = isLgCrawl
                    ? "Opens a Tor-routed popup to complete Cloudflare / security verification, then automatically extracts all links into LinkGrabber."
                    : "Opens a clean CAPTCHA-only popup and automatically starts your download once solved.";
            }
            if (extPopupBtn) {
                extPopupBtn.textContent = isLgCrawl ? "🛡️ Verify Page in Tor Popup" : "🛡️ Open CAPTCHA-Only Popup";
            }
            window.TL.captchaModalSourceUrl = challenge.source_url || "";
            window.TL.captchaModalChallenge = challenge;

            const hasExt = Boolean(window.TL.companionExtReady || document.documentElement.dataset.tlExtensionReady);
            if (extReadyBox) extReadyBox.style.display = (hasExt && challenge.source_url) ? "block" : "none";
            if (extInstallBox) extInstallBox.style.display = (!hasExt && challenge.source_url) ? "block" : "none";

            if (openLink) {
                if (challenge.source_url && !isLgCrawl) {
                    openLink.href = challenge.source_url;
                    openLink.style.display = "inline-flex";
                } else {
                    openLink.style.display = "none";
                }
            }
            if (torBtn) {
                torBtn.style.display = challenge.source_url ? "inline-flex" : "none";
            }
            const isYt = challenge.challenge_type === "youtube_auth" || Boolean(challenge.is_youtube);
            const ytWrap = document.getElementById("captchaWidgetCookiesWrap");
            if (ytWrap) ytWrap.style.display = isYt ? "inline-flex" : "none";
            const rotBtn = document.getElementById("btnCaptchaRotateTor");
            if (rotBtn) rotBtn.style.display = (window.TL.user && window.TL.user.is_admin) ? "inline-flex" : "none";
        }
    }

    function _canAutoLaunchExtension(ch) {
        const hasExt = Boolean(window.TL.companionExtReady || document.documentElement.dataset.tlExtensionReady);
        const isInlineImage = Boolean(ch && (ch.challenge_type === "image_text" || ch.challenge_type === "image") && ch.image_data_uri);
        return Boolean(hasExt && ch && !isInlineImage && ch.source_url && ch.extension_token && ch.callback_url);
    }

    window.openCaptchaSolveModal = async function (pkgId, topKey = "", itemId = null) {
        const modal = document.getElementById("captchaSolveModal");
        if (!modal) return;
        window.TL.captchaModalSource = "pkg";
        window.TL.captchaModalPkgId = pkgId;
        window.TL.captchaModalLgId = null;
        window.TL.captchaModalTopKey = topKey || `pkg:${pkgId}:waiting_captcha`;

        const pkg = (window.TL.lastPackagesCache || []).find((p) => p.id === pkgId);
        document.getElementById("captchaModalPkgSubtitle").textContent = pkg ? pkg.name : `Package #${pkgId}`;
        document.getElementById("captchaModalLoading").style.display = "block";
        document.getElementById("captchaImagePane").style.display = "none";
        document.getElementById("captchaWidgetPane").style.display = "none";
        document.getElementById("captchaModalError").style.display = "none";

        const hasExt = Boolean(window.TL.companionExtReady || document.documentElement.dataset.tlExtensionReady);
        let loadToast = null;
        if (hasExt) {
            loadToast = showProgressToast("🛡️ Opening CAPTCHA challenge in Companion Extension...");
        } else {
            modal.style.display = "flex";
            if (window.renderIcons) window.renderIcons(modal);
        }

        try {
            const qs = itemId ? `?item_id=${encodeURIComponent(itemId)}` : "";
            const { data } = await apiFetch(`/api/downloads/package/${pkgId}/challenge${qs}`);
            if (loadToast) loadToast.dismiss();
            if (!data.ok || !data.challenge) {
                showToast(data.error || "Could not load CAPTCHA challenge.", "error");
                closeCaptchaSolveModal();
                return;
            }
            renderCaptchaChallengePayload(data.challenge);
            if (_canAutoLaunchExtension(data.challenge)) {
                launchCompanionCaptchaPopup();
                return;
            }
            modal.style.display = "flex";
            if (window.renderIcons) window.renderIcons(modal);
        } catch (err) {
            if (loadToast) loadToast.dismiss();
            showToast(err.message || "Failed to fetch CAPTCHA challenge.", "error");
            closeCaptchaSolveModal();
        }
    };

    window.openLinkGrabberVerifyModal = async function (lgId, topKey = "") {
        const modal = document.getElementById("captchaSolveModal");
        if (!modal) return;
        window.TL.captchaModalSource = "lg";
        window.TL.captchaModalPkgId = null;
        window.TL.captchaModalLgId = lgId;
        window.TL.captchaModalTopKey = topKey || `lg:${lgId}:captcha_required`;

        const lgItem = (window.TL.lgItemsCache || []).find((i) => i.id === lgId)
            || (window.TL.lastStagedPromptsCache || []).find((i) => i.id === lgId);
        document.getElementById("captchaModalPkgSubtitle").textContent = lgItem
            ? `${lgItem.package_name} — ${lgItem.url}`
            : `LinkGrabber Item #${lgId}`;
        document.getElementById("captchaModalLoading").style.display = "block";
        document.getElementById("captchaImagePane").style.display = "none";
        document.getElementById("captchaWidgetPane").style.display = "none";
        document.getElementById("captchaModalError").style.display = "none";

        const hasExt = Boolean(window.TL.companionExtReady || document.documentElement.dataset.tlExtensionReady);
        let loadToast = null;
        if (hasExt) {
            loadToast = showProgressToast("🛡️ Opening verification popup in Companion Extension...");
        } else {
            modal.style.display = "flex";
            if (window.renderIcons) window.renderIcons(modal);
        }

        try {
            const { data } = await apiFetch(`/api/linkgrabber/${lgId}/challenge`);
            if (loadToast) loadToast.dismiss();
            if (!data.ok || !data.challenge) {
                showToast(data.error || "Could not load webpage verification challenge.", "error");
                closeCaptchaSolveModal();
                return;
            }
            renderCaptchaChallengePayload(data.challenge);
            if (_canAutoLaunchExtension(data.challenge)) {
                launchCompanionCaptchaPopup();
                return;
            }
            modal.style.display = "flex";
            if (window.renderIcons) window.renderIcons(modal);
        } catch (err) {
            if (loadToast) loadToast.dismiss();
            showToast(err.message || "Failed to load webpage verification challenge.", "error");
            closeCaptchaSolveModal();
        }
    };

    window.closeCaptchaSolveModal = function () {
        stopCaptchaExpiryTimer();
        const modal = document.getElementById("captchaSolveModal");
        if (modal) modal.style.display = "none";
        window.TL.captchaModalPkgId = null;
        window.TL.captchaModalLgId = null;
    };

    window.submitCaptchaModalAnswer = async function () {
        const pkgId = window.TL.captchaModalPkgId;
        if (!pkgId) return;
        const inp = document.getElementById("captchaAnswerInput");
        const btn = document.getElementById("btnCaptchaSubmit");
        const errBox = document.getElementById("captchaModalError");
        const answer = (inp ? inp.value : "").trim();
        if (!answer) return;

        if (btn) btn.disabled = true;
        if (errBox) errBox.style.display = "none";
        try {
            const { data } = await apiFetch(`/api/downloads/package/${pkgId}/action`, {
                method: "POST",
                json: { action: "submit_captcha_answer", answer }
            });
            if (data.ok) {
                window.TL.dismissedTopPromptKeys.delete(window.TL.captchaModalTopKey);
                window.TL.activeTopPromptKey = "";
                showToast("✅ Verification accepted — starting download!", "success");
                closeCaptchaSolveModal();
                runSinglePoll();
                return;
            }
            if (data.retry_challenge || data.challenge) {
                renderCaptchaChallengePayload(data.retry_challenge || data.challenge);
            }
            if (errBox) {
                errBox.textContent = data.error || "Verification answer was not accepted. Please try again.";
                errBox.style.display = "block";
            }
        } catch (err) {
            if (errBox) {
                errBox.textContent = err.message || "Submission failed.";
                errBox.style.display = "block";
            }
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    window.refreshCaptchaModalChallenge = async function () {
        const pkgId = window.TL.captchaModalPkgId;
        if (!pkgId) return;
        closeCaptchaSolveModal();
        showToast("Requesting a fresh challenge over Tor...", "info");
        await pkgAction(pkgId, "retry");
    };

    window.retryFromCaptchaModal = async function () {
        const src = window.TL.captchaModalSource || "pkg";
        const targetId = src === "lg" ? window.TL.captchaModalLgId : window.TL.captchaModalPkgId;
        const key = window.TL.captchaModalTopKey;
        closeCaptchaSolveModal();
        if (targetId) await retryTopCaptchaItem(src, targetId, key);
    };

    // Companion Browser Extension Bridge Listener (CAPTCHA Popup Model)
    window.TL.companionExtReady = Boolean(document.documentElement.dataset.tlExtensionReady);
    window.addEventListener("message", (ev) => {
        if (ev.source !== window || !ev.data || typeof ev.data !== "object") return;
        if (ev.data.type === "TL_EXT_READY") {
            window.TL.companionExtReady = true;
            const readyBox = document.getElementById("captchaExtReadyBox");
            const instBox = document.getElementById("captchaExtInstallBox");
            if (readyBox && window.TL.captchaModalSourceUrl) readyBox.style.display = "block";
            if (instBox) instBox.style.display = "none";
        } else if (ev.data.type === "TL_EXT_OPEN_CAPTCHA_ACK") {
            if (!ev.data.ok) {
                if (window.TL.captchaExtProgressToast) {
                    window.TL.captchaExtProgressToast.dismiss();
                    window.TL.captchaExtProgressToast = null;
                }
                showToast(ev.data.error || "Companion Extension could not open popup — showing fallback options.", "error");
                const modal = document.getElementById("captchaSolveModal");
                if (modal && window.TL.captchaModalChallenge) {
                    modal.style.display = "flex";
                    if (window.renderIcons) window.renderIcons(modal);
                }
            }
        } else if (ev.data.type === "TL_EXT_CAPTCHA_DONE") {
            window.TL.dismissedTopPromptKeys.delete(window.TL.captchaModalTopKey);
            window.TL.activeTopPromptKey = "";
            const isLgDone = ev.data.mode === "linkgrabber_crawl" || Boolean(ev.data.lgItemId);
            const fallbackMsg = isLgDone
                ? "Page verified — links extracted into LinkGrabber!"
                : "CAPTCHA verified — starting download over Tor!";
            if (window.TL.captchaExtProgressToast) {
                window.TL.captchaExtProgressToast.resolve(
                    "✅ " + (ev.data.message || fallbackMsg),
                    "success"
                );
                window.TL.captchaExtProgressToast = null;
            } else {
                showToast("✅ " + (ev.data.message || fallbackMsg), "success");
            }
            closeCaptchaSolveModal();
            if (isLgDone) loadLinkGrabberItems();
            runSinglePoll();
        }
    });
    window.postMessage({ type: "TL_EXT_PING_PAGE" }, window.location.origin);

    window.launchCompanionCaptchaPopup = function () {
        const ch = window.TL.captchaModalChallenge;
        if (!ch || !ch.source_url || !ch.extension_token || !ch.callback_url) {
            showToast("Challenge metadata incomplete — click Refresh Challenge.", "error");
            return;
        }
        const isLgCrawl = ch.mode === "linkgrabber_crawl";
        if (window.TL.captchaExtProgressToast) {
            window.TL.captchaExtProgressToast.dismiss();
        }
        window.TL.captchaExtProgressToast = showProgressToast(
            isLgCrawl
                ? "🛡️ Waiting for webpage verification in Tor popup to extract links..."
                : "🛡️ Waiting for CAPTCHA completion in popup window..."
        );
        window.postMessage(
            {
                type: "TL_EXT_OPEN_CAPTCHA",
                mode: ch.mode || "download",
                lgItemId: ch.item_id || null,
                sourceUrl: ch.source_url,
                packageId: ch.package_id || ch.item_id || 0,
                packageName: ch.package_name || (isLgCrawl ? "Verify Webpage" : `Package #${ch.package_id}`),
                token: ch.extension_token,
                callbackUrl: ch.callback_url,
                rotateUrl: ch.rotate_url || "",
                torSocksHostHint: ch.tor_socks_host_hint || "",
                torSocksPortHint: ch.tor_socks_port_hint || 9052,
                bridgeRunning: ch.bridge_running !== false,
                currentExitIp: ch.current_exit_ip || ""
            },
            window.location.origin
        );
    };

    window.openChallengeInTorBrowser = function () {
        const target = window.TL.captchaModalSourceUrl || "";
        if (!target) return;
        closeCaptchaSolveModal();
        switchView("browser");
        if (typeof browserCreateTab === "function") {
            browserCreateTab(target);
        }
    };

    window.submitUnlockedUrlFromCaptchaModal = async function () {
        const pkgId = window.TL.captchaModalPkgId;
        const inp = document.getElementById("captchaUnlockedUrlInput");
        const btn = document.getElementById("btnCaptchaUnlockedSubmit");
        const unlockedUrl = (inp ? inp.value : "").trim();
        if (!pkgId) return;
        if (!/^https?:\/\//i.test(unlockedUrl)) {
            showToast("Please paste a valid http:// or https:// direct download URL.", "error");
            return;
        }
        if (btn) btn.disabled = true;
        try {
            const { data } = await apiFetch(`/api/downloads/package/${pkgId}/action`, {
                method: "POST",
                json: { action: "submit_unlocked_url", unlocked_url: unlockedUrl }
            });
            if (!data.ok) {
                showToast(data.error || "Could not start unlocked download.", "error");
                return;
            }
            window.TL.dismissedTopPromptKeys.delete(window.TL.captchaModalTopKey);
            window.TL.activeTopPromptKey = "";
            showToast("✅ Unlocked download link accepted — starting download over Tor!", "success");
            closeCaptchaSolveModal();
            runSinglePoll();
        } catch (err) {
            showToast(err.message || "Submission failed.", "error");
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    window.rotateTorAndRetryFromModal = async function () {
        const src = window.TL.captchaModalSource || "pkg";
        const targetId = src === "lg" ? window.TL.captchaModalLgId : window.TL.captchaModalPkgId;
        const key = window.TL.captchaModalTopKey;
        closeCaptchaSolveModal();
        if (targetId) await rotateCircuitAndRetryPrompt(src, targetId, key);
    };

    window.uploadYoutubeCookiesFromModal = async function (inputEl) {
        const pkgId = window.TL.captchaModalPkgId;
        const key = window.TL.captchaModalTopKey;
        closeCaptchaSolveModal();
        if (pkgId) await uploadYoutubeCookiesAndRetry(inputEl, "pkg", pkgId, key);
    };

    window.openSettingsVaultFromCaptchaModal = function () {
        closeCaptchaSolveModal();
        switchView("settings");
    };

    window.dismissTopInteractionPopup = function (key) {
        if (key) window.TL.dismissedTopPromptKeys.add(key);
        window.TL.activeTopPromptKey = "";
        const banner = document.getElementById("topInteractionPopup");
        if (banner) {
            banner.style.display = "none";
            banner.innerHTML = "";
        }
    };

    window.submitTopPopupPassword = async function (source, id, key) {
        const inp = document.getElementById("topPromptPasswordInput");
        const btn = document.getElementById("btnTopPromptSubmit");
        const pw = (inp ? inp.value : "").trim();
        if (!pw) return;
        if (btn) btn.disabled = true;

        try {
            if (source === "pkg") {
                const { data } = await apiFetch(`/api/downloads/package/${id}/action`, {
                    method: "POST",
                    json: { action: "provide_password", link_password: pw }
                });
                if (!data.ok) {
                    showToast(data.error || "Password rejected.", "error");
                    return;
                }
                window.TL.dismissedTopPromptKeys.delete(key);
                window.TL.activeTopPromptKey = "";
                showToast("🔓 Password accepted — starting download!", "success");
                runSinglePoll();
            } else {
                const { data } = await apiFetch(`/api/linkgrabber/${id}`, {
                    method: "PATCH",
                    json: { link_password: pw, reprobe_now: true }
                });
                if (!data.ok || (data.item && data.item.availability === "password_required")) {
                    showToast((data && data.error) || "Password was rejected by the remote share — please verify.", "error");
                    return;
                }
                window.TL.dismissedTopPromptKeys.delete(key);
                window.TL.activeTopPromptKey = "";
                showToast("🔓 Share unlocked & metadata updated in LinkGrabber!", "success");
                await loadLinkGrabberItems();
                runSinglePoll();
            }
        } finally {
            if (btn) btn.disabled = false;
        }
    };

    window.retryTopCaptchaItem = async function (source, id, key) {
        window.TL.dismissedTopPromptKeys.delete(key);
        window.TL.activeTopPromptKey = "";
        if (source === "pkg") {
            await pkgAction(id, "retry");
        } else {
            await apiFetch("/api/linkgrabber/reprobe", { method: "POST", json: { item_ids: [id] } });
            await loadLinkGrabberItems();
            runSinglePoll();
        }
    };

    window.rotateCircuitAndRetryPrompt = async function (source, id, key) {
        await triggerTorNewnym();
        await retryTopCaptchaItem(source, id, key);
    };

    window.uploadYoutubeCookiesAndRetry = async function (inputEl, source, id, key) {
        if (!inputEl.files || !inputEl.files[0]) return;
        try {
            const txt = (await inputEl.files[0].text()).trim();
            if (!txt) {
                showToast("Selected cookies.txt file is empty.", "error");
                return;
            }
            const { data } = await apiFetch("/api/settings/credentials", {
                method: "POST",
                json: {
                    provider: "youtube_cookies",
                    label: "YouTube cookies.txt",
                    secret: txt
                }
            });
            if (!data.ok) {
                showToast(data.error || "Could not save cookies.txt.", "error");
                return;
            }
            showToast("🍪 Encrypted cookies.txt saved — resuming YouTube download!", "success");
            await retryTopCaptchaItem(source, id, key);
        } catch (err) {
            showToast(err.message || "Failed to upload cookies.txt.", "error");
        } finally {
            inputEl.value = "";
        }
    };

    /* =========================================================================
       TOR BROWSER TAB (MULTI-TAB ZERO-LEAK PROXY VIEWPORT & CLIPBOARD BRIDGE)
       ========================================================================= */
    const MAX_BROWSER_TABS = 5;
    window.TL.browserInitialized = false;
    window.TL.browserTabs = [];
    window.TL.browserActiveTabId = null;
    window.TL.browserNextTabId = 1;
    window.TL.browserLinksCache = [];
    window.TL.browserLinksDrawerOpen = false;

    async function copyTextToClipboard(text, opts = {}) {
        const value = String(text || "").trim();
        if (!value) {
            showToast("Nothing to copy.", "info");
            return false;
        }
        let copied = false;
        if (navigator.clipboard && window.isSecureContext) {
            try {
                await navigator.clipboard.writeText(value);
                copied = true;
            } catch (_) {
                copied = false;
            }
        }
        if (!copied) {
            // Reliable fallback for HTTP LAN and browsers without Async Clipboard write permission
            const ta = document.createElement("textarea");
            ta.value = value;
            ta.setAttribute("readonly", "");
            ta.style.position = "fixed";
            ta.style.top = "-9999px";
            ta.style.left = "-9999px";
            ta.style.opacity = "0";
            document.body.appendChild(ta);
            ta.focus();
            ta.select();
            try {
                ta.setSelectionRange(0, value.length);
            } catch (_) { }
            try {
                copied = document.execCommand("copy");
            } catch (_) {
                copied = false;
            }
            ta.remove();
        }

        if (!opts.silent) {
            if (copied) {
                showToast(opts.toastMsg || "📋 Copied to clipboard!", "success");
            } else {
                showToast("Could not write to system clipboard automatically.", "error");
            }
        }

        // Seamless Clipboard Monitor bridge: if Clipboard: ON and text contains a URL, feed LinkGrabber
        if (opts.feedClipboardMonitor !== false && window.TL.clipboardMonitor && /https?:\/\//i.test(value)) {
            window.TL.lastClipboardSignature = value;
            ingestClipboardText(value, false);
        }
        return copied;
    }

    function getActiveBrowserTab() {
        return (window.TL.browserTabs || []).find((t) => t.id === window.TL.browserActiveTabId) || null;
    }

    function closeBrowserContextMenu() {
        const menu = document.getElementById("browserContextMenu");
        if (menu) {
            menu.style.display = "none";
            menu.innerHTML = "";
        }
    }

    function syncBrowserToolbar() {
        const tab = getActiveBrowserTab();
        const urlInput = document.getElementById("browserUrlInput");
        const btnBack = document.getElementById("btnBrowserBack");
        const btnFwd = document.getElementById("btnBrowserForward");
        const btnCopyUrl = document.getElementById("btnBrowserCopyUrl");
        const btnCopySel = document.getElementById("btnBrowserCopySelection");
        const loadBar = document.getElementById("browserLoadingBar");
        const startHome = document.getElementById("browserStartHome");
        const modeSel = document.getElementById("browserSecurityMode");

        if (!tab) return;
        if (urlInput && document.activeElement !== urlInput) {
            urlInput.value = tab.url || "";
        }
        if (btnBack) btnBack.disabled = tab.historyIndex <= 0;
        if (btnFwd) btnFwd.disabled = tab.historyIndex < 0 || tab.historyIndex >= tab.history.length - 1;
        if (btnCopyUrl) btnCopyUrl.disabled = !tab.url;
        const btnGrab = document.getElementById("btnBrowserGrabPage");
        if (btnGrab) btnGrab.disabled = !tab.url;
        if (btnCopySel) {
            const hasSel = Boolean(tab.selectionText && tab.selectionText.length > 0);
            btnCopySel.disabled = !hasSel;
            btnCopySel.classList.toggle("btn-primary", hasSel);
        }
        if (loadBar) loadBar.style.display = tab.loading ? "block" : "none";
        if (startHome) startHome.style.display = (!tab.url && !tab.loading) ? "flex" : "none";

        if (modeSel) {
            const activeMode = getBrowserSecurityMode();
            if (modeSel.value !== activeMode) modeSel.value = activeMode;
            modeSel.classList.remove("mode-safest", "mode-medium", "mode-clearnet");
            if (tab.viaTor === false) {
                modeSel.classList.add("mode-clearnet");
                modeSel.title = "Warning: Current page was NOT routed over Tor";
            } else if (activeMode === "medium") {
                modeSel.classList.add("mode-medium");
                modeSel.title = tab.exitIp
                    ? `Medium (JS Proxied via Tor • Exit ${tab.exitIp}) — scripts isolated in opaque sandbox`
                    : "Medium (JS Proxied via Tor) — scripts isolated in opaque sandbox";
            } else {
                modeSel.classList.add("mode-safest");
                modeSel.title = tab.exitIp
                    ? `Safest (No JS • Exit ${tab.exitIp}) — maximum privacy`
                    : "Safest (No JS) — remote JavaScript disabled";
            }
        }
    }

    const BROWSER_SECURITY_STORAGE_KEY = "tl_browser_security_mode";

    function getBrowserSecurityMode() {
        try {
            const saved = localStorage.getItem(BROWSER_SECURITY_STORAGE_KEY);
            if (saved === "medium" || saved === "safest") return saved;
        } catch (_) { }
        return "safest";
    }

    function applySandboxForMode(iframe, mode) {
        if (!iframe) return;
        const desired = mode === "medium" ? "allow-scripts allow-forms" : "allow-same-origin allow-forms";
        if (iframe.getAttribute("sandbox") !== desired) {
            iframe.setAttribute("sandbox", desired);
        }
    }

    window.browserSetSecurityMode = function (rawMode) {
        const mode = rawMode === "medium" ? "medium" : "safest";
        try {
            localStorage.setItem(BROWSER_SECURITY_STORAGE_KEY, mode);
        } catch (_) { }
        (window.TL.browserTabs || []).forEach((t) => {
            applySandboxForMode(t.iframeEl, mode);
            t._boundDoc = null;
        });
        syncBrowserToolbar();
        const active = getActiveBrowserTab();
        if (active && active.url) {
            browserNavigate(active.url, { skipHistoryPush: true });
        }
        showToast(
            mode === "medium"
                ? "⚡ Tor Browser set to Medium (JS Proxied & Sandboxed)"
                : "🧅 Tor Browser set to Safest (No JS)",
            mode === "medium" ? "info" : "success"
        );
    };

    function renderBrowserTabsBar() {
        const list = document.getElementById("browserTabList");
        const btnNew = document.getElementById("btnBrowserNewTab");
        if (!list) return;
        list.innerHTML = window.TL.browserTabs.map((t) => {
            const activeCls = t.id === window.TL.browserActiveTabId ? " active" : "";
            const title = t.title || (t.url ? t.url : "New Tab");
            return `<div class="browser-tab-pill${activeCls}" role="tab" aria-selected="${t.id === window.TL.browserActiveTabId}" data-browser-tab-select="${t.id}" title="${esc(t.url || title)}">
                <span class="browser-tab-title">${t.loading ? "⏳ " : ""}${esc(title)}</span>
                <button type="button" class="browser-tab-close" data-browser-tab-close="${t.id}" title="Close tab">&times;</button>
            </div>`;
        }).join("");
        if (btnNew) btnNew.disabled = window.TL.browserTabs.length >= MAX_BROWSER_TABS;
    }

    function executeBrowserContextAction(act, val) {
        closeBrowserContextMenu();
        if (act === "copy-sel") copyTextToClipboard(val, { toastMsg: "📋 Selected text copied to clipboard!" });
        else if (act === "copy-analyze-lg") browserCopyAndAnalyzeLink(val);
        else if (act === "copy-link") copyTextToClipboard(val, { toastMsg: "📋 Link URL copied to clipboard!" });
        else if (act === "copy-img") copyTextToClipboard(val, { toastMsg: "📋 Image URL copied to clipboard!" });
        else if (act === "copy-page") copyTextToClipboard(val, { toastMsg: "📋 Page URL copied to clipboard!" });
        else if (act === "send-lg") browserSendToLinkGrabber(val);
        else if (act === "open-tab") browserCreateTab(val);
        else if (act === "reload") browserReloadTab();
    }

    function showBrowserContextMenu(clientX, clientY, ctx) {
        const menu = document.getElementById("browserContextMenu");
        if (!menu) return;
        // Portal menu onto document.body so no ancestor overflow/transform/stacking context clips or blocks clicks
        if (menu.parentNode !== document.body) {
            document.body.appendChild(menu);
        }
        const items = [];
        if (ctx.selectionText) {
            items.push({ action: "copy-sel", label: "📋 Copy Selected Text", value: ctx.selectionText });
        }
        if (ctx.linkUrl) {
            items.push({ action: "copy-analyze-lg", label: "⚡ Copy Link & Analyze in LinkGrabber", value: ctx.linkUrl });
            items.push({ action: "copy-link", label: "🔗 Copy Link Address", value: ctx.linkUrl });
            items.push({ action: "send-lg", label: "➕ Send Link to LinkGrabber", value: ctx.linkUrl });
            items.push({ action: "open-tab", label: "🗂️ Open Link in New Tab", value: ctx.linkUrl });
        }
        if (ctx.imgUrl) {
            items.push({ action: "copy-img", label: "🖼️ Copy Image URL", value: ctx.imgUrl });
        }
        if (items.length) {
            items.push({ divider: true });
        }
        if (ctx.pageUrl) {
            items.push({ action: "copy-page", label: "📋 Copy Current Page URL", value: ctx.pageUrl });
        }
        items.push({ action: "reload", label: "↻ Reload Page via Tor", value: "" });

        menu.innerHTML = "";
        items.forEach((it) => {
            if (it.divider) {
                const div = document.createElement("div");
                div.className = "browser-ctx-divider";
                menu.appendChild(div);
                return;
            }
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "browser-ctx-item";
            btn.setAttribute("data-browser-ctx-action", it.action);
            btn.setAttribute("data-browser-ctx-val", it.value || "");
            btn.textContent = it.label;
            btn.addEventListener("click", (ev) => {
                ev.preventDefault();
                ev.stopPropagation();
                executeBrowserContextAction(it.action, it.value || "");
            });
            menu.appendChild(btn);
        });

        menu.style.display = "flex";
        const mw = menu.offsetWidth || 230;
        const mh = menu.offsetHeight || 180;
        const left = Math.max(8, Math.min(clientX, window.innerWidth - mw - 10));
        const top = Math.max(8, Math.min(clientY, window.innerHeight - mh - 10));
        menu.style.left = `${left}px`;
        menu.style.top = `${top}px`;
    }

    function attachBrowserIframeBridge(tab, iframe) {
        let doc = null;
        try {
            doc = iframe.contentDocument;
        } catch (_) {
            doc = null;
        }
        if (!doc) return;
        // Bind exactly once per document (the watcher and the load event may both call this)
        if (doc === tab._boundDoc) return;
        let docHref = "";
        try { docHref = doc.location ? doc.location.href : ""; } catch (_) { docHref = ""; }
        if (!docHref || docHref === "about:blank") return;
        tab._boundDoc = doc;

        tab.loading = false;
        tab.selectionText = "";

        if (doc) {
            const metaVal = (name) => {
                const el = doc.querySelector(`meta[name="${name}"]`);
                return el ? (el.getAttribute("content") || "") : "";
            };
            const finalUrl = metaVal("tl-final-url");
            const pageTitle = metaVal("tl-page-title") || doc.title || "";
            const viaTorMeta = metaVal("tl-via-tor");
            const exitIp = metaVal("tl-exit-ip");

            if (finalUrl) {
                tab.url = finalUrl;
                if (tab._pendingPushHistory !== false) {
                    const curAtIdx = tab.history[tab.historyIndex];
                    if (curAtIdx !== finalUrl) {
                        tab.history = tab.history.slice(0, tab.historyIndex + 1);
                        tab.history.push(finalUrl);
                        tab.historyIndex = tab.history.length - 1;
                    }
                }
            }
            tab._pendingPushHistory = true;
            if (pageTitle) tab.title = pageTitle;
            if (viaTorMeta !== "") tab.viaTor = viaTorMeta === "1";
            tab.exitIp = exitIp;

            // Track text selection cleanly for Copy Selection button & Ctrl+C
            doc.addEventListener("selectionchange", () => {
                try {
                    const sel = doc.getSelection ? doc.getSelection().toString().trim() : "";
                    tab.selectionText = sel;
                    if (tab.id === window.TL.browserActiveTabId) syncBrowserToolbar();
                } catch (_) { }
            });

            // Intercept native Ctrl+C inside proxied page for toast + Clipboard Monitor auto-feed
            doc.addEventListener("copy", () => {
                try {
                    const sel = doc.getSelection ? doc.getSelection().toString().trim() : "";
                    if (sel) {
                        showToast("📋 Copied selection to clipboard!", "success");
                        if (window.TL.clipboardMonitor && /https?:\/\//i.test(sel)) {
                            window.TL.lastClipboardSignature = sel;
                            ingestClipboardText(sel, false);
                        }
                    }
                } catch (_) { }
            });

            // Custom TorLoader glassmorphism right-click context menu (copies REAL un-proxied URLs!)
            doc.addEventListener("contextmenu", (ev) => {
                ev.preventDefault();
                const rect = iframe.getBoundingClientRect();
                const rawTarget = ev.target && ev.target.nodeType === 3 ? ev.target.parentElement : ev.target;
                let linkUrl = "";
                const linkEl = rawTarget && rawTarget.closest ? rawTarget.closest("[data-tl-orig-href], a[href]") : null;
                if (linkEl) {
                    linkUrl = linkEl.getAttribute("data-tl-orig-href") || "";
                    if (!linkUrl) {
                        const rawHref = linkEl.getAttribute("href") || "";
                        if (rawHref.startsWith("/api/browser/render?")) {
                            try {
                                linkUrl = new URL(rawHref, window.location.origin).searchParams.get("url") || "";
                            } catch (_) { linkUrl = ""; }
                        } else if (/^https?:\/\//i.test(rawHref)) {
                            linkUrl = rawHref;
                        }
                    }
                }
                const imgEl = rawTarget && rawTarget.closest ? rawTarget.closest("img[data-tl-orig-src]") : null;
                const sel = doc.getSelection ? doc.getSelection().toString().trim() : "";
                showBrowserContextMenu(rect.left + ev.clientX, rect.top + ev.clientY, {
                    selectionText: sel,
                    linkUrl,
                    imgUrl: imgEl ? (imgEl.getAttribute("data-tl-orig-src") || "") : "",
                    pageUrl: tab.url || ""
                });
            });

            // Handle clicks inside iframe: TorLoader card actions, Ctrl+Click new tab, loading indicator
            doc.addEventListener("click", (ev) => {
                closeBrowserContextMenu();
                const rawTarget = ev.target && ev.target.nodeType === 3 ? ev.target.parentElement : ev.target;
                const target = rawTarget && rawTarget.closest ? rawTarget : null;
                if (!target) return;

                const actionBtn = target.closest("[data-tl-send-lg], [data-tl-quick-dl], [data-tl-copy-url], [data-tl-open-tor-modal], [data-tl-reload]");
                if (actionBtn) {
                    ev.preventDefault();
                    if (actionBtn.hasAttribute("data-tl-send-lg")) {
                        browserSendToLinkGrabber(actionBtn.getAttribute("data-tl-send-lg"));
                    } else if (actionBtn.hasAttribute("data-tl-quick-dl")) {
                        browserQuickDownload(actionBtn.getAttribute("data-tl-quick-dl"));
                    } else if (actionBtn.hasAttribute("data-tl-copy-url")) {
                        copyTextToClipboard(actionBtn.getAttribute("data-tl-copy-url"), { toastMsg: "📋 Direct URL copied to clipboard!" });
                    } else if (actionBtn.hasAttribute("data-tl-open-tor-modal")) {
                        openTorModal();
                    } else if (actionBtn.hasAttribute("data-tl-reload")) {
                        browserReloadTab();
                    }
                    return;
                }

                const anchor = target.closest("a[data-tl-orig-href]");
                if (anchor) {
                    const origUrl = anchor.getAttribute("data-tl-orig-href") || "";
                    if (ev.ctrlKey || ev.metaKey || ev.button === 1) {
                        ev.preventDefault();
                        if (origUrl) browserCreateTab(origUrl);
                        return;
                    }
                    tab.loading = true;
                    tab._pendingPushHistory = true;
                    renderBrowserTabsBar();
                    if (tab.id === window.TL.browserActiveTabId) syncBrowserToolbar();
                }
            });

            doc.addEventListener("auxclick", (ev) => {
                if (ev.button !== 1) return;
                const anchor = ev.target && ev.target.closest ? ev.target.closest("a[data-tl-orig-href]") : null;
                if (anchor) {
                    ev.preventDefault();
                    const origUrl = anchor.getAttribute("data-tl-orig-href") || "";
                    if (origUrl) browserCreateTab(origUrl);
                }
            });

            doc.addEventListener("submit", () => {
                tab.loading = true;
                tab._pendingPushHistory = true;
                renderBrowserTabsBar();
                if (tab.id === window.TL.browserActiveTabId) syncBrowserToolbar();
            });

            doc.addEventListener("keydown", (ev) => {
                if (ev.key === "Escape") closeBrowserContextMenu();
            });
        }

        renderBrowserTabsBar();
        if (tab.id === window.TL.browserActiveTabId) {
            syncBrowserToolbar();
            if (window.TL.browserLinksDrawerOpen) loadBrowserPageLinks();
        }
    }

    function startBrowserFrameWatcher() {
        if (window.TL.browserWatcherTimer) return;
        // The iframe `load` event also waits for every image/stylesheet fetched through the slow Tor
        // asset proxy. Bind history, selection, clipboard and the context menu as soon as each new
        // document is parsed instead, so Back/Forward and right-click work while the page still loads.
        window.TL.browserWatcherTimer = setInterval(() => {
            (window.TL.browserTabs || []).forEach((t) => {
                if (!t.iframeEl) return;
                let d = null;
                try { d = t.iframeEl.contentDocument; } catch (_) { d = null; }
                if (!d || d === t._boundDoc) return;
                let ready = false;
                try {
                    ready = d.readyState !== "loading" || Boolean(d.querySelector('meta[name="tl-final-url"]'));
                } catch (_) { ready = false; }
                if (ready) attachBrowserIframeBridge(t, t.iframeEl);
            });
        }, 120);
    }

    function consumeBrowserOpenUrlParam() {
        // Hand-off for links opened with the native browser menu ("Open link in new tab"): the server
        // redirects those to /browser?open_url=<url> so they land in a Tor Browser tab, never a raw tab.
        let target = "";
        try {
            target = new URLSearchParams(window.location.search).get("open_url") || "";
        } catch (_) { target = ""; }
        if (!target) return false;
        try {
            window.history.replaceState({ view: "browser" }, "", "/browser");
        } catch (_) { }
        const active = getActiveBrowserTab();
        if (active && !active.url && !active.loading) browserNavigate(target);
        else browserCreateTab(target);
        return true;
    }

    function initBrowserView() {
        if (!window.TL.browserInitialized) {
            window.TL.browserInitialized = true;
            // Handle postMessage events from opaque-origin Medium (JS Proxied) mode iframes
            window.addEventListener("message", (ev) => {
                const msg = ev && ev.data;
                if (!msg || typeof msg !== "object" || typeof msg.type !== "string" || !msg.type.startsWith("TL_BROWSER_")) {
                    return;
                }
                const tab = (window.TL.browserTabs || []).find((t) => t.iframeEl && t.iframeEl.contentWindow === ev.source);
                if (!tab) return;

                if (msg.type === "TL_BROWSER_PAGE_META") {
                    tab.loading = false;
                    if (msg.url) {
                        tab.url = String(msg.url);
                        if (tab._pendingPushHistory !== false) {
                            const curAtIdx = tab.history[tab.historyIndex];
                            if (curAtIdx !== tab.url) {
                                tab.history = tab.history.slice(0, tab.historyIndex + 1);
                                tab.history.push(tab.url);
                                tab.historyIndex = tab.history.length - 1;
                            }
                        }
                    }
                    tab._pendingPushHistory = true;
                    if (msg.title) tab.title = String(msg.title);
                    if (typeof msg.viaTor === "boolean") tab.viaTor = msg.viaTor;
                    if (typeof msg.exitIp === "string") tab.exitIp = msg.exitIp;
                    renderBrowserTabsBar();
                    if (tab.id === window.TL.browserActiveTabId) {
                        syncBrowserToolbar();
                        if (window.TL.browserLinksDrawerOpen) loadBrowserPageLinks();
                    }
                } else if (msg.type === "TL_BROWSER_SELECTION") {
                    tab.selectionText = String(msg.text || "");
                    if (tab.id === window.TL.browserActiveTabId) syncBrowserToolbar();
                } else if (msg.type === "TL_BROWSER_COPY") {
                    const sel = String(msg.text || "").trim();
                    if (sel) {
                        showToast("📋 Copied selection to clipboard!", "success");
                        if (window.TL.clipboardMonitor && /https?:\/\//i.test(sel)) {
                            window.TL.lastClipboardSignature = sel;
                            ingestClipboardText(sel, false);
                        }
                    }
                } else if (msg.type === "TL_BROWSER_CONTEXT_MENU" && tab.iframeEl) {
                    const rect = tab.iframeEl.getBoundingClientRect();
                    showBrowserContextMenu(rect.left + (Number(msg.x) || 0), rect.top + (Number(msg.y) || 0), {
                        selectionText: String(msg.selectionText || ""),
                        linkUrl: String(msg.linkUrl || ""),
                        imgUrl: String(msg.imgUrl || ""),
                        pageUrl: String(msg.pageUrl || tab.url || "")
                    });
                } else if (msg.type === "TL_BROWSER_OPEN_TAB" && msg.url) {
                    browserCreateTab(String(msg.url));
                } else if (msg.type === "TL_BROWSER_NAV_START") {
                    tab.loading = true;
                    tab._pendingPushHistory = true;
                    renderBrowserTabsBar();
                    if (tab.id === window.TL.browserActiveTabId) syncBrowserToolbar();
                } else if (msg.type === "TL_BROWSER_CLOSE_MENU") {
                    closeBrowserContextMenu();
                } else if (msg.type === "TL_BROWSER_ACTION") {
                    if (msg.action === "send_lg" && msg.value) browserSendToLinkGrabber(String(msg.value));
                    else if (msg.action === "quick_dl" && msg.value) browserQuickDownload(String(msg.value));
                    else if (msg.action === "copy_url" && msg.value) copyTextToClipboard(String(msg.value), { toastMsg: "📋 Direct URL copied to clipboard!" });
                    else if (msg.action === "open_tor_modal") openTorModal();
                    else if (msg.action === "reload") browserReloadTab();
                }
            });
            if (!window.TL.browserTabs.length) {
                browserCreateTab("");
            }
        }
        startBrowserFrameWatcher();
        consumeBrowserOpenUrlParam();
        renderBrowserTabsBar();
        syncBrowserToolbar();
        if (window.renderIcons) window.renderIcons(document.getElementById("view-browser"));
    }

    window.browserCreateTab = function (initialUrl = "") {
        if (window.TL.browserTabs.length >= MAX_BROWSER_TABS) {
            showToast(`Maximum ${MAX_BROWSER_TABS} Tor Browser tabs reached. Close a tab first.`, "info");
            if (initialUrl) browserNavigate(initialUrl);
            return;
        }
        const host = document.getElementById("browserIframeHost");
        if (!host) return;

        const id = window.TL.browserNextTabId++;
        const iframe = document.createElement("iframe");
        iframe.className = "browser-tab-frame";
        applySandboxForMode(iframe, getBrowserSecurityMode());
        iframe.setAttribute("referrerpolicy", "no-referrer");
        iframe.setAttribute("title", `Tor Browser Tab ${id}`);

        const tab = {
            id,
            title: "New Tab",
            url: "",
            history: [],
            historyIndex: -1,
            loading: false,
            viaTor: true,
            exitIp: "",
            selectionText: "",
            _pendingPushHistory: true,
            iframeEl: iframe
        };

        iframe.addEventListener("load", () => {
            if (!iframe.getAttribute("src") || iframe.getAttribute("src") === "about:blank") return;
            attachBrowserIframeBridge(tab, iframe);
        });

        host.appendChild(iframe);
        window.TL.browserTabs.push(tab);
        browserActivateTab(id);

        if (initialUrl) {
            browserNavigate(initialUrl);
        }
    };

    window.browserActivateTab = function (tabId) {
        closeBrowserContextMenu();
        window.TL.browserActiveTabId = tabId;
        window.TL.browserTabs.forEach((t) => {
            if (t.iframeEl) t.iframeEl.classList.toggle("active", t.id === tabId && Boolean(t.url || t.loading));
        });
        renderBrowserTabsBar();
        syncBrowserToolbar();
    };

    window.browserCloseTab = function (tabId) {
        closeBrowserContextMenu();
        const idx = window.TL.browserTabs.findIndex((t) => t.id === tabId);
        if (idx === -1) return;
        const [removed] = window.TL.browserTabs.splice(idx, 1);
        if (removed && removed.iframeEl) removed.iframeEl.remove();

        if (!window.TL.browserTabs.length) {
            browserCreateTab("");
            return;
        }
        if (window.TL.browserActiveTabId === tabId) {
            const next = window.TL.browserTabs[Math.max(0, idx - 1)];
            browserActivateTab(next.id);
        } else {
            renderBrowserTabsBar();
        }
    };

    window.browserNavigate = function (rawInput, opts = {}) {
        const query = String(rawInput || "").trim();
        if (!query) return;
        let tab = getActiveBrowserTab();
        if (!tab) {
            browserCreateTab(query);
            return;
        }
        closeBrowserContextMenu();
        tab.loading = true;
        tab._pendingPushHistory = !opts.skipHistoryPush;
        tab.title = "Loading via Tor...";
        tab.selectionText = "";
        if (tab.iframeEl) {
            const mode = getBrowserSecurityMode();
            applySandboxForMode(tab.iframeEl, mode);
            tab._boundDoc = null;
            tab.iframeEl.classList.add("active");
            const modeParam = mode === "medium" ? "&mode=medium" : "";
            tab.iframeEl.src = `/api/browser/render?url=${encodeURIComponent(query)}${modeParam}`;
        }
        const urlInput = document.getElementById("browserUrlInput");
        if (urlInput) urlInput.value = query;
        renderBrowserTabsBar();
        syncBrowserToolbar();
    };

    window.browserNavigateFromBar = function () {
        const inp = document.getElementById("browserUrlInput");
        if (inp && inp.value.trim()) browserNavigate(inp.value.trim());
    };

    window.browserStartSearch = function () {
        const inp = document.getElementById("browserStartSearchInput");
        if (inp && inp.value.trim()) {
            const q = inp.value.trim();
            inp.value = "";
            browserNavigate(q);
        }
    };

    window.browserGoHome = function () {
        const tab = getActiveBrowserTab();
        if (!tab) return;
        closeBrowserContextMenu();
        tab.url = "";
        tab.title = "New Tab";
        tab.loading = false;
        tab.selectionText = "";
        if (tab.iframeEl) {
            tab.iframeEl.classList.remove("active");
            tab.iframeEl.src = "about:blank";
        }
        const urlInput = document.getElementById("browserUrlInput");
        if (urlInput) urlInput.value = "";
        renderBrowserTabsBar();
        syncBrowserToolbar();
    };

    window.browserGoBack = function () {
        const tab = getActiveBrowserTab();
        if (!tab || tab.historyIndex <= 0) return;
        tab.historyIndex -= 1;
        browserNavigate(tab.history[tab.historyIndex], { skipHistoryPush: true });
    };

    window.browserGoForward = function () {
        const tab = getActiveBrowserTab();
        if (!tab || tab.historyIndex >= tab.history.length - 1) return;
        tab.historyIndex += 1;
        browserNavigate(tab.history[tab.historyIndex], { skipHistoryPush: true });
    };

    window.browserReloadTab = function () {
        const tab = getActiveBrowserTab();
        if (!tab || !tab.url) return;
        browserNavigate(tab.url, { skipHistoryPush: true });
    };

    window.browserCopyCurrentUrl = function () {
        const tab = getActiveBrowserTab();
        if (!tab || !tab.url) {
            showToast("No webpage loaded in this tab yet.", "info");
            return;
        }
        copyTextToClipboard(tab.url, { toastMsg: "📋 Page URL copied to clipboard!" });
    };

    window.browserCopySelection = function () {
        const tab = getActiveBrowserTab();
        if (!tab) return;
        let sel = tab.selectionText || "";
        if (!sel && tab.iframeEl) {
            try {
                const d = tab.iframeEl.contentDocument;
                sel = d && d.getSelection ? d.getSelection().toString().trim() : "";
            } catch (_) { }
        }
        if (!sel) {
            showToast("Highlight text on the webpage first, then click Copy Selection (or press Ctrl+C).", "info");
            return;
        }
        copyTextToClipboard(sel, { toastMsg: "📋 Selected text copied to clipboard!" });
    };

    window.browserNewIdentity = async function () {
        try {
            const { data } = await apiFetch("/api/browser/new-identity", { method: "POST" });
            if (!data.ok) {
                showToast(data.error || "Could not reset browser identity.", "error");
                return;
            }
            showToast("🧅 New Tor Browser identity active (cookies cleared & fresh circuit salt).", "success");
            const tab = getActiveBrowserTab();
            if (tab && tab.url) browserReloadTab();
        } catch (err) {
            showToast(err.message || "Identity reset failed.", "error");
        }
    };

    async function sendUrlsToLinkGrabberFromBrowser(urlsList, initialMsg, opts = {}) {
        const cleanUrls = (urlsList || []).map((u) => String(u || "").trim()).filter(Boolean);
        if (!cleanUrls.length) return;
        const reqState = { cancelled: false, handedOff: false };
        const abortController = new AbortController();
        const progressToast = showProgressToast(initialMsg, {
            cancelTitle: "Cancel LinkGrabber analysis",
            onCancel: () => {
                if (reqState.cancelled) return;
                reqState.cancelled = true;
                if (reqState.handedOff) {
                    stopLgCrawl();
                    return;
                }
                abortController.abort();
                apiFetch("/api/linkgrabber/crawl/stop", { method: "POST" }).catch(() => { });
                progressToast.resolve("LinkGrabber analysis cancelled.", "info");
            }
        });
        try {
            const { data } = await apiFetch("/api/linkgrabber/add", {
                method: "POST",
                signal: abortController.signal,
                json: {
                    urls: cleanUrls.join("\n"),
                    deep_scan: opts.deepScan !== false,
                    async_crawl: true
                }
            });
            if (reqState.cancelled) return;
            if (!data.ok) {
                progressToast.resolve(data.error || opts.failMsg || "Failed to stage link.", "error");
                return;
            }
            markUrlsAnalyzed(cleanUrls);
            if (data.crawling) {
                reqState.handedOff = true;
                setActiveLgCrawlToast(progressToast);
                progressToast.update(data.message || initialMsg);
                if (data.crawl_status) renderLgCrawlStatus(data.crawl_status);
                runSinglePoll();
                return;
            }
            if (data.cancelled) {
                progressToast.resolve(data.message || "LinkGrabber analysis cancelled.", "info");
                return;
            }
            const count = data.added_count || 0;
            if (!count && data.filtered_count > 0) {
                progressToast.resolve(data.message || "Links filtered out by your LinkFilter rules.", "info");
            } else if (data.nothing_found || (!count && !data.skipped_duplicates && !data.killswitch_blocked)) {
                progressToast.resolve(opts.nothingMsg || data.message || "Nothing downloadable found under this link.", "error");
            } else if (count > 0) {
                progressToast.resolve(
                    opts.successMsg ? opts.successMsg(count, data) : `✅ Analyzed & staged ${count} link(s) in LinkGrabber!`,
                    "success"
                );
            } else {
                progressToast.resolve(data.message || "Link already staged in LinkGrabber.", "info");
            }
            loadLinkGrabberItems();
            runSinglePoll();
        } catch (err) {
            if (reqState.cancelled || (err && err.name === "AbortError")) return;
            progressToast.resolve(err.message || opts.failMsg || "Could not stage link.", "error");
        }
    }

    window.browserSendToLinkGrabber = async function (url) {
        const target = String(url || "").trim();
        if (!target) return;
        await sendUrlsToLinkGrabberFromBrowser(
            [target],
            "➕ Analyzing & staging link in LinkGrabber via Tor...",
            { deepScan: true }
        );
    };

    window.browserCopyAndAnalyzeLink = async function (url) {
        const target = String(url || "").trim();
        if (!target) return;
        window.TL.lastClipboardSignature = target;
        const copied = await copyTextToClipboard(target, {
            feedClipboardMonitor: false,
            silent: true
        });
        await sendUrlsToLinkGrabberFromBrowser(
            [target],
            copied
                ? "📋 Link copied — analyzing in LinkGrabber via Tor..."
                : "🔍 Analyzing link in LinkGrabber via Tor...",
            {
                deepScan: true,
                nothingMsg: "Link copied, but nothing downloadable was found under this link.",
                successMsg: (count) => `✅ Link copied & analyzed: staged ${count} download(s) in LinkGrabber!`,
                failMsg: "LinkGrabber analysis failed."
            }
        );
    };

    window.browserQuickDownload = async function (url) {
        const target = String(url || "").trim();
        if (!target) return;
        try {
            const { data } = await apiFetch("/api/downloads/quick-add", {
                method: "POST",
                json: { url: target }
            });
            if (!data.ok) {
                showToast(data.error || "Could not start download.", "error");
                return;
            }
            showToast("⬇️ Started download in Downloads queue via Tor!", "success");
            runSinglePoll();
        } catch (err) {
            showToast(err.message || "Could not start download.", "error");
        }
    };

    window.browserGrabCurrentPageDownloads = async function () {
        const tab = getActiveBrowserTab();
        if (!tab || !tab.url) {
            showToast("Open a webpage first.", "info");
            return;
        }
        await sendUrlsToLinkGrabberFromBrowser(
            [tab.url],
            "🔍 Scanning page over Tor for downloads & hoster links...",
            {
                deepScan: true,
                nothingMsg: "Nothing downloadable found on this page.",
                successMsg: (n) => `✅ Found & staged ${n} download link(s) in LinkGrabber!`,
                failMsg: "Page scan failed."
            }
        );
    };

    window.browserStageAllDownloadLinks = async function () {
        const all = window.TL.browserLinksCache || [];
        let urls = all.filter((l) => l.is_download_hint).map((l) => l.url);
        if (!urls.length) urls = all.map((l) => l.url);
        if (!urls.length) {
            showToast("Nothing downloadable found on this page.", "error");
            return;
        }
        await sendUrlsToLinkGrabberFromBrowser(
            urls,
            `🔍 Analyzing ${urls.length} page link(s) via Tor...`,
            {
                deepScan: false,
                nothingMsg: "Nothing downloadable found on this page.",
                successMsg: (added, data) => `✅ Staged ${added} link(s) in LinkGrabber (${data.skipped_duplicates || 0} duplicates skipped).`,
                failMsg: "Could not stage links."
            }
        );
    };

    window.toggleBrowserLinksDrawer = function (forceState) {
        const drawer = document.getElementById("browserLinksDrawer");
        const btn = document.getElementById("btnBrowserLinksToggle");
        if (!drawer) return;
        const next = typeof forceState === "boolean" ? forceState : !window.TL.browserLinksDrawerOpen;
        window.TL.browserLinksDrawerOpen = next;
        drawer.style.display = next ? "flex" : "none";
        if (btn) btn.classList.toggle("btn-primary", next);
        if (next) loadBrowserPageLinks();
    };

    window.loadBrowserPageLinks = async function () {
        try {
            const { data } = await apiFetch("/api/browser/links");
            if (!data.ok) return;
            const links = data.links || [];
            // Prioritize downloadable file links at top
            links.sort((a, b) => Number(Boolean(b.is_download_hint)) - Number(Boolean(a.is_download_hint)));
            window.TL.browserLinksCache = links;
            renderBrowserLinksList();
        } catch (_) { }
    };

    window.renderBrowserLinksList = function () {
        const listEl = document.getElementById("browserLinksList");
        const countEl = document.getElementById("browserLinksCount");
        const filterEl = document.getElementById("browserLinksFilter");
        if (!listEl) return;

        const q = (filterEl ? filterEl.value : "").trim().toLowerCase();
        const filtered = (window.TL.browserLinksCache || []).filter((l) =>
            !q || (l.url || "").toLowerCase().includes(q) || (l.text || "").toLowerCase().includes(q)
        );
        if (countEl) countEl.textContent = String(filtered.length);

        if (!filtered.length) {
            listEl.innerHTML = `<div class="empty-state" style="padding: 20px 10px; font-size: 0.78rem;">No matching links on current page.</div>`;
            return;
        }
        listEl.innerHTML = filtered.slice(0, 400).map((l) => `
            <div class="browser-link-item${l.is_download_hint ? " is-dl" : ""}">
                <div style="font-size:0.77rem;font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(l.text)}">
                    ${l.is_download_hint ? "⬇️ " : ""}${esc(l.text || l.url)}
                </div>
                <div class="mono" style="font-size:0.69rem;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(l.url)}">${esc(l.url)}</div>
                <div style="display:flex;gap:5px;justify-content:flex-end;">
                    <button type="button" class="btn btn-xs" data-browser-copy-link="${esc(l.url)}">Copy</button>
                    <button type="button" class="btn btn-xs btn-primary" data-browser-send-lg="${esc(l.url)}">+ LinkGrabber</button>
                </div>
            </div>
        `).join("");
    };

    window.browserCopyAllPageLinks = function () {
        const filterEl = document.getElementById("browserLinksFilter");
        const q = (filterEl ? filterEl.value : "").trim().toLowerCase();
        const urls = (window.TL.browserLinksCache || [])
            .filter((l) => !q || (l.url || "").toLowerCase().includes(q) || (l.text || "").toLowerCase().includes(q))
            .map((l) => l.url);
        if (!urls.length) {
            showToast("No links available to copy.", "info");
            return;
        }
        copyTextToClipboard(urls.join("\n"), {
            toastMsg: `📋 Copied ${urls.length} link(s) to clipboard!`,
            feedClipboardMonitor: false
        });
    };

    /* =========================================================================
       DELEGATED CLICK HANDLERS (SAFE FOR APOSTROPHES, QUOTES & SPECIAL CHARS)
       ========================================================================= */
    function bindDelegatedActions() {
        document.addEventListener("click", (ev) => {
            const tabPill = ev.target.closest("[data-browser-tab-select]");
            if (tabPill && !ev.target.closest("[data-browser-tab-close]")) {
                browserActivateTab(Number(tabPill.getAttribute("data-browser-tab-select")));
                return;
            }

            const btn = ev.target.closest("button");
            if (!btn) return;

            if (btn.hasAttribute("data-browser-tab-close")) {
                browserCloseTab(Number(btn.getAttribute("data-browser-tab-close")));
            } else if (btn.hasAttribute("data-browser-copy-link")) {
                copyTextToClipboard(btn.getAttribute("data-browser-copy-link"), { toastMsg: "📋 Link URL copied to clipboard!" });
            } else if (btn.hasAttribute("data-browser-send-lg")) {
                browserSendToLinkGrabber(btn.getAttribute("data-browser-send-lg"));
            } else if (btn.hasAttribute("data-vault-nav")) {
                loadVaultDirectory(btn.getAttribute("data-vault-nav"));
            } else if (btn.hasAttribute("data-vault-extract")) {
                extractVaultItem(btn.getAttribute("data-vault-extract"));
            } else if (btn.hasAttribute("data-vault-send")) {
                pushVaultItemToRemote(btn.getAttribute("data-vault-send"));
            } else if (btn.hasAttribute("data-vault-delete")) {
                deleteVaultItem(btn.getAttribute("data-vault-delete"));
            } else if (btn.hasAttribute("data-remote-nav")) {
                connectAndListRemote(btn.getAttribute("data-remote-nav"));
            } else if (btn.hasAttribute("data-fav-connect")) {
                quickConnectFavourite(Number(btn.getAttribute("data-fav-connect")));
            } else if (btn.hasAttribute("data-fav-delete")) {
                deleteSelectedTransferProfile(Number(btn.getAttribute("data-fav-delete")));
            } else if (btn.hasAttribute("data-user-rename")) {
                adminRenameUser(Number(btn.getAttribute("data-user-rename")), btn.getAttribute("data-username") || "");
            } else if (btn.hasAttribute("data-user-quota")) {
                adminEditUserQuota(Number(btn.getAttribute("data-user-quota")), Number(btn.getAttribute("data-cur-quota") || 0));
            } else if (btn.hasAttribute("data-user-reset")) {
                adminResetUserPw(Number(btn.getAttribute("data-user-reset")), btn.getAttribute("data-username") || "");
            } else if (btn.hasAttribute("data-user-delete")) {
                adminDeleteUser(Number(btn.getAttribute("data-user-delete")), btn.getAttribute("data-username") || "");
            } else if (btn.hasAttribute("data-plugin-toggle")) {
                togglePluginEnabled(btn.getAttribute("data-plugin-toggle"), btn.getAttribute("data-next-enabled") === "true");
            } else if (btn.hasAttribute("data-plugin-config")) {
                openPluginModal(btn.getAttribute("data-plugin-config"));
            } else if (btn.hasAttribute("data-tpl-edit")) {
                openTemplateBuilderModal(btn.getAttribute("data-tpl-edit"), false);
            } else if (btn.hasAttribute("data-tpl-clone")) {
                openTemplateBuilderModal(btn.getAttribute("data-tpl-clone"), true);
            } else if (btn.hasAttribute("data-tpl-delete")) {
                deleteCommunityTemplate(btn.getAttribute("data-tpl-delete"), btn.getAttribute("data-tpl-name") || "");
            } else if (btn.hasAttribute("data-lg-verify")) {
                const lgId = Number(btn.getAttribute("data-lg-verify"));
                openLinkGrabberVerifyModal(lgId, `lg:${lgId}:captcha_required`);
            } else if (btn.hasAttribute("data-lg-start")) {
                startSingleLgItem(Number(btn.getAttribute("data-lg-start")));
            } else if (btn.hasAttribute("data-lg-edit")) {
                openLgEditModal(Number(btn.getAttribute("data-lg-edit")));
            } else if (btn.hasAttribute("data-lg-delete")) {
                deleteLgItem(Number(btn.getAttribute("data-lg-delete")));
            } else if (btn.hasAttribute("data-lg-open-browser")) {
                const u = btn.getAttribute("data-lg-open-browser") || "";
                if (u) {
                    switchView("browser");
                    browserCreateTab(u);
                }
            } else if (btn.hasAttribute("data-lg-pkg-toggle")) {
                const pn = btn.getAttribute("data-lg-pkg-toggle") || "";
                window.TL.lgExpandedPackages[pn] = window.TL.lgExpandedPackages[pn] === false;
                renderLinkGrabberTable(window.TL.lgItemsCache || []);
            } else if (btn.hasAttribute("data-lg-pkg-start")) {
                startSingleLgPackage(btn.getAttribute("data-lg-pkg-start") || "");
            } else if (btn.hasAttribute("data-lg-pkg-rename")) {
                renameLgPackage(btn.getAttribute("data-lg-pkg-rename") || "");
            } else if (btn.hasAttribute("data-lg-pkg-split")) {
                splitLgPackageByHoster(btn.getAttribute("data-lg-pkg-split") || "");
            } else if (btn.hasAttribute("data-lg-pkg-delete")) {
                deleteLgPackage(btn.getAttribute("data-lg-pkg-delete") || "");
            } else if (btn.hasAttribute("data-lg-filter-kind")) {
                const kind = btn.getAttribute("data-lg-filter-kind");
                const val = btn.getAttribute("data-lg-filter-val");
                window.TL.lgFilters[kind] = window.TL.lgFilters[kind] === val ? "" : val;
                renderLinkGrabberTable(window.TL.lgItemsCache || []);
            } else if (btn.hasAttribute("data-lg-rule-toggle")) {
                const rid = Number(btn.getAttribute("data-lg-rule-toggle"));
                const nextEn = btn.getAttribute("data-next-enabled") === "true";
                apiFetch(`/api/linkgrabber/rules/${rid}`, { method: "PUT", json: { enabled: nextEn } })
                    .then(() => loadLgRulesList());
            } else if (btn.hasAttribute("data-lg-rule-delete")) {
                const rid = Number(btn.getAttribute("data-lg-rule-delete"));
                apiFetch(`/api/linkgrabber/rules/${rid}`, { method: "DELETE" })
                    .then(() => loadLgRulesList());
            } else if (btn.hasAttribute("data-pkg-prompt-pw")) {
                const pid = Number(btn.getAttribute("data-pkg-prompt-pw"));
                evaluateTopInteractionPopup(window.TL.lastPackagesCache, window.TL.lastStagedPromptsCache, `pkg:${pid}:waiting_password`);
            } else if (btn.hasAttribute("data-pkg-solve-cap") || btn.hasAttribute("data-pkg-prompt-cap")) {
                const pid = Number(btn.getAttribute("data-pkg-solve-cap") || btn.getAttribute("data-pkg-prompt-cap"));
                const rawItemId = btn.getAttribute("data-item-solve-cap");
                const iid = rawItemId ? Number(rawItemId) : null;
                openCaptchaSolveModal(pid, `pkg:${pid}:waiting_captcha`, iid);
            }
        });

        document.addEventListener("change", (ev) => {
            const el = ev.target;
            if (!el || !el.hasAttribute) return;
            if (el.hasAttribute("data-lg-select")) {
                updateLgItem(Number(el.getAttribute("data-lg-select")), { selected: Boolean(el.checked) });
            } else if (el.hasAttribute("data-lg-pkg-select")) {
                const pn = el.getAttribute("data-lg-pkg-select") || "";
                const checked = Boolean(el.checked);
                const pkgItems = (window.TL.lgItemsCache || []).filter((i) => i.package_name === pn);
                Promise.all(pkgItems.map((i) => apiFetch(`/api/linkgrabber/${i.id}`, { method: "PATCH", json: { selected: checked } })))
                    .then(() => loadLinkGrabberItems());
            } else if (el.hasAttribute("data-lg-inline-pkg")) {
                updateLgItem(Number(el.getAttribute("data-lg-inline-pkg")), { package_name: el.value }, true, "Package name updated.");
            } else if (el.hasAttribute("data-lg-inline-fname")) {
                updateLgItem(Number(el.getAttribute("data-lg-inline-fname")), { filename: el.value }, true, "Filename updated.");
            } else if (el.hasAttribute("data-lg-quality")) {
                updateLgItem(Number(el.getAttribute("data-lg-quality")), { media_preset: el.value }, true, "Quality updated.");
            }
        });
    }

    /* =========================================================================
       GITHUB RELEASE UPDATE CHECKER & LIVE INSTALLER (ADMIN ONLY)
       ========================================================================= */
    function isSafeGitHubHref(url) {
        const raw = String(url || "").trim();
        return /^https:\/\/(github\.com|api\.github\.com|codeload\.github\.com|objects\.githubusercontent\.com)\//i.test(raw);
    }

    function fmtUpdateTs(isoStr) {
        if (!isoStr) return "Never";
        try {
            const dt = new Date(isoStr);
            if (isNaN(dt.getTime())) return String(isoStr);
            return dt.toLocaleString();
        } catch (_) {
            return String(isoStr);
        }
    }

    function syncFooterVersionControl(isAdmin) {
        const btn = document.getElementById("footerVersionBtn");
        const dot = document.getElementById("footerVersionDot");
        const hint = document.getElementById("footerUpdateHint");
        if (!btn) return;
        if (isAdmin) {
            btn.disabled = false;
            btn.removeAttribute("aria-disabled");
            btn.classList.remove("is-static");
            if (window.TL.updateStatus) renderUpdateStatus(window.TL.updateStatus);
        } else {
            btn.disabled = true;
            btn.setAttribute("aria-disabled", "true");
            btn.classList.remove("is-update", "is-muted-update");
            btn.classList.add("is-static");
            if (dot) dot.style.display = "none";
            if (hint) {
                hint.style.display = "none";
                hint.innerHTML = "";
            }
            const curVer = (window.TL.updateStatus && window.TL.updateStatus.current_version) || "";
            if (curVer) {
                const txt = document.getElementById("footerVersionText");
                if (txt) txt.textContent = `v${curVer}`;
            }
            btn.setAttribute("title", "TorLoader version");
        }
    }

    function stopUpdateInstallPoller() {
        if (window.TL.updateInstallTimer) {
            clearTimeout(window.TL.updateInstallTimer);
            window.TL.updateInstallTimer = null;
        }
        window.TL.updateAwaitingRestart = false;
    }

    function renderInstallProgress(ist) {
        const panel = document.getElementById("updateProgressPanel");
        const phaseEl = document.getElementById("updateProgressPhase");
        const pctEl = document.getElementById("updateProgressPct");
        const fillEl = document.getElementById("updateProgressFill");
        const msgEl = document.getElementById("updateProgressMsg");
        const metaEl = document.getElementById("updateProgressMeta");
        const logEl = document.getElementById("updateProgressLog");
        const installBtn = document.getElementById("btnInstallUpdate");
        const checkBtn = document.getElementById("btnCheckUpdatesNow");
        if (!panel || !ist) return;

        const phase = String(ist.phase || "idle");
        const show = Boolean(ist.active || (phase && phase !== "idle"));
        panel.style.display = show ? "block" : "none";
        if (!show) return;

        const pct = Math.max(0, Math.min(100, Number(ist.progress_pct || 0)));
        if (pctEl) pctEl.textContent = `${pct.toFixed(0)}%`;
        if (fillEl) {
            fillEl.style.width = `${pct.toFixed(1)}%`;
            fillEl.style.background = phase === "failed"
                ? "var(--accent-red)"
                : (phase === "completed" ? "var(--accent-green)" : "");
        }
        if (phaseEl) {
            const labelMap = {
                preflight: "PREFLIGHT",
                downloading: "DOWNLOADING",
                verifying: "VERIFYING",
                extracting: "EXTRACTING",
                backing_up: "BACKING UP",
                applying: "APPLYING",
                dependencies: "PIP INSTALL",
                validating: "VALIDATING",
                restarting: "RESTARTING",
                completed: "COMPLETED",
                failed: "FAILED"
            };
            phaseEl.textContent = labelMap[phase] || phase.toUpperCase();
            phaseEl.className = "badge-pill " + (
                phase === "completed" ? "badge-green"
                    : (phase === "failed" ? "badge-red"
                        : (phase === "restarting" ? "badge-amber" : "badge-indigo"))
            );
        }
        if (msgEl) {
            msgEl.textContent = ist.error
                ? `${ist.message || "Update failed."} ${ist.error}`
                : (ist.message || "Working…");
            msgEl.style.color = phase === "failed"
                ? "var(--accent-red)"
                : (phase === "completed" ? "var(--accent-green)" : "var(--text-secondary)");
        }
        if (metaEl) {
            const bits = [];
            if (ist.target_tag) bits.push(`Target: ${ist.target_tag}`);
            if (Number(ist.bytes_done || 0) > 0) {
                const tot = Number(ist.total_bytes || 0);
                bits.push(tot > 0 ? `${fmtBytes(ist.bytes_done)} / ${fmtBytes(tot)}` : `${fmtBytes(ist.bytes_done)}`);
            }
            if (ist.sha256) bits.push(`SHA-256: ${String(ist.sha256).slice(0, 12)}…`);
            if (ist.checksum_verified) bits.push("Checksum ✓");
            if (ist.deps_updated) bits.push("Deps updated");
            if (ist.rolled_back) bits.push("Rolled back");
            metaEl.textContent = bits.join(" • ");
        }
        if (logEl) {
            const logs = Array.isArray(ist.logs) ? ist.logs : [];
            if (logs.length) {
                logEl.style.display = "block";
                logEl.textContent = logs.join("\n");
                logEl.scrollTop = logEl.scrollHeight;
            } else {
                logEl.style.display = "none";
            }
        }
        const busy = Boolean(ist.active || phase === "restarting");
        if (installBtn) installBtn.disabled = busy;
        if (checkBtn) checkBtn.disabled = busy;
    }

    function renderUpdateStatus(st) {
        if (!st || !window.TL.user || !window.TL.user.is_admin) return;
        window.TL.updateStatus = st;

        const btn = document.getElementById("footerVersionBtn");
        const dot = document.getElementById("footerVersionDot");
        const txt = document.getElementById("footerVersionText");
        const hint = document.getElementById("footerUpdateHint");
        const curVer = st.current_version || "";
        const latVer = st.latest_version || "";
        const hasUpd = Boolean(st.update_available);
        const dismissed = Boolean(st.dismissed);

        if (txt && curVer) txt.textContent = `v${curVer}`;
        if (btn) {
            btn.disabled = false;
            btn.removeAttribute("aria-disabled");
            btn.classList.remove("is-static", "is-update", "is-muted-update");
            if (hasUpd && !dismissed) {
                btn.classList.add("is-update");
                if (dot) dot.style.display = "inline-block";
                if (hint) {
                    hint.style.display = "inline";
                    hint.innerHTML = `<span class="footer-update-hint-full">• v${esc(latVer)} available</span><span class="footer-update-hint-short">• Update</span>`;
                }
                btn.setAttribute("title", `Update available: v${latVer} (click for release notes & install)`);
            } else if (hasUpd && dismissed) {
                btn.classList.add("is-muted-update");
                if (dot) dot.style.display = "inline-block";
                if (hint) {
                    hint.style.display = "none";
                    hint.innerHTML = "";
                }
                btn.setAttribute("title", `TorLoader v${curVer} — update v${latVer} available (dismissed)`);
            } else {
                if (dot) dot.style.display = "none";
                if (hint) {
                    hint.style.display = "none";
                    hint.innerHTML = "";
                }
                const tipState = st.status === "unreachable" ? "GitHub unreachable over Tor" : (st.status === "up_to_date" ? "Up to date" : "Click to check for updates");
                btn.setAttribute("title", `TorLoader v${curVer} — ${tipState}`);
            }
        }

        // Single non-spammy session toast for newly discovered undismissed updates
        if (hasUpd && !dismissed && latVer) {
            try {
                const seenTag = sessionStorage.getItem("tl_update_toast_tag");
                if (seenTag !== latVer) {
                    sessionStorage.setItem("tl_update_toast_tag", latVer);
                    showToast(`TorLoader update available: v${latVer}. Click the footer version tag to view or install.`, "info", 6500);
                }
            } catch (_) { }
        }

        // Settings inline summary
        const inlineEl = document.getElementById("settingsUpdateInlineStatus");
        if (inlineEl) {
            if (hasUpd) {
                inlineEl.textContent = `Update available: v${latVer} (installed: v${curVer}).`;
                inlineEl.style.color = "var(--accent-amber)";
            } else if (st.status === "up_to_date") {
                inlineEl.textContent = `Up to date (v${curVer}) • Last checked: ${fmtUpdateTs(st.checked_at)}.`;
                inlineEl.style.color = "var(--accent-green)";
            } else if (st.status === "unreachable" || st.status === "rate_limited") {
                inlineEl.textContent = st.error || "GitHub unreachable over Tor.";
                inlineEl.style.color = "var(--text-muted)";
            } else if (st.status === "disabled") {
                inlineEl.textContent = "Automatic GitHub update checks are disabled.";
                inlineEl.style.color = "var(--text-muted)";
            } else {
                inlineEl.textContent = `Installed: v${curVer} • Last checked: ${fmtUpdateTs(st.checked_at)}.`;
                inlineEl.style.color = "var(--text-muted)";
            }
        }

        // Modal fields
        const banner = document.getElementById("updateStatusBanner");
        const sBadge = document.getElementById("updateStatusBadge");
        const iconBadge = document.getElementById("updateModalIconBadge");
        const cmpEl = document.getElementById("updateVersionCompare");
        const msgEl = document.getElementById("updateStatusMessage");
        const checkBtn = document.getElementById("btnCheckUpdatesNow");
        const installBtn = document.getElementById("btnInstallUpdate");
        const dismissBtn = document.getElementById("btnDismissUpdate");
        const ghLink = document.getElementById("updateGitHubLink");
        const repoEl = document.getElementById("updateMetaRepo");
        const versEl = document.getElementById("updateMetaVersions");
        const checkedEl = document.getElementById("updateMetaChecked");
        const srcEl = document.getElementById("updateMetaSource");
        const relSec = document.getElementById("updateReleaseSection");
        const relTitle = document.getElementById("updateReleaseTitle");
        const relDate = document.getElementById("updateReleaseDate");
        const relNotes = document.getElementById("updateReleaseNotes");
        const writeHint = document.getElementById("updateWritableHint");
        const manualCmd = document.getElementById("updateManualCmd");
        const manualSummary = document.getElementById("updateManualSummary");
        const manualCollapse = document.getElementById("updateManualCollapse");
        const containerRt = String(st.container_runtime || "").toLowerCase();

        if (banner) {
            banner.className = "update-status-banner" + (
                hasUpd ? " is-update"
                    : (st.status === "up_to_date" ? " is-ok"
                        : ((st.status === "unreachable" || st.status === "rate_limited") ? " is-err" : ""))
            );
        }
        if (sBadge) {
            const stMap = {
                update_available: ["UPDATE AVAILABLE", "badge-amber"],
                up_to_date: ["UP TO DATE", "badge-green"],
                checking: ["CHECKING…", "badge-indigo"],
                disabled: ["DISABLED", ""],
                no_releases: ["NO RELEASES", ""],
                rate_limited: ["RATE LIMITED", "badge-amber"],
                unreachable: ["UNREACHABLE", "badge-red"],
                never_checked: ["NOT CHECKED", ""]
            };
            const [lbl, cls] = stMap[st.status] || [String(st.status || "UNKNOWN").toUpperCase(), ""];
            sBadge.textContent = lbl;
            sBadge.className = "badge-pill" + (cls ? " " + cls : "");
        }
        if (iconBadge) {
            iconBadge.className = "badge-pill " + (hasUpd ? "badge-amber" : (st.status === "up_to_date" ? "badge-green" : "badge-indigo"));
        }
        if (cmpEl) cmpEl.textContent = hasUpd ? `v${curVer} → v${latVer}` : `v${curVer}`;
        if (msgEl) {
            if (hasUpd) {
                msgEl.textContent = st.release && st.release.prerelease
                    ? `A new pre-release (v${latVer}) is available on GitHub.`
                    : `A new release (v${latVer}) is available on GitHub.`;
            } else if (st.status === "up_to_date") {
                msgEl.textContent = "You are running the latest published release.";
            } else if (st.status === "checking") {
                msgEl.textContent = "Querying GitHub releases over Tor SOCKS5h…";
            } else if (st.status === "disabled") {
                msgEl.textContent = "Automatic checks are disabled in Settings → Engine & Quotas.";
            } else if (st.status === "no_releases") {
                msgEl.textContent = "No published releases found on GitHub yet.";
            } else if (st.status === "rate_limited" || st.status === "unreachable") {
                msgEl.textContent = st.error || "GitHub could not be reached over Tor right now.";
            } else {
                msgEl.textContent = "Click \"Check Now\" to query GitHub releases over Tor.";
            }
        }
        if (checkBtn) checkBtn.disabled = Boolean(st.checking || st.installing);
        if (installBtn) {
            installBtn.style.display = hasUpd ? "inline-flex" : "none";
            if (!st.installing && !(window.TL.updateInstallStatus && window.TL.updateInstallStatus.phase === "restarting")) {
                installBtn.disabled = !st.can_self_update;
                installBtn.title = st.can_self_update
                    ? `Download & install v${latVer} over Tor`
                    : (containerRt
                        ? `Disabled inside ${containerRt} containers — rebuild via compose.`
                        : "Application directory is not writable by the service user — use manual CLI commands.");
            }
        }
        if (dismissBtn) {
            dismissBtn.style.display = hasUpd ? "inline-flex" : "none";
            dismissBtn.textContent = dismissed ? "Restore Badge" : "Dismiss Version";
        }
        if (ghLink) {
            const targetUrl = (st.release && isSafeGitHubHref(st.release.html_url))
                ? st.release.html_url
                : (isSafeGitHubHref(st.releases_url) ? st.releases_url : "https://github.com/TheyAreMe/TorDLManager/releases");
            ghLink.href = targetUrl;
        }
        if (repoEl) repoEl.textContent = st.repo || "TheyAreMe/TorDLManager";
        if (versEl) versEl.textContent = `v${curVer} / ${latVer ? "v" + latVer : "—"}`;
        if (checkedEl) checkedEl.textContent = fmtUpdateTs(st.checked_at);
        if (srcEl) {
            const srcLabel = st.source === "github_redirect" ? "Redirect fallback" : (st.source === "github_api" ? "GitHub API" : "—");
            const routeLabel = st.source ? (st.via_tor ? "Tor SOCKS5h" : "Clearnet Override") : "—";
            srcEl.textContent = st.source ? `${routeLabel} • ${srcLabel}` : "—";
        }
        if (relSec && relTitle && relDate && relNotes) {
            if (st.release && (st.release.body || st.release.name)) {
                relSec.style.display = "block";
                relTitle.textContent = st.release.name || st.release.tag_name || "Release Notes";
                relDate.textContent = st.release.published_at ? fmtUpdateTs(st.release.published_at) : "";
                // Strictly safe plain-text rendering — never inject external markdown as HTML
                relNotes.textContent = st.release.body || "No release notes provided.";
            } else {
                relSec.style.display = "none";
            }
        }
        if (manualCmd && manualSummary) {
            if (containerRt === "docker" || containerRt === "podman") {
                const label = containerRt === "podman" ? "Podman" : "Docker";
                manualSummary.textContent = `Container upgrade commands (${label} Compose)`;
                manualCmd.textContent = `git pull && ${containerRt} compose -f docker/docker-compose.yml up -d --build`;
                if (manualCollapse && hasUpd) manualCollapse.open = true;
            } else {
                manualSummary.textContent = "Manual upgrade commands (CLI / systemd)";
                manualCmd.textContent = "git pull && ./venv/bin/pip install -r requirements.txt && sudo systemctl restart torloader";
            }
        }
        if (writeHint) {
            if (containerRt === "docker" || containerRt === "podman") {
                const label = containerRt === "podman" ? "Podman" : "Docker";
                writeHint.textContent = `Running inside ${label}: in-app file patching is disabled so container rebuilds stay clean. Use the compose command above to upgrade.`;
                writeHint.style.color = hasUpd ? "var(--accent-amber)" : "var(--text-muted)";
            } else if (hasUpd && !st.can_self_update) {
                writeHint.textContent = "Note: In-app install is disabled because the app folder is read-only for the service user.";
                writeHint.style.color = "var(--accent-amber)";
            } else {
                writeHint.textContent = "";
                writeHint.style.color = "var(--text-muted)";
            }
        }
    }

    window.openUpdateModal = async function () {
        if (!window.TL.user || !window.TL.user.is_admin) return;
        const modal = document.getElementById("updateModal");
        if (!modal) return;
        modal.style.display = "flex";
        if (window.renderIcons) window.renderIcons(modal);
        try {
            const { data } = await apiFetch("/api/settings/updates/status");
            if (data.ok) {
                if (data.update_status) renderUpdateStatus(data.update_status);
                if (data.install_status) {
                    window.TL.updateInstallStatus = data.install_status;
                    renderInstallProgress(data.install_status);
                    if (data.install_status.active || data.install_status.phase === "restarting") {
                        scheduleUpdateInstallPoll(700);
                    }
                }
            }
        } catch (err) {
            showToast(err.message || "Could not load update status.", "error");
        }
    };

    window.closeUpdateModal = function () {
        const modal = document.getElementById("updateModal");
        if (modal) modal.style.display = "none";
    };

    window.checkForUpdatesNow = async function () {
        if (!window.TL.user || !window.TL.user.is_admin) return;
        const checkBtn = document.getElementById("btnCheckUpdatesNow");
        if (checkBtn) checkBtn.disabled = true;
        showToast("Checking GitHub releases over Tor…", "info");
        try {
            const { data } = await apiFetch("/api/settings/updates/check", { method: "POST" });
            if (data.ok && data.update_status) {
                renderUpdateStatus(data.update_status);
                if (data.install_status) renderInstallProgress(data.install_status);
                const st = data.update_status;
                if (st.update_available) showToast(`Update available: v${st.latest_version}!`, "success");
                else if (st.status === "up_to_date") showToast(`TorLoader v${st.current_version} is up to date.`, "success");
                else if (st.status === "unreachable" || st.status === "rate_limited") showToast(st.error || "GitHub unreachable over Tor.", "error");
            }
        } catch (err) {
            showToast(err.message || "Update check failed.", "error");
        } finally {
            if (checkBtn) checkBtn.disabled = false;
        }
    };

    window.dismissCurrentUpdate = async function () {
        const st = window.TL.updateStatus;
        if (!st || !st.latest_version) return;
        const nextVal = st.dismissed ? "" : st.latest_version;
        try {
            const { data } = await apiFetch("/api/settings/updates/dismiss", {
                method: "POST",
                json: { version: nextVal }
            });
            if (data.ok && data.update_status) {
                renderUpdateStatus(data.update_status);
                showToast(nextVal ? `Dismissed badge for v${nextVal}.` : "Update badge restored.", "info");
            }
        } catch (err) {
            showToast(err.message || "Could not update dismissal state.", "error");
        }
    };

    function scheduleUpdateInstallPoll(delayMs = 700) {
        if (window.TL.updateInstallTimer) clearTimeout(window.TL.updateInstallTimer);
        window.TL.updateInstallTimer = setTimeout(pollUpdateInstallStatus, delayMs);
    }

    async function pollUpdateInstallStatus() {
        if (!window.TL.authenticated || !window.TL.user || !window.TL.user.is_admin) {
            stopUpdateInstallPoller();
            return;
        }
        try {
            const { data } = await apiFetch("/api/settings/updates/install-status");
            if (data.ok && data.install_status) {
                const ist = data.install_status;
                window.TL.updateInstallStatus = ist;
                renderInstallProgress(ist);
                if (data.update_status) renderUpdateStatus(data.update_status);

                if (ist.active) {
                    scheduleUpdateInstallPoll(700);
                    return;
                }
                if (ist.phase === "restarting") {
                    window.TL.updateAwaitingRestart = true;
                    window.TL.updateRestartTargetVer = ist.target_version || "";
                    scheduleUpdateInstallPoll(1500);
                    return;
                }
                if (ist.phase === "completed") {
                    const wasRestarting = window.TL.updateAwaitingRestart;
                    stopUpdateInstallPoller();
                    if (ist.restart_required) {
                        showToast(ist.message || "Update installed. Restart TorLoader manually.", "success", 7000);
                    } else {
                        showToast(ist.message || `Updated to v${ist.current_version}!`, "success", 6000);
                        if (wasRestarting || (ist.restart_mode && ist.restart_mode !== "manual")) {
                            setTimeout(() => window.location.reload(), 1600);
                        }
                    }
                    return;
                }
                if (ist.phase === "failed") {
                    stopUpdateInstallPoller();
                    showToast(ist.error || ist.message || "Update failed.", "error", 7000);
                    return;
                }
            }
        } catch (_) {
            if (window.TL.updateAwaitingRestart) {
                const msgEl = document.getElementById("updateProgressMsg");
                if (msgEl) msgEl.textContent = "Restarting TorLoader… waiting for server to come back online…";
                scheduleUpdateInstallPoll(1500);
                return;
            }
        }
        stopUpdateInstallPoller();
    }

    window.startInstallUpdate = async function (forceInterrupt = false) {
        const st = window.TL.updateStatus;
        if (!st || !st.update_available || !st.release || !st.release.tag_name) return;
        const tag = st.release.tag_name;

        if (!forceInterrupt) {
            const ok = await showConfirmDialog({
                title: `Install TorLoader ${tag}?`,
                message: "TorLoader will download the release archive over Tor, verify integrity, back up existing files, apply the update, update dependencies if changed, and restart gracefully. Your .env, database, Vault, and custom plugins are preserved.",
                confirmText: "Download & Install",
                cancelText: "Cancel"
            });
            if (!ok) return;
        }

        const installBtn = document.getElementById("btnInstallUpdate");
        if (installBtn) installBtn.disabled = true;

        try {
            const { status, data } = await apiFetch("/api/settings/updates/install", {
                method: "POST",
                json: { tag_name: tag, force_interrupt: Boolean(forceInterrupt) }
            });
            if (status === 409 && !forceInterrupt && /active download|active transfer/i.test(data.error || "")) {
                const okInt = await showConfirmDialog({
                    title: "Active transfers running",
                    message: `${data.error}\n\nInterrupt them and install ${tag} now?`,
                    confirmText: "Interrupt & Install",
                    cancelText: "Wait",
                    danger: true
                });
                if (okInt) return window.startInstallUpdate(true);
                if (installBtn) installBtn.disabled = false;
                return;
            }
            if (!data.ok) {
                if (data.install_status) renderInstallProgress(data.install_status);
                showToast(data.error || "Could not start update.", "error", 6500);
                if (installBtn) installBtn.disabled = false;
                return;
            }
            if (data.install_status) {
                window.TL.updateInstallStatus = data.install_status;
                renderInstallProgress(data.install_status);
            }
            window.TL.updateAwaitingRestart = false;
            scheduleUpdateInstallPoll(500);
        } catch (err) {
            showToast(err.message || "Could not start update installation.", "error");
            if (installBtn) installBtn.disabled = false;
        }
    };

    window.copyUpdateCommand = async function () {
        const el = document.getElementById("updateManualCmd");
        if (!el) return;
        try {
            await navigator.clipboard.writeText(el.textContent.trim());
            showToast("Upgrade command copied.", "success");
        } catch (_) {
            showToast("Could not copy automatically — select and copy manually.", "info");
        }
    };

    /* =========================================================================
       BOOTSTRAP ON DOM READY
       ========================================================================= */
    function bindNavbarHeightObserver() {
        const nav = document.querySelector(".top-navbar");
        if (!nav) return;
        const syncH = () => {
            const h = Math.round(nav.getBoundingClientRect().height);
            if (h > 0) document.documentElement.style.setProperty("--tl-navbar-height", `${h}px`);
        };
        syncH();
        if (typeof ResizeObserver === "function") {
            const ro = new ResizeObserver(syncH);
            ro.observe(nav);
        } else {
            window.addEventListener("resize", syncH);
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        bindDelegatedActions();
        bindNavbarHeightObserver();
        const lgUrlsInput = document.getElementById("lgUrlsInput");
        if (lgUrlsInput) {
            lgUrlsInput.addEventListener("input", () => {
                window.TL.lgUrlsFromClipboard = false;
            });
        }
        if (window.renderIcons) window.renderIcons();
        setAuthenticatedState(window.TL.authenticated, window.TL.user);
    });
})();
