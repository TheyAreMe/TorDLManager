/**
 * TorLoader CAPTCHA Isolator — runs ONLY inside popup windows opened by TorLoader Companion.
 * Never alters normal browsing tabs.
 *
 * Inside an active TorLoader CAPTCHA popup:
 * 1. Adds a compact dark TorLoader top bar with package title & "Show Full Page" / "Isolate CAPTCHA" toggle.
 * 2. When a CAPTCHA or PoW widget (reCAPTCHA, hCaptcha, Cloudflare Turnstile, SolveMedia,
 *    CutCaptcha, GeeTest, Arkose/FunCaptcha, ALTCHA, Friendly Captcha / PoW, or image CAPTCHA form)
 *    is present, visually isolates ONLY the CAPTCHA container so you see just the challenge without clutter.
 * 3. Passively detects when you click a final direct download link (or finish verification) and sends
 *    the unlocked URL + cookies back to TorLoader so the download starts immediately.
 */
(function () {
    if (document.querySelector('meta[name="torloader-app"]')) return;
    const api = typeof browser !== "undefined" ? browser : chrome;

    const CAPTCHA_SELECTORS = [
        ".g-recaptcha",
        'iframe[src*="recaptcha"]',
        ".h-captcha",
        'iframe[src*="hcaptcha"]',
        ".cf-turnstile",
        'iframe[src*="challenges.cloudflare.com"]',
        "#cutcaptcha",
        ".cutcaptcha",
        'iframe[src*="cutcaptcha"]',
        '[id*="cutcaptcha"]',
        ".geetest_holder",
        ".geetest_widget",
        ".geetest_box",
        ".geetest_btn",
        '[class*="geetest_"]',
        'iframe[src*="geetest"]',
        "#FunCaptcha",
        "#arkose",
        ".funcaptcha",
        'iframe[src*="arkoselabs"]',
        'iframe[src*="funcaptcha"]',
        'input[name="fc-token"]',
        "altcha-widget",
        ".altcha",
        '[id*="altcha"]',
        ".frc-captcha",
        "#anubis_challenge",
        ".mcaptcha",
        'iframe[src*="mcaptcha"]',
        "[data-pow-challenge]",
        "[data-sitekey]",
        "#adcopy-outer",
        'iframe[src*="solvemedia"]',
        "#adcopy_response",
        "input.captcha_code",
        'input[name="code"]',
        'input[name*="captcha"]',
        'img[src*="captcha"]',
        'img[src*="securimage"]',
        "#captcha",
        ".captcha"
    ];

    const OVERLAY_IFRAME_SELECTOR = [
        'iframe[src*="recaptcha"]',
        'iframe[title*="recaptcha"]',
        'iframe[src*="hcaptcha"]',
        'iframe[src*="challenges.cloudflare.com"]',
        'iframe[src*="cutcaptcha"]',
        'iframe[src*="geetest"]',
        'iframe[src*="arkoselabs"]',
        'iframe[src*="funcaptcha"]',
        'iframe[src*="solvemedia"]',
        'iframe[src*="mcaptcha"]'
    ].join(", ");

    const TOKEN_INPUT_CHECKS = [
        { selector: 'textarea[name="g-recaptcha-response"]', minLen: 20 },
        { selector: 'textarea[name="h-captcha-response"]', minLen: 20 },
        { selector: 'input[name="cf-turnstile-response"]', minLen: 20 },
        { selector: 'input[name="cutcaptcha_response"]', minLen: 10 },
        { selector: 'input[name*="cutcaptcha"][type="hidden"]', minLen: 10 },
        { selector: 'input[name="fc-token"]', minLen: 20 },
        { selector: 'input[name="geetest_validate"]', minLen: 5 },
        { selector: 'input[name="captcha_output"]', minLen: 5 },
        { selector: 'input[name="altcha"]', minLen: 20 },
        { selector: 'altcha-widget input[type="hidden"]', minLen: 20 },
        { selector: 'input[name="frc-captcha-solution"]', minLen: 20 },
        { selector: 'input[name="mcaptcha__token"]', minLen: 20 },
        { selector: 'input[name="adcopy_response"][type="hidden"]', minLen: 1 }
    ];

    const DIRECT_FILE_RE = /\.(?:zip|7z|rar|tar|gz|xz|iso|img|exe|msi|deb|apk|mp4|mkv|webm|avi|mp3|flac|pdf|epub)(?:\?|$)/i;
    const XFS_DIRECT_DL_RE = /^https?:\/\/[^/]+(?::\d+)?\/(?:d|dl|files?|get|och_dl)\/[A-Za-z0-9_\-]{10,}/i;

    if (!api || !api.runtime || !api.runtime.id) return;

    api.runtime.sendMessage({ type: "TL_EXT_CHECK_TAB" }, (info) => {
        if (api.runtime && api.runtime.lastError) return;
        if (!info || !info.active) return;

        let isolatedMode = true;
        let sentAlready = false;
        let currentTarget = null;
        let applying = false;

        // 1. Inject sleek dark backdrop + minimal top bar
        const style = document.createElement("style");
        style.id = "tl-captcha-companion-style";
        style.textContent = `
            #tl-cap-bar {
                position: fixed !important;
                top: 0 !important; left: 0 !important; right: 0 !important;
                z-index: 2147483647 !important;
                height: 44px !important;
                background: #0f111a !important;
                color: #f3f4f6 !important;
                border-bottom: 1px solid rgba(139, 92, 246, 0.45) !important;
                display: flex !important;
                align-items: center !important;
                justify-content: space-between !important;
                padding: 0 12px !important;
                font-family: system-ui, -apple-system, sans-serif !important;
                font-size: 12px !important;
                box-shadow: 0 6px 20px rgba(0,0,0,0.5) !important;
            }
            #tl-cap-bar button {
                background: rgba(139, 92, 246, 0.22) !important;
                color: #e9d5ff !important;
                border: 1px solid rgba(139, 92, 246, 0.5) !important;
                border-radius: 6px !important;
                padding: 4px 9px !important;
                font-size: 11px !important;
                font-weight: 600 !important;
                cursor: pointer !important;
            }
            #tl-cap-backdrop {
                display: none !important;
                position: fixed !important;
                inset: 0 !important;
                z-index: 2147483644 !important;
                background: #0b0d14 !important;
            }
            body.tl-cap-isolated #tl-cap-backdrop {
                display: block !important;
                visibility: visible !important;
            }
            body.tl-cap-isolated * {
                visibility: hidden !important;
            }
            body.tl-cap-isolated #tl-cap-bar,
            body.tl-cap-isolated #tl-cap-bar *,
            body.tl-cap-isolated .tl-cap-spotlight,
            body.tl-cap-isolated .tl-cap-spotlight *,
            body.tl-cap-isolated .tl-cap-overlay,
            body.tl-cap-isolated .tl-cap-overlay * {
                visibility: visible !important;
            }
            body.tl-cap-isolated {
                overflow: hidden !important;
                background: #0b0d14 !important;
            }
            .tl-cap-spotlight {
                position: fixed !important;
                top: 52% !important;
                left: 50% !important;
                transform: translate(-50%, -50%) !important;
                z-index: 2147483645 !important;
                background: #141824 !important;
                color: #f3f4f6 !important;
                padding: 20px 22px !important;
                border-radius: 12px !important;
                border: 1px solid rgba(139, 92, 246, 0.55) !important;
                box-shadow: 0 20px 50px rgba(0, 0, 0, 0.8) !important;
                max-width: 92vw !important;
                max-height: 82vh !important;
                overflow: auto !important;
            }
            .tl-cap-overlay {
                z-index: 2147483646 !important;
            }
        `;
        (document.head || document.documentElement).appendChild(style);

        const backdrop = document.createElement("div");
        backdrop.id = "tl-cap-backdrop";
        document.body.appendChild(backdrop);

        const bar = document.createElement("div");
        bar.id = "tl-cap-bar";
        const torPrefix = info.strictAllTraffic ? "🔒🧅 Strict" : "🧅 Exit";
        const torLabel = info.exitIp ? `${torPrefix}: ${String(info.exitIp).replace(/</g, "&lt;")}` : (info.strictAllTraffic ? "🔒🧅 Strict All-Tor" : "🧅 Tor SOCKS5");
        const torBadgeHtml = info.torRouted
            ? `<span id="tl-cap-exit-badge" style="background:rgba(16,185,129,0.2);color:#6ee7b7;border:1px solid rgba(16,185,129,0.45);border-radius:99px;padding:2px 7px;font-size:10px;font-weight:700;font-family:ui-monospace,monospace;">${torLabel}</span>`
            : "";
        const isLgCrawlMode = info.mode === "linkgrabber_crawl";
        const rotateBtnHtml = info.canRotateTor
            ? `<button type="button" id="tl-cap-rotate" title="Request a new Tor exit node and reload">⚡ New Tor Circuit</button>`
            : "";
        const sendPageBtnHtml = isLgCrawlMode
            ? `<button type="button" id="tl-cap-send-page" style="background:rgba(16,185,129,0.28)!important;color:#a7f3d0!important;border-color:rgba(16,185,129,0.6)!important;" title="Send this verified page to TorLoader LinkGrabber">✅ Extract Links Now</button>`
            : "";
        bar.innerHTML = `
            <span id="tl-cap-status" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:44%;">
                🧅 TorLoader — ${String(info.packageName || "").replace(/</g, "&lt;")}
            </span>
            <div style="display:flex;gap:6px;align-items:center;">
                ${torBadgeHtml}
                ${sendPageBtnHtml}
                ${rotateBtnHtml}
                <button type="button" id="tl-cap-toggle">Show Full Page</button>
            </div>
        `;
        document.body.appendChild(bar);
        document.body.style.paddingTop = "50px";

        const statusEl = document.getElementById("tl-cap-status");
        const toggleBtn = document.getElementById("tl-cap-toggle");
        const rotateBtn = document.getElementById("tl-cap-rotate");
        const sendPageBtn = document.getElementById("tl-cap-send-page");
        if (rotateBtn) {
            rotateBtn.addEventListener("click", () => {
                rotateBtn.disabled = true;
                statusEl.textContent = "⚡ Rotating Tor circuit & reloading...";
                try {
                    api.runtime.sendMessage({ type: "TL_EXT_ROTATE_TOR" }, (resp) => {
                        const err = api.runtime && api.runtime.lastError ? api.runtime.lastError.message : "";
                        if (err || !(resp && resp.ok)) {
                            statusEl.textContent = "⚠️ " + (err || (resp && resp.error) || "Tor rotation unavailable");
                            rotateBtn.disabled = false;
                        } else {
                            statusEl.textContent = "🧅 " + (resp.message || "New Tor circuit active — reloading...");
                        }
                    });
                } catch (_) {
                    rotateBtn.disabled = false;
                }
            });
        }

        function isVisibleElement(el) {
            if (!el) return false;
            const st = window.getComputedStyle(el);
            if (!st || st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity) === 0) return false;
            const rect = el.getBoundingClientRect();
            return rect.width > 10 && rect.height > 10;
        }

        function findCaptchaContainer() {
            for (const sel of CAPTCHA_SELECTORS) {
                const nodes = document.querySelectorAll(sel);
                for (const el of nodes) {
                    if (!isVisibleElement(el)) continue;
                    // Prefer enclosing form (keeps countdown timer + submit button together) unless form is giant
                    const form = el.closest("form");
                    if (form && form.getBoundingClientRect().height < 900) return form;
                    return el.parentElement || el;
                }
            }
            return null;
        }

        function markFloatingChallengeOverlays() {
            Array.from(document.body.children).forEach((child) => {
                if (child.id === "tl-cap-bar" || child.id === "tl-cap-backdrop") return;
                if (child.querySelector && child.querySelector(OVERLAY_IFRAME_SELECTOR)) {
                    if (!child.classList.contains("tl-cap-overlay")) {
                        child.classList.add("tl-cap-overlay");
                    }
                }
            });
        }

        function applyIsolation(force = false) {
            if (applying) return;
            applying = true;
            try {
                const target = findCaptchaContainer();
                if (!force && target === currentTarget && document.body.classList.contains("tl-cap-isolated") === Boolean(isolatedMode && target)) {
                    if (isolatedMode && target) markFloatingChallengeOverlays();
                    return;
                }
                if (currentTarget && currentTarget !== target) {
                    currentTarget.classList.remove("tl-cap-spotlight");
                }
                currentTarget = target;
                if (isolatedMode && target) {
                    document.body.classList.add("tl-cap-isolated");
                    target.classList.add("tl-cap-spotlight");
                    markFloatingChallengeOverlays();
                    toggleBtn.textContent = "Show Full Page";
                } else {
                    document.body.classList.remove("tl-cap-isolated");
                    if (target) target.classList.remove("tl-cap-spotlight");
                    toggleBtn.textContent = target ? "Isolate CAPTCHA" : "Full Page (Click Free Download)";
                }
            } finally {
                applying = false;
            }
        }

        toggleBtn.addEventListener("click", () => {
            isolatedMode = !isolatedMode;
            applyIsolation(true);
        });

        // Debounced observer so countdown timers never experience DOM mutation thrash
        applyIsolation(true);
        let debounceTimer = null;
        const observer = new MutationObserver(() => {
            if (applying) return;
            if (debounceTimer) clearTimeout(debounceTimer);
            debounceTimer = setTimeout(() => applyIsolation(false), 250);
        });
        observer.observe(document.body, { childList: true, subtree: true });

        // LinkGrabber webpage verification mode:
        // Wait for the human user to pass Cloudflare / anti-bot verification, then hand the unlocked
        // rendered page HTML + session cookies back to TorLoader LinkGrabber to extract all links.
        if (isLgCrawlMode) {
            function isStillSecurityChallenge() {
                const titleLow = (document.title || "").trim().toLowerCase();
                if (
                    titleLow === "just a moment..." ||
                    titleLow.startsWith("just a moment") ||
                    titleLow.includes("attention required") ||
                    titleLow.includes("checking your browser") ||
                    titleLow.includes("ddos-guard")
                ) {
                    return true;
                }
                if (
                    document.querySelector(
                        '#challenge-running, #cf-challenge-running, form#challenge-form, #turnstile-wrapper, #ddg-challenge, #anubis_challenge, iframe[src*="challenges.cloudflare.com"], iframe[src*="mcaptcha"]'
                    )
                ) {
                    return true;
                }
                const ts = document.querySelector(".cf-turnstile, altcha-widget, .frc-captcha");
                if (ts && isVisibleElement(ts)) return true;
                return false;
            }

            function sendVerifiedPageToLinkGrabber(isManual = false) {
                if (sentAlready) return;
                if (!isManual && isStillSecurityChallenge()) {
                    statusEl.textContent = "🛡️ Complete security check below — links will auto-extract";
                    return;
                }
                const html = document.documentElement ? document.documentElement.outerHTML : "";
                if (!html || html.length < 250) return;
                sentAlready = true;
                if (sendPageBtn) sendPageBtn.disabled = true;
                statusEl.textContent = "✅ Page verified — extracting links into LinkGrabber...";
                try {
                    api.runtime.sendMessage(
                        {
                            type: "TL_EXT_SOLVED",
                            pageHtml: html.slice(0, 2 * 1024 * 1024),
                            pageUrl: window.location.href,
                            cookies: document.cookie || "",
                            referer: window.location.href
                        },
                        (resp) => {
                            const err = api.runtime && api.runtime.lastError ? api.runtime.lastError.message : "";
                            if (err || !(resp && resp.ok)) {
                                sentAlready = false;
                                if (sendPageBtn) sendPageBtn.disabled = false;
                                statusEl.textContent = "⚠️ " + (err || (resp && resp.error) || "Complete verification first, then click Extract Links Now");
                            }
                        }
                    );
                } catch (_) {
                    sentAlready = false;
                    if (sendPageBtn) sendPageBtn.disabled = false;
                }
            }

            if (sendPageBtn) {
                sendPageBtn.addEventListener("click", () => sendVerifiedPageToLinkGrabber(true));
            }

            if (isStillSecurityChallenge()) {
                statusEl.textContent = "🛡️ Complete security check below — links will auto-extract";
                const clearPoll = setInterval(() => {
                    if (sentAlready) {
                        clearInterval(clearPoll);
                        return;
                    }
                    if (!isStillSecurityChallenge()) {
                        clearInterval(clearPoll);
                        isolatedMode = false;
                        applyIsolation(true);
                        setTimeout(() => sendVerifiedPageToLinkGrabber(false), 600);
                    }
                }, 1200);
            } else {
                // Real webpage has loaded after Cloudflare/verification cleared; show page cleanly & extract
                isolatedMode = false;
                applyIsolation(true);
                setTimeout(() => sendVerifiedPageToLinkGrabber(false), 750);
            }
            return;
        }

        // Capture clicks on unlocked direct binary download links after human solves CAPTCHA
        document.addEventListener(
            "click",
            (ev) => {
                if (sentAlready) return;
                const a = ev.target && ev.target.closest ? ev.target.closest("a[href]") : null;
                if (!a) return;
                const href = a.href || "";
                if (!href.startsWith("http://") && !href.startsWith("https://")) return;
                const txtLow = (a.textContent || "").trim().toLowerCase();
                const normHref = href.split("#")[0].replace(/\/$/, "");
                const normPage = window.location.href.split("#")[0].replace(/\/$/, "");
                const isExplicitFinalDlLink =
                    normHref !== normPage &&
                    (txtLow.includes("click here to download") ||
                        txtLow.includes("direct download link") ||
                        txtLow === "download file" ||
                        txtLow === "start download");

                if (a.hasAttribute("download") || DIRECT_FILE_RE.test(href) || XFS_DIRECT_DL_RE.test(href) || isExplicitFinalDlLink) {
                    ev.preventDefault();
                    sentAlready = true;
                    statusEl.textContent = "✅ Download link captured — sending to TorLoader...";
                    try {
                        api.runtime.sendMessage(
                            {
                                type: "TL_EXT_SOLVED",
                                unlockedUrl: href,
                                cookies: document.cookie || "",
                                referer: window.location.href
                            },
                            (resp) => {
                                const err = api.runtime && api.runtime.lastError ? api.runtime.lastError.message : "";
                                if (err || !(resp && resp.ok)) {
                                    sentAlready = false;
                                    statusEl.textContent = "⚠️ " + (err || (resp && resp.error) || "Handoff failed — click Download again");
                                }
                            }
                        );
                    } catch (_) {
                        sentAlready = false;
                    }
                }
            },
            true
        );

        // Watch for solved widget token on single-step pages (when the hoster doesn't auto-submit)
        const tokenPoll = setInterval(() => {
            if (sentAlready) {
                clearInterval(tokenPoll);
                return;
            }
            const solved = TOKEN_INPUT_CHECKS.some(({ selector, minLen }) => {
                const tokEl = document.querySelector(selector);
                return Boolean(tokEl && (tokEl.value || "").trim().length >= minLen);
            });
            if (solved) {
                statusEl.textContent = "✅ CAPTCHA solved — click the hoster's Download button to start in TorLoader!";
                if (isolatedMode) {
                    // Reveal the hoster's Download submit button if it's outside the CAPTCHA box
                    isolatedMode = false;
                    applyIsolation();
                }
            }
        }, 700);
    });
})();
