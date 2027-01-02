/**
 * TorLoader Page Bridge — runs ONLY on pages declaring <meta name="torloader-app" content="1">.
 * Advertises extension presence to TorLoader's web UI and relays CAPTCHA popup requests
 * and completion events between the page and background.js.
 */
(function () {
    const meta = document.querySelector('meta[name="torloader-app"]');
    if (!meta) return;

    const api = typeof browser !== "undefined" ? browser : chrome;

    const EXT_VERSION = "1.4.2";

    // Advertise presence via DOM attribute + postMessage (works cleanly across isolated worlds)
    document.documentElement.dataset.tlExtensionReady = EXT_VERSION;
    window.postMessage({ type: "TL_EXT_READY", version: EXT_VERSION }, window.location.origin);

    window.addEventListener("message", (ev) => {
        if (ev.source !== window || !ev.data || typeof ev.data !== "object") return;
        if (ev.data.type === "TL_EXT_PING_PAGE") {
            if (api && api.runtime && api.runtime.id) {
                window.postMessage({ type: "TL_EXT_READY", version: EXT_VERSION }, window.location.origin);
            }
            return;
        }
        if (ev.data.type === "TL_EXT_OPEN_CAPTCHA") {
            if (!api || !api.runtime || !api.runtime.id) {
                window.postMessage(
                    {
                        type: "TL_EXT_OPEN_CAPTCHA_ACK",
                        ok: false,
                        error: "Extension was updated/reloaded — please refresh this TorLoader tab (F5)."
                    },
                    window.location.origin
                );
                return;
            }
            try {
                api.runtime.sendMessage(
                    {
                        type: "TL_EXT_OPEN_CAPTCHA",
                        mode: ev.data.mode || "download",
                        lgItemId: ev.data.lgItemId || null,
                        sourceUrl: ev.data.sourceUrl,
                        packageId: ev.data.packageId,
                        packageName: ev.data.packageName,
                        token: ev.data.token,
                        callbackUrl: ev.data.callbackUrl,
                        rotateUrl: ev.data.rotateUrl || "",
                        torSocksHostHint: ev.data.torSocksHostHint || "",
                        torSocksPortHint: ev.data.torSocksPortHint || 9052,
                        bridgeRunning: ev.data.bridgeRunning !== false,
                        currentExitIp: ev.data.currentExitIp || ""
                    },
                    (resp) => {
                        const runtimeErr = api.runtime && api.runtime.lastError ? api.runtime.lastError.message : "";
                        window.postMessage(
                            {
                                type: "TL_EXT_OPEN_CAPTCHA_ACK",
                                ok: Boolean(!runtimeErr && resp && resp.ok),
                                error: runtimeErr || (resp && resp.error) || ""
                            },
                            window.location.origin
                        );
                    }
                );
            } catch (err) {
                window.postMessage(
                    {
                        type: "TL_EXT_OPEN_CAPTCHA_ACK",
                        ok: false,
                        error: "Extension context reloaded — please refresh this TorLoader tab (F5)."
                    },
                    window.location.origin
                );
            }
        }
    });

    // Relay completion & Tor-rotation requests from background.js through this trusted TorLoader tab
    // (guarantees 100% delivery even when TorLoader runs over self-signed HTTPS on LAN!)
    try {
        if (api && api.runtime && api.runtime.onMessage) {
            api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
                if (!msg || !msg.type) return false;
                if (msg.type === "TL_EXT_CAPTCHA_DONE") {
                    window.postMessage(
                        {
                            type: "TL_EXT_CAPTCHA_DONE",
                            mode: msg.mode || "download",
                            lgItemId: msg.lgItemId || null,
                            packageId: msg.packageId,
                            message: msg.message || "CAPTCHA verified — starting download!"
                        },
                        window.location.origin
                    );
                    sendResponse({ ok: true });
                    return false;
                }
                if (msg.type === "TL_EXT_COMPLETE_VIA_TAB") {
                    fetch(msg.callbackUrl, {
                        method: "POST",
                        headers: { "Content-Type": "application/json", "Accept": "application/json" },
                        credentials: "same-origin",
                        body: JSON.stringify(msg.payload || {})
                    })
                        .then((r) => r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` })))
                        .then((data) => {
                            if (data && data.ok) {
                                window.postMessage(
                                    {
                                        type: "TL_EXT_CAPTCHA_DONE",
                                        mode: msg.mode || "download",
                                        lgItemId: msg.lgItemId || null,
                                        packageId: msg.packageId,
                                        message: data.message || "CAPTCHA verified — starting download!"
                                    },
                                    window.location.origin
                                );
                            }
                            sendResponse(data);
                        })
                        .catch((err) => sendResponse({ ok: false, error: err.message || "Request failed." }));
                    return true;
                }
                if (msg.type === "TL_EXT_REMOTE_FETCH_VIA_TAB") {
                    let targetOrigin = "";
                    try {
                        targetOrigin = new URL(msg.url).origin;
                    } catch (_) {
                        sendResponse({ ok: false, networkError: true, error: "Invalid request URL." });
                        return false;
                    }
                    if (targetOrigin !== window.location.origin) {
                        sendResponse({ ok: false, networkError: true, error: "Origin mismatch." });
                        return false;
                    }
                    fetch(msg.url, {
                        method: msg.method || "GET",
                        headers: msg.headers || {},
                        credentials: "omit",
                        body: msg.body
                    })
                        .then(async (r) => {
                            const data = await r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` }));
                            sendResponse({ relayed: true, status: r.status, data });
                        })
                        .catch((err) => sendResponse({ relayed: false, networkError: true, error: err.message || "Tab fetch failed." }));
                    return true;
                }
                if (msg.type === "TL_EXT_ROTATE_VIA_TAB") {
                    fetch(msg.rotateUrl, {
                        method: "POST",
                        headers: { "Content-Type": "application/json", "Accept": "application/json" },
                        credentials: "same-origin",
                        body: JSON.stringify({ token: msg.token })
                    })
                        .then((r) => r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` })))
                        .then((data) => sendResponse(data))
                        .catch((err) => sendResponse({ ok: false, error: err.message || "Rotate failed." }));
                    return true;
                }
                return false;
            });
        }
    } catch (_) {}
})();
