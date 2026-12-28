"""
TorLoader - Tor Browser Proxy & Session REST API
All endpoints require authentication (@login_required) and enforce strict zero-leak CSP,
no-referrer headers, SSRF protection, and Tor Kill-Switch compliance.
"""
from urllib.parse import quote, urlencode, urlparse, urlunparse

from flask import Blueprint, Response, jsonify, redirect, request
from flask_login import current_user, login_required

from app.services.tor_browser_service import (
    BROWSER_ASSET_CSP,
    BrowserUrlError,
    build_render_csp,
    normalize_security_mode,
    tor_browser_service,
    verify_browser_media_token,
)
from app.services.tor_service import TorKillSwitchError

browser_api_bp = Blueprint("browser_api", __name__)


def _resolve_proxy_user_id() -> tuple[int | None, str]:
    """
    Authenticates /api/browser/render, /asset, /script, and /proxy via either the normal Flask
    session cookie (Safest mode) OR the short-lived HMAC-signed __tl_tok token (Medium
    opaque-origin mode, where browsers omit session cookies on subresources, link clicks, and forms).
    """
    tok = (request.args.get("__tl_tok") or (request.form.get("__tl_tok") if request.method == "POST" else "") or "").strip()
    if current_user.is_authenticated:
        return int(current_user.id), tok
    if tok:
        uid = verify_browser_media_token(tok)
        if uid:
            return uid, tok
    return None, ""


def _apply_render_security_headers(resp: Response, mode: str = "safest", app_origin: str = "") -> Response:
    norm_mode = normalize_security_mode(mode)
    resp.headers["Content-Security-Policy"] = build_render_csp(norm_mode, app_origin=app_origin)
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    resp.headers["X-TL-Browser-Mode"] = norm_mode
    return resp


def _request_app_origin() -> str:
    return f"{request.scheme}://{request.host}"


@browser_api_bp.route("/render", methods=["GET", "POST"])
def render_proxied_page():
    """Renders a remote clearnet or .onion webpage strictly via Tor SOCKS5h."""
    uid, _ = _resolve_proxy_user_id()
    if uid is None:
        return jsonify({"ok": False, "authenticated": False, "error": "Authentication required"}), 401

    raw_url = (request.args.get("url") or "").strip()
    raw_mode = (request.args.get("mode") or request.args.get("__tl_mode") or "").strip()

    # Handle rewritten GET HTML forms (uses hidden __tl_target field + user query inputs)
    if request.method == "GET" and not raw_url and request.args.get("__tl_target"):
        target_base = (request.args.get("__tl_target") or "").strip()
        fwd_params = [
            (k, v)
            for k, v in request.args.items(multi=True)
            if k not in ("__tl_target", "__tl_mode", "__tl_tok", "mode")
        ]
        parsed = urlparse(target_base)
        qs = urlencode(fwd_params, doseq=True)
        raw_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.params, qs, ""))

    # Defense-in-depth: if the user forced the outer browser's native "Open Link in New Tab"
    # (which sends Sec-Fetch-Dest: document instead of iframe), bounce straight into TorLoader's
    # protected in-app Tor Browser view (/browser?open_url=...) rather than an unframed raw tab!
    if (
        request.method == "GET"
        and raw_url
        and request.headers.get("Sec-Fetch-Dest", "").strip().lower() == "document"
    ):
        return redirect(f"/browser?open_url={quote(raw_url, safe='')}")

    form_data = None
    if request.method == "POST":
        form_data = request.form.to_dict(flat=False)
        if not raw_mode:
            raw_mode = (request.form.get("__tl_mode") or "").strip()
        form_data.pop("__tl_mode", None)
        form_data.pop("__tl_tok", None)
        if not raw_url:
            raw_url = (request.form.get("__tl_target") or "").strip()
            form_data.pop("__tl_target", None)

    mode = normalize_security_mode(raw_mode)
    app_origin = _request_app_origin()
    result = tor_browser_service.render_page(
        user_id=uid,
        raw_url=raw_url,
        method=request.method,
        form_data=form_data,
        security_mode=mode,
        app_origin=app_origin,
    )
    resp = Response(
        result["html"],
        status=200,  # Render cleanly inside iframe even for status/error cards
        mimetype="text/html",
    )
    resp.headers["X-TL-Browser-Status"] = str(result.get("status_code", 200))
    if result.get("final_url"):
        resp.headers["X-TL-Final-URL"] = result["final_url"]
    return _apply_render_security_headers(resp, mode=mode, app_origin=app_origin)


@browser_api_bp.get("/asset")
def fetch_proxied_asset():
    """Fetches a sub-resource (CSS, image, font, favicon) strictly via Tor SOCKS5h."""
    uid, tok = _resolve_proxy_user_id()
    if uid is None:
        return Response(b"", status=401, mimetype="text/plain")
    raw_url = (request.args.get("url") or "").strip()
    if not raw_url:
        return Response(b"", status=400, mimetype="text/plain")
    try:
        body, mimetype, status_code = tor_browser_service.fetch_asset(uid, raw_url, media_token=tok)
    except (BrowserUrlError, TorKillSwitchError):
        return Response(b"", status=403, mimetype="text/plain")
    except Exception:
        return Response(b"", status=502, mimetype="text/plain")

    resp = Response(body, status=status_code if 200 <= status_code < 500 else 502, mimetype=mimetype)
    resp.headers["Content-Security-Policy"] = BROWSER_ASSET_CSP
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Access-Control-Allow-Origin"] = "null"
    resp.headers["Cache-Control"] = "private, max-age=120"
    return resp


@browser_api_bp.get("/script")
def fetch_proxied_script():
    """Fetches a remote JavaScript resource strictly via Tor SOCKS5h for Medium mode."""
    uid, _ = _resolve_proxy_user_id()
    if uid is None:
        return Response(b"/* unauthorized */", status=401, mimetype="application/javascript")
    raw_url = (request.args.get("url") or "").strip()
    if not raw_url:
        return Response(b"", status=400, mimetype="application/javascript")
    try:
        body, mimetype, status_code = tor_browser_service.fetch_script(uid, raw_url)
    except (BrowserUrlError, TorKillSwitchError):
        return Response(b"/* blocked by TorLoader */", status=403, mimetype="application/javascript")
    except Exception:
        return Response(b"/* Tor fetch failed */", status=502, mimetype="application/javascript")

    resp = Response(body, status=status_code if 200 <= status_code < 500 else 502, mimetype=mimetype)
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Access-Control-Allow-Origin"] = "null"
    resp.headers["Cache-Control"] = "private, max-age=120"
    return resp


@browser_api_bp.route("/proxy", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
def proxy_medium_xhr():
    """Proxies fetch()/XHR requests from Medium mode's opaque-origin iframe strictly via Tor SOCKS5h."""
    if request.method == "OPTIONS":
        resp = Response(b"", status=204)
        resp.headers["Access-Control-Allow-Origin"] = "null"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Accept, X-Requested-With"
        return resp

    uid, _ = _resolve_proxy_user_id()
    if uid is None:
        resp = Response(b"Unauthorized", status=401, mimetype="text/plain")
        resp.headers["Access-Control-Allow-Origin"] = "null"
        return resp

    raw_url = (request.args.get("url") or "").strip()
    if not raw_url:
        return Response(b"", status=400, mimetype="text/plain")
    try:
        body, mimetype, status_code = tor_browser_service.proxy_xhr(
            user_id=uid,
            raw_url=raw_url,
            method=request.method,
            data=request.get_data() if request.method in ("POST", "PUT", "PATCH", "DELETE") else None,
            content_type=request.headers.get("Content-Type", ""),
        )
    except (BrowserUrlError, TorKillSwitchError) as exc:
        resp = Response(str(exc).encode("utf-8"), status=403, mimetype="text/plain")
        resp.headers["Access-Control-Allow-Origin"] = "null"
        return resp
    except Exception as exc:
        resp = Response(str(exc).encode("utf-8"), status=502, mimetype="text/plain")
        resp.headers["Access-Control-Allow-Origin"] = "null"
        return resp

    resp = Response(body, status=status_code if 200 <= status_code < 600 else 502, mimetype=mimetype)
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Access-Control-Allow-Origin"] = "null"
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp


@browser_api_bp.get("/links")
@login_required
def get_page_links():
    """Returns extracted links from the current user's active Tor Browser tab."""
    page_url = (request.args.get("url") or "").strip()
    info = tor_browser_service.get_last_links(current_user.id, page_url=page_url)
    return jsonify({"ok": True, **info})


@browser_api_bp.post("/new-identity")
@login_required
def reset_browser_identity():
    """Clears the user's isolated Tor Browser cookies and rotates the Tor circuit isolation salt."""
    new_salt = tor_browser_service.reset_identity(current_user.id)
    return jsonify(
        {
            "ok": True,
            "isolation_salt": new_salt,
            "message": "Tor Browser cookies cleared and a fresh Tor circuit identity has been assigned.",
        }
    )
