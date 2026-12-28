"""
TorLoader - Declarative Community Hoster Template Schema & Starter Blueprints
Enforces strict JSON manifest validation (schema_version: 1) with zero arbitrary code
execution, safe regex bounds, and HTTP(S)-only Tor-routed endpoints.
"""
import json
import re
from pathlib import Path
from urllib.parse import urlparse

VALID_TEMPLATE_TYPES = (
    "xfilesharing",
    "yetishare",
    "json_api",
    "html_selector",
    "direct_regex",
    "folder_crawler",
)
VALID_CATEGORIES = ("och", "cloud", "media", "debrid", "decrypter")
PLUGIN_ID_RE = re.compile(r"^tpl_[a-z0-9_]{3,48}$")
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-.*]{0,120}[a-z0-9])?$")

STARTER_TEMPLATE_BLUEPRINTS: list[dict] = [
    {
        "schema_version": 1,
        "plugin_id": "tpl_xfs_blueprint",
        "name": "XFileSharingPro Example (Blueprint)",
        "author": "TorLoader Community",
        "version": "1.0.0",
        "category": "och",
        "priority": 86,
        "template_type": "xfilesharing",
        "description": "Clone this template to support any XFileSharingPro-based hoster (supports API key, free wait timers, password shares, and Tor-proxied image CAPTCHAs).",
        "domains": ["xfs-example.invalid"],
        "url_pattern": r"^https?://(?:www\.)?xfs-example\.invalid/(?P<file_id>[a-z0-9]{12})(?:/.*)?$",
        "auth": {
            "optional": True,
            "provider_id": "tpl_xfs_blueprint",
            "label": "XFS Example API Key (optional)",
            "header_name": "",
            "header_prefix": "",
        },
        "probe": {
            "method": "GET",
            "url_template": "",
            "api_info_endpoint": "/api/file/info?key={api_key}&file_code={file_id}",
            "offline_markers": ["File Not Found", "file was deleted", "No such file"],
        },
        "resolve": {
            "mode": "xfilesharing",
            "api_download_endpoint": "/api/file/direct_link?key={api_key}&file_code={file_id}",
            "download_link_selector": "a#direct_link, a.btn-dow",
            "download_link_regex": "",
        },
    },
    {
        "schema_version": 1,
        "plugin_id": "tpl_yetishare_blueprint",
        "name": "YetiShare Example (Blueprint)",
        "author": "TorLoader Community",
        "version": "1.0.0",
        "category": "och",
        "priority": 85,
        "template_type": "yetishare",
        "description": "Clone this template for any YetiShare CMS hoster (supports /api/v2/ tokens, public file metadata, and folder shares).",
        "domains": ["yetishare-example.invalid"],
        "url_pattern": r"^https?://(?:www\.)?yetishare-example\.invalid/(?P<file_id>[A-Za-z0-9]{4,32})(?:/.*)?$",
        "auth": {
            "optional": True,
            "provider_id": "tpl_yetishare_blueprint",
            "label": "YetiShare Access Token (optional)",
            "header_name": "Authorization",
            "header_prefix": "Bearer ",
        },
        "probe": {
            "method": "GET",
            "url_template": "",
            "offline_markers": ["File has been removed", "File not found"],
        },
        "resolve": {
            "mode": "yetishare",
            "download_link_selector": "a.download-btn, a[href*='download_token']",
            "download_link_regex": "",
        },
    },
    {
        "schema_version": 1,
        "plugin_id": "tpl_json_api_blueprint",
        "name": "REST JSON API Hoster (Blueprint)",
        "author": "TorLoader Community",
        "version": "1.0.0",
        "category": "och",
        "priority": 86,
        "template_type": "json_api",
        "description": "Declarative blueprint for any modern hoster exposing a public or Bearer-token JSON metadata & download API.",
        "domains": ["api-host-example.invalid"],
        "url_pattern": r"^https?://(?:www\.)?api-host-example\.invalid/f/(?P<file_id>[A-Za-z0-9_-]{4,40})",
        "auth": {
            "optional": True,
            "provider_id": "tpl_json_api_blueprint",
            "label": "API Host Bearer Token (optional)",
            "header_name": "Authorization",
            "header_prefix": "Bearer ",
        },
        "probe": {
            "method": "GET",
            "url_template": "https://api-host-example.invalid/api/v1/files/{file_id}",
            "filename_path": "data.filename",
            "size_path": "data.size_bytes",
            "download_url_path": "data.download_url",
            "offline_status_codes": [404, 410],
            "password_markers": ["password_required", "invalid_password"],
        },
        "resolve": {
            "mode": "from_probe_or_template",
            "url_template": "https://api-host-example.invalid/api/v1/files/{file_id}/download",
            "download_url_path": "data.download_url",
        },
    },
    {
        "schema_version": 1,
        "plugin_id": "tpl_html_hoster_blueprint",
        "name": "HTML CSS-Selector Hoster (Blueprint)",
        "author": "TorLoader Community",
        "version": "1.0.0",
        "category": "och",
        "priority": 84,
        "template_type": "html_selector",
        "description": "Extracts filename, size, and direct download link from any HTML download page using CSS selectors or regex (with built-in CAPTCHA & password detection).",
        "domains": ["html-host-example.invalid"],
        "url_pattern": r"^https?://(?:www\.)?html-host-example\.invalid/file/(?P<file_id>[A-Za-z0-9_-]+)",
        "auth": {
            "optional": True,
            "provider_id": "",
            "label": "",
            "header_name": "",
            "header_prefix": "",
        },
        "probe": {
            "method": "GET",
            "url_template": "",
            "filename_selector": "h1.file-title, .filename",
            "size_selector": ".file-size",
            "download_link_selector": "a#downloadButton, a.direct-download",
            "download_link_regex": "",
            "offline_markers": ["404 Not Found", "File removed"],
        },
        "resolve": {
            "mode": "html_selector",
            "download_link_selector": "a#downloadButton, a.direct-download",
            "download_link_regex": "",
        },
    },
    {
        "schema_version": 1,
        "plugin_id": "tpl_pastebin_crawler_blueprint",
        "name": "Pastebin / Mirror Folder Crawler (Blueprint)",
        "author": "TorLoader Community",
        "version": "1.0.0",
        "category": "decrypter",
        "priority": 83,
        "template_type": "folder_crawler",
        "description": "Crawls a paste, release list, or mirror folder page over Tor and extracts matching download links into a single grouped LinkGrabber package.",
        "domains": ["paste-example.invalid"],
        "url_pattern": r"^https?://(?:www\.)?paste-example\.invalid/(?:raw/)?(?P<paste_id>[A-Za-z0-9_-]{4,40})",
        "auth": {
            "optional": True,
            "provider_id": "",
            "label": "",
            "header_name": "",
            "header_prefix": "",
        },
        "probe": {
            "method": "GET",
            "url_template": "",
            "package_title_selector": "title, h1",
            "link_selector": "a[href]",
            "link_regex": r"https?://[^\s\"'<>]+\.(?:zip|7z|rar|tar\.gz|iso|mp4|mkv|pdf)",
            "offline_markers": ["Paste not found", "404"],
        },
        "resolve": {
            "mode": "folder_crawler",
        },
    },
]


def get_templates_dir() -> Path:
    from flask import current_app, has_app_context

    if has_app_context() and current_app.config.get("CUSTOM_TEMPLATES_DIR"):
        d = Path(current_app.config["CUSTOM_TEMPLATES_DIR"])
    else:
        d = Path(__file__).resolve().parent / "custom" / "templates"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _validate_safe_regex(pattern: str, field_name: str) -> str:
    pat = (pattern or "").strip()
    if not pat:
        return ""
    if len(pat) > 260:
        raise ValueError(f"{field_name} exceeds maximum length of 260 characters.")
    # Guard against catastrophic nested quantifiers like (.+)+ or (a*)*
    if re.search(r"\([^)]*[+*][^)]*\)[+*]", pat):
        raise ValueError(f"{field_name} contains nested quantifiers which are rejected for safety.")
    try:
        re.compile(pat)
    except re.error as exc:
        raise ValueError(f"Invalid regular expression in {field_name}: {exc}") from exc
    return pat


def _validate_url_template(tpl: str, field_name: str) -> str:
    val = (tpl or "").strip()
    if not val:
        return ""
    if len(val) > 512:
        raise ValueError(f"{field_name} is too long (max 512 chars).")
    # Allow relative paths starting with '/' or strict http:// / https:// URLs only
    if val.startswith("/"):
        return val
    probe_url = re.sub(r"\{[a-zA-Z0-9_]+\}", "placeholder", val)
    parsed = urlparse(probe_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{field_name} must use http:// or https:// (got '{val[:60]}').")
    return val


def validate_and_normalize_template(raw: dict) -> dict:
    """Validates and normalizes a declarative community template JSON manifest."""
    if not isinstance(raw, dict):
        raise ValueError("Template manifest must be a JSON object.")

    schema_ver = int(raw.get("schema_version", 1))
    if schema_ver != 1:
        raise ValueError(f"Unsupported schema_version '{schema_ver}'. Expected 1.")

    plugin_id = str(raw.get("plugin_id") or "").strip().lower()
    if not PLUGIN_ID_RE.match(plugin_id):
        raise ValueError(
            "plugin_id must start with 'tpl_' followed by 3-48 lowercase letters, digits, or underscores (e.g. 'tpl_myhost')."
        )

    name = str(raw.get("name") or "").strip()[:120]
    if len(name) < 2:
        raise ValueError("Template 'name' must be at least 2 characters.")

    template_type = str(raw.get("template_type") or "").strip().lower()
    if template_type not in VALID_TEMPLATE_TYPES:
        raise ValueError(f"template_type must be one of: {', '.join(VALID_TEMPLATE_TYPES)}.")

    category = str(raw.get("category") or ("decrypter" if template_type == "folder_crawler" else "och")).strip().lower()
    if category not in VALID_CATEGORIES:
        category = "och"

    try:
        priority = max(1, min(94, int(raw.get("priority", 85))))
    except (TypeError, ValueError):
        priority = 85

    raw_domains = raw.get("domains")
    if isinstance(raw_domains, str):
        raw_domains = [d.strip() for d in raw_domains.split(",") if d.strip()]
    if not isinstance(raw_domains, list) or not raw_domains:
        raise ValueError("At least one supported domain is required in 'domains'.")

    domains: list[str] = []
    for d in raw_domains[:50]:
        cleaned = str(d or "").strip().lower()
        cleaned = re.sub(r"^https?://", "", cleaned).split("/")[0].strip()
        if not cleaned or not DOMAIN_RE.match(cleaned):
            raise ValueError(f"Invalid domain entry: '{d}'.")
        if cleaned not in domains:
            domains.append(cleaned)

    url_pattern = _validate_safe_regex(str(raw.get("url_pattern") or ""), "url_pattern")

    raw_auth = raw.get("auth") if isinstance(raw.get("auth"), dict) else {}
    auth_provider = re.sub(r"[^a-z0-9_]", "", str(raw_auth.get("provider_id") or "").strip().lower())[:64]
    auth = {
        "optional": bool(raw_auth.get("optional", True)),
        "provider_id": auth_provider,
        "label": str(raw_auth.get("label") or "")[:120],
        "header_name": re.sub(r"[^\w\-]", "", str(raw_auth.get("header_name") or "").strip())[:64],
        "header_prefix": str(raw_auth.get("header_prefix") or "")[:32],
    }

    raw_probe = raw.get("probe") if isinstance(raw.get("probe"), dict) else {}
    probe_method = str(raw_probe.get("method") or "GET").strip().upper()
    if probe_method not in ("GET", "POST", "HEAD"):
        probe_method = "GET"

    probe = {
        "method": probe_method,
        "url_template": _validate_url_template(str(raw_probe.get("url_template") or ""), "probe.url_template"),
        "api_info_endpoint": _validate_url_template(str(raw_probe.get("api_info_endpoint") or ""), "probe.api_info_endpoint"),
        "filename_path": str(raw_probe.get("filename_path") or "").strip()[:120],
        "size_path": str(raw_probe.get("size_path") or "").strip()[:120],
        "download_url_path": str(raw_probe.get("download_url_path") or "").strip()[:120],
        "filename_selector": str(raw_probe.get("filename_selector") or "").strip()[:160],
        "size_selector": str(raw_probe.get("size_selector") or "").strip()[:160],
        "download_link_selector": str(raw_probe.get("download_link_selector") or "").strip()[:160],
        "download_link_regex": _validate_safe_regex(str(raw_probe.get("download_link_regex") or ""), "probe.download_link_regex"),
        "package_title_selector": str(raw_probe.get("package_title_selector") or "").strip()[:120],
        "link_selector": str(raw_probe.get("link_selector") or "").strip()[:120],
        "link_regex": _validate_safe_regex(str(raw_probe.get("link_regex") or ""), "probe.link_regex"),
        "offline_status_codes": [
            int(c) for c in (raw_probe.get("offline_status_codes") or [404, 410])
            if str(c).isdigit()
        ][:10],
        "offline_markers": [str(m).strip()[:80] for m in (raw_probe.get("offline_markers") or []) if str(m).strip()][:20],
        "password_markers": [str(m).strip()[:80] for m in (raw_probe.get("password_markers") or []) if str(m).strip()][:20],
    }

    raw_resolve = raw.get("resolve") if isinstance(raw.get("resolve"), dict) else {}
    resolve = {
        "mode": str(raw_resolve.get("mode") or template_type).strip().lower()[:40],
        "url_template": _validate_url_template(str(raw_resolve.get("url_template") or ""), "resolve.url_template"),
        "api_download_endpoint": _validate_url_template(str(raw_resolve.get("api_download_endpoint") or ""), "resolve.api_download_endpoint"),
        "download_url_path": str(raw_resolve.get("download_url_path") or "").strip()[:120],
        "download_link_selector": str(raw_resolve.get("download_link_selector") or "").strip()[:160],
        "download_link_regex": _validate_safe_regex(str(raw_resolve.get("download_link_regex") or ""), "resolve.download_link_regex"),
    }

    return {
        "schema_version": 1,
        "plugin_id": plugin_id,
        "name": name,
        "author": str(raw.get("author") or "Community").strip()[:80] or "Community",
        "version": str(raw.get("version") or "1.0.0").strip()[:24] or "1.0.0",
        "category": category,
        "priority": priority,
        "template_type": template_type,
        "description": str(raw.get("description") or f"Community {template_type} template plugin.").strip()[:400],
        "domains": domains,
        "url_pattern": url_pattern,
        "auth": auth,
        "probe": probe,
        "resolve": resolve,
    }


def ensure_starter_templates() -> list[Path]:
    """Seeds the 5 starter community blueprints into app/plugins/custom/templates/ if the directory is empty."""
    tpl_dir = get_templates_dir()
    existing = list(tpl_dir.glob("*.json"))
    if existing:
        return existing
    written = []
    for bp in STARTER_TEMPLATE_BLUEPRINTS:
        normalized = validate_and_normalize_template(bp)
        path = tpl_dir / f"{normalized['plugin_id']}.json"
        path.write_text(json.dumps(normalized, indent=2), encoding="utf-8")
        written.append(path)
    return written
