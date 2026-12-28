"""
TorLoader - LinknameCleaner, File Classifier, and Filter/Packagizer Rules Engine
Provides link name normalization, archive grouping, and per-user filtering/packaging rules.
"""
import re
from urllib.parse import urlparse

from app.extensions import db
from app.models.linkgrabber_item import LinkGrabberRule
from app.services.storage_service import sanitize_subfolder

CATEGORY_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "archive": (
        ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz",
        ".zst", ".lz4", ".cab", ".arj", ".lzh", ".rev", ".par", ".par2",
    ),
    "video": (
        ".mp4", ".mkv", ".webm", ".avi", ".mov", ".wmv", ".flv", ".m4v", ".ts", ".m3u8", ".mpg", ".mpeg",
    ),
    "audio": (
        ".mp3", ".flac", ".ogg", ".opus", ".wav", ".m4a", ".aac", ".wma", ".alac",
    ),
    "image": (
        ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".svg", ".avif", ".tiff", ".ico",
    ),
    "document": (
        ".pdf", ".epub", ".mobi", ".azw3", ".cbz", ".cbr", ".djvu",
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".sql", ".sqlite", ".parquet", ".nfo", ".sfv",
    ),
    "executable": (
        ".exe", ".msi", ".msix", ".dmg", ".pkg", ".deb", ".rpm", ".apk", ".aab", ".ipa",
        ".appimage", ".iso", ".img", ".bin", ".run", ".sh", ".torrent",
    ),
}

MULTIPART_ARCHIVE_PATTERNS = (
    re.compile(r"\.vol\d+\+\d+\.par2$", re.IGNORECASE),
    re.compile(r"\.part\d+\.(?:rar|exe|rev|zip|7z)$", re.IGNORECASE),
    re.compile(r"\.(?:7z|zip|rar|tar\.gz|tar\.xz|tar\.bz2)\.\d{3}$", re.IGNORECASE),
    re.compile(r"\.r\d{2,3}$", re.IGNORECASE),
    re.compile(r"\.\d{3}$", re.IGNORECASE),
    re.compile(r"\.(?:rev|par2?)$", re.IGNORECASE),
)

RECOVERY_FILE_RE = re.compile(r"(?:\.vol\d+\+\d+\.par2|\.(?:rev|par2?))$", re.IGNORECASE)
TAR_DOUBLE_EXT_RE = re.compile(r"\.tar\.(?:gz|bz2|xz|zst|lz4)$", re.IGNORECASE)
SIMPLE_EXT_RE = re.compile(r"\.[a-z0-9]{1,8}$", re.IGNORECASE)

DEFAULT_JD2_RULES = (
    {
        "name": "Disable Archive *.rev Files",
        "rule_type": "packagizer",
        "enabled": True,
        "sort_order": 10,
        "filename_pattern": r"\.rev$",
        "hoster_pattern": "",
        "file_category": "",
        "filter_action": "uncheck",
        "set_selected": False,
    },
    {
        "name": "Disable Parity *.par / *.par2 Files",
        "rule_type": "packagizer",
        "enabled": True,
        "sort_order": 20,
        "filename_pattern": r"\.par2?$",
        "hoster_pattern": "",
        "file_category": "",
        "filter_action": "uncheck",
        "set_selected": False,
    },
)


def classify_file_category(filename: str) -> str:
    low = (filename or "").strip().lower()
    if not low:
        return "other"
    if re.search(r"\.(?:\d{3}|r\d{2,3})$", low):
        return "archive"
    for cat, exts in CATEGORY_EXTENSIONS.items():
        if any(low.endswith(ext) for ext in exts):
            return cat
    return "other"


def is_recovery_file(filename: str) -> bool:
    return bool(RECOVERY_FILE_RE.search((filename or "").strip()))


def extract_archive_group(filename: str) -> str:
    """Returns normalized multi-part archive stem if filename is a split archive or recovery volume, else ''."""
    name = (filename or "").strip()
    if not name:
        return ""
    for pat in MULTIPART_ARCHIVE_PATTERNS:
        if pat.search(name):
            stem = pat.sub("", name).strip(" ._-")
            return stem[:140]
    return ""


def clean_package_name(filename: str, fallback: str = "Downloads") -> str:
    """
    LinknameCleaner package name builder:
    Groups multi-part archives (.part01.rar, .7z.001, .r00, .rev, .par2) into one clean package name.
    """
    raw = (filename or "").strip()
    if not raw:
        return fallback

    stem = raw
    for pat in MULTIPART_ARCHIVE_PATTERNS:
        new_stem = pat.sub("", stem)
        if new_stem != stem:
            stem = new_stem
            break
    else:
        if TAR_DOUBLE_EXT_RE.search(stem):
            stem = TAR_DOUBLE_EXT_RE.sub("", stem)
        elif "." in stem:
            stem = SIMPLE_EXT_RE.sub("", stem)

    # Clean separators while preserving version numbers like v1.2
    stem = stem.replace("_", " ")
    stem = re.sub(r"(?<!\d)\.(?!\d)", " ", stem)
    stem = re.sub(r"\s+", " ", stem).strip(" -_.")
    if len(stem) < 2:
        return fallback
    return stem[:120]


def normalize_hoster_domain(url: str) -> str:
    host = (urlparse(url or "").hostname or "").strip().lower()
    if host.startswith("www."):
        host = host[4:]
    return host[:120]


def seed_default_rules_for_user(user_id: int) -> None:
    """Seeds the two built-in recovery-file rules for a user if they have no rules yet."""
    if not user_id:
        return
    existing_count = LinkGrabberRule.query.filter_by(user_id=user_id).count()
    if existing_count > 0:
        return
    for spec in DEFAULT_JD2_RULES:
        db.session.add(LinkGrabberRule(user_id=user_id, **spec))
    db.session.commit()


def _pattern_matches(pattern: str, value: str) -> bool:
    pat = (pattern or "").strip()
    if not pat:
        return True
    target = value or ""
    try:
        return re.search(pat, target, re.IGNORECASE) is not None
    except re.error:
        return pat.lower() in target.lower()


def _rule_matches(
    rule: LinkGrabberRule,
    filename: str,
    hoster_domain: str,
    file_category: str,
    file_size_bytes: int | None,
) -> bool:
    if not rule.enabled:
        return False
    has_any_cond = False
    if rule.filename_pattern:
        has_any_cond = True
        if not _pattern_matches(rule.filename_pattern, filename):
            return False
    if rule.hoster_pattern:
        has_any_cond = True
        if not _pattern_matches(rule.hoster_pattern, hoster_domain):
            return False
    if rule.file_category:
        has_any_cond = True
        if (file_category or "other").lower() != rule.file_category.strip().lower():
            return False
    if rule.min_size_bytes is not None:
        has_any_cond = True
        if file_size_bytes is None or file_size_bytes < int(rule.min_size_bytes):
            return False
    if rule.max_size_bytes is not None:
        has_any_cond = True
        if file_size_bytes is None or file_size_bytes > int(rule.max_size_bytes):
            return False
    return has_any_cond


def evaluate_rules_for_item(
    user_id: int,
    filename: str,
    hoster_domain: str,
    file_category: str,
    file_size_bytes: int | None,
    package_name: str,
    target_subfolder: str,
) -> dict:
    """
    Evaluates all enabled LinkFilter & Packagizer rules for a user against a discovered item.
    Returns dict: {drop, selected, package_name, target_subfolder, priority, matched_rule}.
    """
    rules = (
        LinkGrabberRule.query.filter_by(user_id=user_id, enabled=True)
        .order_by(LinkGrabberRule.sort_order.asc(), LinkGrabberRule.id.asc())
        .all()
    )

    drop = False
    selected = True
    out_pkg = package_name
    out_sub = target_subfolder
    priority = 0
    matched_rule = ""

    for rule in rules:
        if not _rule_matches(rule, filename, hoster_domain, file_category, file_size_bytes):
            continue
        matched_rule = rule.name

        if rule.rule_type == "filter":
            if rule.filter_action == "ignore":
                drop = True
                break
            elif rule.filter_action == "uncheck":
                selected = False
        else:
            # Packagizer rule
            if rule.set_package_name:
                out_pkg = (
                    rule.set_package_name
                    .replace("<jd:packagename>", out_pkg)
                    .replace("<jd:hoster>", hoster_domain or "hoster")
                )[:200]
            if rule.set_subfolder:
                rendered_sub = (
                    rule.set_subfolder
                    .replace("<jd:packagename>", out_pkg)
                    .replace("<jd:hoster>", hoster_domain or "hoster")
                )
                out_sub = sanitize_subfolder(rendered_sub)
            elif rule.set_package_name:
                out_sub = sanitize_subfolder(out_pkg)
            if rule.set_priority is not None:
                priority = max(-10, min(100, int(rule.set_priority)))
            if rule.set_selected is not None:
                selected = bool(rule.set_selected)

    return {
        "drop": drop,
        "selected": selected,
        "package_name": out_pkg,
        "target_subfolder": out_sub,
        "priority": priority,
        "matched_rule": matched_rule,
    }
