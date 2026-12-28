"""
TorLoader - Sandboxed Per-User Storage & Quota Service
Enforces strict per-user filesystem isolation under storage/downloads/<user_slug>/,
prevents path traversal, calculates disk & quota metrics, and streams folders as ZIPs.
"""
import gc
import io
import os
import re
import shutil
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from flask import current_app

from app.extensions import db
from app.models.setting import Setting
from app.models.user import User, sanitize_username_slug


def sanitize_filename(name: str, fallback: str = "download.bin") -> str:
    if not name:
        return fallback
    base = os.path.basename(name.strip().replace("\\", "/"))
    base = re.sub(r'[\x00-\x1f<>:"/\\|?*]', "_", base).strip(" .")
    if not base or base in (".", ".."):
        return fallback
    return base[:220]


def sanitize_subfolder(folder: str) -> str:
    if not folder:
        return ""
    parts = []
    for raw_part in folder.replace("\\", "/").split("/"):
        cleaned = re.sub(r'[\x00-\x1f<>:"/\\|?*]', "_", raw_part).strip(" .")
        if cleaned and cleaned not in (".", ".."):
            parts.append(cleaned[:100])
    return "/".join(parts[:6])


def get_storage_root() -> Path:
    root = Path(current_app.config["DOWNLOAD_STORAGE_DIR"]).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def get_temp_root() -> Path:
    root = Path(current_app.config["TEMP_STORAGE_DIR"]).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def get_user_vault_root(user: User) -> Path:
    vault = (get_storage_root() / user.storage_slug).resolve()
    storage_root = get_storage_root()
    if storage_root not in vault.parents and vault != storage_root:
        raise PermissionError("Invalid user storage root")
    vault.mkdir(parents=True, exist_ok=True)
    return vault


def rename_user_account(target_user: User, raw_new_username: str) -> tuple[bool, str]:
    """
    Validates and renames a User account while migrating its isolated storage/downloads/<slug>/
    vault folder on disk so existing completed files stay accessible.
    """
    new_username = (raw_new_username or "").strip()
    if len(new_username) < 2 or len(new_username) > 64:
        return False, "Username must be between 2 and 64 characters."
    if not re.match(r"^[A-Za-z0-9_.\-]+$", new_username):
        return False, "Username may only contain letters, digits, '_', '-', and '.'."

    existing = User.query.filter(
        User.id != target_user.id,
        db.func.lower(User.username) == new_username.lower(),
    ).first()
    if existing:
        return False, f"Username '{new_username}' is already in use."

    new_slug = sanitize_username_slug(new_username, target_user.id)
    for other in User.query.filter(User.id != target_user.id).all():
        if other.storage_slug == new_slug:
            return False, f"Username '{new_username}' conflicts with an existing user vault folder."

    storage_root = get_storage_root()
    old_vault = (storage_root / target_user.storage_slug).resolve()
    new_vault = (storage_root / new_slug).resolve()
    if storage_root not in new_vault.parents:
        return False, "Invalid target username."

    if old_vault != new_vault and old_vault.exists():
        try:
            if not new_vault.exists():
                shutil.move(str(old_vault), str(new_vault))
            else:
                for child in old_vault.iterdir():
                    dest = new_vault / child.name
                    if not dest.exists():
                        shutil.move(str(child), str(dest))
                shutil.rmtree(old_vault, ignore_errors=True)
        except OSError as exc:
            return False, f"Could not migrate user vault folder: {exc}"

    target_user.username = new_username
    db.session.commit()
    new_vault.mkdir(parents=True, exist_ok=True)
    return True, ""


def resolve_safe_user_path(user: User, rel_path: str = "", must_exist: bool = False) -> Path:
    vault_root = get_user_vault_root(user)
    cleaned_rel = (rel_path or "").strip().lstrip("/\\")
    target = (vault_root / cleaned_rel).resolve()
    if target != vault_root and vault_root not in target.parents:
        raise PermissionError("Path traversal outside user vault is forbidden")
    if must_exist and not target.exists():
        raise FileNotFoundError(f"Path not found: {cleaned_rel}")
    return target


def get_directory_size_bytes(directory: Path) -> int:
    if not directory.exists():
        return 0
    total = 0
    for root, _, files in os.walk(directory):
        for fname in files:
            fpath = Path(root) / fname
            try:
                if not fpath.is_symlink():
                    total += fpath.stat().st_size
            except OSError:
                pass
    return total


def get_user_storage_usage_bytes(user: User) -> int:
    return get_directory_size_bytes(get_user_vault_root(user))


def get_effective_quota_mb(user: User) -> int:
    if user.quota_mb and user.quota_mb > 0:
        return user.quota_mb
    return Setting.get_int("default_user_quota_mb", 0)


def check_quota_available(user: User, additional_bytes: int = 0) -> tuple[bool, str]:
    quota_mb = get_effective_quota_mb(user)
    if quota_mb <= 0:
        return True, ""
    quota_bytes = quota_mb * 1024 * 1024
    used_bytes = get_user_storage_usage_bytes(user)
    if used_bytes + max(0, additional_bytes) > quota_bytes:
        used_mb = round(used_bytes / (1024 * 1024), 1)
        return False, f"Storage quota exceeded ({used_mb} MB used of {quota_mb} MB limit)."
    return True, ""


def get_host_disk_stats() -> dict:
    root = get_storage_root()
    usage = shutil.disk_usage(root)
    used_pct = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0
    return {
        "total_bytes": usage.total,
        "used_bytes": usage.used,
        "free_bytes": usage.free,
        "used_pct": used_pct,
    }


def get_user_quota_summary(user: User) -> dict:
    used_bytes = get_user_storage_usage_bytes(user)
    quota_mb = get_effective_quota_mb(user)
    quota_bytes = quota_mb * 1024 * 1024 if quota_mb > 0 else 0
    quota_pct = round((used_bytes / quota_bytes) * 100.0, 1) if quota_bytes > 0 else 0.0
    return {
        "user_id": user.id,
        "username": user.username,
        "used_bytes": used_bytes,
        "quota_mb": quota_mb,
        "quota_bytes": quota_bytes,
        "quota_pct": min(100.0, quota_pct),
    }


def _classify_extension(name: str) -> str:
    ext = Path(name).suffix.lower()
    if ext in (".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".tgz"):
        return "archive"
    if ext in (".mp4", ".mkv", ".webm", ".avi", ".mov", ".m4v"):
        return "video"
    if ext in (".mp3", ".flac", ".wav", ".ogg", ".m4a", ".opus"):
        return "audio"
    if ext in (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".bmp"):
        return "image"
    if ext in (".iso", ".img", ".deb", ".rpm", ".apk", ".exe", ".msi"):
        return "package"
    if ext in (".pdf", ".txt", ".md", ".csv", ".json", ".xml", ".doc", ".docx"):
        return "document"
    return "file"


def list_vault_directory(user: User, rel_path: str = "") -> dict:
    vault_root = get_user_vault_root(user)
    target_dir = resolve_safe_user_path(user, rel_path, must_exist=True)
    if not target_dir.is_dir():
        raise ValueError("Requested path is not a directory")

    current_rel = "" if target_dir == vault_root else target_dir.relative_to(vault_root).as_posix()
    breadcrumbs = [{"name": f"{user.username} Vault", "path": ""}]
    if current_rel:
        acc = []
        for seg in current_rel.split("/"):
            acc.append(seg)
            breadcrumbs.append({"name": seg, "path": "/".join(acc)})

    entries = []
    for child in sorted(target_dir.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        if child.name == ".gitkeep" or child.is_symlink():
            continue
        try:
            st = child.stat()
        except OSError:
            continue
        child_rel = child.relative_to(vault_root).as_posix()
        is_dir = child.is_dir()
        size_bytes = get_directory_size_bytes(child) if is_dir else st.st_size
        entries.append(
            {
                "name": child.name,
                "rel_path": child_rel,
                "is_dir": is_dir,
                "size_bytes": size_bytes,
                "category": "folder" if is_dir else _classify_extension(child.name),
                "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            }
        )

    return {
        "owner_user_id": user.id,
        "owner_username": user.username,
        "current_path": current_rel,
        "parent_path": "/".join(current_rel.split("/")[:-1]) if current_rel else None,
        "breadcrumbs": breadcrumbs,
        "entries": entries,
        "quota": get_user_quota_summary(user),
    }


def _completed_package_still_in_vault(pkg) -> bool:
    if not pkg.user:
        return False
    vault_root = get_user_vault_root(pkg.user)
    for item in pkg.items:
        if item.final_rel_path:
            candidate = (vault_root / item.final_rel_path).resolve()
            if (candidate == vault_root or vault_root in candidate.parents) and candidate.exists():
                return True
    if pkg.target_subfolder:
        sub_dir = (vault_root / pkg.target_subfolder).resolve()
        if sub_dir != vault_root and vault_root in sub_dir.parents and sub_dir.is_dir():
            for child in sub_dir.rglob("*"):
                if child.is_file() and child.name != ".gitkeep":
                    return True
    return False


def prune_missing_completed_packages(user: User | None = None) -> int:
    """Removes completed DownloadPackage records whose files have all been deleted from the vault."""
    from app.extensions import db
    from app.models.package import DownloadPackage

    q = DownloadPackage.query.filter_by(status="completed")
    if user is not None:
        q = q.filter_by(user_id=user.id)

    removed = 0
    for pkg in q.all():
        if not _completed_package_still_in_vault(pkg):
            db.session.delete(pkg)
            removed += 1
    if removed > 0:
        db.session.commit()
    return removed


def delete_vault_entry(user: User, rel_path: str) -> dict:
    vault_root = get_user_vault_root(user)
    target = resolve_safe_user_path(user, rel_path, must_exist=True)
    if target == vault_root:
        raise PermissionError("Cannot delete root user vault directory")
    name = target.name
    if target.is_dir():
        try:
            shutil.rmtree(target)
        except PermissionError:
            gc.collect()
            shutil.rmtree(target)
    else:
        try:
            target.unlink()
        except PermissionError:
            gc.collect()
            target.unlink()
    prune_missing_completed_packages(user=user)
    return {"deleted": name, "rel_path": rel_path}


def create_vault_subfolder(user: User, parent_rel_path: str, folder_name: str) -> dict:
    parent = resolve_safe_user_path(user, parent_rel_path, must_exist=True)
    clean_name = sanitize_filename(folder_name, fallback="")
    if not clean_name:
        raise ValueError("Invalid folder name")
    new_dir = (parent / clean_name).resolve()
    vault_root = get_user_vault_root(user)
    if vault_root not in new_dir.parents:
        raise PermissionError("Invalid folder target")
    new_dir.mkdir(parents=True, exist_ok=True)
    return {"name": clean_name, "rel_path": new_dir.relative_to(vault_root).as_posix()}


def build_zip_for_vault_path(user: User, rel_path: str) -> tuple[Path, str]:
    """Builds a temporary ZIP archive for a folder (or single file) inside the user's vault."""
    target = resolve_safe_user_path(user, rel_path, must_exist=True)
    vault_root = get_user_vault_root(user)
    archive_base_name = sanitize_filename(
        f"{user.username}-vault" if target == vault_root else target.name,
        fallback="package",
    )
    zip_download_name = f"{archive_base_name}.zip"

    tmp_fd, tmp_zip_str = tempfile.mkstemp(suffix=".zip", prefix="tl_zip_", dir=get_temp_root())
    os.close(tmp_fd)
    tmp_zip_path = Path(tmp_zip_str)

    with zipfile.ZipFile(tmp_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if target.is_file():
            zf.write(target, arcname=target.name)
        else:
            for root, _, files in os.walk(target):
                for fname in files:
                    if fname == ".gitkeep":
                        continue
                    fpath = Path(root) / fname
                    if fpath.is_symlink():
                        continue
                    arcname = fpath.relative_to(target).as_posix()
                    zf.write(fpath, arcname=arcname)

    return tmp_zip_path, zip_download_name
