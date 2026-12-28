"""
TorLoader - Post-Download Archive Extraction Service
Supports .zip, .tar/.tar.gz/.tgz/.tar.bz2/.tar.xz, .7z (py7zr), and .rar (rarfile)
with password-list iteration and strict Zip-Slip / Tar-Slip traversal prevention.
"""
import os
import tarfile
import zipfile
from pathlib import Path

ARCHIVE_EXTENSIONS = (
    ".zip",
    ".7z",
    ".rar",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
)


def is_extractable_archive(filename: str) -> bool:
    lower = (filename or "").lower()
    return any(lower.endswith(ext) for ext in ARCHIVE_EXTENSIONS)


def _assert_safe_member_path(dest_dir: Path, member_name: str) -> Path:
    dest_resolved = dest_dir.resolve()
    candidate = (dest_resolved / member_name.lstrip("/\\")).resolve()
    if candidate != dest_resolved and dest_resolved not in candidate.parents:
        raise PermissionError(f"Blocked unsafe archive path traversal entry: {member_name}")
    return candidate


def _extract_zip(archive_path: Path, dest_dir: Path, passwords: list[str]) -> bool:
    candidates = [""] + [p for p in passwords if p]
    for pw in candidates:
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    _assert_safe_member_path(dest_dir, info.filename)
                pwd_bytes = pw.encode("utf-8") if pw else None
                zf.extractall(path=dest_dir, pwd=pwd_bytes)
                return True
        except RuntimeError as exc:
            # Wrong password or encrypted zip raises RuntimeError
            if "password" in str(exc).lower() or "bad password" in str(exc).lower():
                continue
            raise
        except zipfile.BadZipFile:
            raise
    raise ValueError("Archive is password-protected and none of the configured passwords matched.")


def _extract_tar(archive_path: Path, dest_dir: Path) -> bool:
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                raise PermissionError(f"Blocked symbolic link inside tar archive: {member.name}")
            _assert_safe_member_path(dest_dir, member.name)
        try:
            tf.extractall(path=dest_dir, filter="data")
        except TypeError:
            tf.extractall(path=dest_dir)
    return True


def _extract_7z(archive_path: Path, dest_dir: Path, passwords: list[str]) -> bool:
    import py7zr

    candidates = [None] + [p for p in passwords if p]
    for pw in candidates:
        try:
            with py7zr.SevenZipFile(archive_path, mode="r", password=pw) as sz:
                for name in sz.getnames():
                    _assert_safe_member_path(dest_dir, name)
                sz.extractall(path=dest_dir)
                return True
        except py7zr.exceptions.PasswordRequired:
            continue
        except Exception as exc:
            if pw is not None and ("password" in str(exc).lower() or "corrupt" in str(exc).lower()):
                continue
            if pw is None and "password" in str(exc).lower():
                continue
            raise
    raise ValueError("7z archive requires a valid password.")


def _extract_rar(archive_path: Path, dest_dir: Path, passwords: list[str]) -> bool:
    import rarfile

    candidates = [None] + [p for p in passwords if p]
    for pw in candidates:
        try:
            with rarfile.RarFile(archive_path, "r") as rf:
                for info in rf.infolist():
                    _assert_safe_member_path(dest_dir, info.filename)
                rf.extractall(path=dest_dir, pwd=pw)
                return True
        except rarfile.PasswordRequired:
            continue
        except rarfile.BadRarFile as exc:
            if "password" in str(exc).lower():
                continue
            raise
    raise ValueError("RAR archive requires a valid password.")


def extract_archive(archive_path: Path, dest_dir: Path | None = None, passwords: list[str] | None = None) -> dict:
    """
    Extracts an archive into dest_dir (defaults to sibling subfolder named after archive).
    Returns {"ok": True, "extracted_to": str} or {"ok": False, "error": str}.
    """
    if not archive_path.exists():
        return {"ok": False, "error": "Archive file not found"}

    lower = archive_path.name.lower()
    if dest_dir is None:
        stem = archive_path.name
        for ext in sorted(ARCHIVE_EXTENSIONS, key=len, reverse=True):
            if lower.endswith(ext):
                stem = archive_path.name[: -len(ext)]
                break
        dest_dir = archive_path.parent / (stem or f"{archive_path.stem}_extracted")

    dest_dir.mkdir(parents=True, exist_ok=True)
    pw_list = passwords or []

    try:
        if lower.endswith(".zip"):
            _extract_zip(archive_path, dest_dir, pw_list)
        elif any(lower.endswith(ext) for ext in (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")):
            _extract_tar(archive_path, dest_dir)
        elif lower.endswith(".7z"):
            _extract_7z(archive_path, dest_dir, pw_list)
        elif lower.endswith(".rar"):
            _extract_rar(archive_path, dest_dir, pw_list)
        else:
            return {"ok": False, "error": f"Unsupported archive format: {archive_path.suffix}"}
        return {"ok": True, "extracted_to": str(dest_dir)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
