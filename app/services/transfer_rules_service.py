"""
TorLoader - Post-Download SFTP/FTPS/FTP Automation Rules Service
Evaluates per-user transfer automation rules on completed items and packages,
coordinates parallel multi-rule uploads with deferred safe Vault deletion,
and records persistent activity/error logs.
"""
from datetime import datetime, timezone
import fnmatch
import logging
from pathlib import Path
import posixpath
import re
import threading
import uuid

from app.extensions import db
from app.models.package import DownloadItem, DownloadPackage
from app.models.transfer_profile import (
    RemoteTransferJob,
    TransferAutomationLog,
    TransferAutomationRule,
    TransferProfile,
)
from app.models.user import User
from app.services.link_rules_service import classify_file_category
from app.services.storage_service import (
    delete_vault_entry,
    get_directory_size_bytes,
    get_user_vault_root,
    resolve_safe_user_path,
)

logger = logging.getLogger("torloader.transfer_rules")

_DELETION_LOCK = threading.RLock()
_LOG_RETENTION_PER_USER = 100
_REGEX_HINT_RE = re.compile(r"[\^$\\\[\]\(\)|+]")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _matches_pattern(text: str, pattern: str) -> bool:
    """Case-insensitive match supporting globs (e.g. *.mkv), regexes, and literal substrings."""
    pat = (pattern or "").strip()
    if not pat:
        return True
    haystack = text or ""
    if ("*" in pat or "?" in pat) and not _REGEX_HINT_RE.search(pat):
        return fnmatch.fnmatchcase(haystack.lower(), pat.lower())
    try:
        return bool(re.search(pat, haystack, re.IGNORECASE))
    except re.error:
        return pat.lower() in haystack.lower()


def _format_target_label(prof: TransferProfile | None, remote_dir: str) -> str:
    dest = (remote_dir or "/").strip() or "/"
    if not prof:
        return dest
    return f"{prof.name} ({prof.protocol}://{prof.host}:{prof.port}{dest if dest.startswith('/') else '/' + dest})"


def _normalize_remote_dir(raw_dir: str) -> str:
    cleaned = (raw_dir or "/").replace("\x00", "").strip()
    if not cleaned:
        return "/"
    return cleaned[:512]


def _join_remote_dest(base_dir: str, subfolder: str, preserve_subfolder: bool) -> str:
    base = _normalize_remote_dir(base_dir)
    if not preserve_subfolder or not subfolder:
        return base
    clean_sub = "/".join(p for p in subfolder.replace("\\", "/").split("/") if p and p not in (".", ".."))
    if not clean_sub:
        return base
    if base == ".":
        return clean_sub
    return posixpath.join(base, clean_sub)


def _prune_old_logs(user_id: int) -> None:
    stale_ids = [
        row[0]
        for row in (
            db.session.query(TransferAutomationLog.id)
            .filter_by(user_id=user_id)
            .order_by(TransferAutomationLog.id.desc())
            .offset(_LOG_RETENTION_PER_USER)
            .all()
        )
    ]
    if stale_ids:
        TransferAutomationLog.query.filter(TransferAutomationLog.id.in_(stale_ids)).delete(
            synchronize_session=False
        )


def record_automation_log(
    user_id: int,
    level: str,
    message: str,
    *,
    rule: TransferAutomationRule | None = None,
    rule_id: int | None = None,
    rule_name: str = "",
    job_id: int | None = None,
    local_rel_path: str = "",
    target_label: str = "",
    commit: bool = True,
) -> TransferAutomationLog:
    lvl = level if level in ("info", "warning", "error") else "info"
    rid = rule.id if rule is not None else rule_id
    rname = (rule.name if rule is not None else rule_name) or ""
    msg = (message or "").strip()[:1000]

    entry = TransferAutomationLog(
        user_id=user_id,
        rule_id=rid,
        rule_name=rname[:140],
        job_id=job_id,
        level=lvl,
        local_rel_path=(local_rel_path or "")[:512],
        target_label=(target_label or "")[:255],
        message=msg,
    )
    db.session.add(entry)

    target_rule = rule
    if target_rule is None and rid:
        target_rule = db.session.get(TransferAutomationRule, rid)
    if target_rule is not None and lvl == "error":
        target_rule.last_error = msg
        target_rule.last_error_at = _utcnow()

    _prune_old_logs(user_id)
    if commit:
        db.session.commit()
    return entry


def find_matching_rules(
    user_id: int,
    *,
    scope: str,
    filename: str = "",
    package_name: str = "",
    file_size_bytes: int = 0,
) -> list[TransferAutomationRule]:
    """Returns all enabled rules for the given scope ordered by priority.asc(), id.asc()."""
    if scope not in ("item", "package"):
        return []
    candidates = (
        TransferAutomationRule.query.filter_by(
            user_id=user_id,
            enabled=True,
            trigger_scope=scope,
        )
        .order_by(TransferAutomationRule.priority.asc(), TransferAutomationRule.id.asc())
        .all()
    )
    file_cat = classify_file_category(filename) if scope == "item" else ""
    matched: list[TransferAutomationRule] = []
    for rule in candidates:
        if rule.package_pattern and not _matches_pattern(package_name, rule.package_pattern):
            continue
        if scope == "item":
            if rule.filename_pattern and not _matches_pattern(filename, rule.filename_pattern):
                continue
            if rule.file_category and rule.file_category != file_cat:
                continue
        if rule.min_size_bytes is not None and file_size_bytes < int(rule.min_size_bytes):
            continue
        if rule.max_size_bytes is not None and file_size_bytes > int(rule.max_size_bytes):
            continue
        matched.append(rule)
    return matched


def _record_dispatch_error_job(
    user: User,
    rule: TransferAutomationRule,
    prof: TransferProfile | None,
    local_rel_path: str,
    effective_dest: str,
    batch_id: str,
    error_text: str,
    *,
    via_tor: bool = True,
    transport_label: str = "Blocked before transfer",
) -> RemoteTransferJob:
    clean_err = (error_text or "Automation dispatch failed.")[:400]
    remote_target = posixpath.join(effective_dest, posixpath.basename(local_rel_path.rstrip("/")))
    job = RemoteTransferJob(
        user_id=user.id,
        direction="upload",
        local_rel_path=local_rel_path,
        remote_path=remote_target,
        protocol=prof.protocol if prof else "sftp",
        host=prof.host if prof else "(missing profile)",
        port=int(prof.port) if prof else 0,
        transport_via_tor=bool(via_tor),
        transport_label=transport_label,
        status="error",
        total_bytes=0,
        transferred_bytes=0,
        speed_bps=0,
        error_message=clean_err,
        delete_local_on_complete=False,
        cleanup_empty_parent=bool(rule.cleanup_empty_parent),
        rule_id=rule.id,
        rule_name=rule.name,
        rule_batch_id=batch_id,
        completed_at=_utcnow(),
    )
    db.session.add(job)
    db.session.flush()

    rule.trigger_count = int(rule.trigger_count or 0) + 1
    rule.last_triggered_at = _utcnow()
    record_automation_log(
        user.id,
        "error",
        f"Rule '{rule.name}' failed to start upload for '{local_rel_path}': {clean_err}",
        rule=rule,
        job_id=job.id,
        local_rel_path=local_rel_path,
        target_label=_format_target_label(prof, effective_dest),
        commit=False,
    )
    return job


def _dispatch_rules_for_path(
    user: User,
    rules: list[TransferAutomationRule],
    *,
    local_rel_path: str,
    remote_subfolder: str = "",
    run_sync: bool = False,
) -> list[RemoteTransferJob]:
    """
    Creates ALL matching transfer jobs (and dispatch error rows) under a shared
    rule_batch_id and commits them before launching any worker thread.
    """
    from app.services.sftp_transfer_service import resolve_connection_params, sftp_transfer_manager
    from app.services.tor_service import TorKillSwitchError

    if not rules or not local_rel_path:
        return []

    batch_id = uuid.uuid4().hex[:16]
    created_jobs: list[RemoteTransferJob] = []
    pending_submit_ids: list[int] = []
    deletion_owner_assigned = False
    first_delete_rule_name = ""

    # Pre-check that the local path still exists in the user's Vault
    local_exists = True
    local_err = ""
    try:
        resolve_safe_user_path(user, local_rel_path, must_exist=True)
    except Exception as exc:
        local_exists = False
        local_err = str(exc)

    for rule in rules:
        prof = TransferProfile.query.filter_by(id=rule.profile_id, user_id=user.id).first()
        effective_dest = _join_remote_dest(rule.remote_dest_dir, remote_subfolder, bool(rule.preserve_subfolder))
        want_delete = bool(rule.delete_local_after_transfer)
        assign_delete = False
        if want_delete:
            if not deletion_owner_assigned:
                assign_delete = True
                deletion_owner_assigned = True
                first_delete_rule_name = rule.name
            else:
                record_automation_log(
                    user.id,
                    "warning",
                    (
                        f"Rule '{rule.name}' also requested Vault deletion for '{local_rel_path}'. "
                        f"Deletion is coordinated once across all matching jobs under rule '{first_delete_rule_name}'."
                    ),
                    rule=rule,
                    local_rel_path=local_rel_path,
                    target_label=_format_target_label(prof, effective_dest),
                    commit=False,
                )

        if not local_exists:
            job = _record_dispatch_error_job(
                user, rule, prof, local_rel_path, effective_dest, batch_id,
                f"Vault path missing: {local_err}",
                via_tor=True,
                transport_label="Vault item missing",
            )
            created_jobs.append(job)
            continue

        if not prof:
            job = _record_dispatch_error_job(
                user, rule, None, local_rel_path, effective_dest, batch_id,
                "Target remote server profile was deleted or is inaccessible.",
                via_tor=True,
                transport_label="Profile missing",
            )
            created_jobs.append(job)
            continue

        try:
            params = resolve_connection_params(user, {"profile_id": prof.id})
            job = sftp_transfer_manager.enqueue_upload(
                user=user,
                params=params,
                local_rel_path=local_rel_path,
                remote_dest_dir=effective_dest,
                run_sync=False,
                defer_submit=True,
                delete_local_on_complete=assign_delete,
                cleanup_empty_parent=bool(rule.cleanup_empty_parent),
                rule_id=rule.id,
                rule_name=rule.name,
                rule_batch_id=batch_id,
            )
            rule.trigger_count = int(rule.trigger_count or 0) + 1
            rule.last_triggered_at = _utcnow()
            created_jobs.append(job)
            pending_submit_ids.append(job.id)
        except TorKillSwitchError as exc:
            job = _record_dispatch_error_job(
                user, rule, prof, local_rel_path, effective_dest, batch_id,
                str(exc),
                via_tor=False,
                transport_label="Blocked by Strict Tor Kill-Switch",
            )
            created_jobs.append(job)
        except Exception as exc:
            job = _record_dispatch_error_job(
                user, rule, prof, local_rel_path, effective_dest, batch_id,
                str(exc),
                via_tor=True,
                transport_label="Dispatch error",
            )
            created_jobs.append(job)

    db.session.commit()

    # Submit queued jobs only after EVERY sibling row in this batch is committed
    for jid in pending_submit_ids:
        sftp_transfer_manager.submit_job(jid, run_sync=run_sync)

    # If every job failed synchronously at dispatch time, no worker ran finalize_deferred_deletions
    if created_jobs and not pending_submit_ids:
        finalize_deferred_deletions(user.id, created_jobs[0].id)

    if run_sync:
        return [db.session.get(RemoteTransferJob, j.id) or j for j in created_jobs]
    return created_jobs


def _paths_overlap(path_a: str, path_b: str) -> bool:
    a = (path_a or "").strip("/").replace("\\", "/")
    b = (path_b or "").strip("/").replace("\\", "/")
    if not a or not b:
        return False
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _cleanup_empty_parents(vault_root: Path, start_dir: Path) -> None:
    curr = start_dir.resolve()
    root = vault_root.resolve()
    while curr != root and root in curr.parents:
        try:
            remaining = [p for p in curr.iterdir() if p.name != ".gitkeep"]
        except OSError:
            break
        if remaining:
            break
        gitkeep = curr / ".gitkeep"
        if gitkeep.exists():
            try:
                gitkeep.unlink(missing_ok=True)
            except OSError:
                break
        try:
            curr.rmdir()
        except OSError:
            break
        curr = curr.parent


def finalize_deferred_deletions(user_id: int, job_id: int, *, _rechecking: bool = False) -> None:
    """
    Coordinates deferred Vault deletion across all sibling jobs in a rule batch
    (and waits if another active transfer overlaps the same Vault path).
    """
    with _DELETION_LOCK:
        job = db.session.get(RemoteTransferJob, job_id)
        if not job or job.user_id != user_id:
            return

        if job.rule_batch_id:
            batch_jobs = (
                RemoteTransferJob.query.filter_by(
                    user_id=user_id,
                    rule_batch_id=job.rule_batch_id,
                )
                .order_by(RemoteTransferJob.id.asc())
                .all()
            )
        else:
            batch_jobs = [job]

        owners = [j for j in batch_jobs if j.delete_local_on_complete]
        if not owners:
            if not _rechecking:
                _recheck_overlapping_deferred_owners(user_id, job.local_rel_path, exclude_job_id=job.id)
            return

        # 1. Wait if any sibling job in the same batch is still queued or running
        if any(j.status in ("queued", "transferring") for j in batch_jobs):
            return

        # 2. Check if any OTHER active job overlaps the same Vault path (e.g. a package-level upload)
        batch_ids = {j.id for j in batch_jobs}
        other_active = (
            RemoteTransferJob.query.filter(
                RemoteTransferJob.user_id == user_id,
                RemoteTransferJob.status.in_(["queued", "transferring"]),
                ~RemoteTransferJob.id.in_(batch_ids),
            ).all()
        )
        local_rel_path = owners[0].local_rel_path
        if any(_paths_overlap(local_rel_path, other.local_rel_path) for other in other_active):
            return

        # 3. Verify EVERY sibling job completed cleanly with zero errors and full byte count
        problems: list[str] = []
        for j in batch_jobs:
            label = f"'{j.rule_name}'" if j.rule_name else f"job #{j.id}"
            if j.status != "completed":
                detail = j.error_message or j.status
                problems.append(f"{label} ({j.status}: {detail})")
            elif int(j.transferred_bytes or 0) < int(j.total_bytes or 0):
                problems.append(
                    f"{label} (incomplete bytes: {j.transferred_bytes}/{j.total_bytes})"
                )
            elif j.error_message:
                problems.append(f"{label} (error: {j.error_message})")

        if problems:
            reason = f"Vault copy kept because not all matching transfers succeeded: {'; '.join(problems)}"
            for owner in owners:
                owner.delete_local_on_complete = False
                existing = (owner.error_message or "").strip()
                combined = f"{existing} | {reason}" if existing else reason
                owner.error_message = combined[:400]
            record_automation_log(
                user_id,
                "warning",
                reason,
                rule_id=owners[0].rule_id,
                rule_name=owners[0].rule_name,
                job_id=owners[0].id,
                local_rel_path=local_rel_path,
                target_label=f"{owners[0].protocol}://{owners[0].host}:{owners[0].port}{owners[0].remote_path}",
                commit=True,
            )
            if not _rechecking:
                _recheck_overlapping_deferred_owners(user_id, job.local_rel_path, exclude_job_id=job.id)
            return

        # 4. Safe to delete local Vault entry now
        owner = owners[0]
        for o in owners:
            o.delete_local_on_complete = False

        user = db.session.get(User, user_id)
        if not user:
            db.session.commit()
            return

        try:
            vault_root = get_user_vault_root(user)
            target = resolve_safe_user_path(user, local_rel_path, must_exist=True)
            parent_dir = target.parent
            delete_vault_entry(user, rel_path=local_rel_path)
            if owner.cleanup_empty_parent:
                _cleanup_empty_parents(vault_root, parent_dir)
            record_automation_log(
                user_id,
                "info",
                f"Deleted Vault copy '{local_rel_path}' after {len(batch_jobs)} verified transfer(s).",
                rule_id=owner.rule_id,
                rule_name=owner.rule_name,
                job_id=owner.id,
                local_rel_path=local_rel_path,
                target_label=f"{owner.protocol}://{owner.host}:{owner.port}{owner.remote_path}",
                commit=True,
            )
        except FileNotFoundError:
            record_automation_log(
                user_id,
                "warning",
                f"Transfer(s) verified, but Vault copy '{local_rel_path}' was already removed.",
                rule_id=owner.rule_id,
                rule_name=owner.rule_name,
                job_id=owner.id,
                local_rel_path=local_rel_path,
                target_label=f"{owner.protocol}://{owner.host}:{owner.port}{owner.remote_path}",
                commit=True,
            )
        except Exception as exc:
            err_msg = f"Transfer succeeded, but Vault deletion failed for '{local_rel_path}': {exc}"
            owner.error_message = err_msg[:400]
            record_automation_log(
                user_id,
                "error",
                err_msg,
                rule_id=owner.rule_id,
                rule_name=owner.rule_name,
                job_id=owner.id,
                local_rel_path=local_rel_path,
                target_label=f"{owner.protocol}://{owner.host}:{owner.port}{owner.remote_path}",
                commit=True,
            )

        if not _rechecking:
            _recheck_overlapping_deferred_owners(user_id, job.local_rel_path, exclude_job_id=job.id)


def _recheck_overlapping_deferred_owners(user_id: int, rel_path: str, exclude_job_id: int) -> None:
    waiting_owners = (
        RemoteTransferJob.query.filter(
            RemoteTransferJob.user_id == user_id,
            RemoteTransferJob.delete_local_on_complete.is_(True),
            RemoteTransferJob.status.in_(["completed", "error", "cancelled"]),
            RemoteTransferJob.id != exclude_job_id,
        ).all()
    )
    for owner in waiting_owners:
        if _paths_overlap(rel_path, owner.local_rel_path):
            finalize_deferred_deletions(user_id, owner.id, _rechecking=True)


def trigger_transfer_rules_for_completed_item(
    user: User,
    item: DownloadItem,
    pkg: DownloadPackage,
    *,
    run_sync: bool = False,
) -> list[RemoteTransferJob]:
    """Evaluates item-scope rules for a freshly completed download item (Option A: item.final_rel_path)."""
    if not item or not item.final_rel_path:
        return []
    file_size = int(item.total_bytes or item.downloaded_bytes or 0)
    try:
        target = resolve_safe_user_path(user, item.final_rel_path, must_exist=True)
        file_size = get_directory_size_bytes(target) if target.is_dir() else target.stat().st_size
    except Exception:
        pass

    rules = find_matching_rules(
        user.id,
        scope="item",
        filename=item.filename or Path(item.final_rel_path).name,
        package_name=pkg.name if pkg else "",
        file_size_bytes=file_size,
    )
    if not rules:
        return []
    return _dispatch_rules_for_path(
        user,
        rules,
        local_rel_path=item.final_rel_path,
        remote_subfolder=(pkg.target_subfolder if pkg else "") or "",
        run_sync=run_sync,
    )


def trigger_transfer_rules_for_completed_package(
    user: User,
    pkg: DownloadPackage,
    *,
    run_sync: bool = False,
) -> list[RemoteTransferJob]:
    """
    Evaluates package-scope rules once every item in the package completes.
    Uploads the package subfolder when present; otherwise dispatches each completed item.
    """
    if not pkg:
        return []
    completed_items = [i for i in pkg.items if i.status == "completed" and i.final_rel_path]
    if not completed_items:
        return []

    total_bytes = sum(int(i.total_bytes or i.downloaded_bytes or 0) for i in completed_items)
    rules = find_matching_rules(
        user.id,
        scope="package",
        package_name=pkg.name or "",
        file_size_bytes=total_bytes,
    )
    if not rules:
        return []

    subfolder = (pkg.target_subfolder or "").strip().strip("/\\")
    if subfolder:
        try:
            sub_path = resolve_safe_user_path(user, subfolder, must_exist=True)
            if sub_path.is_dir():
                return _dispatch_rules_for_path(
                    user,
                    rules,
                    local_rel_path=subfolder,
                    remote_subfolder="",
                    run_sync=run_sync,
                )
        except Exception:
            pass

    jobs: list[RemoteTransferJob] = []
    for item in completed_items:
        jobs.extend(
            _dispatch_rules_for_path(
                user,
                rules,
                local_rel_path=item.final_rel_path,
                remote_subfolder="",
                run_sync=run_sync,
            )
        )
    return jobs
