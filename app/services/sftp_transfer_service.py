"""
TorLoader - Remote SFTP / SSH / FTPS / FTP File Transfer Service
Routes public-internet and .onion transfers over Tor SOCKS5h by default while
allowing direct local connections to private RFC1918 LAN targets when permitted by Admin.
Stamps every connection and transfer job with an explicit Tor vs. non-Tor routing badge.
"""
import ftplib
import io
import logging
import os
import posixpath
import stat
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from contextlib import nullcontext
from pathlib import Path
from flask import Flask, has_app_context
import paramiko

from app.extensions import db
from app.models.transfer_profile import RemoteTransferJob, TransferProfile
from app.models.user import User
from app.services.storage_service import get_directory_size_bytes, resolve_safe_user_path
from app.services.tor_service import tor_service

logger = logging.getLogger("torloader.sftp")


def _utcnow():
    return datetime.now(timezone.utc)


def _load_paramiko_pkey(pem_text: str, passphrase: str | None = None) -> paramiko.PKey:
    pw = passphrase or None
    key_classes = []
    for attr in ("RSAKey", "Ed25519Key", "ECDSAKey", "DSSKey"):
        cls = getattr(paramiko, attr, None)
        if cls is not None:
            key_classes.append(cls)
    last_err = None
    for kcls in key_classes:
        try:
            return kcls.from_private_key(io.StringIO(pem_text), password=pw)
        except Exception as exc:
            last_err = exc
    raise ValueError(f"Unable to parse SSH private key: {last_err}")


class _RoutedFTP(ftplib.FTP):
    """FTP client whose control AND passive data sockets tunnel via Tor SOCKS5h when routed."""

    def __init__(self, target_host: str, target_port: int, timeout: float = 20.0):
        super().__init__()
        self._target_host = target_host
        self.timeout = timeout
        sock, self.routing = tor_service.open_routed_socket(target_host, target_port, timeout=timeout)
        self.sock = sock
        self.af = sock.family
        self.file = self.sock.makefile("r", encoding=self.encoding)
        self.welcome = self.getresp()

    def ntransfercmd(self, cmd: str, rest=None):
        host, port = self.makepasv()
        # Connect passive data channel through the exact same Tor / LAN policy
        connect_host = self._target_host if self.routing.get("via_tor") else host
        conn, _ = tor_service.open_routed_socket(connect_host, port, timeout=self.timeout)
        try:
            if rest is not None:
                self.sendcmd(f"REST {rest}")
            resp = self.sendcmd(cmd)
            if resp[0] == "2":
                resp = self.getresp()
            if resp[0] != "1":
                raise ftplib.error_reply(resp)
        except Exception:
            conn.close()
            raise
        return conn, None


class _RoutedFTP_TLS(ftplib.FTP_TLS):
    """Explicit FTPS (TLS) client whose control AND passive data sockets respect Tor SOCKS5h routing."""

    def __init__(self, target_host: str, target_port: int, timeout: float = 20.0):
        super().__init__()
        self._target_host = target_host
        self.timeout = timeout
        sock, self.routing = tor_service.open_routed_socket(target_host, target_port, timeout=timeout)
        self.sock = sock
        self.af = sock.family
        self.file = self.sock.makefile("r", encoding=self.encoding)
        self.welcome = self.getresp()

    def ntransfercmd(self, cmd: str, rest=None):
        host, port = self.makepasv()
        connect_host = self._target_host if self.routing.get("via_tor") else host
        conn, _ = tor_service.open_routed_socket(connect_host, port, timeout=self.timeout)
        try:
            if rest is not None:
                self.sendcmd(f"REST {rest}")
            resp = self.sendcmd(cmd)
            if resp[0] == "2":
                resp = self.getresp()
            if resp[0] != "1":
                raise ftplib.error_reply(resp)
            if self._prot_p:
                conn = self.context.wrap_socket(conn, server_hostname=self._target_host)
        except Exception:
            conn.close()
            raise
        return conn, None


def resolve_connection_params(user: User, payload: dict) -> dict:
    """Resolves connection credentials from either a saved TransferProfile ID or ad-hoc request payload."""
    profile_id = payload.get("profile_id")
    if profile_id:
        prof = TransferProfile.query.filter_by(id=int(profile_id), user_id=user.id).first()
        if not prof:
            raise PermissionError("Saved server profile not found.")
        return {
            "protocol": prof.protocol.lower(),
            "host": prof.host.strip(),
            "port": int(prof.port),
            "username": prof.username,
            "auth_type": prof.auth_type,
            "password": payload.get("password") or prof.get_password(),
            "private_key": payload.get("private_key") or prof.get_private_key(),
            "remote_base_path": prof.remote_base_path or "/",
        }

    protocol = (payload.get("protocol") or "sftp").strip().lower()
    if protocol not in ("sftp", "ftps", "ftp"):
        raise ValueError("Unsupported protocol (choose sftp, ftps, or ftp).")
    default_port = 22 if protocol == "sftp" else 21
    host = (payload.get("host") or "").strip()
    if not host:
        raise ValueError("Remote host is required.")
    return {
        "protocol": protocol,
        "host": host,
        "port": int(payload.get("port") or default_port),
        "username": (payload.get("username") or "").strip(),
        "auth_type": (payload.get("auth_type") or "password").strip(),
        "password": payload.get("password") or "",
        "private_key": payload.get("private_key") or "",
        "remote_base_path": payload.get("remote_path") or "/",
    }


def _open_sftp_session(params: dict) -> tuple[paramiko.Transport, paramiko.SFTPClient, dict]:
    sock, routing = tor_service.open_routed_socket(params["host"], params["port"], timeout=20.0)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=20.0)
        if params.get("auth_type") == "private_key" and params.get("private_key"):
            pkey = _load_paramiko_pkey(params["private_key"], passphrase=params.get("password") or None)
            transport.auth_publickey(params["username"], pkey)
        else:
            pw = params.get("password") or ""
            try:
                transport.auth_password(params["username"], pw)
            except paramiko.BadAuthenticationType:
                transport.auth_interactive(
                    params["username"],
                    lambda title, instructions, prompt_list: [pw for _ in prompt_list],
                )
        if not transport.is_authenticated():
            raise PermissionError("SSH/SFTP authentication failed.")
        sftp = paramiko.SFTPClient.from_transport(transport)
        return transport, sftp, routing
    except Exception:
        transport.close()
        raise


def _open_ftp_session(params: dict) -> tuple[ftplib.FTP, dict]:
    cls = _RoutedFTP_TLS if params["protocol"] == "ftps" else _RoutedFTP
    ftp = cls(params["host"], params["port"], timeout=20.0)
    try:
        ftp.login(user=params.get("username") or "anonymous", passwd=params.get("password") or "")
        if params["protocol"] == "ftps" and isinstance(ftp, ftplib.FTP_TLS):
            ftp.prot_p()
        return ftp, ftp.routing
    except Exception:
        try:
            ftp.close()
        except Exception:
            pass
        raise


def list_remote_directory(params: dict, remote_path: str = "/") -> dict:
    norm_path = posixpath.normpath(remote_path or "/")
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path

    entries = []
    if params["protocol"] == "sftp":
        transport, sftp, routing = _open_sftp_session(params)
        try:
            target = remote_path.strip() or "."
            sftp.chdir(target)
            actual_cwd = sftp.getcwd() or "/"
            for attr in sftp.listdir_attr("."):
                if attr.filename in (".", ".."):
                    continue
                is_dir = stat.S_ISDIR(attr.st_mode or 0)
                full_rpath = posixpath.join(actual_cwd, attr.filename)
                entries.append(
                    {
                        "name": attr.filename,
                        "remote_path": full_rpath,
                        "is_dir": is_dir,
                        "size_bytes": 0 if is_dir else int(attr.st_size or 0),
                        "modified_at": (
                            datetime.fromtimestamp(attr.st_mtime, tz=timezone.utc).isoformat()
                            if attr.st_mtime
                            else None
                        ),
                    }
                )
        finally:
            try:
                sftp.close()
            finally:
                transport.close()
    else:
        ftp, routing = _open_ftp_session(params)
        try:
            if remote_path and remote_path.strip() not in ("", "."):
                ftp.cwd(norm_path)
            actual_cwd = ftp.pwd() or "/"
            try:
                for name, facts in ftp.mlsd():
                    if name in (".", ".."):
                        continue
                    is_dir = facts.get("type") in ("dir", "cdir", "pdir")
                    sz = int(facts["size"]) if str(facts.get("size", "")).isdigit() else 0
                    entries.append(
                        {
                            "name": name,
                            "remote_path": posixpath.join(actual_cwd, name),
                            "is_dir": is_dir,
                            "size_bytes": 0 if is_dir else sz,
                            "modified_at": None,
                        }
                    )
            except Exception:
                for name in ftp.nlst():
                    base = posixpath.basename(name.rstrip("/"))
                    if not base or base in (".", ".."):
                        continue
                    entries.append(
                        {
                            "name": base,
                            "remote_path": posixpath.join(actual_cwd, base),
                            "is_dir": False,
                            "size_bytes": 0,
                            "modified_at": None,
                        }
                    )
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()

    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    parent_path = posixpath.dirname(actual_cwd.rstrip("/")) if actual_cwd not in ("/", "") else None
    if parent_path == "":
        parent_path = "/"

    return {
        "ok": True,
        "current_path": actual_cwd,
        "parent_path": parent_path,
        "entries": entries,
        "via_tor": routing["via_tor"],
        "transport_label": routing["transport_label"],
    }


def create_remote_directory(params: dict, remote_dir_path: str) -> dict:
    if params["protocol"] == "sftp":
        transport, sftp, routing = _open_sftp_session(params)
        try:
            sftp.mkdir(remote_dir_path)
        finally:
            sftp.close()
            transport.close()
    else:
        ftp, routing = _open_ftp_session(params)
        try:
            ftp.mkd(remote_dir_path)
        finally:
            ftp.close()
    return {"ok": True, "remote_path": remote_dir_path, "via_tor": routing["via_tor"], "transport_label": routing["transport_label"]}


class SftpTransferManager:
    def __init__(self) -> None:
        self._app: Flask | None = None
        self._executor = ThreadPoolExecutor(max_workers=3, thread_name_prefix="tl-sftp")
        self._lock = threading.RLock()
        self._transient_creds: dict[int, dict] = {}
        self._cancelled_jobs: set[int] = set()
        self._futures: dict[int, Future] = {}

    def start(self, app: Flask) -> None:
        self._app = app

    def cancel_job(self, job_id: int) -> None:
        with self._lock:
            self._cancelled_jobs.add(job_id)

    def _is_cancelled(self, job_id: int) -> bool:
        with self._lock:
            return job_id in self._cancelled_jobs

    def enqueue_upload(
        self,
        user: User,
        params: dict,
        local_rel_path: str,
        remote_dest_dir: str,
        run_sync: bool = False,
        *,
        defer_submit: bool = False,
        delete_local_on_complete: bool = False,
        cleanup_empty_parent: bool = True,
        rule_id: int | None = None,
        rule_name: str = "",
        rule_batch_id: str = "",
    ) -> RemoteTransferJob:
        local_target = resolve_safe_user_path(user, local_rel_path, must_exist=True)
        routing = tor_service.evaluate_remote_transfer_routing(params["host"])
        total_bytes = (
            get_directory_size_bytes(local_target)
            if local_target.is_dir()
            else local_target.stat().st_size
        )
        dest_base = (remote_dest_dir or ".").strip() or "."
        remote_target = local_target.name if dest_base == "." else posixpath.join(dest_base, local_target.name)

        job = RemoteTransferJob(
            user_id=user.id,
            direction="upload",
            local_rel_path=local_rel_path,
            remote_path=remote_target,
            protocol=params["protocol"],
            host=params["host"],
            port=params["port"],
            transport_via_tor=bool(routing["via_tor"]),
            transport_label=routing["transport_label"],
            status="queued",
            total_bytes=total_bytes,
            transferred_bytes=0,
            delete_local_on_complete=bool(delete_local_on_complete),
            cleanup_empty_parent=bool(cleanup_empty_parent),
            rule_id=rule_id,
            rule_name=(rule_name or "")[:140],
            rule_batch_id=(rule_batch_id or "")[:32],
        )
        db.session.add(job)
        db.session.commit()

        with self._lock:
            self._transient_creds[job.id] = dict(params)

        if defer_submit:
            return job
        return self.submit_job(job.id, run_sync=run_sync)

    def submit_job(self, job_id: int, run_sync: bool = False) -> RemoteTransferJob | None:
        if run_sync or not self._app:
            from flask import current_app
            self._run_upload_job(current_app._get_current_object(), job_id, is_background=False)
            refreshed = db.session.get(RemoteTransferJob, job_id)
            if refreshed is not None:
                db.session.refresh(refreshed)
            return refreshed
        with self._lock:
            self._futures[job_id] = self._executor.submit(self._run_upload_job, self._app, job_id, True)
        return db.session.get(RemoteTransferJob, job_id)

    def _run_upload_job(self, app: Flask, job_id: int, is_background: bool = True) -> None:
        ctx_mgr = app.app_context() if (is_background or not has_app_context()) else nullcontext()
        with ctx_mgr:
            with self._lock:
                params = self._transient_creds.pop(job_id, None)
            job = db.session.get(RemoteTransferJob, job_id)
            if not job or not params:
                return
            user = db.session.get(User, job.user_id)
            if not user:
                return

            try:
                local_target = resolve_safe_user_path(user, job.local_rel_path, must_exist=True)
                job.status = "transferring"
                db.session.commit()

                files_to_send: list[tuple[Path, str]] = []
                if local_target.is_file():
                    files_to_send.append((local_target, job.remote_path))
                else:
                    for root, _, files in os.walk(local_target):
                        for fname in files:
                            if fname == ".gitkeep":
                                continue
                            fpath = Path(root) / fname
                            rel_inside = fpath.relative_to(local_target).as_posix()
                            files_to_send.append((fpath, posixpath.join(job.remote_path, rel_inside)))

                # Exclude skipped .gitkeep files from expected byte count so verification is exact
                job.total_bytes = sum(f.stat().st_size for f, _ in files_to_send)
                db.session.commit()

                sent_so_far = 0
                t_start = time.monotonic()
                last_flush = time.monotonic()

                if params["protocol"] == "sftp":
                    transport, sftp, routing = _open_sftp_session(params)
                    job.transport_via_tor = routing["via_tor"]
                    job.transport_label = routing["transport_label"]
                    db.session.commit()
                    try:
                        if local_target.is_dir():
                            self._sftp_mkdirs(sftp, job.remote_path)
                        for local_file, r_file in files_to_send:
                            self._sftp_mkdirs(sftp, posixpath.dirname(r_file))
                            with open(local_file, "rb") as src_f, sftp.open(r_file, "wb") as dst_f:
                                while chunk := src_f.read(64 * 1024):
                                    if self._is_cancelled(job_id):
                                        raise InterruptedError("Transfer cancelled by user.")
                                    dst_f.write(chunk)
                                    sent_so_far += len(chunk)
                                    now = time.monotonic()
                                    if now - last_flush >= 0.6:
                                        elapsed = max(0.05, now - t_start)
                                        job.transferred_bytes = sent_so_far
                                        job.speed_bps = int(sent_so_far / elapsed)
                                        db.session.commit()
                                        last_flush = now
                    finally:
                        sftp.close()
                        transport.close()
                else:
                    ftp, routing = _open_ftp_session(params)
                    job.transport_via_tor = routing["via_tor"]
                    job.transport_label = routing["transport_label"]
                    db.session.commit()
                    try:
                        if local_target.is_dir():
                            self._ftp_mkdirs(ftp, job.remote_path)
                        for local_file, r_file in files_to_send:
                            self._ftp_mkdirs(ftp, posixpath.dirname(r_file))
                            with open(local_file, "rb") as src_f:
                                def _cb(block):
                                    nonlocal sent_so_far, last_flush
                                    if self._is_cancelled(job_id):
                                        raise InterruptedError("Transfer cancelled by user.")
                                    sent_so_far += len(block)
                                    now = time.monotonic()
                                    if now - last_flush >= 0.6:
                                        elapsed = max(0.05, now - t_start)
                                        job.transferred_bytes = sent_so_far
                                        job.speed_bps = int(sent_so_far / elapsed)
                                        db.session.commit()
                                        last_flush = now

                                ftp.storbinary(f"STOR {r_file}", src_f, blocksize=64 * 1024, callback=_cb)
                    finally:
                        try:
                            ftp.quit()
                        except Exception:
                            ftp.close()

                job.transferred_bytes = sent_so_far
                job.speed_bps = 0
                job.status = "completed"
                job.completed_at = _utcnow()
                db.session.commit()
                self._post_job_automation_hooks(job)
            except InterruptedError as exc:
                job.status = "cancelled"
                job.speed_bps = 0
                job.error_message = str(exc)
                db.session.commit()
                self._post_job_automation_hooks(job)
            except Exception as exc:
                logger.warning("Remote transfer job %s failed: %s", job_id, exc)
                job.status = "error"
                job.speed_bps = 0
                job.error_message = str(exc)[:400]
                db.session.commit()
                self._post_job_automation_hooks(job)
            finally:
                with self._lock:
                    self._cancelled_jobs.discard(job_id)
                if is_background:
                    db.session.remove()

    def _post_job_automation_hooks(self, job: RemoteTransferJob) -> None:
        try:
            from app.services.transfer_rules_service import (
                finalize_deferred_deletions,
                record_automation_log,
            )

            target_label = f"{job.protocol}://{job.host}:{job.port}{job.remote_path}"
            if job.rule_id:
                if job.status == "completed":
                    record_automation_log(
                        job.user_id,
                        "info",
                        f"Rule '{job.rule_name}' uploaded '{job.local_rel_path}' ({job.transferred_bytes} B).",
                        rule_id=job.rule_id,
                        rule_name=job.rule_name,
                        job_id=job.id,
                        local_rel_path=job.local_rel_path,
                        target_label=target_label,
                    )
                elif job.status == "cancelled":
                    record_automation_log(
                        job.user_id,
                        "warning",
                        f"Rule '{job.rule_name}' upload cancelled for '{job.local_rel_path}': {job.error_message or 'cancelled'}",
                        rule_id=job.rule_id,
                        rule_name=job.rule_name,
                        job_id=job.id,
                        local_rel_path=job.local_rel_path,
                        target_label=target_label,
                    )
                elif job.status == "error":
                    record_automation_log(
                        job.user_id,
                        "error",
                        f"Rule '{job.rule_name}' upload failed for '{job.local_rel_path}': {job.error_message or 'unknown error'}",
                        rule_id=job.rule_id,
                        rule_name=job.rule_name,
                        job_id=job.id,
                        local_rel_path=job.local_rel_path,
                        target_label=target_label,
                    )
            finalize_deferred_deletions(job.user_id, job.id)
        except Exception as exc:
            logger.warning("Post-job automation hook failed for job %s: %s", job.id, exc)

    def _sftp_mkdirs(self, sftp: paramiko.SFTPClient, remote_dir: str) -> None:
        if not remote_dir or remote_dir == "/":
            return
        parts = [p for p in remote_dir.split("/") if p]
        curr = "/" if remote_dir.startswith("/") else ""
        for part in parts:
            curr = posixpath.join(curr, part) if curr else part
            try:
                sftp.stat(curr)
            except OSError:
                try:
                    sftp.mkdir(curr)
                except OSError:
                    pass

    def _ftp_mkdirs(self, ftp: ftplib.FTP, remote_dir: str) -> None:
        if not remote_dir or remote_dir == "/":
            return
        parts = [p for p in remote_dir.split("/") if p]
        curr = "/" if remote_dir.startswith("/") else ""
        for part in parts:
            curr = posixpath.join(curr, part) if curr else part
            try:
                ftp.mkd(curr)
            except Exception:
                pass


sftp_transfer_manager = SftpTransferManager()
