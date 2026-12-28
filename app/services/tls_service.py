"""
TorLoader - HTTPS / SSL Certificate & Let's Encrypt Management Service
Supports:
- Inspecting active X.509 certificates (CN, SANs, issuer, expiry, self-signed vs custom vs Let's Encrypt)
- Validating & staging custom PEM certificate (+ fullchain) and private key pairs with key-match checks
- Generating self-signed SAN certificates (via `cryptography`, zero shell calls)
- Issuing / renewing Let's Encrypt certificates via the locked-down `/usr/local/sbin/torloader-tls-helper`
  when deployed on Linux with Nginx + Certbot (gracefully returning copyable CLI instructions otherwise).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from flask import current_app

from app.models.setting import Setting

HELPER_PATH = Path("/usr/local/sbin/torloader-tls-helper")
DEFAULT_SYSTEM_CERT = Path("/etc/ssl/torloader/torloader.crt")
DEFAULT_SYSTEM_KEY = Path("/etc/ssl/torloader/torloader.key")
MAX_PEM_BYTES = 256 * 1024

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
HOST_TOKEN_RE = re.compile(r"^[a-z0-9._:-]{1,253}$", re.IGNORECASE)


def _instance_ssl_dir() -> Path:
    d = Path(current_app.config["INSTANCE_DIR"]) / "ssl"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _staging_dir() -> Path:
    d = _instance_ssl_dir() / "staging"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _active_cert_candidates() -> list[Path]:
    configured = Path(Setting.get_str("tls_cert_path", str(DEFAULT_SYSTEM_CERT)))
    local_copy = _instance_ssl_dir() / "torloader.crt"
    out = [configured]
    if configured != local_copy:
        out.append(local_copy)
    if DEFAULT_SYSTEM_CERT not in out:
        out.insert(0, DEFAULT_SYSTEM_CERT)
    return out


def _read_first_readable(paths: list[Path]) -> tuple[bytes | None, Path | None]:
    for p in paths:
        try:
            if p.is_file():
                return p.read_bytes(), p
        except OSError:
            continue
    return None, None


def validate_domain(raw_domain: str) -> tuple[bool, str]:
    domain = (raw_domain or "").strip().lower().rstrip(".")
    if not domain:
        return False, "Domain name is required."
    if domain in ("localhost", "localhost.localdomain"):
        return False, "Let's Encrypt cannot issue certificates for localhost."
    try:
        ipaddress.ip_address(domain)
        return False, "Let's Encrypt requires a public domain name (not a raw IP address)."
    except ValueError:
        pass
    if not DOMAIN_RE.match(domain):
        return False, "Enter a valid public domain name (e.g. torloader.example.com)."
    return True, domain


def validate_email(raw_email: str) -> tuple[bool, str]:
    email = (raw_email or "").strip()
    if not email:
        return False, "Contact email is required for Let's Encrypt."
    if len(email) > 254 or not EMAIL_RE.match(email):
        return False, "Enter a valid email address."
    return True, email


def _parse_pem_certs(cert_pem: bytes) -> list[x509.Certificate]:
    if not cert_pem or len(cert_pem) > MAX_PEM_BYTES:
        raise ValueError("Certificate file is empty or exceeds 256 KB.")
    # cryptography>=39 supports load_pem_x509_certificates; fallback splits PEM blocks cleanly
    if hasattr(x509, "load_pem_x509_certificates"):
        certs = x509.load_pem_x509_certificates(cert_pem)
    else:
        blocks = re.findall(
            rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            cert_pem,
            flags=re.DOTALL,
        )
        certs = [x509.load_pem_x509_certificate(b) for b in blocks]
    if not certs:
        raise ValueError("No valid PEM certificate block found.")
    return certs


def inspect_cert_pem(cert_pem: bytes) -> dict[str, Any]:
    certs = _parse_pem_certs(cert_pem)
    leaf = certs[0]
    now = dt.datetime.now(dt.timezone.utc)

    not_before = getattr(leaf, "not_valid_before_utc", None) or leaf.not_valid_before.replace(tzinfo=dt.timezone.utc)
    not_after = getattr(leaf, "not_valid_after_utc", None) or leaf.not_valid_after.replace(tzinfo=dt.timezone.utc)
    days_remaining = int((not_after - now).total_seconds() // 86400)
    is_expired = now > not_after
    is_not_yet_valid = now < not_before

    cn_attrs = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    cn = cn_attrs[0].value if cn_attrs else ""

    issuer_cn = leaf.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    issuer_org = leaf.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    issuer_parts = [v.value for v in (issuer_org[:1] + issuer_cn[:1]) if v.value]
    issuer_str = " / ".join(dict.fromkeys(issuer_parts)) or leaf.issuer.rfc4514_string()

    sans: list[str] = []
    try:
        san_ext = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for dns in san_ext.get_values_for_type(x509.DNSName):
            sans.append(dns)
        for ip in san_ext.get_values_for_type(x509.IPAddress):
            sans.append(str(ip))
    except x509.ExtensionNotFound:
        pass

    is_self_signed = leaf.subject == leaf.issuer
    is_letsencrypt = "let's encrypt" in issuer_str.lower() or "r10" in issuer_str.lower() or "r11" in issuer_str.lower() or "e5" in issuer_str.lower() or "e6" in issuer_str.lower()
    if is_letsencrypt and "let's encrypt" not in issuer_str.lower():
        # Double-check organization only to avoid false positives on custom CA names
        is_letsencrypt = any("let's encrypt" in a.value.lower() for a in issuer_org)

    fp = hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    fp_colon = ":".join(fp[i : i + 2] for i in range(0, 32, 2)) + "…"

    if is_expired:
        health = "expired"
    elif is_not_yet_valid:
        health = "invalid"
    elif days_remaining <= 14:
        health = "expiring"
    elif is_self_signed:
        health = "self_signed"
    else:
        health = "valid"

    return {
        "common_name": cn,
        "sans": sans,
        "issuer": issuer_str,
        "chain_length": len(certs),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_remaining,
        "is_expired": is_expired,
        "is_self_signed": is_self_signed,
        "is_letsencrypt": is_letsencrypt,
        "fingerprint_sha256": fp_colon,
        "health": health,
    }


def validate_cert_and_key_pair(cert_pem: bytes, key_pem: bytes) -> dict[str, Any]:
    if not key_pem or len(key_pem) > MAX_PEM_BYTES:
        raise ValueError("Private key file is empty or exceeds 256 KB.")
    certs = _parse_pem_certs(cert_pem)
    leaf = certs[0]
    try:
        priv_key = serialization.load_pem_private_key(key_pem, password=None)
    except TypeError as exc:
        raise ValueError("Encrypted private keys are not supported by Nginx unattended reload. Provide an unencrypted PEM key.") from exc
    except Exception as exc:
        raise ValueError(f"Invalid PEM private key: {exc}") from exc

    cert_pub_bytes = leaf.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_pub_bytes = priv_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_pub_bytes != key_pub_bytes:
        raise ValueError("Certificate public key does not match the provided private key.")

    meta = inspect_cert_pem(cert_pem)
    return meta


def _write_secure_file(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def helper_available() -> bool:
    if os.name == "nt":
        return False
    return HELPER_PATH.is_file() and os.access(HELPER_PATH, os.X_OK)


def _run_helper(args: list[str], timeout: int = 120) -> tuple[bool, str]:
    if not helper_available():
        return False, "Privileged TLS helper (/usr/local/sbin/torloader-tls-helper) is not installed on this host."
    cmd = ["sudo", "-n", str(HELPER_PATH), *args] if os.geteuid() != 0 else [str(HELPER_PATH), *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if proc.returncode == 0:
            return True, out or "Applied successfully."
        return False, out or f"Helper exited with code {proc.returncode}."
    except subprocess.TimeoutExpired:
        return False, f"TLS operation timed out after {timeout}s."
    except OSError as exc:
        return False, f"Could not invoke TLS helper: {exc}"


def get_tls_status() -> dict[str, Any]:
    cert_bytes, cert_path = _read_first_readable(_active_cert_candidates())
    cert_info = None
    cert_error = ""
    if cert_bytes:
        try:
            cert_info = inspect_cert_pem(cert_bytes)
            cert_info["path"] = str(cert_path)
        except Exception as exc:
            cert_error = str(exc)

    mode = Setting.get_str("tls_mode", "self_signed")
    if cert_info:
        if cert_info["is_letsencrypt"]:
            mode = "letsencrypt"
        elif cert_info["is_self_signed"] and mode != "custom":
            mode = "self_signed"

    return {
        "mode": mode,
        "domain": Setting.get_str("tls_domain", ""),
        "email": Setting.get_str("tls_email", ""),
        "tls_port": Setting.get_int("tls_port", 5443),
        "cert_path": str(cert_path or Setting.get_str("tls_cert_path", str(DEFAULT_SYSTEM_CERT))),
        "has_certificate": cert_info is not None,
        "certificate": cert_info,
        "cert_error": cert_error,
        "helper_ready": helper_available(),
        "certbot_installed": bool(shutil.which("certbot")),
        "nginx_installed": bool(shutil.which("nginx")),
        "last_action": Setting.get_str("tls_last_action", ""),
        "last_error": Setting.get_str("tls_last_error", ""),
    }


def _manual_install_cmd(staged_cert: Path, staged_key: Path) -> str:
    return (
        f"sudo mkdir -p /etc/ssl/torloader && "
        f"sudo cp '{staged_cert}' /etc/ssl/torloader/torloader.crt && "
        f"sudo cp '{staged_key}' /etc/ssl/torloader/torloader.key && "
        f"sudo chmod 600 /etc/ssl/torloader/torloader.key && "
        f"sudo nginx -t && sudo systemctl reload nginx"
    )


def save_and_apply_custom_cert(cert_pem: bytes, key_pem: bytes) -> dict[str, Any]:
    meta = validate_cert_and_key_pair(cert_pem, key_pem)
    ssl_dir = _instance_ssl_dir()
    staging = _staging_dir()
    local_cert = ssl_dir / "torloader.crt"
    local_key = ssl_dir / "torloader.key"
    staged_cert = staging / "upload.crt"
    staged_key = staging / "upload.key"

    _write_secure_file(local_cert, cert_pem, 0o644)
    _write_secure_file(local_key, key_pem, 0o600)
    _write_secure_file(staged_cert, cert_pem, 0o644)
    _write_secure_file(staged_key, key_pem, 0o600)

    Setting.set_val("tls_mode", "letsencrypt" if meta.get("is_letsencrypt") else "custom")
    if meta.get("common_name"):
        Setting.set_val("tls_domain", meta["common_name"])

    if helper_available():
        ok, output = _run_helper(["install-cert", str(staged_cert), str(staged_key)], timeout=45)
        if ok:
            Setting.set_val("tls_last_action", "Custom certificate installed and Nginx reloaded.")
            Setting.set_val("tls_last_error", "")
            return {
                "ok": True,
                "applied_live": True,
                "message": "Certificate validated, installed to /etc/ssl/torloader/, and Nginx reloaded.",
                "output": output,
                "tls": get_tls_status(),
            }
        Setting.set_val("tls_last_error", output[:500])
        return {
            "ok": False,
            "applied_live": False,
            "error": f"Certificate is valid and saved locally, but live Nginx install failed: {output}",
            "manual_command": _manual_install_cmd(staged_cert, staged_key),
            "tls": get_tls_status(),
        }

    Setting.set_val("tls_last_action", "Custom certificate validated & staged locally (manual Nginx reload required).")
    Setting.set_val("tls_last_error", "")
    return {
        "ok": True,
        "applied_live": False,
        "message": "Certificate validated and saved to instance/ssl/. Run the command below (or redeploy via CI to enable the live TLS helper) to apply to Nginx.",
        "manual_command": _manual_install_cmd(staged_cert, staged_key),
        "tls": get_tls_status(),
    }


def generate_and_apply_self_signed(hosts_csv: str, validity_days: int = 3650) -> dict[str, Any]:
    raw_tokens = [t.strip() for t in re.split(r"[\s,;]+", hosts_csv or "") if t.strip()]
    if not raw_tokens:
        raw_tokens = ["localhost", "127.0.0.1"]
    days = max(30, min(3650, int(validity_days or 3650)))

    san_entries: list[x509.GeneralName] = []
    seen: set[str] = set()
    primary_cn = ""
    for tok in raw_tokens[:16]:
        if not HOST_TOKEN_RE.match(tok):
            return {"ok": False, "error": f"Invalid hostname or IP address: '{tok}'"}
        low = tok.lower()
        if low in seen:
            continue
        seen.add(low)
        if not primary_cn:
            primary_cn = tok
        try:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(tok)))
        except ValueError:
            san_entries.append(x509.DNSName(low))

    if "localhost" not in seen:
        san_entries.append(x509.DNSName("localhost"))
    if "127.0.0.1" not in seen:
        san_entries.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TorLoader Self-Signed"),
        x509.NameAttribute(NameOID.COMMON_NAME, primary_cn or "localhost"),
    ])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    ssl_dir = _instance_ssl_dir()
    staging = _staging_dir()
    _write_secure_file(ssl_dir / "torloader.crt", cert_pem, 0o644)
    _write_secure_file(ssl_dir / "torloader.key", key_pem, 0o600)
    staged_cert = staging / "selfsigned.crt"
    staged_key = staging / "selfsigned.key"
    _write_secure_file(staged_cert, cert_pem, 0o644)
    _write_secure_file(staged_key, key_pem, 0o600)

    Setting.set_val("tls_mode", "self_signed")
    Setting.set_val("tls_domain", primary_cn or "localhost")

    if helper_available():
        ok, output = _run_helper(["install-cert", str(staged_cert), str(staged_key)], timeout=45)
        if ok:
            Setting.set_val("tls_last_action", f"Generated self-signed cert for {primary_cn} & reloaded Nginx.")
            Setting.set_val("tls_last_error", "")
            return {
                "ok": True,
                "applied_live": True,
                "message": f"Self-signed SAN certificate generated for {', '.join(raw_tokens[:6])} and applied to Nginx.",
                "output": output,
                "tls": get_tls_status(),
            }
        Setting.set_val("tls_last_error", output[:500])
        return {
            "ok": False,
            "applied_live": False,
            "error": f"Generated certificate locally, but live Nginx apply failed: {output}",
            "manual_command": _manual_install_cmd(staged_cert, staged_key),
            "tls": get_tls_status(),
        }

    Setting.set_val("tls_last_action", f"Generated self-signed cert for {primary_cn} (staged locally).")
    Setting.set_val("tls_last_error", "")
    return {
        "ok": True,
        "applied_live": False,
        "message": "Self-signed certificate generated and saved to instance/ssl/. Run the command below to apply to Nginx.",
        "manual_command": _manual_install_cmd(staged_cert, staged_key),
        "tls": get_tls_status(),
    }


def _manual_le_cmd(domain: str, email: str, staging: bool, method: str, tls_port: int) -> str:
    flag = " --staging" if staging else ""
    mode_args = "--webroot -w /var/www/html" if method == "webroot" else "--standalone"
    return (
        f"sudo certbot certonly {mode_args} --non-interactive --agree-tos "
        f"-m '{email}' -d '{domain}'{flag} && "
        f"sudo /usr/local/sbin/torloader-tls-helper install-cert "
        f"/etc/letsencrypt/live/{domain}/fullchain.pem /etc/letsencrypt/live/{domain}/privkey.pem"
    )


def issue_letsencrypt(
    raw_domain: str,
    raw_email: str,
    staging: bool = True,
    method: str = "webroot",
    tls_port: int = 5443,
) -> dict[str, Any]:
    ok_d, domain_or_err = validate_domain(raw_domain)
    if not ok_d:
        return {"ok": False, "error": domain_or_err}
    ok_e, email_or_err = validate_email(raw_email)
    if not ok_e:
        return {"ok": False, "error": email_or_err}
    clean_method = "standalone" if (method or "").strip().lower() == "standalone" else "webroot"
    port = max(1, min(65535, int(tls_port or 5443)))

    Setting.set_val("tls_domain", domain_or_err)
    Setting.set_val("tls_email", email_or_err)
    Setting.set_val("tls_port", port)

    if not helper_available():
        cmd = _manual_le_cmd(domain_or_err, email_or_err, bool(staging), clean_method, port)
        return {
            "ok": False,
            "applied_live": False,
            "error": "Privileged TLS helper (/usr/local/sbin/torloader-tls-helper) is not installed on this host yet. Redeploy via GitLab CI or run manually.",
            "manual_command": cmd,
            "tls": get_tls_status(),
        }

    ok, output = _run_helper(
        ["issue-letsencrypt", domain_or_err, email_or_err, "1" if staging else "0", clean_method, str(port)],
        timeout=180,
    )
    if ok:
        Setting.set_val("tls_mode", "letsencrypt")
        label = "Let's Encrypt Staging" if staging else "Let's Encrypt"
        Setting.set_val("tls_last_action", f"{label} certificate issued for {domain_or_err} and Nginx reloaded.")
        Setting.set_val("tls_last_error", "")
        return {
            "ok": True,
            "applied_live": True,
            "message": f"{label} certificate active for {domain_or_err}!",
            "output": output,
            "tls": get_tls_status(),
        }

    Setting.set_val("tls_last_error", output[:500])
    return {
        "ok": False,
        "applied_live": False,
        "error": output or "Let's Encrypt issuance failed.",
        "manual_command": _manual_le_cmd(domain_or_err, email_or_err, bool(staging), clean_method, port),
        "tls": get_tls_status(),
    }


def renew_letsencrypt() -> dict[str, Any]:
    if not helper_available():
        return {
            "ok": False,
            "error": "Privileged TLS helper is not installed on this host. Run: sudo certbot renew && sudo systemctl reload nginx",
            "manual_command": "sudo certbot renew && sudo systemctl reload nginx",
            "tls": get_tls_status(),
        }
    ok, output = _run_helper(["renew-letsencrypt"], timeout=180)
    if ok:
        Setting.set_val("tls_last_action", "Let's Encrypt renewal check completed and Nginx reloaded.")
        Setting.set_val("tls_last_error", "")
        return {
            "ok": True,
            "message": "Certificate renewal completed.",
            "output": output,
            "tls": get_tls_status(),
        }
    Setting.set_val("tls_last_error", output[:500])
    return {"ok": False, "error": output or "Certificate renewal failed.", "tls": get_tls_status()}


def get_public_cert_bytes() -> tuple[bytes | None, str]:
    data, path = _read_first_readable(_active_cert_candidates())
    if not data:
        return None, ""
    return data, (path.name if path else "torloader.crt")
