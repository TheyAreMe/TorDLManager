"""
TorLoader - Fernet Secret Encryption Vault
Derives a deterministic URL-safe 32-byte Fernet key from Flask SECRET_KEY
to protect stored SFTP passwords/private keys, Debrid API tokens, and link passwords at rest.
"""
import base64
import hashlib
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def _get_fernet(secret_key: str | None = None) -> Fernet:
    raw_secret = secret_key
    if not raw_secret:
        try:
            raw_secret = current_app.config.get("SECRET_KEY", "torloader-fallback-key")
        except RuntimeError:
            raw_secret = "torloader-fallback-key"
    digest = hashlib.sha256(raw_secret.encode("utf-8")).digest()
    fernet_key = base64.urlsafe_b64encode(digest)
    return Fernet(fernet_key)


def encrypt_secret(plaintext: str | None, secret_key: str | None = None) -> str:
    if not plaintext:
        return ""
    f = _get_fernet(secret_key)
    return f.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str | None, secret_key: str | None = None) -> str:
    if not ciphertext:
        return ""
    f = _get_fernet(secret_key)
    try:
        return f.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return ""


def mask_secret(plaintext: str | None) -> str:
    if not plaintext:
        return ""
    if len(plaintext) <= 4:
        return "••••••••"
    return f"••••••••{plaintext[-4:]}"
