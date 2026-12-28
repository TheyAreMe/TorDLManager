"""
TorLoader - HTTPS / SSL Certificate & Let's Encrypt Management Tests
"""
import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.services.tls_service import validate_domain, validate_email


def _make_cert_pair(cn: str = "torloader.example.test"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def test_tls_validation_helpers():
    assert validate_domain("torloader.example.com")[0] is True
    assert validate_domain("192.168.1.10")[0] is False
    assert validate_domain("localhost")[0] is False
    assert validate_domain("bad;rm -rf /")[0] is False
    assert validate_email("admin@example.com")[0] is True
    assert validate_email("not-an-email")[0] is False


def test_tls_endpoints_require_admin(alice_client, client):
    assert client.get("/api/settings/tls").status_code == 401
    assert alice_client.get("/api/settings/tls").status_code == 403
    assert alice_client.post("/api/settings/tls/self-signed", json={"hosts": "localhost"}).status_code == 403
    assert alice_client.post("/api/settings/tls/letsencrypt", json={"domain": "a.example.com", "email": "a@example.com"}).status_code == 403
    assert alice_client.get("/api/settings/tls/certificate.crt").status_code == 403


def test_tls_self_signed_upload_mismatch_and_letsencrypt_guard(admin_client):
    # 1. Generate SAN self-signed cert
    r_ss = admin_client.post(
        "/api/settings/tls/self-signed",
        json={"hosts": "192.168.1.10, torloader.local", "validity_days": 365},
    )
    assert r_ss.status_code == 200
    body_ss = r_ss.get_json()
    assert body_ss["ok"] is True
    cert_meta = body_ss["tls"]["certificate"]
    assert cert_meta is not None
    assert cert_meta["is_self_signed"] is True
    assert "192.168.1.10" in cert_meta["sans"]
    assert "torloader.local" in cert_meta["sans"]

    # 2. Download public cert returns ONLY certificate (never private key)
    r_dl = admin_client.get("/api/settings/tls/certificate.crt")
    assert r_dl.status_code == 200
    assert b"BEGIN CERTIFICATE" in r_dl.data
    assert b"PRIVATE KEY" not in r_dl.data

    # 3. Upload mismatched cert + key is rejected cleanly
    cert_a, _ = _make_cert_pair("a.example.test")
    _, key_b = _make_cert_pair("b.example.test")
    r_mismatch = admin_client.post(
        "/api/settings/tls/upload",
        json={"cert_pem": cert_a.decode("utf-8"), "key_pem": key_b.decode("utf-8")},
    )
    assert r_mismatch.status_code == 400
    assert "does not match" in r_mismatch.get_json()["error"].lower()

    # 4. Upload valid matching pair succeeds
    cert_c, key_c = _make_cert_pair("my-torloader.example.org")
    r_up = admin_client.post(
        "/api/settings/tls/upload",
        json={"cert_pem": cert_c.decode("utf-8"), "key_pem": key_c.decode("utf-8")},
    )
    assert r_up.status_code == 200
    up_body = r_up.get_json()
    assert up_body["ok"] is True
    assert up_body["tls"]["certificate"]["common_name"] == "my-torloader.example.org"
    assert up_body["tls"]["mode"] == "custom"

    # 5. Let's Encrypt rejects IP address & localhost, and returns manual command when helper absent
    r_ip = admin_client.post(
        "/api/settings/tls/letsencrypt",
        json={"domain": "192.168.1.10", "email": "admin@example.com", "staging": True},
    )
    assert r_ip.status_code == 400

    r_le = admin_client.post(
        "/api/settings/tls/letsencrypt",
        json={"domain": "torloader.example.com", "email": "admin@example.com", "staging": True, "method": "standalone"},
    )
    le_body = r_le.get_json()
    # On dev/test hosts without privileged helper, returns 400 with actionable manual_command
    if not le_body.get("applied_live"):
        assert r_le.status_code == 400
        assert "certbot certonly" in le_body.get("manual_command", "")
        assert "--staging" in le_body.get("manual_command", "")
