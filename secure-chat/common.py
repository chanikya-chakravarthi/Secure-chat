"""
common.py - Shared crypto + networking for SecureChat v2.

Keys used
---------
  CA key (Ed25519)        Signs certificates. Only ca.py uses the private part;
                          every client has the CA PUBLIC key (the trust anchor).
  Identity key (Ed25519)  Long-term. Used ONLY for signing (proving who you are).
                          Its certificate says "this key belongs to <name>".
  Ephemeral key (X25519)  New for EVERY session, deleted right after the
                          handshake. The session keys come only from these,
                          which gives FORWARD SECRECY.

Handshake (like TLS 1.3, run between the two clients through the relay)
---------
  Alice -> Bob : HELLO  {cert_A, eph_A, nonce_A, ts}
  Bob  -> Alice: REPLY  {cert_B, eph_B, nonce_B, ts, Sign_B(transcript)}
  Alice -> Bob : FINISH {Sign_A(transcript), HMAC(k_confirm, transcript)}
  session keys = HKDF( X25519(eph_A, eph_B), salt = transcript hash )
"""

import base64
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag  # noqa: F401
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL = "securechat-v2"
CA_NAME = "SecureChat Demo CA"
HANDSHAKE_MAX_AGE = 60                      # seconds a HELLO stays valid
SIG_RESPONDER = b"securechat-v2 responder signature"
SIG_INITIATOR = b"securechat-v2 initiator signature"
HS_FIELDS = ("cert", "eph", "nonce", "ts")  # fields covered by the transcript


class SecurityError(Exception):
    """Raised whenever an attack / invalid data is detected."""


# ------------------------------------------------------------------ basics --
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def canonical(obj) -> bytes:
    """Deterministic JSON bytes, so both sides sign/hash exactly the same thing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def pub_raw(private_key) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def fingerprint(sign_pub: bytes) -> str:
    h = hashlib.sha256(sign_pub).hexdigest()[:32].upper()
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))


# --------------------------------------------------------------- key files --
def save_private(key, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))


def load_private(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def save_public(key, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo))


def load_public(path):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


# ------------------------------------------------------------ certificates --
def make_cert(subject, subject_pub: bytes, issuer_key, issuer=CA_NAME, days=365):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    body = {"subject": subject, "sign_pub": b64e(subject_pub), "issuer": issuer,
            "not_before": now.isoformat(), "not_after": (now + timedelta(days=days)).isoformat()}
    return {"body": body, "sig": b64e(issuer_key.sign(canonical(body)))}


def verify_cert(cert, ca_pub, expected_name):
    """Check that a certificate is signed by OUR trusted CA, is for the right
    user, and is in date. Returns (identity public key, fingerprint)."""
    try:
        body = cert["body"]
        ca_pub.verify(b64d(cert["sig"]), canonical(body))
    except (InvalidSignature, KeyError, TypeError, ValueError):
        raise SecurityError("certificate is NOT signed by the trusted CA "
                            "(forged / attacker-made certificate)")
    if body.get("subject") != expected_name:
        raise SecurityError(f"certificate belongs to '{body.get('subject')}', "
                            f"not '{expected_name}'")
    now = datetime.now(timezone.utc)
    if not (datetime.fromisoformat(body["not_before"]) <= now
            <= datetime.fromisoformat(body["not_after"])):
        raise SecurityError("certificate is expired or not yet valid")
    sign_pub = b64d(body["sign_pub"])
    return Ed25519PublicKey.from_public_bytes(sign_pub), fingerprint(sign_pub)


def load_identity(certs_dir, name):
    key = load_private(os.path.join(certs_dir, f"{name}.key"))
    with open(os.path.join(certs_dir, f"{name}.cert"), encoding="utf-8") as f:
        cert = json.load(f)
    return key, cert


# --------------------------------------------------------------- handshake --
def new_ephemeral() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def transcript_hash(initiator, responder, hello, reply) -> bytes:
    """Hash of EVERYTHING exchanged in the handshake. Both sides sign it, so
    changing any field (key, nonce, cert, name, time) breaks the signatures."""
    data = {"proto": PROTOCOL, "initiator": initiator, "responder": responder,
            "hello": {k: hello[k] for k in HS_FIELDS},
            "reply": {k: reply[k] for k in HS_FIELDS}}
    return hashlib.sha256(canonical(data)).digest()


def session_id(th: bytes) -> str:
    return th[:8].hex()


def derive_session_keys(my_eph: X25519PrivateKey, peer_eph_b64: str, th: bytes):
    """Ephemeral-only Diffie-Hellman -> (key initiator->responder,
    key responder->initiator, key-confirmation key)."""
    shared = my_eph.exchange(X25519PublicKey.from_public_bytes(b64d(peer_eph_b64)))
    okm = HKDF(algorithm=hashes.SHA256(), length=96, salt=th,
               info=b"securechat-v2 session keys").derive(shared)
    return okm[:32], okm[32:64], okm[64:]


def finished_mac(k_confirm: bytes, th: bytes) -> bytes:
    return hmac.new(k_confirm, b"finished" + th, hashlib.sha256).digest()


# ------------------------------------------------------------------ AES-GCM --
def make_aad(sid, sender, recipient, counter) -> bytes:
    return json.dumps([sid, sender, recipient, counter]).encode()


def encrypt(key, plaintext: str, aad: bytes):
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext.encode(), aad)


def decrypt(key, nonce, ciphertext, aad) -> str:
    return AESGCM(key).decrypt(nonce, ciphertext, aad).decode()


# ----------------------------------------------------------------- framing --
def send_json(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode())


def recv_json(sock):
    f = sock.makefile("r", encoding="utf-8", errors="replace")
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            yield {"type": "_malformed", "raw": line[:80]}


def now() -> int:
    return int(time.time())
