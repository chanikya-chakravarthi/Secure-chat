"""
attacker_decrypt.py - Forward secrecy test: "the attacker steals Bob's key later".

Scenario: the attacker recorded every packet (capture/capture.jsonl from
mitm_proxy.py). Months later they steal Bob's long-term private key
(certs/bob.key). Can they now decrypt the OLD recorded conversations?

  python attacker_decrypt.py --stolen-key certs/bob.key
  python attacker_decrypt.py --stolen-key certs/bob.key --compare
        (--compare also shows the same attack against a design WITHOUT forward secrecy)
"""

import argparse
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from common import (InvalidTag, b64d, decrypt, encrypt, fingerprint, load_private, make_aad,
                    pub_raw, session_id, transcript_hash)

RED, GREEN, YELLOW, CYAN, BOLD, RESET = ("\033[91m", "\033[92m", "\033[93m", "\033[96m",
                                         "\033[1m", "\033[0m")


def load_capture(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line)["packet"] for line in f if line.strip()]


def rebuild_sessions(packets):
    """Match HELLO/REPLY pairs and work out each session ID - all from public data."""
    sessions, last_hello = {}, {}
    for p in packets:
        if p.get("type") == "hs" and p.get("step") == "hello":
            last_hello[(p["from"], p["to"])] = p
        elif p.get("type") == "hs" and p.get("step") == "reply":
            hello = last_hello.get((p["to"], p["from"]))
            if not hello:
                continue
            th = transcript_hash(hello["from"], p["from"], hello, p)
            sessions[session_id(th)] = {"th": th, "initiator": hello["from"], "responder": p["from"],
                                        "eph_i": hello["eph"], "eph_r": p["eph"], "msgs": []}
    for p in packets:
        if p.get("type") == "msg" and p.get("sid") in sessions:
            sessions[p["sid"]]["msgs"].append(p)
    return sessions


def ed25519_to_x25519(ed_key):
    """Standard conversion of an Ed25519 private key to an X25519 key (what
    libsodium does) - the attacker's best guess at using the stolen key for DH."""
    seed = ed_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    return X25519PrivateKey.from_private_bytes(hashlib.sha512(seed).digest()[:32]), seed


def keys_from(shared, th):
    okm = HKDF(algorithm=hashes.SHA256(), length=96, salt=th,
               info=b"securechat-v2 session keys").derive(shared)
    return [okm[:32], okm[32:64]]


def try_decrypt(msg, sid, keys):
    for k in keys:
        try:
            aad = make_aad(sid, msg["from"], msg["to"], int(msg["counter"]))
            return decrypt(k, b64d(msg["nonce"]), b64d(msg["ct"]), aad)
        except (InvalidTag, ValueError, KeyError):
            continue
    return None


def attack(sessions, stolen):
    x_key, seed = ed25519_to_x25519(stolen)
    raw_x = X25519PrivateKey.from_private_bytes(seed)
    total = cracked = 0
    for sid, s in sessions.items():
        print(f"\n{BOLD}Session {sid}{RESET}: {s['initiator']} <-> {s['responder']}, "
              f"{len(s['msgs'])} recorded messages")
        print(f"  public data the attacker has: eph_{s['initiator']}={s['eph_i'][:16]}..  "
              f"eph_{s['responder']}={s['eph_r'][:16]}..  transcript hash={s['th'].hex()[:16]}..")
        candidates = {}
        for label, priv in (("stolen key converted to X25519", x_key),
                            ("stolen key used raw as X25519", raw_x)):
            for eph_name, eph in (("initiator", s["eph_i"]), ("responder", s["eph_r"])):
                shared = priv.exchange(X25519PublicKey.from_public_bytes(b64d(eph)))
                candidates[f"{label} x {eph_name} ephemeral key"] = keys_from(shared, s["th"])
        candidates["no secret, public data only"] = keys_from(b"\x00" * 32, s["th"])

        for label, keys in candidates.items():
            ok = sum(try_decrypt(m, sid, keys) is not None for m in s["msgs"])
            mark = f"{RED}DECRYPTED {ok}" if ok else f"{GREEN}failed"
            print(f"  try: {label:<52} -> {mark}{RESET}")
        session_cracked = any(try_decrypt(m, sid, k) for m in s["msgs"] for k in candidates.values())
        total += len(s["msgs"])
        cracked += sum(1 for m in s["msgs"] if any(try_decrypt(m, sid, k) for k in candidates.values()))
        if not session_cracked:
            print(f"  {GREEN}✔ session stays secret: its keys came from ephemeral keys that were "
                  f"deleted after the handshake{RESET}")
    return total, cracked


def compare_demo():
    print(f"\n{BOLD}{YELLOW}=== For comparison: a design WITHOUT forward secrecy (like v1) ==={RESET}")
    print("Alice and Bob use their LONG-TERM keys directly for Diffie-Hellman.")
    alice, bob = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    k = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"v1").derive(
        alice.exchange(bob.public_key()))
    nonce, ct = encrypt(k, "my bank PIN is 4321", b"")
    print(f"  recorded ciphertext: {ct.hex()[:40]}..")
    print("  ...months later the attacker steals Bob's long-term key...")
    stolen_bob = X25519PrivateKey.from_private_bytes(bob.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
    k2 = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"v1").derive(
        stolen_bob.exchange(alice.public_key()))   # Alice's long-term public key is public
    print(f"  {RED}DECRYPTED: {decrypt(k2, nonce, ct, b'')!r}{RESET}")
    print("  -> one stolen key exposes EVERY past conversation. That's what forward secrecy prevents.")


def main():
    ap = argparse.ArgumentParser(description="Forward secrecy test with a stolen long-term key")
    ap.add_argument("--capture", default=os.path.join("capture", "capture.jsonl"))
    ap.add_argument("--stolen-key", required=True, help="e.g. certs/bob.key")
    ap.add_argument("--compare", action="store_true", help="also show a design without forward secrecy")
    args = ap.parse_args()
    if os.name == "nt":
        os.system("")
    try:
        sys.stdout.reconfigure(errors="replace")
    except AttributeError:
        pass

    if not os.path.exists(args.capture):
        sys.exit(f"[!] {args.capture} not found - run mitm_proxy.py and chat through it first")
    stolen = load_private(args.stolen_key)
    sessions = rebuild_sessions(load_capture(args.capture))
    print(f"{CYAN}[attacker] recorded traffic: {args.capture}  ({len(sessions)} sessions)")
    print(f"[attacker] STOLEN long-term identity key: {args.stolen_key}  "
          f"(fingerprint {fingerprint(pub_raw(stolen))}){RESET}")
    if not sessions:
        print("[!] no complete handshakes in the capture")
    total, cracked = attack(sessions, stolen)

    print(f"\n{BOLD}RESULT: {cracked} of {total} recorded messages decrypted.{RESET}")
    if total and not cracked:
        print(f"{GREEN}FORWARD SECRECY HOLDS: stealing the long-term key does NOT reveal past messages.{RESET}")
    print(f"{YELLOW}Note: with the stolen key the attacker COULD impersonate its owner in FUTURE "
          f"handshakes,\nso a stolen key must be revoked and a new certificate issued "
          f"(python ca.py issue <name>).{RESET}")
    if args.compare:
        compare_demo()


if __name__ == "__main__":
    main()
