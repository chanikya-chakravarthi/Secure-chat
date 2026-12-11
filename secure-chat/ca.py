"""
ca.py - A tiny Certificate Authority (the "trust anchor").

  python ca.py init            create the CA key pair  -> ca/ca.key (SECRET), ca/ca.pub
  python ca.py issue alice     create alice's identity key + certificate
                               -> certs/alice.key (alice's secret), certs/alice.cert
  python ca.py show alice      print a certificate

In real life the CA (e.g. Let's Encrypt / DigiCert) keeps ca.key offline, and
users only ever receive ca.pub (built into browsers / apps). Without ca.key
nobody, including the attacker, can create a valid certificate.
"""

import argparse
import json
import os
import sys

from common import (CA_NAME, fingerprint, b64d, load_private, load_public, make_cert,
                    pub_raw, save_private, save_public, verify_cert)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

CA_KEY = os.path.join("ca", "ca.key")
CA_PUB = os.path.join("ca", "ca.pub")
CERTS = "certs"


def cmd_init(args):
    if os.path.exists(CA_KEY) and not args.force:
        sys.exit(f"[!] {CA_KEY} already exists (use --force to replace it; "
                 "all existing certificates will become invalid)")
    key = Ed25519PrivateKey.generate()
    save_private(key, CA_KEY)
    save_public(key, CA_PUB)
    print(f"[+] CA created: {CA_KEY} (keep secret)  {CA_PUB} (give to every client)")
    print(f"    CA fingerprint: {fingerprint(pub_raw(key))}")


def cmd_issue(args):
    if not os.path.exists(CA_KEY):
        sys.exit("[!] run 'python ca.py init' first")
    ca_key = load_private(CA_KEY)
    user_key = Ed25519PrivateKey.generate()
    cert = make_cert(args.name, pub_raw(user_key), ca_key, CA_NAME, args.days)
    save_private(user_key, os.path.join(CERTS, f"{args.name}.key"))
    with open(os.path.join(CERTS, f"{args.name}.cert"), "w", encoding="utf-8") as f:
        json.dump(cert, f, indent=2)
    print(f"[+] issued certificate for '{args.name}' (valid {args.days} days)")
    print(f"    {CERTS}/{args.name}.key  (identity private key, keep secret)")
    print(f"    {CERTS}/{args.name}.cert (public certificate)")
    print(f"    fingerprint: {fingerprint(pub_raw(user_key))}")


def cmd_show(args):
    with open(os.path.join(CERTS, f"{args.name}.cert"), encoding="utf-8") as f:
        cert = json.load(f)
    print(json.dumps(cert, indent=2))
    try:
        _, fp = verify_cert(cert, load_public(CA_PUB), args.name)
        print(f"[OK] valid, signed by {CA_NAME}. fingerprint: {fp}")
    except Exception as e:  # noqa: BLE001
        print(f"[INVALID] {e}")
    _ = b64d  # keep import list tidy for readers


def main():
    ap = argparse.ArgumentParser(description="SecureChat demo Certificate Authority")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("--force", action="store_true"); p.set_defaults(fn=cmd_init)
    p = sub.add_parser("issue"); p.add_argument("name"); p.add_argument("--days", type=int, default=365)
    p.set_defaults(fn=cmd_issue)
    p = sub.add_parser("show"); p.add_argument("name"); p.set_defaults(fn=cmd_show)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
