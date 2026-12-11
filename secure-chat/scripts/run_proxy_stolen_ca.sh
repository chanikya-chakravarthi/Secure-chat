#!/usr/bin/env bash
# The attacker, WITH the CA's private key (simulating a leaked trust anchor).
# Only use this to demonstrate the 'fullmitm' attack succeeding.
cd "$(dirname "$0")/.."
python3 mitm_proxy.py --listen 6000 --server-port 5000 --stolen-ca ca/ca.key
