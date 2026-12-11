#!/usr/bin/env bash
# The attacker, WITHOUT the CA key: forged certificates will be rejected.
cd "$(dirname "$0")/.."
python3 mitm_proxy.py --listen 6000 --server-port 5000
