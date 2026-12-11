#!/usr/bin/env bash
# One-time setup: install dependencies, create the CA, issue alice & bob certs.
# Run this from the project root:   bash scripts/setup.sh
set -e
cd "$(dirname "$0")/.."

echo "[*] Installing Python dependencies..."
pip install -r requirements.txt

if [ ! -f ca/ca.key ]; then
    echo "[*] Creating the Certificate Authority..."
    python3 ca.py init
else
    echo "[*] CA already exists, skipping init (delete ca/ to redo)."
fi

for name in alice bob; do
    if [ ! -f "certs/$name.key" ]; then
        echo "[*] Issuing certificate for $name..."
        python3 ca.py issue "$name"
    else
        echo "[*] $name already has a certificate, skipping."
    fi
done

echo
echo "[+] Setup complete. Start the demo with:"
echo "      bash scripts/run_server.sh"
echo "      bash scripts/run_proxy.sh          (in another terminal)"
echo "      bash scripts/run_alice.sh          (in another terminal)"
echo "      bash scripts/run_bob.sh            (in another terminal)"
