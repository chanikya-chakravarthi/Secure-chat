# SecureChat v2: Authenticated Handshake, Forward Secrecy and Attack Detection

> **New here?** `info.txt` explains every algorithm in plain language,
> `COMMANDS.md` documents every attacker-proxy command, and `REPORT.md` is
> the full project write-up (useful for submission). `scripts/` has
> ready-to-run setup and launch scripts.

A Python client/server chat that works like modern secure messaging (TLS 1.3 / Signal ideas):

- A **Certificate Authority** proves who each user really is.
- A **signed handshake** runs before any chat starts.
- **Ephemeral keys** for every session give **forward secrecy**.
- **AES-256-GCM** encrypts every message and detects any change to it.
- An **attacker proxy** captures all traffic (like Wireshark) and actively attacks it. Every attack is detected.

## Files

| File | Role |
|---|---|
| `ca.py` | Certificate Authority: creates the CA key and issues user certificates |
| `common.py` | All crypto: certificates, transcript hash, X25519, HKDF, AES-GCM, Ed25519 |
| `server.py` | Relay server. Forwards packets, holds **no keys** |
| `client.py` | Chat client. Runs the handshake, encrypts, detects attacks |
| `mitm_proxy.py` | The **attacker**. Captures everything and modifies/forges/replays packets |
| `attacker_decrypt.py` | "Stolen key" test. Tries to decrypt recorded traffic with a stolen key |

## Keys

| Key | Type | Lifetime | Purpose |
|---|---|---|---|
| CA key | Ed25519 | Long-term, kept secret by the CA | Signs certificates (`ca/ca.key`) |
| CA public key | Ed25519 | Given to every client | **Trust anchor** (`ca/ca.pub`) |
| Identity key | Ed25519 | Long-term | **Signing only**, proves "I am alice" (`certs/alice.key`) |
| Certificate | JSON + CA signature | 365 days | "This identity key belongs to alice" (`certs/alice.cert`) |
| Ephemeral key | X25519 | **One session, then deleted** | Diffie-Hellman, which produces the session keys |
| Session keys | AES-256 | One session | Encrypt messages (one key per direction) |

## The handshake

```
Alice (initiator)                                         Bob (responder)
 | new ephemeral key eA, random nonce nA                   |
 |--- HELLO: cert_A, eA_pub, nA, time ------------------->|  1. cert_A signed by CA? name = alice? in date?
 |                                                         |  2. nonce never seen + time fresh? (anti-replay)
 |                                                         |  new ephemeral key eB, nonce nB
 |<-- REPLY: cert_B, eB_pub, nB, time,                     |
 |           Sign_B( hash of the whole handshake ) --------|
 | 3. cert_B signed by CA? name = bob?                     |
 | 4. Bob's signature over the transcript valid?           |
 |--- FINISH: Sign_A(transcript), HMAC(k_confirm) ------->|  5. Alice's signature + key confirmation valid?
 |                                                         |
 |   session keys = HKDF( X25519(eA, eB), salt = transcript hash )
 |   eA / eB private keys DELETED  ->  forward secrecy
 |================ AES-256-GCM encrypted chat ==============|
```

- **Transcript hash** = SHA-256 of every handshake field (names, certificates, ephemeral keys, nonces, times).
  Both sides sign it, so changing *anything* breaks the signature.
- **Identity** = certificate (the CA vouches for the name→key link) **plus** a fresh signature
  (proves the person holds the private key *right now*).

## What the attacker can do, and what happens

| Attack (proxy command) | What the attacker does | Result |
|---|---|---|
| *(always on)* passive capture | Records certificates, ephemeral keys, nonces, signatures and ciphertexts to `capture/capture.jsonl` | All public data, **can't decrypt** |
| `swapkey` | Replaces an ephemeral key with its own | **Detected**: transcript signature invalid |
| `impersonate` | Pretends to be Bob: forged cert with the same name and issuer, own keys, **valid** signature | **Detected**: certificate not signed by the trusted CA |
| `replayhs` | Re-sends an old captured HELLO | **Detected**: nonce already used / stale |
| `tamper` | Flips a bit in a message | **Detected**: AES-GCM tag fails |
| `counter` | Changes a message header | **Detected**: AES-GCM tag fails (header is authenticated) |
| `replay` | Re-sends an already-delivered message | **Detected**: counter already received |
| Steals `bob.key` later (`attacker_decrypt.py`) | Tries to decrypt all recorded sessions | **0 messages decrypted**: forward secrecy |
| Steals the **CA's** key (`fullmitm` + `--stolen-ca`) | Runs two forged handshakes and bridges them | **Succeeds**: live decryption, both sides show ✔. This is why the CA key must stay offline |

## Full MITM: decrypting live (only when the CA key is "stolen")

`mitm_proxy.py` can also run a **complete** man-in-the-middle: it opens two
*separate* forged handshakes, one pretending to be Bob (to Alice) and one
pretending to be Alice (to Bob), and bridges them. Once both are established
it decrypts every message, prints it, can edit it, and re-encrypts it for
the real recipient — neither side sees an error.

This only works if the proxy can produce a certificate the **real** CA key
would have signed. That's the whole point of the demo: a full MITM isn't a
crypto weakness, it's what happens if the trust anchor (the CA's private
key) leaks.

```bash
# attacker does NOT have the CA key: forged certs are rejected, exactly
# like the single-shot 'impersonate' attack
python mitm_proxy.py --listen 6000 --server-port 5000

# attacker DOES have the CA key (simulating a leak/theft of ca/ca.key):
python mitm_proxy.py --listen 6000 --server-port 5000 --stolen-ca ca/ca.key
```

Demo flow: start the server and proxy (with `--stolen-ca` for the "it leaked"
version), start Alice and Bob, then in the proxy type:
```
fullmitm alice bob
```
*before* either of them runs `/to`. Then have Alice run `/to bob` and chat.
Watch the proxy window print `alice -> bob: '...'` in plaintext for every
message, and try `mitmtamper <new text>` to change the next one before it's
delivered. Both clients still show ✔ secure session and 🔒 verified the
whole time, with no attack detected — because this is the one case where
the trust model itself has broken, not the cryptography.

`stopmitm alice bob` turns it off again.

## Setup (once)

```bash
pip install -r requirements.txt
python ca.py init          # creates ca/ca.key + ca/ca.pub
python ca.py issue alice   # creates certs/alice.key + certs/alice.cert
python ca.py issue bob
```
Or simply: `bash scripts/setup.sh`

## Run the demo (4 terminals, in this order)

```bash
python server.py --port 5000                               # 1. server
python mitm_proxy.py --listen 6000 --server-port 5000      # 2. attacker
python client.py --name alice --port 6000                  # 3. alice
python client.py --name bob   --port 6000                  # 4. bob
```
Or, one command per terminal: `bash scripts/run_server.sh`, `run_proxy.sh`,
`run_alice.sh`, `run_bob.sh` (use `run_proxy_stolen_ca.sh` instead of
`run_proxy.sh` for the full-MITM-succeeds demo).

In Alice's window type `/to bob`. You'll see each handshake step with ✔ checks, then
`SECURE SESSION ...`. Type messages in both windows (Bob types `/to alice` first).

### Demo script

| Step | Attacker window | Client window | Expected |
|---|---|---|---|
| 1 | (nothing) | `/to bob`, send messages | Handshake ✔, messages 🔒 verified |
| 2 | `swapkey` | Alice: `/rekey` | Alice: **HANDSHAKE ATTACK DETECTED**, transcript signature invalid |
| 3 | `impersonate` | Alice: `/rekey` | Alice: **certificate is NOT signed by the trusted CA** |
| 4 | `replayhs` | (nothing) | Bob: **HANDSHAKE REPLAY** |
| 5 | (nothing) | Alice: `/rekey`, send a message | New secure session works |
| 6 | `tamper` | Alice: send a message | Bob: **TAMPERING DETECTED** |
| 7 | `replay` | (nothing) | **REPLAY ATTACK DETECTED** |
| 8 | Close all, then run the next command | | **0 of N messages decrypted** |

```bash
python attacker_decrypt.py --stolen-key certs/bob.key --compare
```
`--compare` also shows the same attack against a design *without* forward secrecy, where it succeeds.

## Watching it in Wireshark

1. Capture on **loopback**. On Windows that's *Adapter for loopback traffic capture* (Npcap). On Linux it's `lo`.
2. Filter: `tcp.port == 5000 || tcp.port == 6000`
3. Right-click a packet → **Follow → TCP Stream**.
4. What to point out:
   - `"step": "hello"`, `"cert"`, `"eph"`, `"nonce"`, `"sig"`: the whole handshake is visible, and it's all public.
   - `"type": "msg"`, `"ct"`: messages are unreadable.
   - During an attack, port **6000** shows what the client sent and port **5000** shows what the server sent,
     so you can see the attacker's modification on the wire. For the S→C direction, compare the
     proxy's `[ATTACK]` log line.
   - Run two clients with `--insecure` to show the "before" picture: plaintext messages, and
     `tamper <text>` silently changes them.

## Commands

**Client:** `/to <user>`, `/rekey` (new handshake, new keys), `/users`, `/sessions`, `/fp`, `/quit`

**Proxy:** `swapkey`, `impersonate`, `replayhs`, `tamper [text]`, `counter`, `replay`,
`fullmitm <A> <B>`, `mitmtamper [text]`, `stopmitm <A> <B>`, `status`, `help`

## Project files

| File | Purpose |
|---|---|
| `README.md` | This file: setup and demo instructions |
| `info.txt` | Every algorithm explained in plain language |
| `COMMANDS.md` | Full reference for every attacker-proxy command |
| `REPORT.md` | Project report (objectives, design, results, conclusion) |
| `common.py`, `ca.py`, `server.py`, `client.py`, `mitm_proxy.py`, `attacker_decrypt.py` | Source code |
| `scripts/` | One-command setup and launch scripts |
| `requirements.txt` | Python dependencies |
| `LICENSE` | MIT license |

## Pushing this to GitHub

```bash
cd secure-chat
git init
git add .
git commit -m "SecureChat v2: authenticated handshake, forward secrecy, attack demos"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```
`.gitignore` already excludes the CA's private key (`ca/ca.key`), everyone's
identity keys (`certs/*.key`), and the capture files — only public material
and source code gets pushed. **Never commit `ca/ca.key`** — it's the one
secret the whole system's security depends on (see `info.txt`, section 9).

## Limitations (good to mention in a viva)

- **Stolen identity key:** it can't decrypt the past (forward secrecy), but it *can* impersonate that user in
  future handshakes until revoked. Real systems use certificate revocation (CRL/OCSP) or short-lived
  certificates. Here you'd re-issue with `ca.py issue` and let others know the new fingerprint.
- **CA private key** (`ca/ca.key`) must stay secret. Whoever has it can issue certificates for anyone.
  In real life it's kept offline. Clients only need `ca/ca.pub`.
- **Forward secrecy is per session**, not per message. Signal's Double Ratchet gives a new key per message
  and also recovers security after a compromise ("post-compromise security"). That would be the next upgrade.
- Python can't guarantee memory is wiped; the ephemeral keys are dropped and garbage-collected.
- Handshake replay protection keeps seen nonces in memory plus a 60-second freshness window.
  A restarted client forgets old nonces, but an old HELLO is stale by then anyway, and a replayer
  can't complete the handshake because it can't produce the FINISH signature.
