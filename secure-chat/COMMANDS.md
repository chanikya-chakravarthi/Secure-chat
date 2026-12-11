# Proxy Command Reference (`mitm_proxy.py`)

Everything you type into the **proxy's own terminal** while it's running.
Each row: what it does, what happens internally, and what the client(s)
should show you when it works.

## Startup flags (not typed interactively — passed on the command line)

| Flag | Meaning |
|---|---|
| `--listen <port>` | Port the victims connect to (default 6000) |
| `--server-host <host>` | Where the real server is (default 127.0.0.1) |
| `--server-port <port>` | Real server's port (default 5000) |
| `--ca <path>` | The real CA's **public** key, used to check genuine certificates (default `ca/ca.pub`) |
| `--stolen-ca <path>` | The real CA's **private** key (`ca/ca.key`). Only needed for `fullmitm` to actually succeed — simulates the CA key having leaked. Omit it to show the attack being rejected. |
| `--keep-capture` | Don't erase `capture/capture.jsonl` from a previous run |

---

## Single-packet attacks (hit the very next matching packet, then disarm)

### `swapkey`
**What it does:** the next handshake packet (HELLO or REPLY) that passes through has its ephemeral X25519 public key replaced with the attacker's own key, while everything else (including the real certificate and signature) stays the same.
**Why it fails:** the recipient re-computes the transcript hash — which includes the ephemeral key — and checks it against the signature that was made over the *original* transcript. Since the key changed, the hash changed, so the signature no longer matches.
**You'll see:**
```
HANDSHAKE ATTACK DETECTED: signature over the handshake transcript is INVALID.
A handshake field (ephemeral key / nonce) was changed in transit.
```

### `impersonate`
**What it does:** waits for the next REPLY and replaces it entirely with a forged one: a certificate claiming to be the real responder's name, but signed with the *attacker's own* fake CA key, plus the attacker's own ephemeral key and a valid-looking signature over the (now different) transcript.
**Why it fails:** the certificate's signature is checked against the **real, trusted** CA public key (`ca/ca.pub`), not the attacker's fake one. They don't match.
**You'll see:**
```
HANDSHAKE ATTACK DETECTED: certificate is NOT signed by the trusted CA
(forged / attacker-made certificate)
```

### `replayhs`
**What it does:** re-sends the last captured HELLO packet byte-for-byte, as if it were a brand-new handshake attempt.
**Why it fails:** the responder keeps a memory of every nonce it has already accepted, and rejects an exact repeat; it also rejects anything whose timestamp is more than 60 seconds old.
**You'll see:**
```
HANDSHAKE REJECTED: HANDSHAKE REPLAY: this HELLO's nonce was already used
```

### `tamper [text]`
**What it does:** flips one random bit in the next message's ciphertext. In `--insecure` mode (plaintext clients), it instead replaces the plaintext outright with `[text]` (default: *"Send me your OTP please"*).
**Why it fails (encrypted mode only):** AES-GCM's authentication tag no longer matches the changed ciphertext, so decryption raises an integrity error.
**You'll see (encrypted):**
```
TAMPERING DETECTED: message ... failed the AES-GCM integrity check
```
**You'll see (`--insecure`):** nothing — the forged message is delivered silently, which is the point of comparing the two modes.

### `counter`
**What it does:** changes the message counter field in the next message's header (e.g. `2` → `102`).
**Why it fails:** the counter is part of the AES-GCM *associated data*, so it's authenticated even though it isn't encrypted. Changing it breaks the tag exactly like changing the ciphertext would.
**You'll see:**
```
TAMPERING DETECTED: message ... failed the AES-GCM integrity check
```

### `replay`
**What it does:** re-sends the last message that was actually delivered, unmodified.
**Why it fails:** the receiver tracks the highest counter value seen per session and rejects anything not strictly greater.
**You'll see:**
```
REPLAY ATTACK DETECTED: message #N ... was already received
```

---

## Full man-in-the-middle (persistent, until you turn it off)

### `fullmitm <A> <B>`
**What it does:** arms interception for every future handshake between users `A` and `B`. The *next* time either of them starts a handshake (`/to` or `/rekey`), the proxy:
1. Answers the initiator directly, pretending to be the other user (forged certificate + fresh ephemeral key).
2. At the same time, opens a **second, completely separate** forged handshake with the real other user, pretending to be the initiator.
3. Once **both** forged handshakes complete, the pair is "bridged": every message between them is decrypted with one link's key and re-encrypted with the other link's key before being forwarded.

**Requires both users online first.** Arm it *before* either one runs `/to`.

**Outcome depends entirely on whether `--stolen-ca` was given at startup:**
- **Without it:** both forged certificates are signed by the attacker's own throwaway CA key, which the real clients don't trust. Each client's own certificate check rejects the handshake immediately — same error as `impersonate`, and nothing is bridged.
- **With it:** the forged certificates are signed by the *real* CA key, so they pass every check. Both victims see a normal ✔ secure session with no error. The proxy prints:
  ```
  *** FULL MITM ESTABLISHED between 'alice' and 'bob' ***
  ```
  and from then on, every message is shown decrypted in the proxy's own terminal.

### `mitmtamper [text]`
**What it does:** only meaningful once a pair is bridged (see `fullmitm`). Replaces the *next* bridged plaintext message with `[text]` before it's re-encrypted and forwarded to the real recipient. The real sender's original words are discarded.
**You'll see (proxy):**
```
[FULLMITM] alice -> bob: 'original text'
[ATTACK] live-edited before forwarding: 'original text' -> '[text]'
```
Neither client shows any warning — this is the one attack in the whole project that the system cannot detect, because it only works after the trust anchor itself (the CA key) has been compromised.

### `stopmitm <A> <B>`
**What it does:** stops intercepting that pair and discards any forged session keys held for them. Future handshakes between them go through normally (to the real server).

---

## Information commands

### `status`
Shows which single-packet attacks are currently armed, how many handshake/message packets have been captured so far, and the state of every `fullmitm` pair (not armed / handshake in progress / `LIVE (decrypting)`).

### `help`
Reprints this command list.

---

## Typical demo order

```
1. (none)            — let a normal handshake + a few messages happen first
2. swapkey            — then /rekey in a client
3. impersonate        — then /rekey in a client
4. replayhs           — no client action needed
5. tamper             — then send a message
6. counter            — then send a message
7. replay             — no client action needed
8. fullmitm A B       — before any /to, without --stolen-ca → rejected
9. restart proxy WITH --stolen-ca, repeat fullmitm A B → succeeds
10. mitmtamper <text>  — while bridged, then send a message
```
