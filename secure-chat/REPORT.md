# SecureChat v2
### An End-to-End Encrypted Chat System with Certificate-Based Authentication, Forward Secrecy, and Live Attack Detection

**A Network Security / Cryptography Mini-Project**

---

## Abstract

This project implements a client–server chat application in Python that
demonstrates end-to-end encryption, authenticated key exchange, and attack
detection using the same design principles as TLS 1.3 and the Signal
protocol. A simulated attacker, positioned as a proxy between the clients
and the server (the same vantage point an attacker would have on an
unsecured network, as visible in Wireshark), attempts seven distinct
attacks: passive eavesdropping, handshake key substitution, identity
impersonation, handshake replay, message tampering, header tampering, and
message replay. All seven are detected and rejected by the receiving
client. An eighth scenario — full interception and live decryption — is
also implemented, and is shown to succeed **only** when the attacker
additionally possesses the Certificate Authority's private key, which
demonstrates that the security of the whole system reduces to the
protection of that one key.

---

## 1. Introduction

Modern secure messaging (HTTPS/TLS, Signal, WhatsApp) relies on a
combination of asymmetric key exchange, digital signatures, symmetric
encryption and a trust anchor to let two parties communicate privately
over a network neither of them controls, in the presence of an active
attacker. This project builds a smaller version of that system from
first principles, in order to understand and demonstrate why each piece
is necessary — by removing one piece at a time (via a proxy that
actively attacks the protocol) and showing what breaks.

## 2. Objectives

1. Implement end-to-end encrypted messaging so that a relay server
   cannot read any message content.
2. Implement a certificate-based handshake so that each party can prove
   its identity before any message is exchanged.
3. Achieve **forward secrecy**: compromise of a long-term key must not
   expose previously recorded conversations.
4. Build an active attacker (not just a passive sniffer) capable of
   modifying, forging, and replaying real protocol messages.
5. Verify, empirically, that every attack is detected — and identify the
   exact condition under which the strongest attack (full
   man-in-the-middle) would succeed.

## 3. System Architecture

```
 Alice ──(TCP)──► PROXY (attacker) ──(TCP)──► SERVER ──(TCP)──► Bob
 Bob   ◄─────────────────────────────────────────────────────── Alice
```

The relay **server** (`server.py`) only forwards JSON packets between
registered clients by name. It holds no cryptographic keys and cannot
decrypt anything that passes through it — its own log output never
contains plaintext when the protocol is used correctly.

The **attacker proxy** (`mitm_proxy.py`) sits between every client and the
server. In a real deployment this is the position an attacker gains by
ARP spoofing, a rogue Wi-Fi access point, or a compromised router — it
sees every byte of every packet, exactly as Wireshark would.

The **client** (`client.py`) performs the cryptographic handshake,
encrypts and decrypts messages, and is the only place where private keys
or plaintext ever exist.

A small **Certificate Authority** (`ca.py`) issues each user a signed
certificate binding their username to their identity public key.

## 4. Cryptographic Design

| Component | Algorithm | Purpose |
|---|---|---|
| Identity / signing key | Ed25519 | Proves who sent a handshake message |
| Session key agreement | X25519 (ephemeral, per session) | Produces the shared secret; deleted after use |
| Key derivation | HKDF-SHA256 | Shared secret → 3 independent 256-bit keys |
| Message encryption | AES-256-GCM | Confidentiality + integrity + authenticity |
| Key confirmation | HMAC-SHA256 | Proves both sides derived identical session keys |
| Transcript binding | SHA-256 | Every handshake field is hashed together and signed as one unit |

Full explanations of each algorithm, with rationale, are in `info.txt`.

### 4.1 The handshake

```
Alice (initiator)                                    Bob (responder)
  HELLO: cert_A, eph_A, nonce_A, ts  ───────────────►  verify cert_A (CA), nonce fresh
                                     ◄───────────────  REPLY: cert_B, eph_B, nonce_B, ts,
                                                        Sign_B(transcript)
  verify cert_B (CA), verify Sign_B
  derive session keys (HKDF)
  FINISH: Sign_A(transcript), HMAC  ───────────────►  verify Sign_A, verify HMAC
  delete eph_A                                        derive session keys, delete eph_B
  ═══════════════ AES-256-GCM encrypted chat ═══════════════
```

### 4.2 Forward secrecy

Session keys are derived **only** from the ephemeral X25519 keys, which
are discarded immediately after the handshake. The long-term identity
key is used exclusively for signing, never for key agreement. This means
stealing a user's identity key later cannot be used to reconstruct past
session keys.

## 5. Implementation

| File | Responsibility |
|---|---|
| `common.py` | All cryptographic primitives: certificates, handshake transcript, X25519/HKDF/AES-GCM, framing |
| `ca.py` | Certificate Authority (`init`, `issue`, `show`) |
| `server.py` | Dumb relay server, zero cryptographic material |
| `client.py` | Handshake state machine, message encryption/decryption, attack detection and reporting |
| `mitm_proxy.py` | Attacker: passive capture + 7 active attacks + full MITM mode |
| `attacker_decrypt.py` | Offline forward-secrecy test against a captured session and a stolen key |

Approximately 1,400 lines of Python, using only the standard library plus
the `cryptography` package for primitive implementations (not
hand-rolled crypto math).

## 6. Attack Scenarios and Observed Results

All results below are taken from actual runs of this codebase (output
lightly trimmed for length; ANSI colour codes removed).

### 6.1 Passive eavesdropping

Server log, which never sees plaintext:
```
[relay] alice -> bob  #0  ciphertext=qesw2E1/domYOhTajBZYyxeZisHb...  (unreadable to server)
```

### 6.2 Ephemeral key substitution (`swapkey`)

```
HANDSHAKE ATTACK DETECTED with 'bob':
signature over the handshake transcript is INVALID.
A handshake field (ephemeral key / nonce) was changed in transit.
Connection REFUSED.
```

### 6.3 Identity impersonation (`impersonate`)

```
HANDSHAKE ATTACK DETECTED with 'bob':
certificate is NOT signed by the trusted CA (forged / attacker-made certificate)
Connection REFUSED.
```

### 6.4 Handshake replay (`replayhs`)

```
HANDSHAKE REJECTED from 'alice':
HANDSHAKE REPLAY: this HELLO's nonce was already used (an old handshake was re-sent)
```

### 6.5 Message tampering (`tamper`)

```
TAMPERING DETECTED: message from 'alice' failed the AES-GCM
integrity check (ciphertext, nonce, tag or header was modified). DISCARDED.
```

### 6.6 Header tampering (`counter`)

Identical detection path to 6.5 — the counter is authenticated data, so
changing it alone is sufficient to break the GCM tag.

### 6.7 Message replay (`replay`)

```
REPLAY ATTACK DETECTED: message #2 from 'alice' was
already received (last was #2). DISCARDED.
```

### 6.8 Forward secrecy under a stolen key (`attacker_decrypt.py`)

```
[attacker] recorded traffic: capture/capture.jsonl  (2 sessions)
[attacker] STOLEN long-term identity key: certs/bob.key

Session 97635d362b42989b: alice <-> bob, 3 recorded messages
  try: stolen key converted to X25519 x initiator ephemeral key -> failed
  try: stolen key converted to X25519 x responder ephemeral key -> failed
  try: stolen key used raw as X25519 x initiator ephemeral key -> failed
  try: stolen key used raw as X25519 x responder ephemeral key -> failed
  try: no secret, public data only                          -> failed
  ✔ session stays secret

RESULT: 0 of 4 recorded messages decrypted.
FORWARD SECRECY HOLDS: stealing the long-term key does NOT reveal past messages.
```

For comparison, the same script demonstrates a design **without** forward
secrecy (keys derived directly from long-term keys), where the identical
attack succeeds completely:
```
...months later the attacker steals Bob's long-term key...
DECRYPTED: 'my bank PIN is 4321'
```

### 6.9 Full man-in-the-middle (`fullmitm`)

**Without the CA's private key** (normal, secure case):
```
HANDSHAKE ATTACK DETECTED with 'bob':
certificate is NOT signed by the trusted CA (forged / attacker-made certificate)
Connection REFUSED.
```

**With the CA's private key** (`--stolen-ca`, simulating a leaked trust
anchor):
```
*** FULL MITM ESTABLISHED between 'alice' and 'bob' ***
[FULLMITM] alice -> bob:  'secret battle plan is at dawn'
[armed] next bridged message will be replaced with 'retreat at noon instead'
[FULLMITM] alice -> bob:  'this one gets changed'
[ATTACK] live-edited before forwarding: 'this one gets changed' -> 'retreat at noon instead'
```
Both Alice's and Bob's clients displayed a normal ✔ secure session with
no error, and Bob received the attacker's substituted text with no
indication of tampering.

## 7. Results Summary

| # | Attack | Detected? | Mechanism that caught it |
|---|---|---|---|
| 1 | Passive eavesdropping | N/A (data unreadable) | AES-256-GCM encryption |
| 2 | Ephemeral key swap | ✅ | Transcript signature |
| 3 | Identity impersonation | ✅ | CA certificate check |
| 4 | Handshake replay | ✅ | Nonce + timestamp freshness |
| 5 | Message tampering | ✅ | AES-GCM authentication tag |
| 6 | Header tampering | ✅ | AES-GCM associated data |
| 7 | Message replay | ✅ | Per-session counter |
| 8 | Stolen identity key (past traffic) | ✅ safe | Forward secrecy (ephemeral keys) |
| 9 | Full MITM, attacker's own CA | ✅ rejected | CA certificate check |
| 10 | Full MITM, **stolen CA key** | ❌ succeeds | — (trust anchor compromised) |

9 of 10 scenarios are defeated by the protocol itself. The one that
succeeds (#10) is included deliberately: it demonstrates that this
system's entire security guarantee rests on one specific secret — the
CA's private key — being kept offline and never exposed, which mirrors
exactly how real certificate authorities are operated.

## 8. Limitations and Future Work

- **Certificate revocation:** a stolen identity key can impersonate its
  owner in future sessions until a human notices and re-issues a
  certificate. Real systems use CRLs/OCSP or short-lived certificates.
- **Per-message forward secrecy:** this project rotates keys per
  *session* (via `/rekey`). Signal's Double Ratchet rotates keys per
  *message* and additionally provides post-compromise security.
- **No persistent identity storage or account recovery** — keys are
  files on disk with no password protection, suitable for a lab
  demonstration rather than production use.
- **CA key protection:** in this project the CA key is a plain file; a
  production CA would use a hardware security module and offline
  signing ceremonies.

## 9. Conclusion

Every attack an on-path attacker can mount against the message layer —
tampering, replay, and handshake-level identity or key substitution — is
detected and rejected by this implementation, without the attacker
needing to break AES, X25519, Ed25519, or SHA-256 directly. The project
also demonstrates, empirically rather than just by assertion, that
forward secrecy genuinely limits the damage of a later key compromise,
and that the single remaining attack surface is the trust anchor itself.
This matches the real-world lesson behind incidents such as the
DigiNotar certificate authority compromise (2011): modern cryptographic
protocols are not usually broken mathematically — they are broken when
the trust placed in a key is misplaced.

## 10. References

1. E. Rescorla, *The Transport Layer Security (TLS) Protocol Version
   1.3*, RFC 8446, IETF, 2018.
2. T. Perrin and M. Marlinspike, *The Double Ratchet Algorithm*, Signal
   Technical Documentation, 2016.
3. H. Krawczyk and P. Eronen, *HMAC-based Extract-and-Expand Key
   Derivation Function (HKDF)*, RFC 5869, IETF, 2010.
4. D. J. Bernstein, *Curve25519: New Diffie-Hellman Speed Records*,
   PKC 2006.
5. D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang,
   *High-speed high-security signatures*, Journal of Cryptographic
   Engineering, 2012 (Ed25519).
6. NIST, *Recommendation for Block Cipher Modes of Operation: Galois/
   Counter Mode (GCM) and GMAC*, SP 800-38D, 2007.
7. `cryptography` library documentation, https://cryptography.io
