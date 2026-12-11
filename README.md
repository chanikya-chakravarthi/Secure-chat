# 🔐 SecureChat
### An End-to-End Encrypted Communication System with Certificate-Based Authentication, Forward Secrecy & Active Attack Detection

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python)
![Cryptography](https://img.shields.io/badge/Cryptography-AES--GCM%20%7C%20X25519-green)
![Security](https://img.shields.io/badge/Focus-Network%20Security-red)
![License](https://img.shields.io/badge/License-MIT-yellow)

**SecureChat** is a Python-based secure communication system designed to demonstrate how modern cryptographic protocols protect communication against network attackers.

The project implements certificate-based identity verification, authenticated key exchange, forward secrecy, encrypted messaging, and active attack simulations.

Unlike a basic encrypted chat application, SecureChat includes an attacker proxy that intercepts, modifies, forges, and replays network traffic to evaluate the security of the communication protocol.

---

## 📌 Table of Contents

- [Project Overview](#-project-overview)
- [Problem Statement](#-problem-statement)
- [Key Features](#-key-features)
- [System Architecture](#-system-architecture)
- [Cryptographic Algorithms](#-cryptographic-algorithms)
- [Secure Communication Workflow](#-secure-communication-workflow)
- [Attack Simulations](#-attack-simulations)
- [Forward Secrecy Demonstration](#-forward-secrecy-demonstration)
- [Technology Stack](#-technology-stack)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [Running the Application](#-running-the-application)
- [Testing with Wireshark](#-testing-with-wireshark)
- [Limitations](#-limitations)
- [Future Improvements](#-future-improvements)
- [References](#-references)

---

## 🎯 Project Overview

Traditional network communication can expose sensitive information when an attacker intercepts traffic between communicating parties.

SecureChat addresses this problem by implementing a cryptographic communication protocol in which:

- Users establish trusted identities through a Certificate Authority (CA).
- Clients authenticate each other before establishing a secure session.
- Ephemeral key exchange generates independent session secrets.
- Messages are encrypted using authenticated encryption.
- Network attacks are simulated and evaluated through an attacker proxy.

The project is inspired by security concepts used in TLS 1.3 and modern secure messaging protocols.

**Primary objective:** Understand and demonstrate how cryptographic mechanisms work together to establish secure communication and defend against active network attacks.

## ⚠️ Problem Statement

When two users communicate over an untrusted network, an attacker positioned between them may attempt to:

- Capture sensitive messages.
- Impersonate a legitimate user.
- Modify messages during transmission.
- Replay previously captured messages.
- Substitute cryptographic keys during a handshake.
- Establish a Man-in-the-Middle (MITM) connection.

Simply encrypting messages is not sufficient to address all these threats.

A secure communication system must also verify identities, authenticate exchanged data, establish fresh session keys, and detect replay attempts.

SecureChat demonstrates these security requirements through an implemented client-server communication environment and controlled attack simulations.

---

## ✨ Key Features

| Feature | Description |
|---|---|
| Certificate Authority | Issues signed identity certificates to users |
| Mutual authentication | Verifies communicating identities through certificates and signatures |
| Secure key exchange | Uses ephemeral X25519 key pairs |
| Forward secrecy | Protects previously recorded sessions against later identity-key compromise |
| Key derivation | Derives independent session keys using HKDF |
| Message encryption | AES-256-GCM authenticated encryption |
| Digital signatures | Ed25519-based handshake authentication |
| Replay protection | Detects repeated handshakes and messages |
| Message integrity | Detects unauthorized message modification |
| Attacker proxy | Intercepts and manipulates network traffic |
| MITM demonstration | Demonstrates the consequences of a compromised CA private key |

---

## 🏗️ System Architecture

SecureChat contains four main components:

1. **Certificate Authority (CA):** Establishes trusted user identities and issues certificates.
2. **Clients (Alice and Bob):** Perform authentication, key exchange, encryption and decryption.
3. **Relay Server:** Forwards communication packets without accessing plaintext or session keys.
4. **Attacker Proxy:** Intercepts network traffic and performs controlled attack simulations.

### Architecture Diagram

```mermaid
flowchart LR
    CA["Certificate Authority"]

    A["Alice Client"]
    B["Bob Client"]

    P["Attacker Proxy"]
    S["Relay Server"]

    CA -->|"Signed certificates"| A
    CA -->|"Signed certificates"| B

    A <-->|"TCP Traffic"| P
    P <-->|"TCP Traffic"| S
    S <-->|"TCP Traffic"| B

    P -.->|"Capture / Modify / Replay"| P
```

The relay server forwards packets between users but does not possess their private identity keys or session keys.

The attacker proxy is positioned between clients and the relay server to simulate an on-path network attacker.

---

## 🔑 Cryptographic Algorithms

SecureChat combines asymmetric cryptography, key derivation, digital signatures and symmetric encryption.

| Algorithm | Purpose | Implementation |
|---|---|---|
| Ed25519 | Digital signatures and identity authentication | `cryptography` |
| X25519 | Ephemeral key exchange | `cryptography` |
| HKDF-SHA256 | Session key derivation | `cryptography` |
| AES-256-GCM | Message encryption and authentication | `cryptography` |
| HMAC-SHA256 | Session key confirmation | `cryptography` |
| SHA-256 | Handshake transcript hashing | `cryptography` |

### Why These Algorithms?

**Ed25519 – Digital Signatures**

Used to sign and verify handshake transcripts. It ensures that handshake information has not been modified and that the signer possesses the corresponding identity private key.

**X25519 – Key Exchange**

Allows two clients to independently derive a shared secret using ephemeral key pairs without transmitting the secret over the network.

**HKDF-SHA256 – Key Derivation**

Transforms the shared secret into independent cryptographic session keys.

**AES-256-GCM – Authenticated Encryption**

Provides confidentiality and integrity protection for transmitted messages.

**HMAC-SHA256 – Key Confirmation**

Allows communicating parties to verify that they derived the same session key.

**SHA-256 – Transcript Hashing**

Creates a hash of the handshake information, binding important handshake fields together.

---

## 🔄 Secure Communication Workflow

SecureChat establishes a secure session before allowing encrypted communication.

### Step 1: Identity Registration

The Certificate Authority generates its signing key pair and issues certificates for Alice and Bob.

Each certificate binds a username to its Ed25519 public identity key.

### Step 2: Initial Handshake

Alice initiates communication with Bob by sending a HELLO message containing:

- Alice's certificate.
- Ephemeral X25519 public key.
- Random nonce.
- Timestamp.

Bob verifies Alice's certificate and checks handshake freshness.

### Step 3: Mutual Authentication

Bob generates his ephemeral X25519 key pair and sends a signed handshake response.

Alice verifies Bob's certificate and Ed25519 signature.

Alice then sends a signed FINISH message with key confirmation.

Bob verifies the signature and key confirmation.

### Step 4: Session Key Generation

Both clients independently calculate the X25519 shared secret.

HKDF-SHA256 derives three independent 256-bit keys using the handshake transcript hash.

The ephemeral private keys are discarded after the handshake.

### Step 5: Encrypted Communication

Once the handshake succeeds:

- Messages are encrypted using AES-256-GCM.
- Authentication tags protect message integrity.
- Message counters help prevent replay attacks.
- The relay server forwards encrypted packets.

**Result:** Alice and Bob communicate through an authenticated encrypted session without exposing plaintext to the relay server.

---

## 🛡️ Attack Simulations

One of the main features of SecureChat is its attacker proxy.

The proxy simulates an attacker who can observe, modify, forge and replay network packets.

The following attack scenarios are implemented:

| Attack | Attacker's Action | Security Mechanism |
|---|---|---|
| Passive Eavesdropping | Captures network traffic | AES-256-GCM encryption |
| Ephemeral Key Substitution | Replaces an exchanged public key | Transcript signature verification |
| Identity Impersonation | Creates a forged identity certificate | CA certificate verification |
| Handshake Replay | Resends an old HELLO message | Nonce and timestamp checks |
| Message Tampering | Modifies encrypted ciphertext | AES-GCM authentication |
| Header Tampering | Changes message counter | Authenticated associated data |
| Message Replay | Resends an already received message | Message counter validation |
| Identity Key Compromise | Attempts to decrypt recorded sessions | Forward secrecy |
| MITM with Untrusted CA | Establishes forged identities | Certificate verification |
| MITM with Stolen CA Key | Issues trusted forged certificates | Demonstrates trust-anchor compromise |

### Attack Demonstration: Key Substitution

The attacker replaces an ephemeral X25519 public key during the handshake.

The receiving client verifies the signed handshake transcript.

Because the attacker modified a signed field, signature verification fails and the handshake is rejected.

### Attack Demonstration: Message Tampering

The attacker modifies ciphertext while forwarding a message.

AES-256-GCM authentication verification fails during decryption, and the modified message is discarded.

### Attack Demonstration: Replay Attack

The attacker captures and retransmits a previously delivered message.

The receiver checks the message counter and rejects the repeated message.

### Attack Demonstration: Full Man-in-the-Middle

SecureChat also demonstrates what happens when the Certificate Authority's private signing key is compromised.

Without the trusted CA private key, the attacker's forged certificates are rejected.

With the stolen CA private key, the attacker can issue certificates that pass the clients' trust checks, establish two separate sessions, and decrypt or modify messages between Alice and Bob.

This demonstrates why protecting the trust anchor is essential to the security of certificate-based systems.

---

## 🔐 Forward Secrecy Demonstration

SecureChat uses ephemeral X25519 key pairs for each session.

The long-term Ed25519 identity keys are used for authentication, not for session key agreement.

This means that if an attacker steals a user's long-term identity private key later, that key alone cannot reconstruct previously established session secrets.

The project includes `attacker_decrypt.py`, which attempts to decrypt previously captured sessions using a stolen identity key.

It also includes a comparison demonstrating how a design that derives session keys directly from long-term keys can expose previously recorded messages.

**Observed demonstration result:** The recorded sessions remain undecryptable using only the stolen identity key.

Note: Forward secrecy is provided per session, not per message. The project does not implement the Signal Double Ratchet.

---

## 🧰 Technology Stack

| Technology | Usage |
|---|---|
| Python | Application development |
| Cryptography library | Cryptographic primitives |
| TCP Sockets | Network communication |
| JSON | Packet serialization |
| Wireshark | Network traffic analysis |
| Linux / Windows | Development and testing environments |
| Git & GitHub | Version control |

---

## 📂 Project Structure

```text
SecureChat/
│
├── ca.py
├── common.py
├── client.py
├── server.py
├── mitm_proxy.py
├── attacker_decrypt.py
│
├── scripts/
│   ├── setup.sh
│   ├── run_server.sh
│   ├── run_proxy.sh
│   ├── run_proxy_stolen_ca.sh
│   ├── run_alice.sh
│   └── run_bob.sh
│
├── requirements.txt
├── README.md
├── REPORT.md
├── COMMANDS.md
├── info.txt
├── LICENSE
└── .gitignore
```

---

## ⚙️ Installation

### Prerequisites

- Python 3.x
- pip
- Git
- Linux or a compatible terminal environment

### 1. Clone the Repository

```bash
git clone https://github.com/chanikya-chakravarthi/Secure-chat.git

cd Secure-chat
```

### 2. Create a Virtual Environment

```bash
python -m venv venv

source venv/bin/activate
```

On Windows PowerShell:

```powershell
python -m venv venv

.\venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Initialize the Certificate Authority

```bash
python ca.py init
```

### 5. Generate User Certificates

```bash
python ca.py issue alice

python ca.py issue bob
```

Alternatively, on Linux:

```bash
bash scripts/setup.sh
```

---

## 🚀 Running the Application

Run each component in a separate terminal.

### Terminal 1 – Start Relay Server

```bash
python server.py --port 5000
```

### Terminal 2 – Start Attacker Proxy

```bash
python mitm_proxy.py --listen 6000 --server-port 5000
```

### Terminal 3 – Start Alice

```bash
python client.py --name alice --port 6000
```

### Terminal 4 – Start Bob

```bash
python client.py --name bob --port 6000
```

### Establish Secure Communication

In Alice's terminal:

```text
/to bob
```

After successful authentication and key exchange, Alice and Bob can exchange encrypted messages.

### Client Commands

| Command | Description |
|---|---|
| `/to <user>` | Establish a secure session |
| `/rekey` | Perform a new handshake and generate new session keys |
| `/users` | Display available users |
| `/sessions` | Display active sessions |
| `/fp` | Display fingerprints |
| `/quit` | Exit the client |

For attacker proxy commands and detailed attack instructions, see [COMMANDS.md](COMMANDS.md).

---

## 🧪 Testing with Wireshark

SecureChat can be analyzed using Wireshark to observe the difference between plaintext and encrypted communication.

### Capture Configuration

1. Open Wireshark.
2. Select the loopback network interface.
3. Start packet capture.
4. Run the SecureChat application.
5. Apply the following display filter:

```text
tcp.port == 5000 || tcp.port == 6000
```

### What to Observe

| Network Activity | Expected Observation |
|---|---|
| Handshake | Certificates, public keys, nonces and signatures are visible |
| Message transmission | Encrypted ciphertext is visible |
| Relay server | No application plaintext |
| Tampering attempt | Modified ciphertext is rejected |
| Replay attempt | Previously received message is rejected |

The project also supports an insecure demonstration mode to compare plaintext communication with encrypted communication.

---

## ⚠️ Security Limitations

SecureChat is an educational security project, not a production-ready messaging application.

Current limitations include:

- Certificate revocation is not implemented.
- Private identity keys and CA private keys are stored as files without password encryption.
- Handshake nonce tracking is maintained in memory.
- Forward secrecy is provided per session rather than per message.
- Python does not guarantee secure erasure of sensitive values from memory.
- The CA private key is not protected using a Hardware Security Module (HSM).

These limitations are documented to distinguish the current implementation from production-grade secure messaging systems.

---

## 🔮 Future Improvements

Potential enhancements include:

- Certificate revocation using CRL or OCSP.
- Encrypted private-key storage and stronger key management.
- Persistent replay protection.
- Signal-style Double Ratchet implementation.
- Improved security monitoring and visualization dashboard.
- Expanded automated security testing.
- CI/CD integration using GitHub Actions.

---

## 📚 References

1. [RFC 8446 – The Transport Layer Security (TLS) Protocol Version 1.3](https://datatracker.ietf.org/doc/html/rfc8446)
2. [RFC 5869 – HMAC-based Extract-and-Expand Key Derivation Function](https://datatracker.ietf.org/doc/html/rfc5869)
3. [Signal – The Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/)
4. [NIST SP 800-38D – Galois/Counter Mode (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)
5. [Cryptography Python Documentation](https://cryptography.io/)

---

## 👨‍💻 Author

**Chanikya Chakravarthi**

Computer Science Engineering Student | Cybersecurity Enthusiast

Interested in applied cryptography, network security, ethical hacking and secure system development.

GitHub: [chanikya-chakravarthi](https://github.com/chanikya-chakravarthi)

---

## 📜 License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

**SecureChat – Demonstrating how cryptography, authentication and attack detection work together to protect digital communication.**
