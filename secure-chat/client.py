"""
client.py - SecureChat v2 client: CA-verified handshake + forward secrecy.

Setup (once):   python ca.py init
                python ca.py issue alice
                python ca.py issue bob
Run:            python client.py --name alice --port 6000
                python client.py --name bob   --port 6000
                add --insecure to send PLAINTEXT (for comparison, no handshake)

Commands:
  /to <user>   start a secure session with <user> (runs the handshake)
  /rekey       run a NEW handshake with the current user (new keys)
  /users       list online users
  /sessions    show your secure sessions
  /fp          show fingerprints
  /quit        exit
  anything else is sent as a message to the current user
"""

import argparse
import hmac
import os
import socket
import sys
import threading
import time

from common import (
    HANDSHAKE_MAX_AGE, SIG_INITIATOR, SIG_RESPONDER, InvalidSignature, InvalidTag,
    SecurityError, b64d, b64e, decrypt, derive_session_keys, encrypt, finished_mac,
    load_identity, load_public, make_aad, new_ephemeral, now, pub_raw, recv_json,
    send_json, session_id, transcript_hash, verify_cert,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

RED, GREEN, YELLOW, CYAN, RESET = "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[0m"
HANDSHAKE_TIMEOUT = 10


def alert(text):
    print(f"\n{RED}{'!' * 66}\n  {text}\n{'!' * 66}{RESET}", flush=True)


def info(text, color=CYAN):
    print(f"{color}{text}{RESET}", flush=True)


class ChatClient:
    def __init__(self, name, host, port, insecure, certs_dir, ca_path):
        self.name = name
        self.insecure = insecure
        if not insecure:
            self.id_key, self.cert = load_identity(certs_dir, name)
            self.ca_pub = load_public(ca_path)
            cert_pub, self.my_fp = verify_cert(self.cert, self.ca_pub, name)
            if pub_raw(self.id_key) != b64d(self.cert["body"]["sign_pub"]):
                raise SecurityError("your private key does not match your certificate")
        self.sock = socket.create_connection((host, port))
        self.send_lock = threading.Lock()
        self.lock = threading.RLock()
        self.sessions = {}      # session id -> {"peer","send_key","recv_key","send_ctr","recv_ctr","fp"}
        self.active = {}        # peer -> session id used for sending
        self.pending = {}       # peer -> handshake in progress
        self.hs_events = {}     # peer -> threading.Event
        self.seen_nonces = set()
        self.current = None

    def send(self, obj):
        with self.send_lock:
            send_json(self.sock, obj)

    # =============================================================== HANDSHAKE
    def start_handshake(self, peer):
        """INITIATOR, step 1: send HELLO {certificate, ephemeral key, nonce, time}."""
        eph = new_ephemeral()
        hello = {"type": "hs", "step": "hello", "to": peer, "cert": self.cert,
                 "eph": b64e(pub_raw(eph)), "nonce": b64e(os.urandom(16)), "ts": now()}
        ev = threading.Event()
        with self.lock:
            self.pending[peer] = {"role": "initiator", "eph": eph, "hello": hello}
            self.hs_events[peer] = ev
        info(f"[handshake] -> HELLO to {peer}: my certificate + new ephemeral key + random nonce")
        self.send(hello)
        if not ev.wait(HANDSHAKE_TIMEOUT):
            with self.lock:
                self.pending.pop(peer, None)
            info(f"[handshake] no answer from {peer} (offline, or the handshake was blocked)", YELLOW)
        with self.lock:
            return peer in self.active

    def fail(self, peer, text):
        alert(text)
        with self.lock:
            self.pending.pop(peer, None)
            ev = self.hs_events.get(peer)
        if ev:
            ev.set()

    def on_hello(self, obj):
        """RESPONDER: check the initiator's certificate + freshness, then send signed REPLY."""
        peer = obj.get("from")
        try:
            peer_pub, peer_fp = verify_cert(obj["cert"], self.ca_pub, peer)
            if obj["nonce"] in self.seen_nonces:
                raise SecurityError("HANDSHAKE REPLAY: this HELLO's nonce was already used "
                                    "(an old handshake was re-sent)")
            age = now() - int(obj["ts"])
            if abs(age) > HANDSHAKE_MAX_AGE:
                raise SecurityError(f"HANDSHAKE REPLAY: this HELLO is {age}s old (stale)")
            X25519PublicKey.from_public_bytes(b64d(obj["eph"]))
        except SecurityError as e:
            alert(f"HANDSHAKE REJECTED from '{peer}':\n  {e}")
            return
        except (KeyError, ValueError, TypeError):
            alert(f"HANDSHAKE REJECTED from '{peer}': malformed HELLO")
            return
        self.seen_nonces.add(obj["nonce"])

        eph = new_ephemeral()
        reply = {"type": "hs", "step": "reply", "to": peer, "cert": self.cert,
                 "eph": b64e(pub_raw(eph)), "nonce": b64e(os.urandom(16)), "ts": now()}
        th = transcript_hash(peer, self.name, obj, reply)
        reply["sig"] = b64e(self.id_key.sign(SIG_RESPONDER + th))
        k_i2r, k_r2i, k_conf = derive_session_keys(eph, obj["eph"], th)
        del eph  # ephemeral private key is no longer needed: forward secrecy
        with self.lock:
            self.pending[peer] = {"role": "responder", "th": th, "peer_pub": peer_pub,
                                  "fp": peer_fp, "keys": (k_i2r, k_r2i, k_conf)}
        info(f"[handshake] <- HELLO from {peer}: certificate signed by CA ✔  fresh nonce ✔")
        info(f"[handshake] -> REPLY to {peer}: my certificate + ephemeral key + "
             f"signature over the whole handshake")
        self.send(reply)

    def on_reply(self, obj):
        """INITIATOR: verify certificate + transcript signature, derive keys, send FINISH."""
        peer = obj.get("from")
        with self.lock:
            st = self.pending.get(peer)
        if not st or st["role"] != "initiator":
            alert(f"UNEXPECTED HANDSHAKE REPLY from '{peer}' (no handshake in progress).\n"
                  f"  Possible replay of an old handshake. IGNORED.")
            return
        try:
            peer_pub, peer_fp = verify_cert(obj["cert"], self.ca_pub, peer)
            th = transcript_hash(self.name, peer, st["hello"], obj)
            try:
                peer_pub.verify(b64d(obj["sig"]), SIG_RESPONDER + th)
            except InvalidSignature:
                raise SecurityError("signature over the handshake transcript is INVALID.\n"
                                    "  A handshake field (ephemeral key / nonce) was changed in transit.")
            k_i2r, k_r2i, k_conf = derive_session_keys(st["eph"], obj["eph"], th)
        except SecurityError as e:
            self.fail(peer, f"HANDSHAKE ATTACK DETECTED with '{peer}':\n  {e}\n  Connection REFUSED.")
            return
        except (KeyError, ValueError, TypeError):
            self.fail(peer, f"HANDSHAKE ATTACK DETECTED with '{peer}': malformed REPLY. REFUSED.")
            return
        st["eph"] = None  # delete ephemeral private key: forward secrecy
        info(f"[handshake] <- REPLY from {peer}: certificate signed by CA ✔  transcript signature ✔")
        self.send({"type": "hs", "step": "finish", "to": peer,
                   "sig": b64e(self.id_key.sign(SIG_INITIATOR + th)),
                   "mac": b64e(finished_mac(k_conf, th))})
        info(f"[handshake] -> FINISH to {peer}: my signature + key confirmation")
        self.establish(peer, th, send_key=k_i2r, recv_key=k_r2i, fp=peer_fp)

    def on_finish(self, obj):
        """RESPONDER: verify initiator's signature + key confirmation."""
        peer = obj.get("from")
        with self.lock:
            st = self.pending.get(peer)
        if not st or st["role"] != "responder":
            alert(f"UNEXPECTED HANDSHAKE FINISH from '{peer}' (no handshake in progress).\n"
                  f"  Possible replay of an old handshake. IGNORED.")
            return
        k_i2r, k_r2i, k_conf = st["keys"]
        try:
            try:
                st["peer_pub"].verify(b64d(obj["sig"]), SIG_INITIATOR + st["th"])
            except InvalidSignature:
                raise SecurityError("initiator's signature over the transcript is INVALID")
            if not hmac.compare_digest(b64d(obj["mac"]), finished_mac(k_conf, st["th"])):
                raise SecurityError("key confirmation failed: the two sides derived different keys "
                                    "(a key was swapped in transit)")
        except SecurityError as e:
            self.fail(peer, f"HANDSHAKE ATTACK DETECTED with '{peer}':\n  {e}\n  Connection REFUSED.")
            return
        except (KeyError, ValueError, TypeError):
            self.fail(peer, f"HANDSHAKE ATTACK DETECTED with '{peer}': malformed FINISH. REFUSED.")
            return
        info(f"[handshake] <- FINISH from {peer}: signature ✔  key confirmation ✔")
        self.establish(peer, st["th"], send_key=k_r2i, recv_key=k_i2r, fp=st["fp"])

    def establish(self, peer, th, send_key, recv_key, fp):
        sid = session_id(th)
        with self.lock:
            self.sessions[sid] = {"peer": peer, "send_key": send_key, "recv_key": recv_key,
                                  "send_ctr": 0, "recv_ctr": -1, "fp": fp}
            self.active[peer] = sid
            self.pending.pop(peer, None)
            ev = self.hs_events.get(peer)
        info(f"[handshake] ✔ SECURE SESSION {sid} with {peer}\n"
             f"            identity proven by CA certificate, fingerprint {fp}\n"
             f"            ephemeral private key deleted -> forward secrecy", GREEN)
        if ev:
            ev.set()

    # ================================================================ MESSAGES
    def on_msg(self, obj):
        sender = obj.get("from", "?")
        if "plaintext" in obj:
            print(f"{YELLOW}[UNENCRYPTED]{RESET} {sender}: {obj['plaintext']}", flush=True)
            return
        if self.insecure:
            info(f"[!] got an encrypted message from {sender}, but you're in --insecure mode", YELLOW)
            return
        with self.lock:
            s = self.sessions.get(obj.get("sid"))
        if not s or s["peer"] != sender:
            alert(f"UNKNOWN SESSION: message from '{sender}' doesn't belong to any active\n"
                  f"  secure session (forged, from an old session, or sender changed). DISCARDED.")
            return
        try:
            counter = int(obj["counter"])
            text = decrypt(s["recv_key"], b64d(obj["nonce"]), b64d(obj["ct"]),
                           make_aad(obj["sid"], sender, self.name, counter))
        except (InvalidTag, KeyError, ValueError, TypeError):
            alert(f"TAMPERING DETECTED: message from '{sender}' failed the AES-GCM\n"
                  f"  integrity check (ciphertext, nonce, tag or header was modified). DISCARDED.")
            return
        with self.lock:
            if counter <= s["recv_ctr"]:
                replay = True
            else:
                replay, s["recv_ctr"] = False, counter
        if replay:
            alert(f"REPLAY ATTACK DETECTED: message #{counter} from '{sender}' was already\n"
                  f"  received. DISCARDED.")
            return
        print(f"{GREEN}[🔒 verified]{RESET} {sender}: {text}", flush=True)

    def send_message(self, text):
        peer = self.current
        if not peer:
            info("[!] choose a recipient first:  /to <name>", YELLOW)
            return
        if self.insecure:
            self.send({"type": "msg", "to": peer, "plaintext": text})
            return
        with self.lock:
            sid = self.active.get(peer)
        if not sid and not self.start_handshake(peer):
            info(f"[!] no secure session with {peer}; message NOT sent", YELLOW)
            return
        with self.lock:
            sid = self.active[peer]
            s = self.sessions[sid]
            counter = s["send_ctr"]
            s["send_ctr"] += 1
            key = s["send_key"]
        nonce, ct = encrypt(key, text, make_aad(sid, self.name, peer, counter))
        self.send({"type": "msg", "to": peer, "sid": sid, "counter": counter,
                   "nonce": b64e(nonce), "ct": b64e(ct)})

    # ================================================================ RECEIVE
    def receive_loop(self):
        try:
            for obj in recv_json(self.sock):
                try:
                    self.handle(obj)
                except Exception as e:  # never let one bad packet kill the client
                    alert(f"Rejected a bad packet ({e.__class__.__name__})")
        except OSError:
            pass
        info("\n[disconnected from server]", YELLOW)
        os._exit(0)

    def handle(self, obj):
        t = obj.get("type")
        if t == "registered":
            extra = "" if self.insecure else f"  your fingerprint: {self.my_fp}"
            info(f"[registered as '{obj['name']}']{extra}", GREEN)
        elif t == "error":
            info(f"[server] {obj.get('error')}", YELLOW)
            peer = obj.get("name")
            with self.lock:
                ev = self.hs_events.get(peer)
            if ev:
                ev.set()
        elif t == "users":
            info(f"[online] {', '.join(obj['users'])}")
        elif t == "user_joined":
            info(f"[+] {obj['name']} is online")
        elif t == "user_left":
            peer = obj["name"]
            info(f"[-] {peer} went offline (session keys with {peer} destroyed)")
            with self.lock:
                self.active.pop(peer, None)
                self.pending.pop(peer, None)
                for sid in [k for k, v in self.sessions.items() if v["peer"] == peer]:
                    del self.sessions[sid]
        elif t == "hs":
            if self.insecure:
                return
            step = obj.get("step")
            {"hello": self.on_hello, "reply": self.on_reply,
             "finish": self.on_finish}.get(step, lambda o: alert(
                f"Unknown handshake step {step!r} - ignored"))(obj)
        elif t == "msg":
            self.on_msg(obj)
        elif t == "_malformed":
            alert("TAMPERING DETECTED: received a corrupted packet - discarded")

    # ==================================================================== RUN
    def run(self):
        threading.Thread(target=self.receive_loop, daemon=True).start()
        self.send({"type": "register", "name": self.name})
        mode = (f"{YELLOW}INSECURE (plaintext, no handshake){RESET}" if self.insecure
                else f"{GREEN}SECURE (CA-verified handshake + forward secrecy){RESET}")
        print(f"Mode: {mode}\nCommands: /to <user>  /rekey  /users  /sessions  /fp  /quit", flush=True)

        for line in sys.stdin:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("/to "):
                peer = line[4:].strip()
                if peer == self.name:
                    info("[!] that's you", YELLOW)
                    continue
                with self.lock:
                    have = peer in self.active
                if self.insecure or have or self.start_handshake(peer):
                    self.current = peer
                    info(f"[chatting with {peer}]")
            elif line == "/rekey":
                if self.current and not self.insecure:
                    self.start_handshake(self.current)
                else:
                    info("[!] use /to <user> first", YELLOW)
            elif line == "/users":
                self.send({"type": "list"})
            elif line == "/sessions":
                with self.lock:
                    for sid, s in self.sessions.items():
                        mark = "*" if self.active.get(s["peer"]) == sid else " "
                        info(f" {mark} {sid}  with {s['peer']}  sent={s['send_ctr']}  "
                             f"last recv=#{s['recv_ctr']}")
            elif line == "/fp":
                if not self.insecure:
                    info(f"you ({self.name}): {self.my_fp}")
                with self.lock:
                    for s in self.sessions.values():
                        info(f"{s['peer']}: {s['fp']}")
            elif line == "/quit":
                break
            else:
                self.send_message(line)
        self.sock.close()


def main():
    ap = argparse.ArgumentParser(description="SecureChat v2 client")
    ap.add_argument("--name", help="your username (asked for if omitted)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--insecure", action="store_true", help="send plaintext (for comparison)")
    ap.add_argument("--certs", default="certs", help="folder with <name>.key and <name>.cert")
    ap.add_argument("--ca", default=os.path.join("ca", "ca.pub"), help="trusted CA public key")
    args = ap.parse_args()
    if os.name == "nt":
        os.system("")  # enable colours in Windows terminals
    try:
        sys.stdout.reconfigure(errors="replace")
    except AttributeError:
        pass

    name = args.name or input("Enter your username: ").strip()
    while not name:
        name = input("Username can't be empty. Enter your username: ").strip()
    try:
        client = ChatClient(name, args.host, args.port, args.insecure, args.certs, args.ca)
    except FileNotFoundError as e:
        print(f"{RED}[!] Missing key/certificate file: {e.filename}{RESET}")
        print("    Create them first:   python ca.py init")
        print(f"                         python ca.py issue {name}")
        sys.exit(1)
    except SecurityError as e:
        print(f"{RED}[!] Your own certificate is invalid: {e}{RESET}")
        sys.exit(1)
    except OSError as e:
        print(f"{RED}[!] Could not connect to {args.host}:{args.port} ({e.__class__.__name__}).{RESET}")
        print("    Start the server first:        python server.py --port 5000")
        print("    If using port 6000, also run:  python mitm_proxy.py --listen 6000 --server-port 5000")
        sys.exit(1)
    client.run()


if __name__ == "__main__":
    main()
