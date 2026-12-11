"""
mitm_proxy.py - The ATTACKER, sitting between the clients and the server.

Every packet passes through here. Everything is CAPTURED to
capture/capture.jsonl (certificates, ephemeral keys, nonces, signatures,
ciphertexts), the same data you see in Wireshark, so you can use it later
with attacker_decrypt.py.

Run:  python mitm_proxy.py --listen 6000 --server-port 5000
Then connect clients to port 6000 instead of 5000.

Attacker commands (type into this window):
  --- handshake attacks (then run /to <user> or /rekey in a client) ---
  swapkey       replace the ephemeral key in the next handshake packet with the attacker's key
  impersonate   answer the next handshake as the attacker pretending to be that user
                (forged certificate with the same name, own keys, VALID signature)
  replayhs      re-send the last captured HELLO (an old handshake)
  --- message attacks (then send a message) ---
  tamper [text] flip a bit in the next ciphertext (or replace text in --insecure mode)
  counter       change the next message's counter
  replay        re-send the last captured message
  --- full MITM (see --stolen-ca below) ---
  fullmitm <A> <B>   run a SEPARATE forged handshake with A and with B, so the
                     proxy sits between two independent sessions and can read
                     (and edit) every message between them in real time.
                     Both A and B must be online; do this BEFORE they run /to.
  mitmtamper [text]  live-edit the next bridged plaintext before it's re-sent
  stopmitm <A> <B>   stop intercepting that pair
  --- other ---
  status        show armed attacks / capture stats / active full-MITM links
  help
"""

import argparse
import copy
import hmac
import json
import os
import random
import socket
import sys
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from common import (CA_NAME, SIG_INITIATOR, SIG_RESPONDER, SecurityError, b64d, b64e,
                    decrypt, derive_session_keys, encrypt, finished_mac, load_private,
                    load_public, make_aad, make_cert, new_ephemeral, now, pub_raw,
                    recv_json, send_json, session_id, transcript_hash)

RED, YELLOW, MAGENTA, GREEN, BOLD, RESET = ("\033[91m", "\033[93m", "\033[95m",
                                            "\033[92m", "\033[1m", "\033[0m")
CAPTURE_FILE = os.path.join("capture", "capture.jsonl")

attacks = {"tamper": False, "counter": False, "swapkey": False, "impersonate": False}
fake_text = "Send me your OTP please"
last_msg = {"dst": None, "obj": None}
last_hello = {"dst": None, "obj": None}
hellos = {}                     # (from, to) -> HELLO as delivered (needed to forge a transcript)
stats = {"packets": 0, "handshake": 0, "messages": 0}
state_lock = threading.Lock()
sock_locks = {}
capture_lock = threading.Lock()

# The attacker's own key material (single-packet attacks above)
ATTACKER_EPH = X25519PrivateKey.generate()
ATTACKER_ID = Ed25519PrivateKey.generate()
ATTACKER_CA = Ed25519PrivateKey.generate()   # attacker's homemade "CA" - NOT trusted by clients


def log(text, color=MAGENTA):
    print(f"{color}{text}{RESET}", flush=True)


def capture(direction, obj):
    with capture_lock:
        os.makedirs(os.path.dirname(CAPTURE_FILE), exist_ok=True)
        with open(CAPTURE_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": time.time(), "dir": direction, "packet": obj}) + "\n")


def safe_send(sock, obj):
    lock = sock_locks.setdefault(id(sock), threading.Lock())
    with lock:
        send_json(sock, obj)


def describe_hs(obj):
    subj = obj.get("cert", {}).get("body", {}).get("subject", "-") if "cert" in obj else "-"
    parts = [f"HANDSHAKE {obj.get('step', '?').upper()}"]
    if "from" in obj:
        parts.append(f"{obj['from']}->{obj.get('to')}")
    if "cert" in obj:
        parts.append(f"cert[{subj}]")
    if "eph" in obj:
        parts.append(f"eph={obj['eph'][:12]}..")
    if "nonce" in obj:
        parts.append(f"nonce={obj['nonce'][:10]}..")
    if "sig" in obj:
        parts.append(f"sig={obj['sig'][:10]}..")
    return "  ".join(parts)


def forge_reply(obj):
    """Single-shot impersonation: replace the responder's REPLY with the
    attacker's own, complete with a certificate for the same name."""
    victim, target = obj["from"], obj["to"]
    hello = hellos.get((target, victim))
    if not hello:
        log("[!] impersonate: no captured HELLO for this handshake, skipping", YELLOW)
        return obj
    fake_cert = make_cert(victim, pub_raw(ATTACKER_ID), ATTACKER_CA, CA_NAME)  # same name + issuer!
    forged = {"type": "hs", "step": "reply", "to": target, "from": victim, "cert": fake_cert,
              "eph": b64e(pub_raw(ATTACKER_EPH)), "nonce": b64e(os.urandom(16)), "ts": now()}
    th = transcript_hash(target, victim, hello, forged)
    forged["sig"] = b64e(ATTACKER_ID.sign(SIG_RESPONDER + th))
    log(f"[ATTACK] impersonating '{victim}' to '{target}': forged certificate "
        f"(subject='{victim}', issuer='{CA_NAME}'), attacker's keys, valid signature", RED)
    return forged


# ======================================================================
# Full MITM: two independent forged handshakes bridged together.
#
#   A <==(forged session 1: proxy plays "B")==> PROXY <==(forged session 2:
#   proxy plays "A")==> B
#
#   A's cert is checked with the REAL CA key when the proxy answers "B" to A,
#   and likewise for B, so the forged side only verifies if the proxy signs
#   its fake certificates with that SAME real CA key (--stolen-ca). Without
#   it, each victim's client rejects the forged certificate exactly like
#   the single-shot 'impersonate' attack above - the trust anchor is what
#   stops this, not the crypto.
# ======================================================================
class FullMitm:
    def __init__(self, real_ca_pub_path, stolen_ca_path):
        self.real_ca_pub = load_public(real_ca_pub_path)
        if stolen_ca_path:
            self.forging_ca = load_private(stolen_ca_path)
            self.using_real_ca = True
        else:
            self.forging_ca = ATTACKER_CA          # won't verify against the real CA
            self.using_real_ca = False
        self.pairs = set()            # frozenset({a, b}) pairs to intercept
        self.bridged = set()          # pairs where both forged links are established
        self.links = {}               # (acting_as, real_peer) -> link state dict
        self.client_socks = {}        # name -> client-facing socket
        self.sock_name = {}           # id(socket) -> name
        self.live_tamper = None       # text to substitute into the next bridged message

    # ---------------------------------------------------------- bookkeeping
    def note_register(self, name, sock):
        if name:
            self.client_socks[name] = sock
            self.sock_name[id(sock)] = name

    def name_of(self, sock):
        return self.sock_name.get(id(sock))

    def arm(self, a, b):
        self.pairs.add(frozenset((a, b)))
        warn = "" if self.using_real_ca else f"  {YELLOW}(no --stolen-ca: forged certs WILL be rejected){RESET}"
        log(f"[fullmitm] now intercepting the handshake between '{a}' and '{b}'.{warn}")

    def disarm(self, a, b):
        pair = frozenset((a, b))
        self.pairs.discard(pair)
        self.bridged.discard(pair)
        for key in [k for k in self.links if {k[0], k[1]} == {a, b}]:
            del self.links[key]
        log(f"[fullmitm] stopped intercepting '{a}' <-> '{b}'")

    def status(self):
        if not self.pairs:
            return "none armed"
        lines = []
        for pair in self.pairs:
            a, b = tuple(pair)
            bridged = "LIVE (decrypting)" if pair in self.bridged else "handshake in progress"
            lines.append(f"{a}<->{b}: {bridged}")
        return "; ".join(lines)

    # ------------------------------------------------------------ handshake
    def handle_hs(self, src_name, obj):
        """Called for every 'hs' packet a real client sends, BEFORE it would
        reach the real server. Returns True if it was fully handled here
        (and must NOT be forwarded)."""
        to = obj.get("to")
        if not to or frozenset((src_name, to)) not in self.pairs:
            return False
        step = obj.get("step")
        if step == "hello":
            self._answer_as(responder_name=to, initiator_name=src_name, hello=obj)
            self._initiate_as(acting_as=src_name, real_peer=to)
            return True
        if step == "reply":
            return self._on_forged_hello_reply(real_peer=src_name, acting_as=to, obj=obj)
        if step == "finish":
            return self._on_real_finish(real_peer=src_name, acting_as=to, obj=obj)
        return False

    def _send_to(self, name, obj):
        sock = self.client_socks.get(name)
        if not sock:
            log(f"[fullmitm] '{name}' is not connected - cannot deliver forged packet", YELLOW)
            return False
        safe_send(sock, obj)
        return True

    def _answer_as(self, responder_name, initiator_name, hello):
        """We pretend to BE `responder_name` and reply to the real `initiator_name`."""
        eph = new_ephemeral()
        id_key = Ed25519PrivateKey.generate()
        cert = make_cert(responder_name, pub_raw(id_key), self.forging_ca, CA_NAME)
        reply = {"type": "hs", "step": "reply", "to": initiator_name, "from": responder_name,
                 "cert": cert, "eph": b64e(pub_raw(eph)), "nonce": b64e(os.urandom(16)), "ts": now()}
        th = transcript_hash(initiator_name, responder_name, hello, reply)
        reply["sig"] = b64e(id_key.sign(SIG_RESPONDER + th))
        k_i2r, k_r2i, k_conf = derive_session_keys(eph, hello["eph"], th)
        self.links[(responder_name, initiator_name)] = {
            "role": "responder", "stage": "awaiting_finish", "th": th, "k_conf": k_conf,
            "send_key": k_r2i, "recv_key": k_i2r, "sid": session_id(th),
            "send_ctr": 0, "peer_cert": hello.get("cert")}
        log(f"[FULLMITM] -> replying to '{initiator_name}' pretending to be '{responder_name}' "
            f"(cert signed with {'the REAL' if self.using_real_ca else 'a FAKE'} CA key)")
        self._send_to(initiator_name, reply)

    def _initiate_as(self, acting_as, real_peer):
        """We pretend to BE `acting_as` and open a fresh handshake with the real `real_peer`."""
        if (acting_as, real_peer) in self.links:
            return
        eph = new_ephemeral()
        id_key = Ed25519PrivateKey.generate()
        cert = make_cert(acting_as, pub_raw(id_key), self.forging_ca, CA_NAME)
        hello = {"type": "hs", "step": "hello", "to": real_peer, "from": acting_as, "cert": cert,
                 "eph": b64e(pub_raw(eph)), "nonce": b64e(os.urandom(16)), "ts": now()}
        self.links[(acting_as, real_peer)] = {"role": "initiator", "stage": "awaiting_reply",
                                              "eph": eph, "id_key": id_key, "hello": hello}
        log(f"[FULLMITM] -> opening a SEPARATE forged handshake with '{real_peer}', "
            f"pretending to be '{acting_as}'")
        self._send_to(real_peer, hello)

    def _on_forged_hello_reply(self, real_peer, acting_as, obj):
        """The real `real_peer` answers our forged HELLO (we claimed to be `acting_as`)."""
        link = self.links.get((acting_as, real_peer))
        if not link or link["stage"] != "awaiting_reply":
            return False
        try:
            peer_pub, peer_fp = self._verify_real_cert(obj["cert"], real_peer)
            th = transcript_hash(acting_as, real_peer, link["hello"], obj)
            peer_pub.verify(b64d(obj["sig"]), SIG_RESPONDER + th)
        except (SecurityError, InvalidSignature, KeyError, ValueError, TypeError) as e:
            log(f"[fullmitm] '{real_peer}'s real reply didn't verify ({e}) - link failed", YELLOW)
            del self.links[(acting_as, real_peer)]
            return True
        k_i2r, k_r2i, k_conf = derive_session_keys(link["eph"], obj["eph"], th)
        finish = {"type": "hs", "step": "finish", "to": real_peer, "from": acting_as,
                  "sig": b64e(link["id_key"].sign(SIG_INITIATOR + th)),
                  "mac": b64e(finished_mac(k_conf, th))}
        link.update(stage="established", th=th, send_key=k_i2r, recv_key=k_r2i,
                    sid=session_id(th), send_ctr=0)
        log(f"[FULLMITM] <- '{real_peer}' accepted our forged identity '{acting_as}' "
            f"(their real fingerprint: {peer_fp})", GREEN)
        self._send_to(real_peer, finish)
        self._check_bridge(acting_as, real_peer)
        return True

    def _on_real_finish(self, real_peer, acting_as, obj):
        """The real `real_peer` finishes the handshake it thinks it's having
        with `acting_as` - really with us."""
        link = self.links.get((acting_as, real_peer))
        if not link or link["stage"] != "awaiting_finish":
            return False
        try:
            peer_pub, _ = self._verify_real_cert(link["peer_cert"], real_peer)
            peer_pub.verify(b64d(obj["sig"]), SIG_INITIATOR + link["th"])
            if not hmac.compare_digest(b64d(obj["mac"]), finished_mac(link["k_conf"], link["th"])):
                raise SecurityError("key confirmation mismatch")
        except (SecurityError, InvalidSignature, KeyError, ValueError, TypeError) as e:
            log(f"[fullmitm] '{real_peer}'s FINISH didn't verify ({e}) - link failed", YELLOW)
            del self.links[(acting_as, real_peer)]
            return True
        link["stage"] = "established"
        log(f"[FULLMITM] <- '{real_peer}' completed the handshake, believing we are "
            f"'{acting_as}'", GREEN)
        self._check_bridge(real_peer, acting_as)
        return True

    def _verify_real_cert(self, cert, expected_name):
        from common import verify_cert
        return verify_cert(cert, self.real_ca_pub, expected_name)

    def _check_bridge(self, a, b):
        pair = frozenset((a, b))
        link_ab = self.links.get((b, a))   # we-as-b, real a
        link_ba = self.links.get((a, b))   # we-as-a, real b
        if link_ab and link_ba and link_ab["stage"] == link_ba["stage"] == "established":
            self.bridged.add(pair)
            log(f"\n{BOLD}{RED}*** FULL MITM ESTABLISHED between '{a}' and '{b}' ***\n"
                f"    Every message between them will now be decrypted, shown here,\n"
                f"    and re-encrypted before forwarding. Neither side can tell.{RESET}\n")

    # -------------------------------------------------------------- messages
    def handle_msg(self, src_name, obj):
        to = obj.get("to")
        if not to:
            return False
        pair = frozenset((src_name, to))
        if pair not in self.bridged:
            return False
        link_recv = self.links.get((to, src_name))      # we-as-to, decrypts what src_name sent
        link_send = self.links.get((src_name, to))       # we-as-src_name, re-encrypts for real 'to'
        if not link_recv or not link_send:
            return False
        try:
            counter = int(obj["counter"])
            aad = make_aad(obj["sid"], src_name, to, counter)
            plaintext = decrypt(link_recv["recv_key"], b64d(obj["nonce"]), b64d(obj["ct"]), aad)
        except Exception:  # noqa: BLE001 - any failure here means drop, not crash the proxy
            log(f"[fullmitm] could not decrypt a message from '{src_name}' to '{to}' "
                f"(link may be stale) - dropped", YELLOW)
            return True
        log(f"[FULLMITM] {src_name} -> {to}:  {plaintext!r}", RED)
        if self.live_tamper is not None:
            new_text, self.live_tamper = self.live_tamper, None
            log(f"[ATTACK] live-edited before forwarding: {plaintext!r} -> {new_text!r}", RED)
            plaintext = new_text
        ctr = link_send["send_ctr"]
        link_send["send_ctr"] += 1
        nonce, ct = encrypt(link_send["send_key"], plaintext,
                            make_aad(link_send["sid"], src_name, to, ctr))
        self._send_to(to, {"type": "msg", "to": to, "from": src_name, "sid": link_send["sid"],
                           "counter": ctr, "nonce": b64e(nonce), "ct": b64e(ct)})
        return True


def intercept(obj, direction, dst):
    """Single-shot attacks on ordinary (non-fullmitm) traffic."""
    t = obj.get("type")
    stats["packets"] += 1
    if direction == "S->C" and t in ("hs", "msg"):
        capture(direction, obj)

    with state_lock:
        if t == "hs":
            stats["handshake"] += direction == "S->C"
            log(f"[capture {direction}] {describe_hs(obj)}")
            if direction != "S->C":
                return obj
            if obj.get("step") == "hello":
                hellos[(obj.get("from"), obj.get("to"))] = copy.deepcopy(obj)
                last_hello["dst"], last_hello["obj"] = dst, copy.deepcopy(obj)
            if attacks["swapkey"] and obj.get("step") in ("hello", "reply"):
                attacks["swapkey"] = False
                obj["eph"] = b64e(pub_raw(ATTACKER_EPH))
                log(f"[ATTACK] swapped {obj['from']}'s ephemeral key with the attacker's key", RED)
            elif attacks["impersonate"] and obj.get("step") == "reply":
                attacks["impersonate"] = False
                obj = forge_reply(obj)

        elif t == "msg":
            if direction == "S->C":
                stats["messages"] += 1
            if "plaintext" in obj:
                log(f"[capture {direction}] PLAINTEXT readable: {obj['plaintext']!r}", YELLOW)
            else:
                log(f"[capture {direction}] MESSAGE session={obj.get('sid')} #{obj.get('counter')} "
                    f"ct={str(obj.get('ct'))[:20]}.. (can't read it)")
            if direction == "S->C":
                if not (attacks["tamper"] or attacks["counter"]):
                    last_msg["dst"], last_msg["obj"] = dst, copy.deepcopy(obj)
                if attacks["tamper"]:
                    attacks["tamper"] = False
                    if "plaintext" in obj:
                        log(f"[ATTACK] replaced plaintext {obj['plaintext']!r} -> {fake_text!r}", RED)
                        obj["plaintext"] = fake_text
                    else:
                        ct = bytearray(b64d(obj["ct"]))
                        i = random.randrange(len(ct))
                        ct[i] ^= 0x01
                        obj["ct"] = b64e(bytes(ct))
                        log(f"[ATTACK] flipped 1 bit in ciphertext byte {i}", RED)
                if attacks["counter"] and "counter" in obj:
                    attacks["counter"] = False
                    obj["counter"] = int(obj["counter"]) + 100
                    log(f"[ATTACK] changed message counter to {obj['counter']}", RED)
    return obj


def pipe(src, dst, direction, fullmitm):
    try:
        for obj in recv_json(src):
            t = obj.get("type")
            if direction == "C->S" and t == "register":
                with state_lock:
                    fullmitm.note_register(obj.get("name"), src)

            handled = False
            if direction == "C->S" and t in ("hs", "msg"):
                with state_lock:
                    name = fullmitm.name_of(src)
                    if name:
                        handled = (fullmitm.handle_hs(name, obj) if t == "hs"
                                  else fullmitm.handle_msg(name, obj))
            if handled:
                continue  # fully answered inside fullmitm; do not relay to the real server

            safe_send(dst, intercept(obj, direction, dst))
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.close()
            except OSError:
                pass


def accept_loop(listen_port, server_host, server_port, fullmitm):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", listen_port))
    srv.listen()
    log(f"[*] MITM proxy on :{listen_port} -> {server_host}:{server_port}")
    log(f"[*] capturing all traffic to {CAPTURE_FILE}")
    while True:
        client, addr = srv.accept()
        try:
            upstream = socket.create_connection((server_host, server_port))
        except OSError:
            log("[!] can't reach the server - is server.py running?", YELLOW)
            client.close()
            continue
        log(f"[*] intercepting connection from {addr[0]}:{addr[1]}")
        threading.Thread(target=pipe, args=(client, upstream, "C->S", fullmitm), daemon=True).start()
        threading.Thread(target=pipe, args=(upstream, client, "S->C", fullmitm), daemon=True).start()


HELP = __doc__.split("Attacker commands")[1]


def main():
    global fake_text
    ap = argparse.ArgumentParser(description="Man-in-the-middle attack proxy (demo)")
    ap.add_argument("--listen", type=int, default=6000)
    ap.add_argument("--server-host", default="127.0.0.1")
    ap.add_argument("--server-port", type=int, default=5000)
    ap.add_argument("--keep-capture", action="store_true", help="append to the old capture file")
    ap.add_argument("--ca", default=os.path.join("ca", "ca.pub"),
                    help="the real trusted CA public key, for verifying victims' real certs")
    ap.add_argument("--stolen-ca", default=None,
                    help="path to ca/ca.key, SIMULATING a stolen CA private key. "
                         "Without this, fullmitm's forged certificates are rejected "
                         "by the clients, same as the plain 'impersonate' attack.")
    args = ap.parse_args()
    if os.name == "nt":
        os.system("")
    if not args.keep_capture and os.path.exists(CAPTURE_FILE):
        os.remove(CAPTURE_FILE)

    fullmitm = FullMitm(args.ca, args.stolen_ca)
    if fullmitm.using_real_ca:
        log(f"[*] --stolen-ca given: fullmitm will forge VALID certificates "
            f"(simulating a stolen CA key)", RED)
    else:
        log(f"[*] no --stolen-ca: fullmitm's forged certificates will be REJECTED "
            f"by the real clients' certificate check", YELLOW)

    threading.Thread(target=accept_loop, args=(args.listen, args.server_host, args.server_port,
                                                fullmitm), daemon=True).start()
    print("Attacker commands" + HELP, flush=True)

    for line in sys.stdin:
        cmd, _, rest = line.strip().partition(" ")
        with state_lock:
            if cmd in ("swapkey", "impersonate", "tamper", "counter"):
                attacks[cmd] = True
                if cmd == "tamper" and rest:
                    fake_text = rest
                when = "handshake packet" if cmd in ("swapkey", "impersonate") else "message"
                log(f"[armed] '{cmd}' will hit the next {when}", YELLOW)
            elif cmd == "replay":
                if last_msg["obj"]:
                    safe_send(last_msg["dst"], copy.deepcopy(last_msg["obj"]))
                    log(f"[ATTACK] replayed message #{last_msg['obj'].get('counter')}", RED)
                else:
                    log("[!] no message captured yet", YELLOW)
            elif cmd == "replayhs":
                if last_hello["obj"]:
                    safe_send(last_hello["dst"], copy.deepcopy(last_hello["obj"]))
                    h = last_hello["obj"]
                    log(f"[ATTACK] replayed old HELLO {h['from']}->{h['to']} "
                        f"(nonce {h['nonce'][:10]}..)", RED)
                else:
                    log("[!] no handshake captured yet", YELLOW)
            elif cmd == "fullmitm":
                parts = rest.split()
                if len(parts) != 2:
                    log("[!] usage: fullmitm <A> <B>", YELLOW)
                else:
                    fullmitm.arm(*parts)
            elif cmd == "stopmitm":
                parts = rest.split()
                if len(parts) != 2:
                    log("[!] usage: stopmitm <A> <B>", YELLOW)
                else:
                    fullmitm.disarm(*parts)
            elif cmd == "mitmtamper":
                fullmitm.live_tamper = rest or fake_text
                log(f"[armed] next bridged message will be replaced with {fullmitm.live_tamper!r}", YELLOW)
            elif cmd == "status":
                log(f"armed: {[k for k, v in attacks.items() if v] or 'none'}   captured: "
                    f"{stats['handshake']} handshake packets, {stats['messages']} messages")
                log(f"fullmitm: {fullmitm.status()}")
            elif cmd:
                print("Attacker commands" + HELP, flush=True)


if __name__ == "__main__":
    main()
