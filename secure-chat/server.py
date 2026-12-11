"""
server.py - Relay server for SecureChat v2.

It only forwards handshake and chat packets between users. It holds no keys,
so it can't read messages and can't fake a handshake.

Run:  python server.py --port 5000
"""

import argparse
import socket
import threading

from common import recv_json, send_json

clients = {}               # name -> {"sock", "lock"}
clients_lock = threading.Lock()


def send_to(name, obj):
    with clients_lock:
        c = clients.get(name)
    if not c:
        return False
    try:
        with c["lock"]:
            send_json(c["sock"], obj)
        return True
    except OSError:
        return False


def broadcast(obj, exclude=None):
    with clients_lock:
        names = [n for n in clients if n != exclude]
    for n in names:
        send_to(n, obj)


def handle_client(conn, addr):
    name = None
    my_lock = threading.Lock()

    def reply(obj):
        with my_lock:
            send_json(conn, obj)

    try:
        for obj in recv_json(conn):
            t = obj.get("type")
            if t == "register" and name is None:
                wanted = str(obj.get("name", "")).strip()
                with clients_lock:
                    ok = bool(wanted) and wanted not in clients
                    if ok:
                        clients[wanted] = {"sock": conn, "lock": my_lock}
                if not ok:
                    reply({"type": "error", "error": f"name '{wanted}' unavailable"})
                    continue
                name = wanted
                print(f"[+] {name} joined from {addr[0]}:{addr[1]}", flush=True)
                reply({"type": "registered", "name": name})
                broadcast({"type": "user_joined", "name": name}, exclude=name)

            elif name is None:
                reply({"type": "error", "error": "register first"})

            elif t == "list":
                with clients_lock:
                    reply({"type": "users", "users": sorted(clients)})

            elif t in ("hs", "msg"):
                to = obj.get("to")
                obj["from"] = name            # server stamps the real sender
                if t == "hs":
                    print(f"[relay] {name} -> {to}  HANDSHAKE {obj.get('step')} "
                          f"(public data only)", flush=True)
                elif "plaintext" in obj:
                    print(f"[relay] {name} -> {to}  PLAINTEXT: {obj['plaintext']!r}", flush=True)
                else:
                    print(f"[relay] {name} -> {to}  session {obj.get('sid')} #{obj.get('counter')} "
                          f"ct={str(obj.get('ct', ''))[:24]}... (unreadable)", flush=True)
                if not send_to(to, obj):
                    reply({"type": "error", "error": f"user '{to}' not online", "name": to})
            else:
                reply({"type": "error", "error": f"unknown request '{t}'"})
    except (OSError, ValueError):
        pass
    finally:
        if name:
            with clients_lock:
                clients.pop(name, None)
            print(f"[-] {name} left", flush=True)
            broadcast({"type": "user_left", "name": name})
        conn.close()


def main():
    ap = argparse.ArgumentParser(description="SecureChat relay server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen()
    srv.settimeout(1.0)  # lets Ctrl+C work on Windows
    print(f"[*] Relay server listening on {args.host}:{args.port}", flush=True)
    try:
        while True:
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            conn.settimeout(None)
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("\n[*] Server stopped")


if __name__ == "__main__":
    main()
