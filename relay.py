#!/usr/bin/env python3
"""Relais multijoueur BattleWall — serveur autonome, deployable tel quel.

Roles :
  - WebSocket sur /ws : parties privees par CODE a 4 lettres. Deux joueurs se
    connectent en sortie (un navigateur ne peut pas ecouter), l'hote recoit un
    code, l'invite le tape, le relais retransmet ensuite les trames telles
    quelles. Le relais ne connait PAS les regles : l'hote reste autoritaire
    (plan Godot §10).
  - Toute autre requete HTTP : 200 "BattleWall relay OK" (health check des
    hebergeurs type Render).

Protocole lobby (trames texte JSON, cle "cmd") :
  client -> relais : {"cmd":"host"}  ou  {"cmd":"join","code":"KZTR"}
  relais -> client : {"cmd":"room","code":...} | {"cmd":"ready"}
                     | {"cmd":"error","reason":"unknown_room"|"room_full"}

Pur stdlib (compatible Python 3.6) : handshake RFC 6455 + trames a la main.
Port : variable d'environnement PORT (convention Render), sinon 8080.

Le serveur de dev `serve_web.py` (racine du repo) importe ce module pour
offrir fichiers statiques + relais sur un seul port : NE PAS dupliquer la
logique ici et la-bas.
"""
import base64
import hashlib
import http.server
import json
import os
import random
import socket
import socketserver
import struct
import sys
import threading

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
# Alphabet sans caracteres ambigus (pas de I/L/O/0/1).
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ"
CODE_LEN = 4
PING_EVERY = 30.0  # keepalive < timeout d'inactivite des proxys (~100 s)

_rooms = {}  # code -> {"host": WsConn, "guest": WsConn|None}
_rooms_lock = threading.Lock()


class WsConn:
    """Connexion WebSocket cote serveur (apres handshake)."""

    def __init__(self, sock):
        self.sock = sock
        self._send_lock = threading.Lock()

    # --- envoi -----------------------------------------------------------
    def send_frame(self, opcode, payload=b""):
        header = bytes([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header += bytes([n])
        elif n < 65536:
            header += bytes([126]) + struct.pack(">H", n)
        else:
            header += bytes([127]) + struct.pack(">Q", n)
        with self._send_lock:
            self.sock.sendall(header + payload)

    def send_text(self, text):
        self.send_frame(0x1, text.encode("utf-8"))

    def send_close(self):
        try:
            self.send_frame(0x8)
        except OSError:
            pass

    # --- reception -------------------------------------------------------
    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("connexion fermee")
            buf += chunk
        return buf

    def recv_text(self):
        """Prochaine trame texte (str), ou None si le pair a ferme proprement.
        Repond aux ping ; envoie un ping sur timeout d'inactivite (keepalive)."""
        while True:
            try:
                head = self._recv_exact(2)
            except socket.timeout:
                self.send_frame(0x9)  # ping keepalive (le client repond pong)
                continue
            fin_opcode, len7 = head[0], head[1]
            opcode = fin_opcode & 0x0F
            masked = bool(len7 & 0x80)
            n = len7 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            data = self._recv_exact(n) if n else b""
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:   # close
                return None
            if opcode == 0x9:   # ping -> pong
                self.send_frame(0xA, data)
                continue
            if opcode == 0xA:   # pong (reponse a nos keepalives)
                continue
            if not (fin_opcode & 0x80):
                raise ConnectionError("trame fragmentee non supportee")
            if opcode in (0x1, 0x2):
                return data.decode("utf-8")
            # opcode inconnu : on ignore et on continue


def _new_room_code():
    while True:
        code = "".join(random.choice(CODE_ALPHABET) for _ in range(CODE_LEN))
        if code not in _rooms:
            return code


def _room_partner(room, conn):
    return room["guest"] if room["host"] is conn else room["host"]


def _close_room(code, room):
    with _rooms_lock:
        _rooms.pop(code, None)
    for peer in (room["host"], room["guest"]):
        if peer is not None:
            peer.send_close()
            try:
                peer.sock.close()
            except OSError:
                pass


class WsRelayMixin:
    """Upgrade WebSocket + lobby + boucle de relais, a melanger dans un
    BaseHTTPRequestHandler (voir RelayHandler ici et Handler de serve_web.py)."""

    def handle(self):
        # Le client (Safari/proxys) coupe souvent la connexion en plein
        # transfert puis reessaie : benin. Sans ceci, chaque coupure affiche
        # une traceback effrayante.
        try:
            super().handle()
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            pass

    def _handle_websocket(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if self.headers.get("Upgrade", "").lower() != "websocket" or not key:
            self.send_error(400, "WebSocket attendu sur /ws")
            return
        accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        self._ws_upgrade = True
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True  # la connexion HTTP devient le tunnel WS

        conn = WsConn(self.connection)
        self.connection.settimeout(PING_EVERY)
        code, room = None, None
        try:
            code, room = self._ws_lobby(conn)
            if room is None:
                return
            self._ws_relay_loop(conn, code, room)
        except (ConnectionError, OSError):
            pass
        finally:
            if room is not None:
                self.log_message("partie %s fermee", code)
                _close_room(code, room)

    def _ws_lobby(self, conn):
        """Premiere trame = commande host/join. Retourne (code, room) ou (None, None)."""
        text = conn.recv_text()
        if text is None:
            return None, None
        try:
            msg = json.loads(text)
        except ValueError:
            return None, None
        cmd = msg.get("cmd")
        if cmd == "host":
            with _rooms_lock:
                code = _new_room_code()
                room = {"host": conn, "guest": None}
                _rooms[code] = room
            conn.send_text(json.dumps({"cmd": "room", "code": code}))
            self.log_message("partie %s creee (hote en attente)", code)
            return code, room
        if cmd == "join":
            code = str(msg.get("code", "")).strip().upper()
            with _rooms_lock:
                room = _rooms.get(code)
                if room is None:
                    reason = "unknown_room"
                elif room["guest"] is not None:
                    reason = "room_full"
                else:
                    room["guest"] = conn
                    reason = None
            if reason is not None:
                conn.send_text(json.dumps({"cmd": "error", "reason": reason}))
                return None, None
            ready = json.dumps({"cmd": "ready"})
            room["host"].send_text(ready)
            conn.send_text(ready)
            self.log_message("partie %s : adversaire connecte", code)
            return code, room
        return None, None

    def _ws_relay_loop(self, conn, code, room):
        """Retransmet chaque trame texte au partenaire, telle quelle."""
        while True:
            text = conn.recv_text()
            if text is None:
                return
            partner = _room_partner(room, conn)
            if partner is not None:
                partner.send_text(text)


class RelayHandler(WsRelayMixin, http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # exige par WebSocketPeer (Godot) pour le 101

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/ws":
            self._handle_websocket()
        else:
            body = b"BattleWall relay OK\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt, *args):  # journal compact
        sys.stdout.write("%s - %s\n" % (self.address_string(), fmt % args))


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True  # les threads WS ne bloquent pas l'arret (Ctrl+C)


def main():
    port = int(os.environ.get("PORT", "8080"))
    with Server(("0.0.0.0", port), RelayHandler) as httpd:
        print("BattleWall - relais multijoueur (/ws) sur le port %d" % port)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nArret.")


if __name__ == "__main__":
    main()
