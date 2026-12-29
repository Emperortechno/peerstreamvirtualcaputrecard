#!/usr/bin/env python3
"""
Built-in zero-dependency STUN (RFC 5389) and LAN-scoped TURN (RFC 5766) server.

Pure Python standard library implementation designed for PeerStream home-network streaming.
- STUN Binding (UDP) discovers reflexive candidate addresses across local routers/NATs.
- TURN (UDP + TCP client transport, UDP peer relay) relays WebRTC media when direct
  PC-to-PC traffic is blocked by Wi-Fi client isolation or strict host firewalls.
- Security: TURN requires short-lived coturn-style HMAC-SHA1 credentials derived from a
  per-run secret, AND refuses to relay to public internet IP addresses (RFC 1918,
  loopback, and link-local IPv4 only) so it can never be abused as an open relay.
"""

import base64
import hashlib
import hmac
import ipaddress
import os
import secrets
import socket
import struct
import threading
import time
import zlib

MAGIC_COOKIE = 0x2112A442
STUN_HEADER_LEN = 20

# STUN / TURN message types
BINDING_REQUEST = 0x0001
BINDING_RESPONSE = 0x0101
BINDING_ERROR = 0x0111

ALLOCATE_REQUEST = 0x0003
ALLOCATE_RESPONSE = 0x0103
ALLOCATE_ERROR = 0x0113

REFRESH_REQUEST = 0x0004
REFRESH_RESPONSE = 0x0104
REFRESH_ERROR = 0x0114

SEND_INDICATION = 0x0006
DATA_INDICATION = 0x0007

CREATE_PERMISSION_REQUEST = 0x0008
CREATE_PERMISSION_RESPONSE = 0x0108
CREATE_PERMISSION_ERROR = 0x0118

CHANNEL_BIND_REQUEST = 0x0009
CHANNEL_BIND_RESPONSE = 0x0109
CHANNEL_BIND_ERROR = 0x0119

# Attribute types
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_USERNAME = 0x0006
ATTR_MESSAGE_INTEGRITY = 0x0008
ATTR_ERROR_CODE = 0x0009
ATTR_UNKNOWN_ATTRIBUTES = 0x000A
ATTR_CHANNEL_NUMBER = 0x000C
ATTR_LIFETIME = 0x000D
ATTR_XOR_PEER_ADDRESS = 0x0012
ATTR_DATA = 0x0013
ATTR_REALM = 0x0014
ATTR_NONCE = 0x0015
ATTR_XOR_RELAYED_ADDRESS = 0x0016
ATTR_EVEN_PORT = 0x0018
ATTR_REQUESTED_TRANSPORT = 0x0019
ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_RESERVATION_TOKEN = 0x0022
ATTR_SOFTWARE = 0x8022
ATTR_FINGERPRINT = 0x8028

TRANSPORT_UDP = 17
DEFAULT_LIFETIME = 600
MAX_LIFETIME = 3600
PERMISSION_LIFETIME = 300
CHANNEL_LIFETIME = 600
MAX_ALLOCATIONS = 32
NONCE_TTL = 3600
SOFTWARE_BYTES = b"PeerStream-STUN-TURN/3"


def is_allowed_peer_ip(ip_str):
    """Only relay to local/private/loopback/link-local IPv4 addresses (never public internet)."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def _pad4(b):
    rem = len(b) % 4
    return b + (b"\x00" * (4 - rem) if rem else b"")


def encode_attr(attr_type, value):
    return struct.pack("!HH", attr_type, len(value)) + _pad4(value)


def encode_address(ip_str, port):
    ip_bytes = socket.inet_aton(ip_str)
    return struct.pack("!BBH", 0, 1, port) + ip_bytes


def encode_xor_address(ip_str, port, tid=b""):
    ip_int = struct.unpack("!I", socket.inet_aton(ip_str))[0]
    xport = port ^ (MAGIC_COOKIE >> 16)
    xip = ip_int ^ MAGIC_COOKIE
    return struct.pack("!BBHI", 0, 1, xport, xip)


def decode_xor_address(value):
    if len(value) < 8 or value[1] != 1:
        return None
    xport, xip = struct.unpack("!HI", value[2:8])
    port = xport ^ (MAGIC_COOKIE >> 16)
    ip_str = socket.inet_ntoa(struct.pack("!I", xip ^ MAGIC_COOKIE))
    return ip_str, port


def encode_error_code(code, reason):
    cls = code // 100
    num = code % 100
    return struct.pack("!BBH", 0, 0, (cls << 8) | num) + reason.encode("utf-8")


def parse_stun_message(data):
    """Parse a STUN/TURN message. Returns dict or None if malformed."""
    if len(data) < STUN_HEADER_LEN:
        return None
    msg_type, msg_len, cookie = struct.unpack("!HHI", data[:8])
    if (msg_type & 0xC000) != 0 or cookie != MAGIC_COOKIE:
        return None
    if msg_len % 4 != 0 or len(data) < STUN_HEADER_LEN + msg_len:
        return None
    tid = data[8:20]
    attrs = []
    pos = STUN_HEADER_LEN
    end = STUN_HEADER_LEN + msg_len
    mi_offset = None
    while pos + 4 <= end:
        atype, alen = struct.unpack("!HH", data[pos:pos + 4])
        val_start = pos + 4
        val_end = val_start + alen
        if val_end > end:
            return None
        if atype == ATTR_MESSAGE_INTEGRITY and mi_offset is None:
            mi_offset = pos
        attrs.append((atype, data[val_start:val_end]))
        pos = val_end + ((4 - (alen % 4)) % 4)
    return {
        "type": msg_type,
        "length": msg_len,
        "tid": tid,
        "attrs": attrs,
        "raw": data[:STUN_HEADER_LEN + msg_len],
        "mi_offset": mi_offset,
    }


def first_attr(msg, attr_type):
    for t, v in msg["attrs"]:
        if t == attr_type:
            return v
    return None


def all_attrs(msg, attr_type):
    return [v for t, v in msg["attrs"] if t == attr_type]


def build_stun_message(msg_type, tid, attrs, integrity_key=None, add_fingerprint=True):
    body = b"".join(encode_attr(t, v) for t, v in attrs)
    if integrity_key is not None:
        # Length field during HMAC must include the 24-byte MESSAGE-INTEGRITY attribute
        hdr = struct.pack("!HHI", msg_type, len(body) + 24, MAGIC_COOKIE) + tid
        digest = hmac.new(integrity_key, hdr + body, hashlib.sha1).digest()
        body += encode_attr(ATTR_MESSAGE_INTEGRITY, digest)
    if add_fingerprint:
        hdr = struct.pack("!HHI", msg_type, len(body) + 8, MAGIC_COOKIE) + tid
        fp = (zlib.crc32(hdr + body) ^ 0x5354554E) & 0xFFFFFFFF
        body += encode_attr(ATTR_FINGERPRINT, struct.pack("!I", fp))
    return struct.pack("!HHI", msg_type, len(body), MAGIC_COOKIE) + tid + body


def coturn_credential(secret, username):
    return base64.b64encode(hmac.new(secret.encode("utf-8"), username.encode("utf-8"), hashlib.sha1).digest()).decode("ascii")


def long_term_key(username, realm, password):
    return hashlib.md5(f"{username}:{realm}:{password}".encode("utf-8")).digest()


def verify_message_integrity(msg, key):
    mi_val = first_attr(msg, ATTR_MESSAGE_INTEGRITY)
    mi_offset = msg["mi_offset"]
    if mi_val is None or len(mi_val) != 20 or mi_offset is None:
        return False
    # Recompute length field up to end of MESSAGE-INTEGRITY attribute (mi_offset - 20 + 24)
    adjusted_len = (mi_offset - STUN_HEADER_LEN) + 24
    raw_prefix = struct.pack("!HH", msg["type"], adjusted_len) + msg["raw"][4:mi_offset]
    expected = hmac.new(key, raw_prefix, hashlib.sha1).digest()
    return hmac.compare_digest(mi_val, expected)


class TurnAllocation:
    """Represents a single authenticated TURN UDP relay socket bound for a client."""

    def __init__(self, server, client_key, transport_kind, send_to_client, relay_ip, advertised_ip, username, lifetime):
        self.server = server
        self.client_key = client_key            # ("udp", ip, port) or ("tcp", sock_id)
        self.transport_kind = transport_kind    # "udp" or "tcp"
        self.send_to_client = send_to_client    # callable(bytes)
        self.username = username
        self.advertised_ip = advertised_ip
        self.expires = time.monotonic() + lifetime
        self.permissions = {}                   # peer_ip -> expiry monotonic
        self.channels = {}                      # channel_num -> (peer_ip, peer_port, expiry)
        self.peer_to_channel = {}               # (peer_ip, peer_port) -> (channel_num, expiry)
        self.lock = threading.Lock()
        self.closed = False
        self.bytes_relayed = 0

        self.relay_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.relay_sock.bind((relay_ip, 0))
        self.relay_sock.settimeout(0.5)
        self.relay_port = self.relay_sock.getsockname()[1]
        self.thread = threading.Thread(target=self._relay_loop, daemon=True)
        self.thread.start()

    @property
    def relay_address(self):
        return (self.advertised_ip, self.relay_port)

    def refresh(self, lifetime):
        self.expires = time.monotonic() + lifetime

    def add_permission(self, peer_ip):
        if not is_allowed_peer_ip(peer_ip):
            return False
        with self.lock:
            self.permissions[peer_ip] = time.monotonic() + PERMISSION_LIFETIME
        return True

    def has_permission(self, peer_ip):
        now_m = time.monotonic()
        with self.lock:
            exp = self.permissions.get(peer_ip)
            return exp is not None and exp >= now_m

    def bind_channel(self, channel_num, peer_ip, peer_port):
        if not (0x4000 <= channel_num <= 0x7FFE) or not is_allowed_peer_ip(peer_ip):
            return False
        now_m = time.monotonic()
        exp = now_m + CHANNEL_LIFETIME
        with self.lock:
            existing = self.channels.get(channel_num)
            if existing and existing[2] >= now_m and (existing[0], existing[1]) != (peer_ip, peer_port):
                return False
            self.permissions[peer_ip] = max(self.permissions.get(peer_ip, 0), now_m + PERMISSION_LIFETIME)
            self.channels[channel_num] = (peer_ip, peer_port, exp)
            self.peer_to_channel[(peer_ip, peer_port)] = (channel_num, exp)
        return True

    def send_to_peer(self, peer_ip, peer_port, payload):
        if not self.has_permission(peer_ip):
            return
        try:
            self.relay_sock.sendto(payload, (peer_ip, peer_port))
            self.bytes_relayed += len(payload)
        except OSError:
            pass

    def handle_channel_data(self, channel_num, payload):
        now_m = time.monotonic()
        with self.lock:
            entry = self.channels.get(channel_num)
            if not entry or entry[2] < now_m:
                return
            peer_ip, peer_port, _ = entry
        try:
            self.relay_sock.sendto(payload, (peer_ip, peer_port))
            self.bytes_relayed += len(payload)
        except OSError:
            pass

    def _relay_loop(self):
        while not self.closed and not self.server._stop.is_set():
            if time.monotonic() > self.expires:
                break
            try:
                data, (peer_ip, peer_port) = self.relay_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            now_m = time.monotonic()
            with self.lock:
                perm_exp = self.permissions.get(peer_ip)
                if perm_exp is None or perm_exp < now_m:
                    continue
                ch_entry = self.peer_to_channel.get((peer_ip, peer_port))
                ch_num = ch_entry[0] if (ch_entry and ch_entry[1] >= now_m) else None
            self.bytes_relayed += len(data)
            if ch_num is not None:
                pkt = struct.pack("!HH", ch_num, len(data)) + data
                if self.transport_kind == "tcp":
                    pkt = _pad4(pkt)
            else:
                tid = os.urandom(12)
                pkt = build_stun_message(
                    DATA_INDICATION,
                    tid,
                    [
                        (ATTR_XOR_PEER_ADDRESS, encode_xor_address(peer_ip, peer_port)),
                        (ATTR_DATA, data),
                    ],
                    add_fingerprint=False,
                )
            try:
                self.send_to_client(pkt)
            except OSError:
                break
        self.close()

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.relay_sock.close()
        except OSError:
            pass
        self.server._remove_allocation(self.client_key, self)


class LocalStunTurnServer:
    """
    Lightweight UDP STUN + UDP/TCP TURN server for LAN WebRTC streaming.
    Uses a fresh random secret (or caller-supplied secret) with coturn-style REST auth.
    """

    def __init__(self, bind_host="0.0.0.0", port=3478, realm="peerstream", secret=None,
                 enable_turn=True, advertised_ip_fn=None, max_allocations=MAX_ALLOCATIONS,
                 turn_ttl=43200):
        self.bind_host = bind_host
        self.requested_port = port
        self.port = 0
        self.tcp_port = 0
        self.realm = realm
        self.secret = secret or secrets.token_urlsafe(32)
        self.enable_turn = enable_turn
        self.advertised_ip_fn = advertised_ip_fn or (lambda: "127.0.0.1")
        self.max_allocations = max_allocations
        self.turn_ttl = turn_ttl

        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._udp_sock = None
        self._tcp_sock = None
        self._allocations = {}      # client_key -> TurnAllocation
        self._nonces = {}           # nonce_str -> issued monotonic
        self._threads = []
        self._stats = {"stun_bindings": 0, "turn_allocs_total": 0, "denied_public_peers": 0, "auth_failures": 0}
        self.running = False

    def start(self):
        if self.running:
            return self
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            udp.bind((self.bind_host, self.requested_port))
        except OSError:
            if self.requested_port != 0:
                udp.bind((self.bind_host, 0))
            else:
                udp.close()
                raise
        udp.settimeout(0.5)
        self._udp_sock = udp
        self.port = udp.getsockname()[1]

        if self.enable_turn:
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                tcp.bind((self.bind_host, self.port))
            except OSError:
                tcp.bind((self.bind_host, 0))
            tcp.listen(32)
            tcp.settimeout(0.5)
            self._tcp_sock = tcp
            self.tcp_port = tcp.getsockname()[1]

        self.running = True
        t_udp = threading.Thread(target=self._udp_loop, daemon=True)
        t_udp.start()
        self._threads.append(t_udp)
        if self._tcp_sock:
            t_tcp = threading.Thread(target=self._tcp_accept_loop, daemon=True)
            t_tcp.start()
            self._threads.append(t_tcp)
        t_gc = threading.Thread(target=self._gc_loop, daemon=True)
        t_gc.start()
        self._threads.append(t_gc)
        return self

    def stop(self):
        self._stop.set()
        self.running = False
        with self._lock:
            allocs = list(self._allocations.values())
            self._allocations.clear()
        for a in allocs:
            a.close()
        for s in (self._udp_sock, self._tcp_sock):
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        self._udp_sock = None
        self._tcp_sock = None

    def ice_servers(self, host_ip):
        """Return ICE server descriptors referencing the given reachable LAN IP."""
        if not self.running or not host_ip:
            return []
        servers = [{"urls": [f"stun:{host_ip}:{self.port}"]}]
        if self.enable_turn:
            username = f"{int(time.time()) + self.turn_ttl}:peerstream"
            cred = coturn_credential(self.secret, username)
            urls = [f"turn:{host_ip}:{self.port}?transport=udp"]
            if self.tcp_port:
                urls.append(f"turn:{host_ip}:{self.tcp_port}?transport=tcp")
            servers.append({"urls": urls, "username": username, "credential": cred})
        return servers

    def status(self):
        with self._lock:
            active = len(self._allocations)
            relayed = sum(a.bytes_relayed for a in self._allocations.values())
            return {
                "running": self.running,
                "stun_port": self.port if self.running else None,
                "turn_enabled": self.enable_turn and self.running,
                "turn_udp_port": self.port if (self.enable_turn and self.running) else None,
                "turn_tcp_port": self.tcp_port if (self.enable_turn and self.running) else None,
                "active_allocations": active,
                "max_allocations": self.max_allocations,
                "bytes_relayed": relayed,
                "stun_bindings": self._stats["stun_bindings"],
                "turn_allocs_total": self._stats["turn_allocs_total"],
                "denied_public_peers": self._stats["denied_public_peers"],
                "auth_failures": self._stats["auth_failures"],
            }

    def _issue_nonce(self):
        n = secrets.token_hex(16)
        with self._lock:
            if len(self._nonces) > 500:
                cutoff = time.monotonic() - NONCE_TTL
                self._nonces = {k: v for k, v in self._nonces.items() if v >= cutoff}
            self._nonces[n] = time.monotonic()
        return n

    def _valid_nonce(self, nonce):
        with self._lock:
            issued = self._nonces.get(nonce)
            return issued is not None and (time.monotonic() - issued) < NONCE_TTL

    def _valid_username(self, username):
        # Format: "<unix_expiry>:peerstream"
        try:
            exp_str, tag = username.split(":", 1)
            return tag == "peerstream" and int(exp_str) > int(time.time())
        except (ValueError, AttributeError):
            return False

    def _remove_allocation(self, client_key, alloc):
        with self._lock:
            if self._allocations.get(client_key) is alloc:
                del self._allocations[client_key]

    def _gc_loop(self):
        while not self._stop.wait(15):
            now_m = time.monotonic()
            with self._lock:
                expired = [a for a in self._allocations.values() if now_m > a.expires]
                cutoff = now_m - NONCE_TTL
                self._nonces = {k: v for k, v in self._nonces.items() if v >= cutoff}
            for a in expired:
                a.close()

    def _udp_loop(self):
        while not self._stop.is_set() and self._udp_sock:
            try:
                data, addr = self._udp_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            client_key = ("udp", addr[0], addr[1])
            udp_sock = self._udp_sock

            def send_fn(pkt, target=addr, sock=udp_sock):
                if sock:
                    sock.sendto(pkt, target)

            self._handle_packet(data, addr, client_key, "udp", send_fn)

    def _tcp_accept_loop(self):
        while not self._stop.is_set() and self._tcp_sock:
            try:
                conn, addr = self._tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            threading.Thread(target=self._tcp_client_loop, args=(conn, addr), daemon=True).start()

    def _tcp_client_loop(self, conn, addr):
        conn.settimeout(30)
        send_lock = threading.Lock()
        client_key = ("tcp", id(conn), addr[0], addr[1])

        def send_fn(pkt):
            with send_lock:
                conn.sendall(pkt)

        buf = b""
        try:
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(65535)
                except socket.timeout:
                    with self._lock:
                        if client_key not in self._allocations:
                            break
                    continue
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 1024 * 1024:
                    break
                while len(buf) >= 4:
                    first_two = struct.unpack("!H", buf[:2])[0]
                    if 0x4000 <= first_two <= 0x7FFF:
                        clen = struct.unpack("!H", buf[2:4])[0]
                        total = 4 + clen + ((4 - (clen % 4)) % 4)
                        if len(buf) < total:
                            break
                        pkt = buf[:4 + clen]
                        buf = buf[total:]
                        self._handle_packet(pkt, addr, client_key, "tcp", send_fn)
                    elif (first_two & 0xC000) == 0:
                        if len(buf) < STUN_HEADER_LEN:
                            break
                        mlen = struct.unpack("!H", buf[2:4])[0]
                        total = STUN_HEADER_LEN + mlen
                        if total > 65535:
                            return
                        if len(buf) < total:
                            break
                        pkt = buf[:total]
                        buf = buf[total:]
                        self._handle_packet(pkt, addr, client_key, "tcp", send_fn)
                    else:
                        return
        except OSError:
            pass
        finally:
            with self._lock:
                alloc = self._allocations.get(client_key)
            if alloc:
                alloc.close()
            try:
                conn.close()
            except OSError:
                pass

    def _error_response(self, base_type, tid, code, reason, extra_attrs=None, integrity_key=None):
        attrs = [(ATTR_ERROR_CODE, encode_error_code(code, reason))]
        if extra_attrs:
            attrs.extend(extra_attrs)
        attrs.append((ATTR_SOFTWARE, SOFTWARE_BYTES))
        return build_stun_message(base_type, tid, attrs, integrity_key=integrity_key)

    def _auth_check(self, msg, error_type):
        """Verify TURN long-term credentials. Returns (username, integrity_key, None) or (None, None, err_bytes)."""
        u_bytes = first_attr(msg, ATTR_USERNAME)
        r_bytes = first_attr(msg, ATTR_REALM)
        n_bytes = first_attr(msg, ATTR_NONCE)
        mi_bytes = first_attr(msg, ATTR_MESSAGE_INTEGRITY)

        if not (u_bytes and r_bytes and n_bytes and mi_bytes):
            return None, None, self._error_response(
                error_type, msg["tid"], 401, "Unauthorized",
                [(ATTR_REALM, self.realm.encode("utf-8")), (ATTR_NONCE, self._issue_nonce().encode("utf-8"))],
            )
        username = u_bytes.decode("utf-8", "ignore")
        realm = r_bytes.decode("utf-8", "ignore")
        nonce = n_bytes.decode("utf-8", "ignore")
        if not self._valid_nonce(nonce):
            return None, None, self._error_response(
                error_type, msg["tid"], 438, "Stale Nonce",
                [(ATTR_REALM, self.realm.encode("utf-8")), (ATTR_NONCE, self._issue_nonce().encode("utf-8"))],
            )
        if realm != self.realm or not self._valid_username(username):
            with self._lock:
                self._stats["auth_failures"] += 1
            return None, None, self._error_response(error_type, msg["tid"], 401, "Unauthorized")
        password = coturn_credential(self.secret, username)
        key = long_term_key(username, self.realm, password)
        if not verify_message_integrity(msg, key):
            with self._lock:
                self._stats["auth_failures"] += 1
            return None, None, self._error_response(error_type, msg["tid"], 401, "Unauthorized")
        return username, key, None

    def _advertised_ip_for(self, client_ip):
        if client_ip.startswith("127."):
            return "127.0.0.1"
        ip = self.advertised_ip_fn()
        return ip if ip else "127.0.0.1"

    def _handle_packet(self, data, addr, client_key, transport_kind, send_fn):
        if len(data) < 4:
            return
        first_two = struct.unpack("!H", data[:2])[0]
        # ChannelData packet
        if 0x4000 <= first_two <= 0x7FFF:
            if not self.enable_turn:
                return
            clen = struct.unpack("!H", data[2:4])[0]
            if len(data) < 4 + clen:
                return
            with self._lock:
                alloc = self._allocations.get(client_key)
            if alloc:
                alloc.handle_channel_data(first_two, data[4:4 + clen])
            return

        msg = parse_stun_message(data)
        if not msg:
            return
        mtype = msg["type"]
        tid = msg["tid"]

        if mtype == BINDING_REQUEST:
            with self._lock:
                self._stats["stun_bindings"] += 1
            resp = build_stun_message(
                BINDING_RESPONSE,
                tid,
                [
                    (ATTR_XOR_MAPPED_ADDRESS, encode_xor_address(addr[0], addr[1])),
                    (ATTR_MAPPED_ADDRESS, encode_address(addr[0], addr[1])),
                    (ATTR_SOFTWARE, SOFTWARE_BYTES),
                ],
            )
            try:
                send_fn(resp)
            except OSError:
                pass
            return

        if not self.enable_turn:
            return

        if mtype == ALLOCATE_REQUEST:
            resp = self._handle_allocate(msg, addr, client_key, transport_kind, send_fn)
            if resp:
                try:
                    send_fn(resp)
                except OSError:
                    pass
        elif mtype == REFRESH_REQUEST:
            resp = self._handle_refresh(msg, client_key)
            if resp:
                try:
                    send_fn(resp)
                except OSError:
                    pass
        elif mtype == CREATE_PERMISSION_REQUEST:
            resp = self._handle_create_permission(msg, client_key)
            if resp:
                try:
                    send_fn(resp)
                except OSError:
                    pass
        elif mtype == CHANNEL_BIND_REQUEST:
            resp = self._handle_channel_bind(msg, client_key)
            if resp:
                try:
                    send_fn(resp)
                except OSError:
                    pass
        elif mtype == SEND_INDICATION:
            self._handle_send_indication(msg, client_key)

    def _handle_allocate(self, msg, addr, client_key, transport_kind, send_fn):
        username, key, err = self._auth_check(msg, ALLOCATE_ERROR)
        if err:
            return err
        req_trans = first_attr(msg, ATTR_REQUESTED_TRANSPORT)
        if not req_trans or len(req_trans) < 1 or req_trans[0] != TRANSPORT_UDP:
            return self._error_response(ALLOCATE_ERROR, msg["tid"], 442, "Unsupported Transport Protocol", integrity_key=key)
        lt_bytes = first_attr(msg, ATTR_LIFETIME)
        lifetime = DEFAULT_LIFETIME
        if lt_bytes and len(lt_bytes) == 4:
            lifetime = min(MAX_LIFETIME, max(60, struct.unpack("!I", lt_bytes)[0]))
        with self._lock:
            existing = self._allocations.get(client_key)
            if existing:
                return self._error_response(ALLOCATE_ERROR, msg["tid"], 437, "Allocation Mismatch", integrity_key=key)
            if len(self._allocations) >= self.max_allocations:
                return self._error_response(ALLOCATE_ERROR, msg["tid"], 486, "Allocation Quota Reached", integrity_key=key)
            adv_ip = self._advertised_ip_for(addr[0])
            try:
                alloc = TurnAllocation(self, client_key, transport_kind, send_fn,
                                       "0.0.0.0", adv_ip, username, lifetime)
            except OSError:
                return self._error_response(ALLOCATE_ERROR, msg["tid"], 508, "Insufficient Capacity", integrity_key=key)
            self._allocations[client_key] = alloc
            self._stats["turn_allocs_total"] += 1
        return build_stun_message(
            ALLOCATE_RESPONSE,
            msg["tid"],
            [
                (ATTR_XOR_RELAYED_ADDRESS, encode_xor_address(*alloc.relay_address)),
                (ATTR_XOR_MAPPED_ADDRESS, encode_xor_address(addr[0], addr[1])),
                (ATTR_LIFETIME, struct.pack("!I", lifetime)),
                (ATTR_SOFTWARE, SOFTWARE_BYTES),
            ],
            integrity_key=key,
        )

    def _handle_refresh(self, msg, client_key):
        username, key, err = self._auth_check(msg, REFRESH_ERROR)
        if err:
            return err
        with self._lock:
            alloc = self._allocations.get(client_key)
        if not alloc or alloc.username != username:
            return self._error_response(REFRESH_ERROR, msg["tid"], 437, "Allocation Mismatch", integrity_key=key)
        lt_bytes = first_attr(msg, ATTR_LIFETIME)
        lifetime = DEFAULT_LIFETIME
        if lt_bytes and len(lt_bytes) == 4:
            req_lt = struct.unpack("!I", lt_bytes)[0]
            if req_lt == 0:
                alloc.close()
                return build_stun_message(REFRESH_RESPONSE, msg["tid"],
                                          [(ATTR_LIFETIME, struct.pack("!I", 0)), (ATTR_SOFTWARE, SOFTWARE_BYTES)],
                                          integrity_key=key)
            lifetime = min(MAX_LIFETIME, max(60, req_lt))
        alloc.refresh(lifetime)
        return build_stun_message(REFRESH_RESPONSE, msg["tid"],
                                  [(ATTR_LIFETIME, struct.pack("!I", lifetime)), (ATTR_SOFTWARE, SOFTWARE_BYTES)],
                                  integrity_key=key)

    def _handle_create_permission(self, msg, client_key):
        username, key, err = self._auth_check(msg, CREATE_PERMISSION_ERROR)
        if err:
            return err
        with self._lock:
            alloc = self._allocations.get(client_key)
        if not alloc or alloc.username != username:
            return self._error_response(CREATE_PERMISSION_ERROR, msg["tid"], 437, "Allocation Mismatch", integrity_key=key)
        peers = all_attrs(msg, ATTR_XOR_PEER_ADDRESS)
        if not peers:
            return self._error_response(CREATE_PERMISSION_ERROR, msg["tid"], 400, "Bad Request", integrity_key=key)
        for p in peers:
            decoded = decode_xor_address(p)
            if not decoded:
                return self._error_response(CREATE_PERMISSION_ERROR, msg["tid"], 400, "Bad Request", integrity_key=key)
            if not alloc.add_permission(decoded[0]):
                with self._lock:
                    self._stats["denied_public_peers"] += 1
                return self._error_response(CREATE_PERMISSION_ERROR, msg["tid"], 403, "Forbidden IP", integrity_key=key)
        return build_stun_message(CREATE_PERMISSION_RESPONSE, msg["tid"],
                                  [(ATTR_SOFTWARE, SOFTWARE_BYTES)], integrity_key=key)

    def _handle_channel_bind(self, msg, client_key):
        username, key, err = self._auth_check(msg, CHANNEL_BIND_ERROR)
        if err:
            return err
        with self._lock:
            alloc = self._allocations.get(client_key)
        if not alloc or alloc.username != username:
            return self._error_response(CHANNEL_BIND_ERROR, msg["tid"], 437, "Allocation Mismatch", integrity_key=key)
        ch_bytes = first_attr(msg, ATTR_CHANNEL_NUMBER)
        peer_bytes = first_attr(msg, ATTR_XOR_PEER_ADDRESS)
        if not ch_bytes or len(ch_bytes) < 2 or not peer_bytes:
            return self._error_response(CHANNEL_BIND_ERROR, msg["tid"], 400, "Bad Request", integrity_key=key)
        ch_num = struct.unpack("!H", ch_bytes[:2])[0]
        decoded = decode_xor_address(peer_bytes)
        if not decoded or not (0x4000 <= ch_num <= 0x7FFE):
            return self._error_response(CHANNEL_BIND_ERROR, msg["tid"], 400, "Bad Request", integrity_key=key)
        if not is_allowed_peer_ip(decoded[0]):
            with self._lock:
                self._stats["denied_public_peers"] += 1
            return self._error_response(CHANNEL_BIND_ERROR, msg["tid"], 403, "Forbidden IP", integrity_key=key)
        if not alloc.bind_channel(ch_num, decoded[0], decoded[1]):
            return self._error_response(CHANNEL_BIND_ERROR, msg["tid"], 400, "Channel Bind Failed", integrity_key=key)
        return build_stun_message(CHANNEL_BIND_RESPONSE, msg["tid"],
                                  [(ATTR_SOFTWARE, SOFTWARE_BYTES)], integrity_key=key)

    def _handle_send_indication(self, msg, client_key):
        with self._lock:
            alloc = self._allocations.get(client_key)
        if not alloc:
            return
        peer_bytes = first_attr(msg, ATTR_XOR_PEER_ADDRESS)
        payload = first_attr(msg, ATTR_DATA)
        if not peer_bytes or payload is None:
            return
        decoded = decode_xor_address(peer_bytes)
        if not decoded:
            return
        alloc.send_to_peer(decoded[0], decoded[1], payload)
