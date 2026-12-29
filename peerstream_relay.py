#!/usr/bin/env python3
"""
PeerStream relay, protocol 3.

Runs on the sending PC (Linux laptop or Windows). It serves the PeerStream page, keeps session
state in a local SQLite database (peerstream.db), and passes encrypted pairing messages, offers,
and answers between devices. It never sees the PIN, session keys, or media.

  python3 peerstream_relay.py        (Linux: ./start_relay.sh   Windows: start_relay.bat)
"""

import argparse
import base64
import collections
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import shutil
import signal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PROTOCOL = 3
PAGE_NAME = "peerstream_auto.html"
VENDOR_NAME = os.path.join("vendor", "ps-crypto.js")
CONFIG_NAME = "peerstream_config.json"
DB_NAME = "peerstream.db"
MAX_BODY = 64 * 1024
MAX_PAYLOAD = 128 * 1024
REQUEST_TIMEOUT = 15
LEASE_SECONDS = int(os.environ.get("PEERSTREAM_LEASE_SECONDS", "20"))
MAX_CONNECTIONS = int(os.environ.get("PEERSTREAM_MAX_CONNECTIONS", "64"))
MAX_PIN_ATTEMPTS = 5
PIN_GETS_PER_MINUTE = 120
SESSION_IDLE_SECONDS = 3600
REPLACED_SECONDS = 300
EVENTS_KEEP = 2000
CACHE_MAX_BYTES = 4 * 1024 * 1024
JANITOR_SECONDS = 30
WATCHDOG_SECONDS = 1.0
LAG_WARN_SECONDS = 2.0
DEFAULT_ICE = []          # local only by default: no internet servers. Add STUN/TURN in peerstream_config.json.
RECEIVER_STATES = {"searching", "negotiating", "connecting", "connected", "disconnected", "failed", "need-restart"}
LOOPBACK = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
TOKEN_HEADER = "X-PeerStream-Token"
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
OFFER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,40}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY, token_hash TEXT NOT NULL, created REAL NOT NULL, seen REAL NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0, rx_state TEXT NOT NULL DEFAULT '', rx_seen INTEGER NOT NULL DEFAULT 0,
    data TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS replaced (sid TEXT PRIMARY KEY, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
    level TEXT NOT NULL, msg TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cache (k TEXT PRIMARY KEY, v TEXT NOT NULL, size INTEGER NOT NULL,
    expires REAL NOT NULL, touched REAL NOT NULL);
"""

LOCK = threading.RLock()          # one database connection, used under this lock
DB = None
RELAY_ID = secrets.token_hex(4).upper()
PAGE = {"receiver": b"", "sender": b""}
VENDOR_JS = ""
ICE_STATIC = DEFAULT_ICE
TURN = None
WARNINGS = []
PORT = 8765
STATS = {"lag_ms": 0.0, "rejected": 0, "requests": 0, "started": time.time()}
PIN_HITS = collections.OrderedDict()   # ip -> recent GET timestamps (bounded by the janitor)


def now():
    return time.time()


# ----- local database -------------------------------------------------------------

def open_db(path):
    conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=5)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(SCHEMA)
    return conn


def q(sql, args=()):
    return DB.execute(sql, args).fetchall()


def one(sql, args=()):
    rows = q(sql, args)
    return rows[0] if rows else None


def run(sql, args=()):
    DB.execute(sql, args)


def log_event(level, msg):          # call while holding LOCK
    run("INSERT INTO events(ts, level, msg) VALUES(?,?,?)", (now(), level, msg))


def token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def session_get(sid):              # call while holding LOCK
    row = one("SELECT token_hash, created, seen, seq, rx_state, rx_seen, data FROM sessions WHERE sid=?", (sid,))
    if row is None:
        return None
    return {"sid": sid, "token_hash": row[0], "created": row[1], "seen": row[2], "seq": row[3],
            "rx_state": row[4], "rx_seen": row[5], "data": json.loads(row[6])}


def session_save(s):               # call while holding LOCK
    run("UPDATE sessions SET seen=?, seq=?, rx_state=?, rx_seen=?, data=? WHERE sid=?",
        (s["seen"], s["seq"], s["rx_state"], s["rx_seen"], json.dumps(s["data"]), s["sid"]))


def is_live(s, t):
    return t - s["seen"] <= LEASE_SECONDS


def cache_set(key, value, ttl):    # call while holding LOCK
    raw = json.dumps(value)
    run("INSERT OR REPLACE INTO cache(k, v, size, expires, touched) VALUES(?,?,?,?,?)",
        (key, raw, len(raw), now() + ttl, now()))


def cache_get(key):                # call while holding LOCK
    row = one("SELECT v, expires FROM cache WHERE k=?", (key,))
    if row is None or row[1] < now():
        return None
    run("UPDATE cache SET touched=? WHERE k=?", (now(), key))
    return json.loads(row[0])


def janitor_pass():
    t = now()
    with LOCK:
        run("DELETE FROM sessions WHERE seen < ?", (t - SESSION_IDLE_SECONDS,))
        run("DELETE FROM replaced WHERE at < ?", (t - REPLACED_SECONDS,))
        run("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id DESC LIMIT -1 OFFSET ?)", (EVENTS_KEEP,))
        run("DELETE FROM cache WHERE expires < ?", (t,))
        total = one("SELECT COALESCE(SUM(size), 0) FROM cache")[0]
        while total > CACHE_MAX_BYTES:                     # evict least recently used entries
            row = one("SELECT k, size FROM cache ORDER BY touched ASC LIMIT 1")
            if row is None:
                break
            run("DELETE FROM cache WHERE k=?", (row[0],))
            total -= row[1]
    for ip in list(PIN_HITS):
        PIN_HITS[ip] = [x for x in PIN_HITS[ip] if t - x < 60]
        if not PIN_HITS[ip]:
            del PIN_HITS[ip]
    while len(PIN_HITS) > 1000:
        PIN_HITS.popitem(last=False)


def janitor_loop():
    while True:
        time.sleep(JANITOR_SECONDS)
        try:
            janitor_pass()
        except sqlite3.Error:
            pass


def watchdog_loop():
    while True:
        started = time.monotonic()
        time.sleep(WATCHDOG_SECONDS)
        lag = max(0.0, time.monotonic() - started - WATCHDOG_SECONDS)
        STATS["lag_ms"] = round(lag * 1000, 1)
        if lag > LAG_WARN_SECONDS:
            with LOCK:
                log_event("warn", "relay scheduling stalled for %.1f s" % lag)


# ----- configuration, page, network -------------------------------------------------

def load_config(path):
    global ICE_STATIC, TURN
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        servers = cfg.get("ice_servers", DEFAULT_ICE)
        if not isinstance(servers, list) or not all(
                isinstance(e, dict) and isinstance(e.get("urls"), (str, list)) for e in servers):
            raise ValueError('"ice_servers" must be a list of {"urls": ...} entries')
        turn = cfg.get("turn")
        if turn is not None:
            urls, secret, ttl = turn.get("urls"), turn.get("secret"), turn.get("ttl", 43200)
            if not (isinstance(urls, list) and urls and isinstance(secret, str) and len(secret) >= 16
                    and isinstance(ttl, int) and ttl >= 60):
                raise ValueError('"turn" needs urls (list), secret (16+ characters) and ttl (seconds)')
            TURN = {"urls": urls, "secret": secret, "ttl": ttl}
        ICE_STATIC = servers
    except (OSError, ValueError) as exc:
        raise SystemExit("%s is not valid: %s" % (CONFIG_NAME, exc))


def ice_for_client():
    """Static servers plus a short-lived TURN login (coturn REST-API style) computed from the local secret."""
    servers = list(ICE_STATIC)
    if TURN:
        user = "%d:peerstream" % (int(now()) + TURN["ttl"])
        cred = base64.b64encode(hmac.new(TURN["secret"].encode(), user.encode(), hashlib.sha1).digest()).decode()
        servers.append({"urls": TURN["urls"], "username": user, "credential": cred})
    return servers


def load_page(folder):
    path = os.path.join(folder, PAGE_NAME)
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
    except OSError:
        raise SystemExit("Missing %s next to peerstream_relay.py. Re-extract the whole PeerStream folder." % PAGE_NAME)
    if '<meta name="peerstream-protocol" content="%d">' % PROTOCOL not in text:
        raise SystemExit("%s is not the protocol %d page. Re-extract the whole PeerStream folder." % (PAGE_NAME, PROTOCOL))
    vendor_path = os.path.join(folder, VENDOR_NAME)
    try:
        with open(vendor_path, "r", encoding="utf-8") as f:
            vendor = f.read()
    except OSError:
        raise SystemExit("Missing %s. Re-extract the whole PeerStream folder." % VENDOR_NAME)
    if "</script" in vendor.lower():
        raise SystemExit("%s is corrupt." % VENDOR_NAME)
    global VENDOR_JS
    VENDOR_JS = vendor
    return text


SENDER_BLOCK = re.compile(r"<!--@sender-->.*?<!--@/sender-->", re.S)
RECEIVER_BLOCK = re.compile(r"<!--@receiver-->.*?<!--@/receiver-->", re.S)


def render_page(template, role):
    """Each device receives only its own build. The desktop never receives capture code."""
    html = RECEIVER_BLOCK.sub("", template) if role == "sender" else SENDER_BLOCK.sub("", template)
    html = html.replace("<!--@vendor-->", "<script>%s</script>" % VENDOR_JS)
    html = html.replace("<!--@role-->", "<script>window.PS_ROLE = %s;</script>" % json.dumps(role))
    if role == "receiver" and "getDisplayMedia" in html:
        raise RuntimeError("receiver page must not contain capture code")
    return html.encode("utf-8")


def lan_addresses():
    found, preferred = set(), None
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))              # selects the outgoing interface; sends nothing
        candidate = probe.getsockname()[0]
        if candidate and not candidate.startswith("127."):
            preferred = candidate
            found.add(candidate)
    except OSError:
        pass
    finally:
        probe.close()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidate = info[4][0]
            if not candidate.startswith(("127.", "169.254.")):
                found.add(candidate)
    except OSError:
        pass
    rest = sorted(ip for ip in found if ip != preferred)
    return ([preferred] if preferred else []) + rest


def run_powershell(command):
    try:
        return subprocess.run(["powershell", "-NoProfile", "-Command", command],
                              capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        return ""


def route_device(text):
    m = re.search(r"\bdev (\S+)", text or "")
    return m.group(1) if m else ""


VPN_DEVICE = re.compile(r"^(tun|tap|wg|tailscale|nordlynx|proton|mullvad|utun|ipsec)", re.I)


def ufw_hint(conf_text, lan_ip, port):
    """Firewall guidance when UFW is enabled, limited to the local subnet. Returns text or None."""
    if not conf_text or not lan_ip or not re.search(r"^ENABLED=yes", conf_text, re.M):
        return None
    subnet = ".".join(lan_ip.split(".")[:3]) + ".0/24"
    return ("UFW firewall is on. To let the other PC connect, allow only your local network (not the internet):\n"
            "    sudo ufw allow from %s to any port %d proto tcp\n"
            "    sudo ufw allow from %s to any proto udp" % (subnet, port, subnet))


def platform_warnings():
    warnings = []
    if os.name == "nt":
        if run_powershell("(Get-NetConnectionProfile | Select-Object -First 1).NetworkCategory") == "Public":
            warnings.append("This network is Public. Set it to Private so the other computer can reach this PC.")
        route = run_powershell("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric "
                               "| Select-Object -First 1 | Get-NetAdapter).InterfaceDescription")
        if re.search(r"vpn|wireguard|tunnel|tap-windows|nord|proton|mullvad|tailscale", route or "", re.I):
            warnings.append("All traffic goes through a VPN adapter (%s). Pause the VPN while streaming." % route)
    elif sys.platform.startswith("linux"):
        try:
            out = subprocess.run(["ip", "-o", "route", "get", "192.0.2.1"], capture_output=True,
                                 text=True, timeout=5).stdout
            dev = route_device(out)
            if dev and VPN_DEVICE.match(dev):
                warnings.append("All traffic goes through a VPN interface (%s). Pause the VPN while streaming." % dev)
        except Exception:
            pass
    return warnings


def open_sending_page(url):
    """Open the sending page without taking over this terminal. Text browsers are never launched."""
    try:
        if os.name == "nt":
            os.startfile(url)
            return
        if sys.platform == "darwin":
            opener = "open"
        else:
            opener = shutil.which("xdg-open")
            if opener is None or not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
                print("Open this page in Chrome or Chromium on this PC: " + url)
                return
        subprocess.Popen([opener, url], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        print("Open this page in Chrome or Chromium on this PC: " + url)


# ----- HTTP server with bounded connections -------------------------------------------

class PooledServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128     # the default backlog of 5 drops bursts of connections, which look like freezes

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            # Windows: refuse a second listener on this port.
            self.allow_reuse_address = False
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            self.allow_reuse_address = True
        super().server_bind()

    def get_request(self):
        try:
            return super().get_request()
        except OSError:
            time.sleep(0.05)       # a failing accept (for example, out of file handles) must not spin the CPU
            raise

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            STATS["rejected"] += 1  # over capacity: answer at once instead of queuing the client
            try:
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nRetry-After: 1\r\n"
                                b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        threading.Thread(target=self._run_request, args=(request, client_address), daemon=True).start()

    def _run_request(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception as exc:
            with LOCK:
                log_event("error", "request failed: %s" % type(exc).__name__)
        finally:
            self.shutdown_request(request)
            self.slots.release()

    def handle_error(self, request, client_address):
        pass                                # errors are logged to the database, never to the console


class Handler(BaseHTTPRequestHandler):
    server_version = "PeerStream/3"
    timeout = REQUEST_TIMEOUT

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, ctype):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj).encode("utf-8"), "application/json")

    def _local(self):
        return self.client_address[0] in LOOPBACK

    def _body(self):
        length = self.headers.get("Content-Length")
        if length is None:
            raise ValueError("Content-Length is required")
        n = int(length)
        if n < 0 or n > MAX_BODY:
            raise ValueError("body too large")
        data = json.loads(self.rfile.read(n) or b"{}")
        if not isinstance(data, dict):
            raise ValueError("expected a JSON object")
        return data

    def _token(self):
        token = self.headers.get(TOKEN_HEADER, "")
        return token if token.isascii() else ""

    def _missing(self, sid):           # call while holding LOCK
        if one("SELECT 1 FROM replaced WHERE sid=?", (sid,)):
            return self._json(409, {"error": "replaced"})
        return self._json(404, {"error": "unknown session"})

    def do_GET(self):
        STATS["requests"] += 1
        url = urlparse(self.path)
        path, parts = url.path, url.path.strip("/").split("/")
        if path in ("/", "/receiver"):
            return self._send(200, PAGE["receiver"], "text/html; charset=utf-8")
        if path == "/share":
            if not self._local():
                return self._json(403, {"error": "The sender page opens only on the sending PC (http://localhost:%d/share)." % PORT})
            return self._send(200, PAGE["sender"], "text/html; charset=utf-8")
        if path == "/api/health":
            return self._json(200, health())
        if path == "/api/info":
            return self._json(200, {"protocol": PROTOCOL, "relay_id": RELAY_ID, "port": PORT,
                                    "addresses": lan_addresses(), "ice_servers": ice_for_client(),
                                    "lease_seconds": LEASE_SECONDS, "warnings": WARNINGS})
        if path == "/api/discover":
            with LOCK:
                return self._json(200, {"session_id": discover(), "relay_id": RELAY_ID})
        if len(parts) == 4 and parts[:2] == ["api", "sessions"]:
            return self._open("GET", parts[2], parts[3], None, url.query)
        if len(parts) == 5 and parts[:3] == ["api", "sender", "sessions"]:
            return self._sender("GET", parts[3], parts[4], None, url.query)
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        STATS["requests"] += 1
        url = urlparse(self.path)
        parts = url.path.strip("/").split("/")
        try:
            body = self._body()
        except (ValueError, json.JSONDecodeError) as exc:
            return self._json(400, {"error": "invalid request body: %s" % exc})
        if url.path == "/api/sender/sessions":
            return self._register()
        if len(parts) == 4 and parts[:2] == ["api", "sessions"]:
            return self._open("POST", parts[2], parts[3], body, url.query)
        if len(parts) == 5 and parts[:3] == ["api", "sender", "sessions"]:
            return self._sender("POST", parts[3], parts[4], body, url.query)
        return self._json(404, {"error": "not found"})

    # ----- receiver endpoints (LAN) -----

    def _open(self, method, sid, action, body, query):
        if not SESSION_ID_RE.match(sid):
            return self._json(400, {"error": "bad session id"})
        t = now()
        with LOCK:
            s = session_get(sid)
            if s is None:
                return self._missing(sid)
            if action == "offer" and method == "GET":
                return self._json(200, {"offer": s["data"].get("offer"), "live": is_live(s, t), "relay_id": RELAY_ID})
            if action == "answer" and method == "POST":
                return self._store_answer(s, body)
            if action == "status" and method == "POST":
                state = (body or {}).get("state")
                if state not in RECEIVER_STATES:
                    return self._json(400, {"error": "unknown receiver state"})
                s["rx_state"], s["rx_seen"] = state, int(t * 1000)
                session_save(s)
                return self._json(200, {"ok": True})
            if action == "pake" and method == "GET":
                ip = self.client_address[0]
                hits = [x for x in PIN_HITS.get(ip, []) if t - x < 60]
                if len(hits) >= PIN_GETS_PER_MINUTE:
                    return self._json(429, {"error": "too many code requests, wait a minute"})
                PIN_HITS[ip] = hits + [t]
                pake = s["data"].get("pake")
                if not pake:
                    return self._json(200, {"X": None})
                return self._json(200, {"X": pake["X"], "salt": pake["salt"], "attempts": pake["attempts"],
                                        "locked": pake["locked"]})
            if action == "pake-reply" and method == "POST":
                pake = s["data"].get("pake")
                if not pake or pake["locked"]:
                    return self._json(409, {"error": "no code is open for pairing"})
                Y, cB = (body or {}).get("Y"), (body or {}).get("cB")
                if not (hexs(Y, 66) and hexs(cB, 64)):
                    return self._json(400, {"error": "bad pairing reply"})
                pake["reply"] = {"Y": Y, "cB": cB}
                s["data"]["pake"] = pake
                session_save(s)
                return self._json(200, {"ok": True})
            if action == "resume" and method == "POST":
                b = body or {}
                if not (hexs(b.get("device_id"), 32) and hexs(b.get("nonce"), 32) and hexs(b.get("proof"), 64)):
                    return self._json(400, {"error": "bad resume request"})
                s["data"]["resume"] = {"device_id": b["device_id"], "nonce": b["nonce"], "proof": b["proof"]}
                session_save(s)
                return self._json(200, {"ok": True})
        return self._json(404, {"error": "not found"})

    def _store_answer(self, s, body):          # call while holding LOCK
        body = body or {}
        offer = s["data"].get("offer")
        if not offer or offer["id"] != body.get("offer_id"):
            return self._json(409, {"error": "stale offer"})
        if not valid_sealed(body.get("sealed")):
            return self._json(400, {"error": "bad sealed answer"})
        if s["data"].get("answer") is not None:
            if s["data"]["answer"]["sealed"] == body["sealed"]:
                return self._json(200, {"ok": True, "duplicate": True})
            return self._json(409, {"error": "answer already set for this offer"})
        s["data"]["answer"] = {"offer_id": offer["id"], "sealed": body["sealed"]}
        session_save(s)
        return self._json(200, {"ok": True})

    # ----- sending PC endpoints (this PC only, with the session token) -----

    def _register(self):
        if not self._local():
            return self._json(403, {"error": "only the sending PC can start a session"})
        t = now()
        with LOCK:
            for (sid,) in q("SELECT sid FROM sessions"):
                run("INSERT OR REPLACE INTO replaced(sid, at) VALUES(?,?)", (sid, t))
            run("DELETE FROM sessions")
            sid, token = secrets.token_urlsafe(18), secrets.token_urlsafe(24)
            run("INSERT INTO sessions(sid, token_hash, created, seen, seq, rx_state, rx_seen, data) "
                "VALUES(?,?,?,?,0,'',0,'{}')", (sid, token_hash(token), t, t))
            log_event("info", "sending session started")
        return self._json(201, {"session_id": sid, "sender_token": token, "relay_id": RELAY_ID,
                                "lease_seconds": LEASE_SECONDS})

    def _sender(self, method, sid, action, body, query):
        if not self._local():
            return self._json(403, {"error": "only the sending PC can control a session"})
        if not SESSION_ID_RE.match(sid):
            return self._json(400, {"error": "bad session id"})
        token = self._token()
        t = now()
        with LOCK:
            s = session_get(sid)
            if s is None:
                return self._missing(sid)
            if not token or not hmac.compare_digest(s["token_hash"], token_hash(token)):
                return self._json(403, {"error": "bad sender token"})
            s["seen"] = t
            if action == "heartbeat" and method == "POST":
                session_save(s)
                return self._json(200, {"ok": True, "relay_id": RELAY_ID, "lease_seconds": LEASE_SECONDS,
                                        "receiver_state": s["rx_state"], "receiver_seen": s["rx_seen"]})
            if action == "stop" and method == "POST":
                run("DELETE FROM sessions WHERE sid=?", (sid,))
                log_event("info", "sending session stopped")
                return self._json(200, {"ok": True})
            if action == "pake" and method == "POST":
                b = body or {}
                if not (hexs(b.get("X"), 66) and hexs(b.get("salt"), 32)):
                    return self._json(400, {"error": "bad pairing start"})
                s["data"]["pake"] = {"X": b["X"], "salt": b["salt"], "attempts": 0, "locked": False, "reply": None}
                session_save(s)
                log_event("info", "pairing code issued")
                return self._json(200, {"ok": True})
            if action == "pake-reply" and method == "GET":
                pake = s["data"].get("pake") or {}
                session_save(s)
                return self._json(200, {"reply": pake.get("reply")})
            if action == "pake-result" and method == "POST":
                pake = s["data"].get("pake")
                if not pake:
                    return self._json(409, {"error": "no code is open"})
                if (body or {}).get("ok") is True:
                    pake["reply"] = None
                    pake["attempts"] = 0
                else:
                    pake["reply"] = None
                    pake["attempts"] += 1
                    if pake["attempts"] >= MAX_PIN_ATTEMPTS:
                        pake["locked"] = True
                        log_event("warn", "pairing code locked after repeated wrong codes")
                s["data"]["pake"] = pake
                session_save(s)
                return self._json(200, {"attempts": pake["attempts"], "locked": pake["locked"]})
            if action == "offer" and method == "POST":
                return self._store_offer(s, body or {})
            if action == "answer" and method == "GET":
                session_save(s)
                offer_id = (parse_qs(query).get("offer_id") or [""])[0]
                ans = s["data"].get("answer")
                if ans and ans["offer_id"] == offer_id:
                    return self._json(200, {"ready": True, "sealed": ans["sealed"]})
                return self._json(200, {"ready": False})
            if action == "resume" and method == "GET":
                session_save(s)
                return self._json(200, {"resume": s["data"].get("resume")})
            if action == "stats" and method == "POST":
                cache_set("stats:" + sid, (body or {}).get("stats", {}), 120)
                return self._json(200, {"ok": True})
        return self._json(404, {"error": "not found"})

    def _store_offer(self, s, b):             # call while holding LOCK
        offer_id, seq, kind, mode = b.get("offer_id"), b.get("seq"), b.get("kind"), b.get("mode")
        if not isinstance(offer_id, str) or not OFFER_ID_RE.match(offer_id):
            return self._json(400, {"error": "bad offer id"})
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            return self._json(400, {"error": "bad sequence number"})
        if kind not in ("fresh", "restart") or mode not in ("pin", "resume"):
            return self._json(400, {"error": "bad offer kind or mode"})
        if mode == "pin" and not hexs(b.get("cA"), 64):
            return self._json(400, {"error": "missing key confirmation"})
        if not valid_sealed(b.get("sealed")):
            return self._json(400, {"error": "bad sealed offer"})
        if seq <= s["seq"]:
            return self._json(409, {"error": "stale sequence number"})
        s["seq"] = seq
        s["data"]["offer"] = {"id": offer_id, "seq": seq, "kind": kind, "mode": mode,
                              "cA": b.get("cA"), "sealed": b["sealed"]}
        s["data"]["answer"] = None
        session_save(s)
        return self._json(200, {"ok": True, "seq": seq})


def hexs(value, length):
    return isinstance(value, str) and len(value) == length and all(c in "0123456789abcdef" for c in value)


def valid_sealed(sealed):
    return (isinstance(sealed, dict) and hexs(sealed.get("iv"), 24) and isinstance(sealed.get("ct"), str)
            and 0 < len(sealed["ct"]) <= MAX_PAYLOAD and len(sealed["ct"]) % 2 == 0
            and all(c in "0123456789abcdef" for c in sealed["ct"]))


def discover():                          # call while holding LOCK
    """The newest live sending session. It exists from the moment a code is shown, before any offer."""
    row = one("SELECT sid FROM sessions WHERE seen >= ? ORDER BY created DESC LIMIT 1", (now() - LEASE_SECONDS,))
    return row[0] if row else None


def health():
    with LOCK:
        live = one("SELECT COUNT(*) FROM sessions WHERE seen >= ?", (now() - LEASE_SECONDS,))[0]
        events = one("SELECT COUNT(*) FROM events")[0]
        cache_rows = one("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM cache")
    return {"ok": True, "protocol": PROTOCOL, "relay_id": RELAY_ID,
            "uptime_s": round(now() - STATS["started"], 1), "lag_ms": STATS["lag_ms"],
            "live_sessions": live, "events": events, "cache_entries": cache_rows[0],
            "cache_bytes": cache_rows[1], "rejected_connections": STATS["rejected"],
            "requests": STATS["requests"], "max_connections": MAX_CONNECTIONS}


def make_server():
    return PooledServer(("0.0.0.0", PORT), Handler)


def main():
    global DB, PORT, WARNINGS, PAGE
    if hasattr(signal, "SIGHUP"):
        # Closing the terminal must not stop a stream in progress. Stop the relay with Ctrl+C in its window.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="PeerStream relay (protocol %d)" % PROTOCOL)
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    PORT = args.port
    template = load_page(here)
    load_config(os.path.join(here, CONFIG_NAME))
    PAGE = {"receiver": render_page(template, "receiver"), "sender": render_page(template, "sender")}
    DB = open_db(os.path.join(here, DB_NAME))
    try:
        server = make_server()
    except OSError:
        print("PeerStream is already running on port %d, or another program uses that port." % PORT)
        print("Close the other PeerStream window (or press Ctrl+C in it), then start this again.")
        return 1
    with LOCK:
        log_event("info", "relay %s started on port %d" % (RELAY_ID, PORT))
    WARNINGS = platform_warnings()
    threading.Thread(target=janitor_loop, daemon=True).start()
    threading.Thread(target=watchdog_loop, daemon=True).start()
    print("PeerStream relay %s is running (protocol %d). Database: %s" % (RELAY_ID, PROTOCOL, DB_NAME))
    print("  Sending PC page:        http://localhost:%d/share" % PORT)
    addresses = lan_addresses()
    for ip in addresses:
        print("  Receiving PC page:      http://%s:%d/" % (ip, PORT))
    if not addresses:
        print("  No LAN address found. Check Wi-Fi or Ethernet.")
    for warning in WARNINGS:
        print("  WARNING: " + warning)
    try:
        with open("/etc/ufw/ufw.conf", encoding="utf-8") as f:
            ufw_conf = f.read()
    except OSError:
        ufw_conf = ""
    hint = ufw_hint(ufw_conf, addresses[0] if addresses else None, PORT)
    if hint:
        print(hint)
    print("Keep this window open while you stream. Press Ctrl+C to stop.")
    threading.Timer(1.0, open_sending_page, args=["http://localhost:%d/share" % PORT]).start()
    failures = []
    while True:
        try:
            server.serve_forever()
            return 0
        except KeyboardInterrupt:
            print("Stopped.")
            return 0
        except Exception as exc:              # unexpected failure in the server loop: restart it
            with LOCK:
                log_event("error", "server loop failed (%s); restarting" % type(exc).__name__)
            failures = [x for x in failures if time.time() - x < 300] + [time.time()]
            if len(failures) > 5:
                print("The server failed repeatedly. Stopping. See the database events for details.")
                return 1
            server.server_close()
            time.sleep(1)
            while True:                       # keep trying to rebind rather than exiting on a busy port
                try:
                    server = make_server()
                    break
                except OSError:
                    time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
