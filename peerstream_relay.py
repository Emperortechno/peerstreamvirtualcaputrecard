#!/usr/bin/env python3
"""
PeerStream relay, protocol 3.

Runs on the sending PC (Linux laptop or Windows). It serves the PeerStream page, keeps session
state in a local SQLite database (peerstream.db), runs an optional built-in zero-dependency
STUN (RFC 5389) + LAN-scoped TURN (RFC 5766) server, and passes encrypted pairing messages,
offers, and answers between devices. It never sees the PIN, session keys, or media.

  python3 peerstream_relay.py        (Linux: ./start_relay.sh   Windows: start_relay.bat)
"""

import argparse
import base64
import collections
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

try:
    import peerstream_stun_turn as builtin_ice
except ImportError:
    builtin_ice = None

try:
    import peerstream_tunnel
except ImportError:
    peerstream_tunnel = None

PROTOCOL = 3
PAGE_NAME = "peerstream_auto.html"
PEER_PAGE_NAME = "peerstream_peer.html"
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
DEFAULT_STUN_PORT = 3478
DEFAULT_ICE = []          # local only by default: no internet servers. Add STUN/TURN in peerstream_config.json.
RECEIVER_STATES = {"searching", "negotiating", "connecting", "connected", "disconnected", "paused", "failed", "need-restart"}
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
STOP_EVENT = threading.Event()
ACTIVE_SERVER = None
DB = None
RELAY_ID = secrets.token_hex(4).upper()
PAGE = {"receiver": b"", "sender": b""}
PEER_PAGE = b""
VENDOR_JS = ""
ICE_STATIC = DEFAULT_ICE
TURN = None
BUILTIN_STUN_TURN = None
CFG_BUILTIN_STUN = True
CFG_BUILTIN_TURN = True
CFG_STUN_PORT = DEFAULT_STUN_PORT
TUNNEL = None
CFG_TUNNEL_ENABLED = False
CFG_TUNNEL_TOKEN = ""
CFG_TUNNEL_HOSTNAME = ""
PEERJS_CFG = {"host": "0.peerjs.com", "port": 443, "path": "/", "secure": True}
WARNINGS = []
PORT = 8765
STATS = {"lag_ms": 0.0, "rejected": 0, "requests": 0, "started": time.time()}
PIN_HITS = collections.OrderedDict()   # ip -> recent GET timestamps (guarded by LOCK)
PEER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
PEER_TTL_SECONDS = 45
PEERS = {}                             # peer_id -> {peer_id, label, key, sharing, is_host, seen} (guarded by LOCK)
WARNINGS_CHECKED_AT = 0.0
WARNINGS_TTL_SECONDS = 15.0


def app_root():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def bundle_root():
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS
    return os.path.dirname(os.path.abspath(__file__))


class BodyTooLarge(ValueError):
    pass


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


def close_db():
    global DB
    with LOCK:
        if DB is not None:
            try:
                DB.execute("PRAGMA wal_checkpoint(PASSIVE)")
            except sqlite3.Error:
                pass
            try:
                DB.close()
            except sqlite3.Error:
                pass
            DB = None


def q(sql, args=()):
    return DB.execute(sql, args).fetchall()


def one(sql, args=()):
    rows = q(sql, args)
    return rows[0] if rows else None


def run(sql, args=()):
    DB.execute(sql, args)


def log_event(level, msg):          # call while holding LOCK
    if DB is None:
        return
    run("INSERT INTO events(ts, level, msg) VALUES(?,?,?)", (now(), level, msg))


def recent_events(limit=50):        # call while holding LOCK
    n = max(1, min(200, int(limit)))
    rows = q("SELECT id, ts, level, msg FROM events ORDER BY id DESC LIMIT ?", (n,))
    return [{"id": r[0], "ts": r[1], "level": r[2], "msg": r[3]} for r in reversed(rows)]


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
        for pid in list(PEERS):
            if t - PEERS[pid]["seen"] > PEER_TTL_SECONDS:
                del PEERS[pid]
        while len(PIN_HITS) > 1000:
            PIN_HITS.popitem(last=False)


def janitor_loop():
    while not STOP_EVENT.wait(JANITOR_SECONDS):
        try:
            janitor_pass()
        except sqlite3.Error:
            pass


def watchdog_loop():
    while not STOP_EVENT.is_set():
        started = time.monotonic()
        if STOP_EVENT.wait(WATCHDOG_SECONDS):
            break
        lag = max(0.0, time.monotonic() - started - WATCHDOG_SECONDS)
        STATS["lag_ms"] = round(lag * 1000, 1)
        if lag > LAG_WARN_SECONDS:
            with LOCK:
                log_event("warn", "relay scheduling stalled for %.1f s" % lag)


# ----- configuration, STUN/TURN, page, network -------------------------------------

def load_config(path):
    global ICE_STATIC, TURN, CFG_BUILTIN_STUN, CFG_BUILTIN_TURN, CFG_STUN_PORT
    global CFG_TUNNEL_ENABLED, CFG_TUNNEL_TOKEN, CFG_TUNNEL_HOSTNAME, PEERJS_CFG
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            raise ValueError("config must be a JSON object")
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
        if "builtin_stun" in cfg:
            if not isinstance(cfg["builtin_stun"], bool):
                raise ValueError('"builtin_stun" must be true or false')
            CFG_BUILTIN_STUN = cfg["builtin_stun"]
        if "builtin_turn" in cfg:
            if not isinstance(cfg["builtin_turn"], bool):
                raise ValueError('"builtin_turn" must be true or false')
            CFG_BUILTIN_TURN = cfg["builtin_turn"]
        if "stun_port" in cfg:
            sp = cfg["stun_port"]
            if not isinstance(sp, int) or isinstance(sp, bool) or not (0 <= sp <= 65535):
                raise ValueError('"stun_port" must be an integer between 0 and 65535')
            CFG_STUN_PORT = sp
        if "cloudflare_tunnel" in cfg:
            ct = cfg["cloudflare_tunnel"]
            if not isinstance(ct, dict):
                raise ValueError('"cloudflare_tunnel" must be a JSON object')
            if "enabled" in ct:
                if not isinstance(ct["enabled"], bool):
                    raise ValueError('"cloudflare_tunnel.enabled" must be true or false')
                CFG_TUNNEL_ENABLED = ct["enabled"]
            if "token" in ct:
                if not isinstance(ct["token"], str):
                    raise ValueError('"cloudflare_tunnel.token" must be a string')
                CFG_TUNNEL_TOKEN = ct["token"].strip()
            if "hostname" in ct:
                if not isinstance(ct["hostname"], str):
                    raise ValueError('"cloudflare_tunnel.hostname" must be a string')
                CFG_TUNNEL_HOSTNAME = ct["hostname"].strip()
        if "peerjs" in cfg:
            pj = cfg["peerjs"]
            if not isinstance(pj, dict):
                raise ValueError('"peerjs" must be a JSON object')
            merged = dict(PEERJS_CFG)
            if "host" in pj:
                if not isinstance(pj["host"], str) or not pj["host"].strip():
                    raise ValueError('"peerjs.host" must be a non-empty string')
                merged["host"] = pj["host"].strip()
            if "port" in pj:
                pp = pj["port"]
                if not isinstance(pp, int) or isinstance(pp, bool) or not (1 <= pp <= 65535):
                    raise ValueError('"peerjs.port" must be an integer between 1 and 65535')
                merged["port"] = pp
            if "path" in pj:
                if not isinstance(pj["path"], str):
                    raise ValueError('"peerjs.path" must be a string')
                merged["path"] = pj["path"].strip() or "/"
            if "secure" in pj:
                if not isinstance(pj["secure"], bool):
                    raise ValueError('"peerjs.secure" must be true or false')
                merged["secure"] = pj["secure"]
            PEERJS_CFG = merged
        ICE_STATIC = servers
    except (OSError, ValueError) as exc:
        raise SystemExit("%s is not valid: %s" % (CONFIG_NAME, exc))


def start_builtin_stun_turn(enable_stun, enable_turn, stun_port):
    global BUILTIN_STUN_TURN
    if not (enable_stun or enable_turn):
        return None
    if TURN is not None:
        # External coturn is configured; only run built-in STUN if requested
        if not enable_stun:
            return None
        enable_turn = False
    if builtin_ice is None:
        return None

    def primary_ip():
        addrs = lan_addresses()
        return addrs[0] if addrs else "127.0.0.1"

    try:
        srv = builtin_ice.LocalStunTurnServer(
            bind_host="0.0.0.0",
            port=stun_port,
            enable_turn=enable_turn,
            advertised_ip_fn=primary_ip,
        ).start()
        BUILTIN_STUN_TURN = srv
        return srv
    except OSError as exc:
        with LOCK:
            log_event("warn", "built-in STUN/TURN could not start: %s" % exc)
        return None


def stop_builtin_stun_turn():
    global BUILTIN_STUN_TURN
    if BUILTIN_STUN_TURN is not None:
        BUILTIN_STUN_TURN.stop()
        BUILTIN_STUN_TURN = None


def tunnel_status():
    if TUNNEL is not None:
        return TUNNEL.status()
    hint = peerstream_tunnel.install_hint() if peerstream_tunnel is not None else "install cloudflared"
    installed = bool(peerstream_tunnel is not None and peerstream_tunnel.find_cloudflared())
    return {
        "enabled": False, "installed": installed, "running": False,
        "mode": "named" if CFG_TUNNEL_TOKEN else "quick",
        "url": None, "peer_url": None, "clean_url": None,
        "error": None, "install_hint": hint,
    }


def _on_tunnel_url(url):
    print("  Cloudflare Tunnel (two-way): %s/peer" % url)
    print("  Cloudflare Clean Feed (OBS): %s/peer?clean=1" % url)
    sys.stdout.flush()


def _on_tunnel_log(level, msg):
    with LOCK:
        log_event(level, msg)


def start_tunnel(token="", hostname=""):
    global TUNNEL
    if peerstream_tunnel is None:
        return {"enabled": False, "installed": False, "running": False, "mode": "quick",
                "url": None, "peer_url": None, "clean_url": None,
                "error": "peerstream_tunnel.py is missing", "install_hint": "restore peerstream_tunnel.py"}
    eff_token = (token or CFG_TUNNEL_TOKEN or "").strip()
    eff_hostname = (hostname or CFG_TUNNEL_HOSTNAME or "").strip()
    if TUNNEL is not None and TUNNEL.running:
        return TUNNEL.status()
    TUNNEL = peerstream_tunnel.CloudflareTunnelManager(
        PORT, token=eff_token, hostname=eff_hostname,
        on_url=_on_tunnel_url, on_log=_on_tunnel_log,
    )
    TUNNEL.start()
    return TUNNEL.status()


def stop_tunnel():
    global TUNNEL
    if TUNNEL is not None:
        TUNNEL.stop()
    return tunnel_status()


def ice_host_for_request(host_header, client_ip):
    """Pick the reachable IP the requesting browser should use for built-in STUN/TURN."""
    addrs = lan_addresses()
    preferred = addrs[0] if addrs else "127.0.0.1"
    if host_header:
        host = host_header.split(":", 1)[0].strip("[]")
        if host.lower() == "localhost" or host == "127.0.0.1":
            # Prefer the LAN IP if available so sender/receiver host candidates match cleanly
            return preferred
        try:
            ip = ipaddress.IPv4Address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return host
        except ValueError:
            pass
    if client_ip in LOOPBACK:
        return preferred
    return preferred


def ice_for_client(host_ip=None):
    """Static servers plus built-in or external short-lived TURN login (coturn REST-API style)."""
    servers = list(ICE_STATIC)
    if BUILTIN_STUN_TURN and BUILTIN_STUN_TURN.running:
        target = host_ip
        if not target:
            addrs = lan_addresses()
            target = addrs[0] if addrs else "127.0.0.1"
        servers.extend(BUILTIN_STUN_TURN.ice_servers(target))
    if TURN:
        user = "%d:peerstream" % (int(now()) + TURN["ttl"])
        cred = base64.b64encode(hmac.new(TURN["secret"].encode(), user.encode(), hashlib.sha1).digest()).decode()
        servers.append({"urls": TURN["urls"], "username": user, "credential": cred})
    return servers


def stun_turn_status():
    if BUILTIN_STUN_TURN and BUILTIN_STUN_TURN.running:
        st = BUILTIN_STUN_TURN.status()
        st["mode"] = "external-turn+builtin-stun" if TURN else "builtin"
        st["external_turn"] = TURN is not None
        return st
    if TURN is not None:
        return {
            "running": False, "mode": "external-turn", "external_turn": True,
            "stun_port": None, "turn_enabled": True, "turn_udp_port": None, "turn_tcp_port": None,
            "active_allocations": 0, "bytes_relayed": 0,
        }
    return {
        "running": False, "mode": "disabled", "external_turn": False,
        "stun_port": None, "turn_enabled": False, "turn_udp_port": None, "turn_tcp_port": None,
        "active_allocations": 0, "bytes_relayed": 0,
    }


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


def load_peer_page(folder):
    path = os.path.join(folder, PEER_PAGE_NAME)
    if not os.path.isfile(path):
        return b""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().encode("utf-8")
    except OSError:
        return b""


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


def ufw_hint(conf_text, lan_ip, port, stun_port=None):
    """Firewall guidance when UFW is enabled, limited to the local subnet. Returns text or None."""
    if not conf_text or not lan_ip or not re.search(r"^ENABLED=yes", conf_text, re.M):
        return None
    subnet = ".".join(lan_ip.split(".")[:3]) + ".0/24"
    lines = [
        "UFW firewall is on. To let the other PC connect, allow only your local network (not the internet):",
        "    sudo ufw allow from %s to any port %d proto tcp" % (subnet, port),
    ]
    if stun_port:
        lines.append("    sudo ufw allow from %s to any port %d proto tcp" % (subnet, stun_port))
    lines.append("    sudo ufw allow from %s to any proto udp" % subnet)
    return "\n".join(lines)


def firewalld_hint(active_text, lan_ip, port, stun_port=None):
    """Firewall guidance when firewalld is active, limited to the local subnet. Returns text or None."""
    if not active_text or not lan_ip or active_text.strip() != "running":
        return None
    subnet = ".".join(lan_ip.split(".")[:3]) + ".0/24"
    rules = [
        "firewalld is active. To let the other PC connect on your local network only:",
        "    sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"%s\" port port=\"%d\" protocol=\"tcp\" accept'" % (subnet, port),
    ]
    if stun_port:
        rules.append("    sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"%s\" port port=\"%d\" protocol=\"tcp\" accept'" % (subnet, stun_port))
    rules.append("    sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"%s\" protocol=\"udp\" accept'" % subnet)
    rules.append("    sudo firewall-cmd --reload")
    return "\n".join(rules)


def platform_warnings():
    warnings = []
    if os.name == "nt":
        # Match the active network profile by the actual outgoing LAN IP (avoids virtual/WSL adapters).
        addrs = lan_addresses()
        primary_ip = addrs[0] if addrs else ""
        if primary_ip:
            cat = run_powershell(
                "$ip = Get-NetIPAddress -IPAddress '%s' -ErrorAction SilentlyContinue | Select-Object -First 1; "
                "if ($ip) { (Get-NetConnectionProfile -InterfaceIndex $ip.InterfaceIndex -ErrorAction SilentlyContinue).NetworkCategory }"
                % primary_ip
            )
        else:
            cat = ""
        if not cat:
            cat = run_powershell(
                "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                "Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; "
                "if ($r) { (Get-NetConnectionProfile -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue).NetworkCategory }"
            )
        if cat.strip().lower() == "public":
            warnings.append("Your active network is set to Public. Set it to Private in Windows Settings so the other PC can reach this PC.")

        # Check Windows Firewall for missing Private inbound rules on HTTP (8765) / STUN-TURN (3478)
        fw_out = run_powershell(
            "$rules = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Profile -match 'Private|Any' }; "
            "$has8765 = $false; $has3478u = $false; $has3478t = $false; "
            "foreach ($r in $rules) { "
            "  $p = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue; "
            "  if ($p.Protocol -eq 'TCP' -and ($p.LocalPort -contains '%d' -or $p.LocalPort -eq 'Any')) { "
            "    if ($r.DisplayName -match 'PeerStream' -or $p.LocalPort -contains '%d') { $has8765 = $true } "
            "  } "
            "  if ($p.Protocol -eq 'UDP' -and ($p.LocalPort -contains '%d' -or $p.LocalPort -eq 'Any')) { "
            "    if ($r.DisplayName -match 'PeerStream' -or $p.LocalPort -contains '%d') { $has3478u = $true } "
            "  } "
            "  if ($p.Protocol -eq 'TCP' -and ($p.LocalPort -contains '%d' -or $p.LocalPort -eq 'Any')) { "
            "    if ($r.DisplayName -match 'PeerStream' -or $p.LocalPort -contains '%d') { $has3478t = $true } "
            "  } "
            "}; "
            "\"8765=$has8765;3478u=$has3478u;3478t=$has3478t\""
            % (PORT, PORT, CFG_STUN_PORT, CFG_STUN_PORT, CFG_STUN_PORT, CFG_STUN_PORT)
        )
        if fw_out and ("8765=False" in fw_out or "3478u=False" in fw_out or "3478t=False" in fw_out):
            warnings.append(
                "Windows Firewall is missing Private inbound rules for PeerStream (TCP %d / STUN-TURN %d). "
                "Run fix_firewall_windows.bat as Administrator on both PCs." % (PORT, CFG_STUN_PORT)
            )

        route = run_powershell(
            "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
            "Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1 | "
            "Get-NetAdapter -ErrorAction SilentlyContinue).InterfaceDescription"
        )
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
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            pass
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
        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            if body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    def _json(self, status, obj):
        self._send(status, json.dumps(obj).encode("utf-8"), "application/json")

    def _local(self):
        if self.client_address[0] not in LOOPBACK:
            return False
        # Requests arriving through Cloudflare Tunnel originate from 127.0.0.1 locally,
        # so treat any request carrying proxy/tunnel headers as remote.
        if self.headers.get("Cf-Connecting-Ip") or self.headers.get("Cf-Ray") or self.headers.get("X-Forwarded-For"):
            return False
        return True

    def _body(self):
        length = self.headers.get("Content-Length")
        if length is None:
            raise ValueError("Content-Length is required")
        n = int(length)
        if n < 0:
            raise ValueError("invalid Content-Length")
        if n > MAX_BODY:
            raise BodyTooLarge("body too large")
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
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if path in ("/", "/receiver"):
            return self._send(200, PAGE["receiver"], "text/html; charset=utf-8")
        if path in ("/peer", "/virtual"):
            if not PEER_PAGE:
                return self._json(404, {"error": "Two-way PeerJS page (%s) not found." % PEER_PAGE_NAME})
            return self._send(200, PEER_PAGE, "text/html; charset=utf-8")
        if path == "/share":
            if not self._local():
                return self._json(403, {"error": "The sender page opens only on the sending PC (http://localhost:%d/share)." % PORT})
            return self._send(200, PAGE["sender"], "text/html; charset=utf-8")
        if path == "/api/health":
            return self._json(200, health())
        if path == "/api/info":
            refresh_warnings_if_stale()
            host_ip = ice_host_for_request(self.headers.get("Host", ""), self.client_address[0])
            return self._json(200, {
                "protocol": PROTOCOL, "relay_id": RELAY_ID, "port": PORT,
                "is_local": self._local(),
                "addresses": lan_addresses(), "ice_servers": ice_for_client(host_ip),
                "stun_turn": stun_turn_status(),
                "tunnel": tunnel_status(),
                "peerjs": PEERJS_CFG,
                "lease_seconds": LEASE_SECONDS, "warnings": WARNINGS,
            })
        if path == "/api/discover":
            with LOCK:
                return self._json(200, {"session_id": discover(), "relay_id": RELAY_ID})
        if path == "/api/peer/discover":
            t = now()
            with LOCK:
                for pid in list(PEERS):
                    if t - PEERS[pid]["seen"] > PEER_TTL_SECONDS:
                        del PEERS[pid]
                live_peers = sorted(PEERS.values(), key=lambda p: (not p["is_host"], -p["seen"]))
                host = next((p for p in live_peers if p["is_host"]), None)
                return self._json(200, {
                    "relay_id": RELAY_ID,
                    "is_local": self._local(),
                    "host": host,
                    "peers": [{"peer_id": p["peer_id"], "label": p["label"], "sharing": p["sharing"], "is_host": p["is_host"]} for p in live_peers],
                })
        if path == "/api/sender/events":
            if not self._local():
                return self._json(403, {"error": "only the sending PC can read relay events"})
            qs = parse_qs(url.query)
            try:
                limit = int((qs.get("limit") or ["50"])[0])
            except ValueError:
                limit = 50
            with LOCK:
                return self._json(200, {"events": recent_events(limit)})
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
        except BodyTooLarge as exc:
            return self._json(413, {"error": str(exc)})
        except (ValueError, json.JSONDecodeError) as exc:
            return self._json(400, {"error": "invalid request body: %s" % exc})
        if url.path == "/api/sender/sessions":
            return self._register()
        if url.path == "/api/tunnel/start":
            if not self._local():
                return self._json(403, {"error": "only the host PC can start the Cloudflare Tunnel"})
            st = start_tunnel(str(body.get("token") or ""), str(body.get("hostname") or ""))
            return self._json(200 if st.get("running") or not st.get("error") else 503, st)
        if url.path == "/api/tunnel/stop":
            if not self._local():
                return self._json(403, {"error": "only the host PC can stop the Cloudflare Tunnel"})
            return self._json(200, stop_tunnel())
        if url.path == "/api/peer/announce":
            return self._peer_announce(body)
        if len(parts) == 4 and parts[:2] == ["api", "sessions"]:
            return self._open("POST", parts[2], parts[3], body, url.query)
        if len(parts) == 5 and parts[:3] == ["api", "sender", "sessions"]:
            return self._sender("POST", parts[3], parts[4], body, url.query)
        return self._json(404, {"error": "not found"})

    # ----- two-way PeerJS auto-discovery -----

    def _peer_announce(self, body):
        body = body or {}
        peer_id = str(body.get("peer_id") or "").strip()
        if not PEER_ID_RE.match(peer_id):
            return self._json(400, {"error": "bad peer id"})
        label = str(body.get("label") or peer_id).strip()[:64]
        key = str(body.get("key") or "").strip()[:64]
        sharing = bool(body.get("sharing", False))
        # Only a true loopback (non-proxied) browser can register as the host PC.
        is_host = bool(self._local() and body.get("is_host", True))
        t = now()
        with LOCK:
            for pid in list(PEERS):
                if t - PEERS[pid]["seen"] > PEER_TTL_SECONDS:
                    del PEERS[pid]
            if is_host:
                for p in PEERS.values():
                    if p["peer_id"] != peer_id:
                        p["is_host"] = False
            PEERS[peer_id] = {
                "peer_id": peer_id,
                "label": label,
                "key": key,
                "sharing": sharing,
                "is_host": is_host,
                "seen": t,
            }
            if len(PEERS) > 32:
                oldest = min(PEERS.values(), key=lambda p: p["seen"])["peer_id"]
                del PEERS[oldest]
        return self._json(200, {"ok": True, "is_host": is_host, "relay_id": RELAY_ID})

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
                                        "max_attempts": MAX_PIN_ATTEMPTS, "locked": pake["locked"]})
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
                                        "receiver_state": s["rx_state"], "receiver_seen": s["rx_seen"],
                                        "stun_turn": stun_turn_status()})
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
                    log_event("info", "receiving PC paired successfully")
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
            if action == "stats":
                if method == "POST":
                    cache_set("stats:" + sid, (body or {}).get("stats", {}), 120)
                    return self._json(200, {"ok": True})
                if method == "GET":
                    session_save(s)
                    return self._json(200, {"stats": cache_get("stats:" + sid) or {}})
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
    return {
        "ok": True, "protocol": PROTOCOL, "relay_id": RELAY_ID,
        "uptime_s": round(now() - STATS["started"], 1), "lag_ms": STATS["lag_ms"],
        "live_sessions": live, "events": events, "cache_entries": cache_rows[0],
        "cache_bytes": cache_rows[1], "rejected_connections": STATS["rejected"],
        "requests": STATS["requests"], "max_connections": MAX_CONNECTIONS,
        "stun_turn": stun_turn_status(),
        "tunnel": tunnel_status(),
    }


def make_server(bind_host="0.0.0.0"):
    return PooledServer((bind_host, PORT), Handler)


def print_linux_firewall_hints(lan_ip, port, stun_port):
    if not sys.platform.startswith("linux"):
        return
    try:
        with open("/etc/ufw/ufw.conf", encoding="utf-8") as f:
            ufw_conf = f.read()
    except OSError:
        ufw_conf = ""
    hint = ufw_hint(ufw_conf, lan_ip, port, stun_port=stun_port)
    if hint:
        print(hint)
    try:
        fw_out = subprocess.run(["firewall-cmd", "--state"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        fw_out = ""
    fhint = firewalld_hint(fw_out, lan_ip, port, stun_port=stun_port)
    if fhint:
        print(fhint)


def refresh_warnings_if_stale():
    global WARNINGS_CHECKED_AT
    t = time.monotonic()
    if t - WARNINGS_CHECKED_AT < WARNINGS_TTL_SECONDS:
        return
    WARNINGS_CHECKED_AT = t
    threading.Thread(target=load_warnings_async, daemon=True).start()


def load_warnings_async():
    global WARNINGS, WARNINGS_CHECKED_AT
    WARNINGS_CHECKED_AT = time.monotonic()
    try:
        found = platform_warnings()
    except Exception:
        found = []
    with LOCK:
        if found != WARNINGS:
            WARNINGS = found
            for warning in found:
                log_event("warn", warning)
    for warning in found:
        print("  WARNING: " + warning)


def main():
    global DB, PORT, WARNINGS, PAGE, PEER_PAGE, ACTIVE_SERVER
    STOP_EVENT.clear()
    if hasattr(signal, "SIGHUP"):
        # Closing the terminal must not stop a stream in progress. Stop the relay with Ctrl+C in its window.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    here = app_root()
    assets = bundle_root()
    ap = argparse.ArgumentParser(description="PeerStream relay (protocol %d)" % PROTOCOL)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--db", default=None, help="Path to SQLite database (default: peerstream.db)")
    ap.add_argument("--stun-port", type=int, default=None, help="UDP/TCP port for built-in STUN/TURN (default: 3478)")
    ap.add_argument("--no-stun", action="store_true", help="Disable built-in STUN server")
    ap.add_argument("--no-turn", action="store_true", help="Disable built-in TURN server")
    ap.add_argument("--tunnel", action="store_true", help="Start a Cloudflare Quick Tunnel for HTTPS access")
    ap.add_argument("--no-tunnel", action="store_true", help="Disable Cloudflare Tunnel even if enabled in config")
    ap.add_argument("--tunnel-token", default=None, help="Cloudflare Named Tunnel token")
    ap.add_argument("--tunnel-hostname", default=None, help="Public HTTPS hostname for Named Tunnel")
    ap.add_argument("--mode", choices=["classic", "peer"], default=None, help="Page to open automatically (classic=/share, peer=/peer)")
    ap.add_argument("--no-open", action="store_true", help="Do not open the sending page in a browser")
    args = ap.parse_args()

    PORT = args.port
    template = load_page(assets)
    load_config(os.path.join(here, CONFIG_NAME))
    PAGE = {"receiver": render_page(template, "receiver"), "sender": render_page(template, "sender")}
    PEER_PAGE = load_peer_page(assets)
    db_path = args.db if args.db else os.path.join(here, DB_NAME)
    DB = open_db(db_path)

    try:
        server = make_server(args.host)
        ACTIVE_SERVER = server
    except OSError:
        close_db()
        print("PeerStream is already running on port %d, or another program uses that port." % PORT)
        print("Close the other PeerStream window (or press Ctrl+C in it), then start this again.")
        return 1

    enable_stun = CFG_BUILTIN_STUN and not args.no_stun
    enable_turn = CFG_BUILTIN_TURN and not args.no_turn
    stun_port = CFG_STUN_PORT if args.stun_port is None else args.stun_port
    st_srv = start_builtin_stun_turn(enable_stun, enable_turn, stun_port)

    want_tunnel = (args.tunnel or bool(args.tunnel_token) or CFG_TUNNEL_ENABLED) and not args.no_tunnel
    if os.environ.get("PEERSTREAM_NO_TUNNEL") == "1":
        want_tunnel = False
    if want_tunnel:
        st = start_tunnel(args.tunnel_token or "", args.tunnel_hostname or "")
        if st.get("error"):
            print("  Cloudflare Tunnel:      %s" % st["error"])

    def handle_sigterm(signum, frame):
        STOP_EVENT.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle_sigterm)

    with LOCK:
        log_event("info", "relay %s started on port %d" % (RELAY_ID, PORT))
        if st_srv and st_srv.running:
            mode = "STUN+TURN" if st_srv.enable_turn else "STUN"
            log_event("info", "built-in %s listening on UDP %d%s" % (
                mode, st_srv.port, (" / TCP %d" % st_srv.tcp_port) if st_srv.tcp_port else ""))
        elif TURN is not None:
            log_event("info", "external TURN server configured")

    WARNINGS = []
    threading.Thread(target=load_warnings_async, daemon=True).start()
    threading.Thread(target=janitor_loop, daemon=True).start()
    threading.Thread(target=watchdog_loop, daemon=True).start()

    print("PeerStream relay %s is running (protocol %d). Database: %s" % (RELAY_ID, PROTOCOL, os.path.basename(db_path)))
    print("  Sending PC page:        http://localhost:%d/share" % PORT)
    if PEER_PAGE:
        print("  Two-Way PeerJS page:    http://localhost:%d/peer" % PORT)
    addresses = lan_addresses()
    for ip in addresses:
        print("  Receiving PC page:      http://%s:%d/" % (ip, PORT))
        print("  Meld/OBS clean feed:    http://%s:%d/?clean=1" % (ip, PORT))
        if PEER_PAGE:
            print("  Two-Way PeerJS (LAN):   http://%s:%d/peer" % (ip, PORT))
    if not addresses:
        print("  No LAN address found. Check Wi-Fi or Ethernet.")
    if st_srv and st_srv.running:
        print("  Built-in STUN (UDP):    port %d (local LAN only)" % st_srv.port)
        if st_srv.enable_turn:
            print("  Built-in TURN (relay):  UDP %d / TCP %d (authenticated, LAN peers only)" % (st_srv.port, st_srv.tcp_port))
    elif TURN is not None:
        print("  External TURN:          configured via %s" % CONFIG_NAME)
    elif builtin_ice is None and (enable_stun or enable_turn):
        print("  Built-in STUN/TURN:     peerstream_stun_turn.py not found (direct LAN only)")
    print_linux_firewall_hints(addresses[0] if addresses else None, PORT, st_srv.port if (st_srv and st_srv.running) else None)
    print("Keep this window open while you stream. Press Ctrl+C to stop.")

    open_mode = args.mode or ("peer" if (want_tunnel and PEER_PAGE) else "classic")
    open_url = "http://localhost:%d/%s" % (PORT, "peer" if (open_mode == "peer" and PEER_PAGE) else "share")
    no_open = args.no_open or os.environ.get("PEERSTREAM_NO_OPEN") == "1"
    if not no_open:
        threading.Timer(1.0, open_sending_page, args=[open_url]).start()

    failures = []
    try:
        while not STOP_EVENT.is_set():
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
                while not STOP_EVENT.is_set():     # keep trying to rebind rather than exiting on a busy port
                    try:
                        server = make_server(args.host)
                        break
                    except OSError:
                        time.sleep(2)
        return 0
    finally:
        STOP_EVENT.set()
        ACTIVE_SERVER = None
        stop_tunnel()
        stop_builtin_stun_turn()
        try:
            server.server_close()
        except OSError:
            pass
        close_db()


if __name__ == "__main__":
    sys.exit(main())
