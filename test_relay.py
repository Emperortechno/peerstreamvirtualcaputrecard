"""Relay tests for protocol 3 (standard library only).

Run from the project folder:  python3 tests/test_relay.py -v
"""
import base64
import hashlib
import hmac
import http.client
import importlib.util
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RELAY = os.path.join(ROOT, "peerstream_relay.py")
PAGE = "peerstream_auto.html"
HEX = "0123456789abcdef"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        ip = s.getsockname()[0]
        return None if ip.startswith("127.") else ip
    except OSError:
        return None
    finally:
        s.close()


def call(port, method, path, body=None, headers=None, host="127.0.0.1", timeout=10):
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    res = conn.getresponse()
    raw = res.read()
    conn.close()
    if "json" in res.getheader("Content-Type", ""):
        return res.status, json.loads(raw or b"{}")
    return res.status, raw


def hx(n, ch="a"):
    return (ch * n)[:n]


def sealed(n=64):
    return {"iv": hx(24, "b"), "ct": hx(n, "c")}


class Relay:
    def __init__(self, folder=ROOT, script=RELAY, port=None, lease=2, env=None):
        self.folder, self.script = folder, script
        self.port = port or free_port()
        self.lease = lease
        self.env = env or {}
        self.proc = None

    def start(self):
        env = dict(os.environ, PYTHONUNBUFFERED="1", PEERSTREAM_LEASE_SECONDS=str(self.lease), **self.env)
        self.proc = subprocess.Popen([sys.executable, self.script, "--port", str(self.port)],
                                     cwd=self.folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        end = time.time() + 15
        while time.time() < end:
            if self.proc.poll() is not None:
                raise RuntimeError("relay exited: " + self.output())
            try:
                if call(self.port, "GET", "/api/health")[0] == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.1)
        self.stop()
        raise RuntimeError("relay did not start")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.proc and self.proc.stdout:
            self.proc.stdout.close()

    def output(self):
        if self.proc and self.proc.poll() is not None and self.proc.stdout:
            return (self.proc.stdout.read() or b"").decode("utf-8", "replace")
        return ""


def start_sender(port):
    _, body = call(port, "POST", "/api/sender/sessions", {})
    return body["session_id"], body["sender_token"]


class PageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = Relay().start()
        cls.port = cls.relay.port

    @classmethod
    def tearDownClass(cls):
        cls.relay.stop()

    def test_receiver_page_has_no_capture_code_and_sender_page_is_local_only(self):
        for path in ("/", "/receiver", "/?mode=share"):
            status, html = call(self.port, "GET", path)
            self.assertEqual(status, 200, path)
            self.assertNotIn(b"getDisplayMedia", html, path)
            self.assertNotIn(b'id="set-fps"', html, path)
        status, html = call(self.port, "GET", "/share")
        self.assertEqual(status, 200)
        self.assertIn(b"getDisplayMedia", html)
        self.assertIn(b'content="3"', html)
        self.assertIn(b"PSCrypto", html, "the crypto library is served locally, inline")
        ip = lan_ip()
        if ip:
            self.assertEqual(call(self.port, "GET", "/share", host=ip)[0], 403)

    def test_info_reports_protocol_and_no_secrets(self):
        status, info = call(self.port, "GET", "/api/info")
        self.assertEqual((status, info["protocol"]), (200, 3))
        self.assertIsInstance(info["ice_servers"], list)


class SessionFlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = Relay().start()
        cls.port = cls.relay.port

    @classmethod
    def tearDownClass(cls):
        cls.relay.stop()

    def test_discovery_sees_the_session_before_any_offer(self):
        sid, tok = start_sender(self.port)
        self.assertEqual(call(self.port, "GET", "/api/discover")[1]["session_id"], sid)
        status, _ = call(self.port, "POST", "/api/sender/sessions/%s/pake" % sid,
                         {"X": hx(66, "2"), "salt": hx(32, "3")}, {"X-PeerStream-Token": tok})
        self.assertEqual(status, 200)

    def test_pairing_messages_flow_and_codes_lock_after_five_wrong_attempts(self):
        sid, tok = start_sender(self.port)
        auth = {"X-PeerStream-Token": tok}
        call(self.port, "POST", "/api/sender/sessions/%s/pake" % sid, {"X": hx(66, "2"), "salt": hx(32, "3")}, auth)
        status, pake = call(self.port, "GET", "/api/sessions/%s/pake" % sid)
        self.assertEqual((status, pake["X"], pake["locked"]), (200, hx(66, "2"), False))
        self.assertEqual(call(self.port, "POST", "/api/sessions/%s/pake-reply" % sid,
                              {"Y": hx(66, "4"), "cB": hx(64, "5")})[0], 200)
        reply = call(self.port, "GET", "/api/sender/sessions/%s/pake-reply" % sid, headers=auth)[1]["reply"]
        self.assertEqual(reply["Y"], hx(66, "4"))
        for _ in range(4):
            call(self.port, "POST", "/api/sender/sessions/%s/pake-result" % sid, {"ok": False}, auth)
        status, res = call(self.port, "POST", "/api/sender/sessions/%s/pake-result" % sid, {"ok": False}, auth)
        self.assertEqual((res["attempts"], res["locked"]), (5, True))
        self.assertTrue(call(self.port, "GET", "/api/sessions/%s/pake" % sid)[1]["locked"])
        self.assertEqual(call(self.port, "POST", "/api/sessions/%s/pake-reply" % sid,
                              {"Y": hx(66, "4"), "cB": hx(64, "5")})[0], 409, "a locked code takes no more replies")
        call(self.port, "POST", "/api/sender/sessions/%s/pake" % sid, {"X": hx(66, "6"), "salt": hx(32, "7")}, auth)
        self.assertFalse(call(self.port, "GET", "/api/sessions/%s/pake" % sid)[1]["locked"], "a new code clears the lock")

    def test_offers_must_be_sealed_and_sequence_numbers_must_increase(self):
        sid, tok = start_sender(self.port)
        auth = {"X-PeerStream-Token": tok}
        base = {"offer_id": "offerAAA1", "seq": 1, "kind": "fresh", "mode": "pin", "cA": hx(64, "d"), "sealed": sealed()}
        self.assertEqual(call(self.port, "POST", "/api/sender/sessions/%s/offer" % sid, base, auth)[0], 200)
        self.assertEqual(call(self.port, "POST", "/api/sender/sessions/%s/offer" % sid,
                              dict(base, offer_id="offerBBB2", seq=1), auth)[0], 409)
        self.assertEqual(call(self.port, "POST", "/api/sender/sessions/%s/offer" % sid,
                              {"offer_id": "offerCCC3", "seq": 2, "kind": "fresh", "mode": "pin", "sealed": sealed()}, auth)[0], 400,
                         "a pin offer needs the key confirmation")
        self.assertEqual(call(self.port, "POST", "/api/sender/sessions/%s/offer" % sid,
                              {"offer_id": "offerDDD4", "seq": 3, "kind": "fresh", "mode": "pin", "cA": hx(64, "d"),
                               "sealed": {"iv": "short", "ct": "zz"}}, auth)[0], 400)
        status, offer = call(self.port, "GET", "/api/sessions/%s/offer" % sid)
        self.assertEqual(offer["offer"]["id"], "offerAAA1")
        self.assertNotIn(tok, json.dumps(offer), "receivers never see the sender token")

    def test_answers_must_match_the_current_offer_and_are_idempotent(self):
        sid, tok = start_sender(self.port)
        auth = {"X-PeerStream-Token": tok}
        call(self.port, "POST", "/api/sender/sessions/%s/offer" % sid,
             {"offer_id": "offerEEE5", "seq": 1, "kind": "fresh", "mode": "resume", "sealed": sealed()}, auth)
        self.assertEqual(call(self.port, "POST", "/api/sessions/%s/answer" % sid,
                              {"offer_id": "stale000", "sealed": sealed()})[0], 409)
        self.assertEqual(call(self.port, "POST", "/api/sessions/%s/answer" % sid,
                              {"offer_id": "offerEEE5", "sealed": sealed(96)})[0], 200)
        status, dup = call(self.port, "POST", "/api/sessions/%s/answer" % sid,
                           {"offer_id": "offerEEE5", "sealed": sealed(96)})
        self.assertEqual((status, dup.get("duplicate")), (200, True))
        self.assertEqual(call(self.port, "POST", "/api/sessions/%s/answer" % sid,
                              {"offer_id": "offerEEE5", "sealed": sealed(128)})[0], 409)
        status, got = call(self.port, "GET", "/api/sender/sessions/%s/answer?offer_id=offerEEE5" % sid, headers=auth)
        self.assertEqual((status, got["ready"]), (200, True))
        self.assertEqual(call(self.port, "GET", "/api/sender/sessions/%s/answer?offer_id=offerEEE5" % sid)[0], 403)

    def test_resume_requests_reach_the_sender_and_bad_ones_are_refused(self):
        sid, tok = start_sender(self.port)
        auth = {"X-PeerStream-Token": tok}
        self.assertEqual(call(self.port, "POST", "/api/sessions/%s/resume" % sid,
                              {"device_id": "x", "nonce": hx(32), "proof": hx(64)})[0], 400)
        req = {"device_id": hx(32, "f"), "nonce": hx(32, "e"), "proof": hx(64, "d")}
        self.assertEqual(call(self.port, "POST", "/api/sessions/%s/resume" % sid, req)[0], 200)
        self.assertEqual(call(self.port, "GET", "/api/sender/sessions/%s/resume" % sid, headers=auth)[1]["resume"], req)

    def test_receiver_status_and_unknown_sessions(self):
        sid, tok = start_sender(self.port)
        self.assertEqual(call(self.port, "POST", "/api/sessions/%s/status" % sid, {"state": "failed"})[0], 200)
        self.assertEqual(call(self.port, "POST", "/api/sessions/%s/status" % sid, {"state": "bogus"})[0], 400)
        hb = call(self.port, "POST", "/api/sender/sessions/%s/heartbeat" % sid, {}, {"X-PeerStream-Token": tok})[1]
        self.assertEqual(hb["receiver_state"], "failed")
        self.assertEqual(call(self.port, "GET", "/api/sessions/bad%20id!/offer")[0], 400)
        self.assertEqual(call(self.port, "GET", "/api/sessions/unknownsession00000000/offer")[0], 404)
        self.assertEqual(call(self.port, "GET", "/api/sessions/%s/offer" % hx(20, "9"))[0], 404)


class SecurityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = Relay().start()
        cls.port = cls.relay.port

    @classmethod
    def tearDownClass(cls):
        cls.relay.stop()

    def test_wrong_or_missing_token_is_refused(self):
        sid, tok = start_sender(self.port)
        self.assertEqual(call(self.port, "POST", "/api/sender/sessions/%s/heartbeat" % sid, {},
                              {"X-PeerStream-Token": "wrong"})[0], 403)
        self.assertEqual(call(self.port, "POST", "/api/sender/sessions/%s/heartbeat" % sid, {})[0], 403)

    def test_sender_controls_refuse_other_computers(self):
        ip = lan_ip()
        if ip is None:
            self.skipTest("no LAN address on this machine")
        self.assertEqual(call(self.port, "POST", "/api/sender/sessions", {}, host=ip)[0], 403)
        sid, tok = start_sender(self.port)
        self.assertEqual(call(self.port, "POST", "/api/sender/sessions/%s/heartbeat" % sid, {},
                              {"X-PeerStream-Token": tok}, host=ip)[0], 403)

    def test_malformed_input_is_rejected_and_the_relay_keeps_answering(self):
        sid, tok = start_sender(self.port)
        auth = {"X-PeerStream-Token": tok}
        cases = [
            ("POST", "/api/sender/sessions/%s/offer" % sid, b"{not json", auth),
            ("POST", "/api/sender/sessions/%s/offer" % sid, b"[1,2]", auth),
            ("POST", "/api/sender/sessions/%s/pake" % sid, {"X": "nothex", "salt": hx(32)}, auth),
            ("POST", "/api/sender/sessions/%s/offer" % sid, b"x" * (70 * 1024), auth),
            ("POST", "/api/sessions/%s/pake-reply" % sid, {"Y": hx(66), "cB": "short"}, {}),
        ]
        for method, path, body, headers in cases:
            status, _ = call(self.port, method, path, body, headers)
            self.assertIn(status, (400, 409, 413, 404), "%s %s -> %s" % (method, path, status))
        self.assertEqual(call(self.port, "GET", "/api/health")[0], 200)

    def test_discovery_and_health_reveal_no_secrets(self):
        sid, tok = start_sender(self.port)
        for path in ("/api/discover", "/api/health", "/api/info", "/api/sessions/%s/offer" % sid):
            status, raw = call(self.port, "GET", path)
            text = json.dumps(raw) if isinstance(raw, dict) else raw.decode("utf-8", "replace")
            self.assertNotIn(tok, text, path)


class PersistenceAndCapacityTest(unittest.TestCase):
    def test_sessions_survive_a_relay_restart_because_they_are_in_the_database(self):
        relay = Relay().start()
        port = relay.port
        try:
            sid, tok = start_sender(port)
            call(port, "POST", "/api/sender/sessions/%s/pake" % sid, {"X": hx(66, "2"), "salt": hx(32, "3")},
                 {"X-PeerStream-Token": tok})
            relay.stop()
            relay = Relay(port=port).start()
            status, hb = call(port, "POST", "/api/sender/sessions/%s/heartbeat" % sid, {}, {"X-PeerStream-Token": tok})
            self.assertEqual(status, 200, "the same session continues after a restart")
            self.assertEqual(call(port, "GET", "/api/discover")[1]["session_id"], sid)
            self.assertEqual(call(port, "GET", "/api/sessions/%s/pake" % sid)[1]["X"], hx(66, "2"))
        finally:
            relay.stop()

    def test_a_second_instance_refuses_to_start(self):
        relay = Relay().start()
        try:
            out = subprocess.run([sys.executable, RELAY, "--port", str(relay.port)], cwd=ROOT,
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 1)
            self.assertIn("already running", out.stdout)
        finally:
            relay.stop()

    def test_connection_flood_gets_fast_refusals_and_the_relay_stays_responsive(self):
        relay = Relay(env={"PEERSTREAM_MAX_CONNECTIONS": "4"}).start()
        held = []
        try:
            for _ in range(4):
                held.append(socket.create_connection(("127.0.0.1", relay.port), timeout=5))
            time.sleep(0.3)
            started = time.time()
            extra = socket.create_connection(("127.0.0.1", relay.port), timeout=5)
            extra.sendall(b"GET /api/health HTTP/1.1\r\nHost: x\r\n\r\n")
            reply = extra.recv(200)
            extra.close()
            self.assertIn(b"503", reply, "over capacity answers at once")
            self.assertLess(time.time() - started, 1.5, "refusal is immediate, not a hang")
        finally:
            for s in held:
                s.close()
            relay.stop()
        relay = Relay(env={"PEERSTREAM_MAX_CONNECTIONS": "4"}).start()
        try:
            self.assertEqual(call(relay.port, "GET", "/api/health")[0], 200)
        finally:
            relay.stop()

    def test_concurrent_traffic_keeps_latency_low_and_loses_nothing(self):
        relay = Relay().start()
        try:
            sid, tok = start_sender(relay.port)
            latencies, errors = [], []
            lock = threading.Lock()

            def worker(i):
                end = time.time() + 6
                while time.time() < end:
                    t0 = time.time()
                    try:
                        if i % 2:
                            status, _ = call(relay.port, "POST", "/api/sender/sessions/%s/heartbeat" % sid, {},
                                             {"X-PeerStream-Token": tok})
                        else:
                            status, _ = call(relay.port, "GET", "/api/discover")
                        ok = status == 200
                    except OSError as exc:
                        ok = False
                        status = type(exc).__name__
                    with lock:
                        latencies.append(time.time() - t0)
                        if not ok:
                            errors.append(status)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(24)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            latencies.sort()
            p99 = latencies[int(len(latencies) * 0.99) - 1]
            self.assertEqual(errors, [], "no request may fail under normal load")
            self.assertLess(p99, 0.5, "99th percentile latency stays under half a second (%.3f s)" % p99)
        finally:
            relay.stop()

    def test_database_stays_bounded_by_the_janitor(self):
        spec = importlib.util.spec_from_file_location("relay_under_test", RELAY)
        relay = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(relay)
        tmp = tempfile.mkdtemp()
        try:
            relay.DB = relay.open_db(os.path.join(tmp, "t.db"))
            with relay.LOCK:
                for i in range(relay.EVENTS_KEEP + 500):
                    relay.log_event("info", "event %d" % i)
                for i in range(200):
                    relay.cache_set("k%d" % i, "x" * 60000, 600)
            relay.janitor_pass()
            with relay.LOCK:
                events = relay.one("SELECT COUNT(*) FROM events")[0]
                cache_bytes = relay.one("SELECT COALESCE(SUM(size),0) FROM cache")[0]
            self.assertLessEqual(events, relay.EVENTS_KEEP)
            self.assertLessEqual(cache_bytes, relay.CACHE_MAX_BYTES, "least recently used cache entries are evicted")
        finally:
            tmp_db = relay.DB
            tmp_db.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_turn_login_is_generated_from_the_local_secret(self):
        tmp = tempfile.mkdtemp()
        try:
            for name in ("peerstream_relay.py", PAGE):
                shutil.copy(os.path.join(ROOT, name), tmp)
            os.makedirs(os.path.join(tmp, "vendor"))
            shutil.copy(os.path.join(ROOT, "vendor", "ps-crypto.js"), os.path.join(tmp, "vendor"))
            secret = "local-secret-0123456789"
            with open(os.path.join(tmp, "peerstream_config.json"), "w", encoding="utf-8") as f:
                json.dump({"turn": {"urls": ["turn:192.0.2.9:3478"], "secret": secret, "ttl": 3600}}, f)
            relay = Relay(folder=tmp, script=os.path.join(tmp, "peerstream_relay.py")).start()
            try:
                servers = call(relay.port, "GET", "/api/info")[1]["ice_servers"]
                turn = [s for s in servers if s.get("urls") == ["turn:192.0.2.9:3478"]][0]
                expected = base64.b64encode(hmac.new(secret.encode(), turn["username"].encode(), hashlib.sha1).digest()).decode()
                self.assertEqual(turn["credential"], expected)
                self.assertTrue(turn["username"].endswith(":peerstream"))
                self.assertGreater(int(turn["username"].split(":")[0]), int(time.time()))
            finally:
                relay.stop()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_missing_or_mismatched_files_refuse_to_start(self):
        tmp = tempfile.mkdtemp()
        try:
            shutil.copy(RELAY, tmp)
            out = subprocess.run([sys.executable, os.path.join(tmp, "peerstream_relay.py")], cwd=tmp,
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 1)
            self.assertIn("Missing " + PAGE, out.stdout + out.stderr)
            shutil.copy(os.path.join(ROOT, PAGE), tmp)
            out = subprocess.run([sys.executable, os.path.join(tmp, "peerstream_relay.py")], cwd=tmp,
                                 capture_output=True, text=True, timeout=30)
            self.assertIn("Missing vendor", out.stdout + out.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


def load_relay_module():
    spec = importlib.util.spec_from_file_location("relay_for_tests", RELAY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FirewallHintTest(unittest.TestCase):
    def test_ufw_hint_names_only_the_local_subnet(self):
        relay = load_relay_module()
        self.assertIsNone(relay.ufw_hint("ENABLED=no\n", "192.168.1.50", 8765))
        self.assertIsNone(relay.ufw_hint("", "192.168.1.50", 8765))
        hint = relay.ufw_hint("ENABLED=yes\n", "192.168.1.50", 8765)
        self.assertIn("192.168.1.0/24", hint)
        self.assertIn("to any port 8765 proto tcp", hint)
        self.assertNotIn("from any", hint, "never advise opening the firewall to everyone")


if __name__ == "__main__":
    unittest.main()
