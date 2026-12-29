#!/usr/bin/env python3
"""
Cloudflare Tunnel manager for PeerStream (standard library only).

Runs `cloudflared` to expose the local PeerStream relay over HTTPS so two computers
on different networks can open the two-way PeerJS + WebRTC virtual capture page
without router port-forwarding.

Supports both:
  - Quick Tunnels (zero-config ephemeral `https://*.trycloudflare.com` URL)
  - Named Tunnels (persistent custom hostname using a Cloudflare Tunnel token)
"""

import os
import re
import shutil
import subprocess
import sys
import threading
import time

TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.I)


def install_hint():
    if os.name == "nt":
        return "winget install --id Cloudflare.cloudflared"
    if sys.platform == "darwin":
        return "brew install cloudflared"
    return "curl -fsSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -o /usr/local/bin/cloudflared && chmod +x /usr/local/bin/cloudflared"


def find_cloudflared(explicit_path=None):
    """Locate the cloudflared binary on PATH, local folder, or common install locations."""
    if explicit_path:
        if os.path.isfile(explicit_path):
            return explicit_path
        found = shutil.which(explicit_path)
        if found:
            return found
        return None

    found = shutil.which("cloudflared")
    if found:
        return found

    here = os.path.dirname(os.path.abspath(__file__))
    candidates = []
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        candidates.extend([os.path.join(exe_dir, "cloudflared.exe"), os.path.join(exe_dir, "cloudflared")])
        meipass = getattr(sys, "_MEIPASS", "")
        if meipass:
            candidates.extend([os.path.join(meipass, "cloudflared.exe"), os.path.join(meipass, "cloudflared")])
    candidates.extend([
        os.path.join(here, "cloudflared.exe"),
        os.path.join(here, "cloudflared"),
        os.path.join(os.getcwd(), "cloudflared.exe"),
        os.path.join(os.getcwd(), "cloudflared"),
    ])
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            candidates.append(os.path.join(local_app, "Microsoft", "WinGet", "Links", "cloudflared.exe"))
        candidates.extend([
            r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
            r"C:\Program Files\cloudflared\cloudflared.exe",
        ])
    else:
        candidates.extend([
            "/usr/local/bin/cloudflared",
            "/opt/homebrew/bin/cloudflared",
            "/usr/bin/cloudflared",
        ])

    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def build_tunnel_command(binary, local_port, token="", protocol=None):
    """Build cloudflared CLI arguments for either a Named Tunnel or Quick Tunnel."""
    if token:
        cmd = [binary, "tunnel", "--no-autoupdate", "run", "--token", token]
    else:
        cmd = [binary, "tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:%d" % int(local_port)]
    if protocol:
        cmd.extend(["--protocol", str(protocol)])
    return cmd


def extract_tunnel_url(line):
    """Extract a TryCloudflare Quick Tunnel URL from a cloudflared output line."""
    if not line:
        return None
    m = TRYCLOUDFLARE_RE.search(line)
    return m.group(0).rstrip("/") if m else None


def normalize_hostname(hostname):
    h = (hostname or "").strip().rstrip("/")
    if not h:
        return ""
    if not re.match(r"^https?://", h, re.I):
        h = "https://" + h
    return h


class CloudflareTunnelManager:
    def __init__(self, local_port, token="", hostname="", binary=None, on_url=None, on_log=None, protocol=None):
        self.local_port = int(local_port)
        self.token = (token or "").strip()
        self.hostname = normalize_hostname(hostname)
        self.explicit_binary = binary
        self.binary = find_cloudflared(binary)
        self.on_url = on_url
        self.on_log = on_log
        self.protocol = protocol

        self._lock = threading.RLock()
        self._stop_requested = False
        self._reader_thread = None
        self._http2_retried = False
        self.proc = None
        self.running = False
        self.url = None
        self.mode = "named" if self.token else "quick"
        self.error = None
        self.started_at = None

    def _emit_log(self, level, msg):
        if self.on_log:
            try:
                self.on_log(level, msg)
            except Exception:
                pass

    def _emit_url(self, url):
        if self.on_url:
            try:
                self.on_url(url)
            except Exception:
                pass

    def start(self):
        with self._lock:
            if self.running and self.proc and self.proc.poll() is None:
                return True
            self._stop_requested = False
            self.error = None
            self.url = None
            self.binary = find_cloudflared(self.explicit_binary)
            self.mode = "named" if self.token else "quick"

            if not self.binary:
                self.running = False
                self.error = "cloudflared not found. Install with: %s" % install_hint()
                self._emit_log("warn", self.error)
                return False

            cmd = build_tunnel_command(self.binary, self.local_port, token=self.token, protocol=self.protocol)
            creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW") else 0
            try:
                self.proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    creationflags=creationflags,
                )
            except OSError as exc:
                self.running = False
                self.proc = None
                self.error = "failed to start cloudflared: %s" % exc
                self._emit_log("error", self.error)
                return False

            self.running = True
            self.started_at = time.time()
            proto_note = (" (%s)" % self.protocol) if self.protocol else ""
            self._emit_log("info", "Cloudflare %s tunnel%s starting on port %d" % (self.mode, proto_note, self.local_port))

            if self.token and self.hostname:
                self.url = self.hostname
                self._emit_log("info", "Cloudflare tunnel URL: %s" % self.url)
                url_to_emit = self.url
            else:
                url_to_emit = None

            self._reader_thread = threading.Thread(target=self._reader, args=(self.proc,), daemon=True)
            self._reader_thread.start()

        if url_to_emit:
            self._emit_url(url_to_emit)
        return True

    def _reader(self, proc):
        last_line = ""
        url_announced = False
        with self._lock:
            if self.url:
                url_announced = True

        try:
            if proc.stdout is not None:
                for raw in proc.stdout:
                    line = raw.strip()
                    if line:
                        last_line = line
                    found = extract_tunnel_url(line)
                    if found and not url_announced:
                        url_announced = True
                        with self._lock:
                            if self.proc is proc:
                                self.url = found
                        self._emit_log("info", "Cloudflare tunnel ready: %s" % found)
                        self._emit_url(found)
        except Exception:
            pass
        finally:
            code = proc.poll()
            retry_http2 = False
            with self._lock:
                if self.proc is proc:
                    self.running = False
                    if not self._stop_requested:
                        if code not in (0, None) or not self.url:
                            if not self.protocol and not self._http2_retried and not self.url:
                                # Automatic fallback from QUIC (UDP 7844) to HTTP/2 (TCP 443)
                                self._http2_retried = True
                                self.protocol = "http2"
                                retry_http2 = True
                                self._emit_log("info", "Cloudflare QUIC tunnel exited early — retrying over HTTP/2 (TCP 443)...")
                            else:
                                detail = last_line or ("exit code %s" % code)
                                self.error = "cloudflared exited unexpectedly: %s" % detail
                                self._emit_log("warn", self.error)
                        else:
                            self._emit_log("info", "Cloudflare tunnel stopped")
            if retry_http2:
                self.start()

    def stop(self):
        with self._lock:
            self._stop_requested = True
            proc = self.proc
            self.proc = None
            self.running = False
            self.url = None
            self.error = None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
        except OSError:
            pass
        finally:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass

    def status(self):
        with self._lock:
            if self.proc is not None and self.proc.poll() is not None:
                self.running = False
            url = self.url
            return {
                "enabled": bool(self.running or url or self.error),
                "installed": bool(self.binary),
                "running": bool(self.running),
                "mode": self.mode,
                "url": url,
                "peer_url": (url + "/peer") if url else None,
                "clean_url": (url + "/peer?clean=1") if url else None,
                "error": self.error,
                "install_hint": install_hint(),
            }
