"""
Standalone entrypoint for PeerStream.exe.
Double-clicking launches Two-Way PeerJS + Cloudflare Tunnel automatically.
Pass --classic for classic one-way LAN mode, or --smoke-test to verify startup.
"""
from __future__ import annotations

import os
import sys
import threading

import peerstream_relay as relay


def main() -> int:
    argv = sys.argv[1:]
    smoke_test = "--smoke-test" in argv
    if smoke_test:
        argv = [a for a in argv if a != "--smoke-test"]

    # Default double-click behavior: auto-open Two-Way PeerJS + Cloudflare Tunnel
    if not argv:
        argv = ["--tunnel", "--mode", "peer"]
    elif "--classic" in argv:
        argv = [a for a in argv if a != "--classic"]
        if "--mode" not in argv:
            argv.extend(["--mode", "classic"])

    if smoke_test:
        if "--no-open" not in argv:
            argv.append("--no-open")
        if "--port" not in argv:
            argv.extend(["--port", "18769"])
        if "--stun-port" not in argv:
            argv.extend(["--stun-port", "0"])
        if "--no-tunnel" not in argv:
            argv.append("--no-tunnel")

        def _stop_soon():
            relay.STOP_EVENT.set()
            srv = relay.ACTIVE_SERVER
            if srv is not None:
                threading.Thread(target=srv.shutdown, daemon=True).start()

        threading.Timer(2.0, _stop_soon).start()

    sys.argv = [sys.argv[0]] + argv
    try:
        return relay.main()
    except KeyboardInterrupt:
        return 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        if code != 0 and not smoke_test and os.name == "nt":
            print(exc)
            try:
                input("\nPress Enter to close...")
            except EOFError:
                pass
        return code


if __name__ == "__main__":
    raise SystemExit(main())
