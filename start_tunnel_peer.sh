#!/usr/bin/env bash
# PeerStream Virtual launcher: Two-Way PeerJS + WebRTC + Cloudflare Tunnel.
cd "$(dirname "$0")" || exit 1

for needed in peerstream_relay.py peerstream_auto.html peerstream_peer.html peerstream_tunnel.py vendor/ps-crypto.js; do
  if [ ! -f "$needed" ]; then
    echo "Missing $needed in $(pwd)."
    exit 1
  fi
done

PY=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 &&
     "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
    PY="$candidate"
    break
  fi
done

if [ -z "$PY" ]; then
  echo "Python 3.8 or newer was not found."
  exit 1
fi

if ! command -v cloudflared >/dev/null 2>&1; then
  echo "Note: cloudflared was not found on PATH."
  echo "To enable Cloudflare HTTPS Tunnels across networks, install cloudflared:"
  echo "  macOS: brew install cloudflared"
  echo "  Linux: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"
  echo
fi

"$PY" peerstream_relay.py --tunnel --mode peer "$@"
status=$?

echo
echo "PeerStream Virtual has stopped (exit code $status)."
if [ -t 0 ]; then
  read -r -p "Press Enter to close this window..." _
fi
exit "$status"
