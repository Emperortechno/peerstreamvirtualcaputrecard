#!/usr/bin/env bash
# PeerStream relay launcher for Linux (also works on macOS).
# Run from a terminal:  ./start_relay.sh   (first time: chmod +x start_relay.sh)
cd "$(dirname "$0")" || exit 1
for needed in peerstream_relay.py peerstream_auto.html vendor/ps-crypto.js; do
  if [ ! -f "$needed" ]; then
    echo "Missing $needed in $(pwd)."
    echo "Extract the whole PeerStream folder and start the relay from inside it."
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
  echo "Install it with your package manager, for example:  sudo apt install python3"
  exit 1
fi

"$PY" peerstream_relay.py "$@"
status=$?

echo
echo "The PeerStream relay has stopped (exit code $status). Read any message above."
echo "If the desktop cannot connect, open the port in your firewall:"
echo "  ufw:        sudo ufw allow 8765/tcp"
echo "  firewalld:  sudo firewall-cmd --add-port=8765/tcp --permanent && sudo firewall-cmd --reload"
if [ -t 0 ]; then
  read -r -p "Press Enter to close this window..." _
fi
exit "$status"
