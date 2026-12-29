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
if [ ! -f peerstream_stun_turn.py ]; then
  echo "Note: peerstream_stun_turn.py is missing; built-in STUN/TURN will be unavailable."
fi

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
echo "If the receiving PC cannot connect, allow ONLY your local subnet (replace 192.168.1.0/24):"
echo "  ufw:        sudo ufw allow from 192.168.1.0/24 to any port 8765 proto tcp"
echo "              sudo ufw allow from 192.168.1.0/24 to any port 3478 proto tcp"
echo "              sudo ufw allow from 192.168.1.0/24 to any proto udp"
echo "  firewalld:  sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"192.168.1.0/24\" port port=\"8765\" protocol=\"tcp\" accept'"
echo "              sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"192.168.1.0/24\" port port=\"3478\" protocol=\"tcp\" accept'"
echo "              sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"192.168.1.0/24\" protocol=\"udp\" accept'"
echo "              sudo firewall-cmd --reload"
if [ -t 0 ]; then
  read -r -p "Press Enter to close this window..." _
fi
exit "$status"
