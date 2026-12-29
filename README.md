# PeerStream (protocol 3)

Share the screen of one computer with another over your home network. The **sending PC** (your Linux laptop)
captures the game. The **receiving PC** (your Windows PC) shows it in a browser, or in a Meld Studio Browser Source.

- A **six-digit code** links the two PCs. The code is never sent in the clear. A device that doesn't know it cannot join.
- Once a receiving PC has paired, it reconnects on its own, including after a browser refresh, without the code.
- Offers and answers are **encrypted and authenticated** end to end, so the relay cannot read or change them.
- Everything runs on your network. The relay keeps its state in a **local SQLite database** (`peerstream.db`).

## Setup

1. Extract the whole folder on the **sending PC**. Keep the files together.
2. Start the relay:
   - Linux: `chmod +x start_relay.sh` once, then `./start_relay.sh`
   - Windows: double-click `start_relay.bat`
3. The sending page opens at `http://localhost:8765/share`. Press **Start sharing**, choose the game or screen, and tick
   **Share audio** if you want game sound.
4. On the **receiving PC**, open the receiving address the relay prints, for example `http://192.168.1.50:8765/`.
   It asks for the six-digit code. Type it and press **Connect**. Use the same address as the Browser Source URL.
5. Next time, the receiving PC reconnects by itself. Use **Forget paired receiving PCs** on the sending page to unpair.

Each new Start sharing, and each successful pairing, makes a new code. A wrong code is refused, and after five wrong
attempts the code locks and a new one is made. A wrong attempt never disturbs a stream that is already running.

## Getting the two PCs to connect

Both PCs must be on the same router. Most failures are the network blocking direct traffic between them:

- **Windows:** set the network to **Private** (Settings > Network & internet > your network). Allow Chrome or Edge through
  the firewall on private networks.
- **Linux (ufw):** `sudo ufw allow 8765/tcp` for the relay. Allow the browser's UDP traffic on your LAN, for example
  `sudo ufw allow from 192.168.0.0/16` (use your own subnet).
- **VPNs:** pause them on both PCs while streaming.
- **Guest Wi-Fi or client isolation:** the two PCs must not be isolated from each other. Use the main network.
- **Still no path:** the sending page shows a connection doctor message. A **local TURN server** lets both PCs connect
  through a machine you run (see below). It uses one port, works over TCP as well, and needs no internet.

### Optional local TURN server (for when direct traffic is blocked)

Install `coturn` on the sending PC (open source). Start it with a shared secret and realm, for example in
`/etc/turnserver.conf`:

```
listening-port=3478
realm=peerstream
use-auth-secret
static-auth-secret=CHANGE-THIS-TO-A-LONG-RANDOM-STRING
no-cli
```

Then add the same secret to `peerstream_config.json` next to the relay:

```json
{
  "ice_servers": [],
  "turn": {
    "urls": ["turn:192.168.1.50:3478?transport=udp", "turn:192.168.1.50:3478?transport=tcp"],
    "secret": "CHANGE-THIS-TO-A-LONG-RANDOM-STRING",
    "ttl": 43200
  }
}
```

The relay creates short-lived TURN logins from the secret. The secret itself is never sent to a browser.
The default is `[]`: no internet servers at all. Add a public STUN server to `ice_servers` only if you ever need the
PCs on different networks.

Reaching the PCs from the internet needs port forwarding on your router and, for reliable results, a TURN server
you host. This build is designed for the home network.

## Security model

- **The code.** Pairing uses SPAKE2 over P-256, a password-authenticated key exchange. The code is never sent in the
  clear, and an observer cannot test guesses offline. Each attempt allows one guess, and the code locks after five
  wrong attempts.
- **Keys.** Session keys come from the exchange. They protect each offer and answer with AES-256-GCM, and the key
  confirmations bind both sides. The relay stores only public exchange values and ciphertext.
- **Resume.** Each paired receiving PC keeps a device key in its browser. Reconnects prove possession of that key with
  an HMAC over a fresh nonce, so a captured message cannot be replayed.
- **Relay.** It listens on your LAN. Sending-PC controls accept only requests from the sending PC itself, and they need
  a per-session token. The token is stored only as a hash in the database.
- **Limits.** Anyone on your network can see that a session exists, and can make the connection fail. Browser
  storage holds the device keys, so protect the accounts on both PCs. Protocol 3 is for home networks, not for
  untrusted networks.

## Reliability

- **Local database.** Sessions, pending codes, encrypted offers, and events are stored in SQLite (WAL mode). A relay
  restart keeps sessions, so the stream does not need to re-register.
- **No connection flood.** At most 64 requests run at once. Extra requests get an immediate `503` instead of
  waiting. The listen queue holds 128 pending connections. The default queue of 5 dropped bursts, which looked like
  freezes.
- **Watchdog and restart.** The relay records stalls in its event log. If the server loop fails, the relay restarts
  it, and it stops only after repeated failures.
- **Caches.** The database prunes old events and keeps cache entries under 4 MB, evicting the least recently used. The
  pages keep bounded sample caches with time limits.
- **Memory governor.** When the browser heap is close to its limit, the sending page lowers the capture frame rate
  and drops cached samples. The receiving page lowers its jitter buffer. Browsers without memory reporting skip this.
- **Connection doctor.** A connection that cannot find a network path after about 20 seconds says so, and names the
  likely cause.

## Tests

```bash
# Relay: sessions, pairing, persistence, limits, configuration (Python standard library only)
python3 tests/test_relay.py -v

# Cryptography and policy helpers, run against the shipped page code (Node 18 or newer)
node --test tests/pairing.test.js

# Real two-browser flow: pairing, refresh, wrong code, relay restart (needs the packages in tests/package.json)
cd tests && npm install && node browser_flow.mjs
```

What these prove, and what they don't:

- The relay and cryptography tests pass on the build in this package.
- The browser flow was run here in headless Chromium on one machine, with both pages on the same relay. It exercises
  the real WebRTC connection and the real page code. It does not cross two physical computers, so run it once on
  your own two machines.
- Not tested here: a TURN server, the memory governor under real memory pressure, Windows-specific startup checks,
  and the watchdog's stall detection under real load. Those are implemented but not verified in this environment.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| The receiving PC says "Looking for the sending PC" | Press Start sharing on the sending PC. Check that the receiving address matches the one the relay prints. |
| "No code is open on the sending PC yet" | Press Start sharing, then type the code the sending PC shows. |
| "The sending PC could not be verified" | The code is wrong. Type the code currently shown on the sending PC. |
| "The sending PC locked this code" | Too many wrong codes. Wait for the new code, then type it. |
| The sending page says "No network path between the two PCs" | Check the firewall, the network type, the VPNs, and client isolation. Consider the local TURN server. |
| "Relay and page versions differ" | Re-extract the whole folder on the sending PC. |
| "already running on port 8765" | Another relay window is open. Close it. |
| The stream connects, then stops | Check the sending page. "Reconnecting" means it is retrying. If it persists, check Wi-Fi strength and interference. |
| Audio says "NOT sending" | Tick "Share audio" in the picker. Use Chrome or Chromium, which can share system audio on Windows and on Linux with PipeWire or PulseAudio. |

## Files

- `peerstream_relay.py`: relay, protocol 3, with the local database.
- `peerstream_auto.html`: the page. The relay serves the sending build or the receiving build for each device.
- `vendor/ps-crypto.js`: the bundled P-256 library (`vendor/LICENSE-noble-curves.txt`, MIT). It is served by the relay, not from the internet.
- `start_relay.sh` / `start_relay.bat`: launchers for Linux and Windows.
- `tests/`: relay tests, cryptography tests, and the real-browser flow test.
