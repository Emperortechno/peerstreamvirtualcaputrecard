# PeerStream (protocol 3)

Turn one PC into a **low-latency peer-to-peer virtual capture card** for another PC over your home network.
The **sending PC** (Linux or Windows) captures a game, window, or display. The **receiving PC** shows it in a browser
or as a **Meld Studio / OBS Browser Source**.

- **Zero external dependencies:** pure Python standard library relay, local SQLite database (`peerstream.db`), bundled
  P-256 cryptography (`vendor/ps-crypto.js`), and a **built-in STUN (RFC 5389) + LAN-scoped TURN (RFC 5766) server**.
- **End-to-end encrypted signaling:** SPAKE2 over P-256 pairs the two PCs using a single-use 6-digit code; offers and
  answers are sealed with AES-256-GCM. The code is never sent in the clear.
- **Auto-reconnect:** paired receiving PCs reconnect automatically (including after browser refreshes or relay restarts)
  without re-entering the code.
- **Capture-card controls:** codec preference (`H.264`, `VP9`, `AV1`, `VP8`), up to `60 Mbps`, stereo Opus game audio,
  live bitrate/content-mode changes, live window switching, ultra-low-latency receiver buffer, P2P DataChannel RTT pings,
  sparklines, and a clean-feed mode (`?clean=1`) for Meld Studio and OBS.

## Quick Setup — Classic LAN Mode (One-Way)

1. Extract the entire folder on the **sending PC**. Keep all files together.
2. Start the relay:
   - **Linux:** `chmod +x start_relay.sh` once, then `./start_relay.sh`
   - **Windows:** double-click `start_relay.bat`
3. The sending page opens at `http://localhost:8765/share`. Pick your FPS, resolution, bitrate, codec, and click
   **Start sharing** (tick **Share audio** in the browser picker for game sound).
4. On the **receiving PC**, open the address printed by the relay (or copy it from the sender page):
   - Standard view: `http://<LAN-IP>:8765/`
   - **Meld Studio / OBS clean feed:** `http://<LAN-IP>:8765/?clean=1`
   - **Diagnostics overlay on load:** `http://<LAN-IP>:8765/?diag=1`
   - Optional buffer param: `&latency=low`, `&latency=balanced`, or `&latency=smooth`
5. Enter the 6-digit code (spaces/dashes are stripped automatically) and press **Connect**.

## Two-Way Virtual Capture Mode (Cloudflare Tunnel + PeerJS + WebRTC)

Open `http://localhost:8765/peer` (or launch `start_tunnel_peer.bat` / `./start_tunnel_peer.sh`) to send **and** receive
full-screen or window feeds with stereo audio in **both directions** (A → B, B → A, or simultaneously) over LAN or
across the internet.

- **PeerJS CDN with fallback:** loads PeerJS 1.5.4 automatically from `unpkg.com` with fallback to `cdn.jsdelivr.net`.
- **Cloudflare Tunnel (HTTPS):** install `cloudflared` (`winget install --id Cloudflare.cloudflared` on Windows,
  `brew install cloudflared` on macOS) and run with `--tunnel` (or click **Start CF Tunnel** on `/peer`) to expose an
  ephemeral `https://*.trycloudflare.com/peer` link without port forwarding. For a persistent custom domain, pass
  `--tunnel-token <TOKEN> --tunnel-hostname <URL>` or set `cloudflare_tunnel` in `peerstream_config.json`.
- **One-click invite & clean feed links:** share `<base>/peer?connect=<PEER_ID>&key=<PASSCODE>` for two-way access, or
  `<base>/peer?connect=<PEER_ID>&key=<PASSCODE>&clean=1` for a Meld Studio / OBS Browser Source.
- **Zero-glare full duplex:** each direction uses an independent WebRTC media call so either PC can start, stop, or
  live-switch windows (`replaceTrack`) without interrupting the reverse stream.
- **Passcode & TURN ready:** optional room passcode checks happen before media is exchanged, and the **Advanced
  Signaling & ICE / TURN Settings** drawer lets you configure a custom PeerJS server or external TURN server (for strict
  symmetric NATs).

## Receiver Keyboard Shortcuts

- `F`: Full screen
- `D`: Toggle diagnostics overlay
- `M`: Mute / unmute audio
- `P`: Picture-in-Picture
- `C`: Connect / Disconnect

In normal mode, receiver controls auto-hide 2.5 seconds after playback goes live and reappear on mouse move.
In `?clean=1` mode, all overlays stay completely hidden while streaming.

## Built-in STUN & TURN (and Optional External Servers)

PeerStream runs a **built-in STUN (UDP) + TURN (UDP & TCP) server** automatically on port `3478` (falling back to an
ephemeral port if `3478` is already in use):

- Requires **no internet** and **no `coturn` install**.
- TURN uses short-lived coturn-style HMAC-SHA1 credentials generated from a fresh per-run secret.
- TURN **refuses to relay to public internet IPs** (RFC 1918, loopback, and link-local IPv4 only), so it cannot be
  abused as an open relay.
- When direct PC-to-PC UDP works, WebRTC streams directly (`Direct LAN (UDP)`). When Wi-Fi client isolation or a
  firewall blocks direct UDP, it can fall back automatically to `TURN Relay`.

To customize it, copy `peerstream_config.example.json` to `peerstream_config.json`:

```json
{
  "ice_servers": [],
  "builtin_stun": true,
  "builtin_turn": true,
  "stun_port": 3478
}
```

- **External `coturn`:** add a `"turn": {"urls": [...], "secret": "...", "ttl": 43200}` block. PeerStream will use your
  external TURN server instead of starting the built-in TURN listener.
- **Cross-network / internet streaming:** add STUN entries such as `{"urls": "stun:stun.l.google.com:19302"}` to
  `ice_servers` (and configure an external TURN server with port forwarding if symmetric NAT blocks direct traffic).

## CLI Options

```
python3 peerstream_relay.py [options]
  --port PORT         HTTP relay port (default: 8765)
  --host HOST         Bind address (default: 0.0.0.0)
  --db PATH           SQLite database path (default: peerstream.db)
  --stun-port PORT    Built-in STUN/TURN port (default: 3478, 0 = ephemeral)
  --no-stun           Disable built-in STUN server
  --no-turn           Disable built-in TURN server
  --tunnel            Start a Cloudflare Quick Tunnel for HTTPS access
  --no-tunnel         Disable Cloudflare Tunnel even if enabled in config
  --tunnel-token TOK  Cloudflare Named Tunnel token
  --tunnel-hostname H Public HTTPS hostname for Named Tunnel
  --mode MODE         Auto-open mode: classic (/share) or peer (/peer)
  --no-open           Do not automatically open the sending page in a browser
```

## Firewall Tips (Local Subnet Only)

- **Windows:** set your active network profile to **Private** (Settings → Network & internet) and allow Python and
  Chrome/Edge on Private networks.
- **Linux (ufw):** allow only your LAN subnet (replace `192.168.1.0/24` with yours):
  ```bash
  sudo ufw allow from 192.168.1.0/24 to any port 8765 proto tcp
  sudo ufw allow from 192.168.1.0/24 to any port 3478 proto tcp
  sudo ufw allow from 192.168.1.0/24 to any proto udp
  ```
- **Linux (firewalld):** the relay prints exact subnet-only rich rules when `firewalld` is running.
- **VPNs:** pause VPNs on both PCs while streaming.

## Security Model

- **Pairing:** SPAKE2 over P-256 (`vendor/ps-crypto.js`, MIT). The 6-digit PIN is never sent in plaintext, cannot be
  brute-forced offline, is single use, and locks after 5 wrong attempts.
- **Signaling:** SDP offers and answers are encrypted and authenticated with AES-256-GCM and bound to session/offer IDs.
- **Resume:** Paired receiving PCs keep a device key in browser `localStorage` and authenticate reconnects with HMAC over
  a fresh nonce. The relay stores only public values and ciphertext.
- **Relay access:** Sender controls accept requests only from loopback (`localhost`) with a SHA-256 hashed session token.
- **Built-in TURN:** Authenticated with short-lived HMAC-SHA1 credentials; relays strictly to private/LAN/loopback IPv4.

## Tests

```bash
# Built-in STUN/TURN protocol tests (Python stdlib only)
python3 tests/test_stun_turn.py -v

# Relay server, DB, security, capacity, firewall hints (Python stdlib only)
python3 tests/test_relay.py -v

# Pairing crypto, SDP tuning, path classification, caches, policies (Node 18+)
node --test tests/pairing.test.js

# End-to-end two-browser WebRTC flow (requires npm install in tests/)
cd tests && npm install && node browser_flow.mjs
```

## Files

- `peerstream_relay.py` — HTTP relay, local SQLite WAL database, diagnostics, and firewall hints.
- `peerstream_tunnel.py` — zero-dependency Cloudflare Tunnel (`cloudflared`) Quick/Named tunnel manager.
- `peerstream_stun_turn.py` — built-in zero-dependency STUN (RFC 5389) + LAN-scoped TURN (RFC 5766) server.
- `peerstream_peer.html` — two-way PeerJS + WebRTC virtual capture UI with CDN fallback and `?clean=1` mode.
- `peerstream_auto.html` — single template served separately as sender (`/share`) or receiver (`/`).
- `vendor/ps-crypto.js` — bundled `@noble/curves` P-256 library (`vendor/LICENSE-noble-curves.txt`, MIT).
- `peerstream_config.example.json` — example configuration for STUN/TURN, Cloudflare Tunnel, and PeerJS options.
- `start_relay.sh` / `start_relay.bat` — Classic LAN mode launchers.
- `start_tunnel_peer.sh` / `start_tunnel_peer.bat` — Two-Way PeerJS + Cloudflare Tunnel launchers.
- `tests/` — STUN/TURN, tunnel, relay, crypto/helper, and browser flow tests.
