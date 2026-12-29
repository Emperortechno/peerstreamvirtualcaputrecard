# PeerStream v6 changelog

## Added
- **Built-in zero-dependency STUN (RFC 5389) and LAN-scoped TURN (RFC 5766) server** (`peerstream_stun_turn.py`):
  UDP STUN binding, UDP+TCP TURN client transports, coturn-style short-lived HMAC-SHA1 auth, `Allocate`/`Refresh`,
  `CreatePermission`, `ChannelBind`/`ChannelData`, `Send`/`Data` Indications, and strict private/LAN-only peer filtering.
- `peerstream_config.example.json` with `builtin_stun`, `builtin_turn`, and `stun_port` options.
- Relay CLI flags: `--no-open`, `--db`, `--host`, `--stun-port`, `--no-stun`, `--no-turn`.
- Localhost-only `GET /api/sender/events` and `GET /api/sender/sessions/<sid>/stats`, plus `GET /favicon.ico` (204)
  and `"paused"` receiver state.
- Linux `firewalld` subnet-only rich rule hints alongside `ufw`.
- **Capture-card upgrades** in `peerstream_auto.html`:
  - Codec selector (`Auto`, `H.264`, `VP9`, `AV1`, `VP8`) via `setCodecPreferences`.
  - Bitrate ceiling up to `60 Mbps`, live bitrate and content-mode updates (`Motion / Gaming` vs `Text / Desktop`).
  - Live **Switch window** (`replaceTrack`) and sender **Mute audio** without dropping the peer connection.
  - Stereo 256 kbps Opus audio SDP tuning + fast video bitrate ramp-up hints (`x-google-*-bitrate`).
  - Smart fast ICE gathering for LAN and TURN fallback.
  - Encrypted P2P WebRTC DataChannel (`ps-control`) for RTT pings, instant disconnect notices, and sync requests.
  - Live bitrate/RTT sparklines, connection path badge (`Direct LAN` vs `TURN Relay`), STUN/TURN status card, and
    collapsible relay event log drawer.
  - Multi-NIC IP picker with one-click Copy buttons for Receiver, Meld/OBS clean feed (`?clean=1`), and Diagnostics
    (`?diag=1`) URLs.
  - Per-device paired PC management (custom rename labels and individual Unpair).
  - Persistent sender preferences in `localStorage`.
  - Receiver auto-hide toolbar, volume slider, mute, Picture-in-Picture, buffer selector (`?latency=low|balanced|smooth`),
    clean-feed mode (`?clean=1`), and keyboard shortcuts (`F`, `D`, `M`, `P`, `C`).
  - Complete diagnostics overlay (`rx-diag`) including path, resolution, FPS, bitrate, loss, jitter, and RTT.
- `tests/test_stun_turn.py` and expanded tests in `tests/test_relay.py` and `tests/pairing.test.js`.

## Fixed
- **Disconnect stayed disconnected regression:** gated receiver offer handling with `!rx.userStopped`, cleared
  `remote.srcObject`, and signaled `"paused"` so the sender stops firing ICE restarts while paused.
- **Instant Connect after Disconnect:** removed duplicate assignments, reset failure state, and added cancellable sleep
  wakeup (`rxWake()`).
- **Relay-restart rejoin regression:** receiver refreshes `/api/info` whenever the relay ID changes or ICE info is
  missing, tracks relay outages, and auto-resumes on drop without requiring a page reload. Sender uses fast 1.5s
  heartbeat retry during relay outages.
- **Sender async race conditions:** guarded `pairingTick`, `resumeTick`, and `sendOffer` against concurrent execution.
- **Relay `PIN_HITS` thread safety:** moved `PIN_HITS` pruning inside `LOCK`.
- **HTTP `413 Payload Too Large`:** oversized request bodies now return `413` instead of `400`.
- **Windows platform warnings:** now checks the active default-route interface instead of the first adapter.
- **Launchers:** `start_relay.sh` now prints subnet-only firewall rules; `start_relay.bat` checks required files,
  Python 3.8+, and forwards CLI args.
- **PIN entry UX:** strips spaces/dashes when pasting 6-digit codes and clears input after pairing.
