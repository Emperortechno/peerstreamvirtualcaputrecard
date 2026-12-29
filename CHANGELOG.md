# PeerStream v5 changelog

## Added
- Linux firewall guidance: when UFW is enabled, the relay prints the exact rules for the local subnet only
  (TCP 8765 and UDP for WebRTC). It never advises opening the firewall to everyone.
- `start_relay.sh` checks for the page, the relay, and the vendored crypto library before starting, and says what is missing.
- Receiver controls: Connect, Disconnect, Full screen, and a diagnostics overlay (relay, session, pairing, ICE,
  peer state, video, audio, resolution, frame rate, bitrate, loss, reconnect attempts, last error). No PIN, key,
  or token is shown.
- Tests: firewall-hint test, Disconnect/Connect browser check, and diagnostics check.

## Changed
- The browser test launches Chromium without single-process mode. That mode crashed the headless browser during
  video decoding.

## Fixed
- Connect after Disconnect now rejoins the paired sender without the code (receiver resume state resets on Connect).

## Known issue (not fixed in this release)
- A receiver that is open while the relay restarts does not rejoin the session afterwards in the real-browser test.
  The session survives the restart and the sender keeps streaming. This passed in v4 and is a regression; the cause
  is not yet found. Everything else in the flow passes.
