"""
Build Linux packages for PeerStream (zero external tools required — runs on Windows/Linux/macOS):
  1. dist/peerstream_3.0.0_all.deb          — Ubuntu / Debian / Mint / Pop!_OS (.deb)
  2. dist/peerstream-linux-3.0.0.tar.gz     — Portable Linux tarball (Arch / Ubuntu / SteamOS)
  3. dist/arch/PKGBUILD                     — Native Arch Linux PKGBUILD (makepkg -si)
  4. dist/peerstream-linux.sha256           — SHA-256 checksums for all outputs

Run: python build_linux.py
"""
from __future__ import annotations

import hashlib
import io
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
ARCH_DIR = DIST / "arch"

VERSION = "3.0.0"
PKG_NAME = "peerstream"

APP_FILES = [
    "peerstream_relay.py",
    "peerstream_stun_turn.py",
    "peerstream_tunnel.py",
    "peerstream_auto.html",
    "peerstream_peer.html",
    "peerstream_config.example.json",
    "README.md",
    "vendor/ps-crypto.js",
    "vendor/LICENSE-noble-curves.txt",
]

LAUNCHER_SH = """#!/usr/bin/env bash
set -euo pipefail
APP_DIR="/usr/lib/peerstream"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/peerstream"
mkdir -p "$DATA_DIR"

# First-run copy of example config into user data dir if desired
if [ ! -f "$APP_DIR/peerstream_relay.py" ]; then
  echo "PeerStream files missing in $APP_DIR" >&2
  exit 1
fi

if [ "$#" -eq 0 ]; then
  exec python3 "$APP_DIR/peerstream_relay.py" --db "$DATA_DIR/peerstream.db" --tunnel --mode peer
elif [ "$1" = "--classic" ]; then
  shift
  exec python3 "$APP_DIR/peerstream_relay.py" --db "$DATA_DIR/peerstream.db" --mode classic "$@"
else
  exec python3 "$APP_DIR/peerstream_relay.py" --db "$DATA_DIR/peerstream.db" "$@"
fi
"""

PORTABLE_RUN_SH = """#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/peerstream"
mkdir -p "$DATA_DIR"

if [ "$#" -eq 0 ]; then
  exec python3 "$HERE/peerstream_relay.py" --db "$DATA_DIR/peerstream.db" --tunnel --mode peer
elif [ "$1" = "--classic" ]; then
  shift
  exec python3 "$HERE/peerstream_relay.py" --db "$DATA_DIR/peerstream.db" --mode classic "$@"
else
  exec python3 "$HERE/peerstream_relay.py" --db "$DATA_DIR/peerstream.db" "$@"
fi
"""

INSTALL_SH = r"""#!/usr/bin/env bash
# User-friendly installer for Arch Linux, Ubuntu, Debian, Fedora, and SteamOS.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${PREFIX:-/usr}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Installing for current user into ~/.local (run with sudo for system-wide /usr install)..."
  APP_DIR="$HOME/.local/lib/peerstream"
  BIN_DIR="$HOME/.local/bin"
  DESKTOP_DIR="$HOME/.local/share/applications"
else
  APP_DIR="$PREFIX/lib/peerstream"
  BIN_DIR="$PREFIX/bin"
  DESKTOP_DIR="$PREFIX/share/applications"
fi

mkdir -p "$APP_DIR/vendor" "$BIN_DIR" "$DESKTOP_DIR"
for f in peerstream_relay.py peerstream_stun_turn.py peerstream_tunnel.py peerstream_auto.html peerstream_peer.html peerstream_config.example.json README.md; do
  cp -f "$HERE/$f" "$APP_DIR/$f"
done
cp -f "$HERE/vendor/ps-crypto.js" "$HERE/vendor/LICENSE-noble-curves.txt" "$APP_DIR/vendor/"
chmod 0755 "$APP_DIR/peerstream_relay.py"

cat > "$BIN_DIR/peerstream" <<EOF
#!/usr/bin/env bash
set -euo pipefail
DATA_DIR="\${XDG_DATA_HOME:-\$HOME/.local/share}/peerstream"
mkdir -p "\$DATA_DIR"
if [ "\$#" -eq 0 ]; then
  exec python3 "$APP_DIR/peerstream_relay.py" --db "\$DATA_DIR/peerstream.db" --tunnel --mode peer
elif [ "\$1" = "--classic" ]; then
  shift
  exec python3 "$APP_DIR/peerstream_relay.py" --db "\$DATA_DIR/peerstream.db" --mode classic "\$@"
else
  exec python3 "$APP_DIR/peerstream_relay.py" --db "\$DATA_DIR/peerstream.db" "\$@"
fi
EOF
chmod 0755 "$BIN_DIR/peerstream"

cat > "$DESKTOP_DIR/peerstream.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=PeerStream
Comment=Two-Way PeerJS + Cloudflare Tunnel & LAN Virtual Capture
Exec=$BIN_DIR/peerstream
Terminal=true
Categories=Network;AudioVideo;
EOF

echo "Installed PeerStream!"
echo "  Run: peerstream          (Two-Way PeerJS + Cloudflare Tunnel)"
echo "  Run: peerstream --classic (Classic LAN Mode)"
if ! command -v cloudflared >/dev/null 2>&1; then
  echo "Optional: install cloudflared for HTTPS tunnels across networks."
fi
"""

DESKTOP_FILE = """[Desktop Entry]
Type=Application
Name=PeerStream
Comment=Two-Way PeerJS + Cloudflare Tunnel & LAN Virtual Capture
Exec=/usr/bin/peerstream
Terminal=true
Categories=Network;AudioVideo;
"""

DEB_CONTROL = f"""Package: {PKG_NAME}
Version: {VERSION}
Section: net
Priority: optional
Architecture: all
Depends: python3 (>= 3.8)
Recommends: cloudflared
Maintainer: Iron Will Interactive <noreply@example.com>
Homepage: https://gamedev44.github.io/IronWill/
Description: Low-latency P2P virtual capture card (PeerJS + Cloudflare Tunnel + LAN)
 Zero-dependency Python relay with built-in STUN/TURN, auto-discovery over
 LAN/Wi-Fi, two-way PeerJS WebRTC capture (/peer), and optional Cloudflare Tunnel.
"""

DEB_POSTINST = """#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
exit 0
"""

DEB_PRERM = """#!/bin/sh
set -e
exit 0
"""

ARCH_PKGBUILD = f"""# Maintainer: Iron Will Interactive
pkgname={PKG_NAME}
pkgver={VERSION}
pkgrel=1
pkgdesc="Low-latency P2P virtual capture card (PeerJS + Cloudflare Tunnel + LAN)"
arch=('any')
url="https://gamedev44.github.io/IronWill/"
license=('MIT')
depends=('python')
optdepends=('cloudflared: Cloudflare HTTPS tunnels across networks')
source=("peerstream-linux-{VERSION}.tar.gz")
sha256sums=('SKIP')

package() {{
  cd "$srcdir/peerstream-linux-{VERSION}"
  install -d "$pkgdir/usr/lib/peerstream/vendor"
  install -m0644 peerstream_relay.py peerstream_stun_turn.py peerstream_tunnel.py \\
    peerstream_auto.html peerstream_peer.html peerstream_config.example.json README.md \\
    "$pkgdir/usr/lib/peerstream/"
  chmod 0755 "$pkgdir/usr/lib/peerstream/peerstream_relay.py"
  install -m0644 vendor/ps-crypto.js vendor/LICENSE-noble-curves.txt "$pkgdir/usr/lib/peerstream/vendor/"
  install -Dm0755 peerstream-bin "$pkgdir/usr/bin/peerstream"
  install -Dm0644 peerstream.desktop "$pkgdir/usr/share/applications/peerstream.desktop"
}}
"""


def _lf_bytes(text: str) -> bytes:
    return text.replace("\r\n", "\n").encode("utf-8")


def _file_bytes(rel: str) -> bytes:
    raw = (ROOT / rel).read_bytes()
    if rel.endswith((".py", ".sh", ".html", ".json", ".md", ".js", ".txt")):
        raw = raw.replace(b"\r\n", b"\n")
    return raw


def _add_bytes(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int, mtime: int) -> None:
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(data)
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = mtime
    tf.addfile(ti, io.BytesIO(data))


def _add_dir(tf: tarfile.TarFile, arcname: str, mtime: int) -> None:
    ti = tarfile.TarInfo(name=arcname)
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o755
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = mtime
    tf.addfile(ti)


def _ar_entry(name: str, data: bytes, mtime: int) -> bytes:
    header = (
        f"{name:<16}"
        f"{mtime:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{len(data):<10}"
        "`\n"
    ).encode("ascii")
    assert len(header) == 60
    pad = b"\n" if len(data) % 2 == 1 else b""
    return header + data + pad


def build_deb(out_path: Path, mtime: int) -> None:
    # control.tar.gz
    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        _add_dir(tf, ".", mtime)
        _add_bytes(tf, "./control", _lf_bytes(DEB_CONTROL), 0o644, mtime)
        _add_bytes(tf, "./postinst", _lf_bytes(DEB_POSTINST), 0o755, mtime)
        _add_bytes(tf, "./prerm", _lf_bytes(DEB_PRERM), 0o755, mtime)
    ctrl_bytes = ctrl_buf.getvalue()

    # data.tar.gz
    data_buf = io.BytesIO()
    with tarfile.open(fileobj=data_buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for d in (
            ".",
            "./usr",
            "./usr/bin",
            "./usr/lib",
            "./usr/lib/peerstream",
            "./usr/lib/peerstream/vendor",
            "./usr/share",
            "./usr/share/applications",
        ):
            _add_dir(tf, d, mtime)
        for rel in APP_FILES:
            mode = 0o755 if rel == "peerstream_relay.py" else 0o644
            _add_bytes(tf, f"./usr/lib/peerstream/{rel}", _file_bytes(rel), mode, mtime)
        _add_bytes(tf, "./usr/bin/peerstream", _lf_bytes(LAUNCHER_SH), 0o755, mtime)
        _add_bytes(tf, "./usr/share/applications/peerstream.desktop", _lf_bytes(DESKTOP_FILE), 0o644, mtime)
    data_bytes = data_buf.getvalue()

    deb_bytes = (
        b"!<arch>\n"
        + _ar_entry("debian-binary", b"2.0\n", mtime)
        + _ar_entry("control.tar.gz", ctrl_bytes, mtime)
        + _ar_entry("data.tar.gz", data_bytes, mtime)
    )
    out_path.write_bytes(deb_bytes)


def build_portable_tar(out_path: Path, mtime: int) -> None:
    prefix = f"peerstream-linux-{VERSION}"
    with tarfile.open(out_path, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        _add_dir(tf, prefix, mtime)
        _add_dir(tf, f"{prefix}/vendor", mtime)
        for rel in APP_FILES:
            mode = 0o755 if rel == "peerstream_relay.py" else 0o644
            _add_bytes(tf, f"{prefix}/{rel}", _file_bytes(rel), mode, mtime)
        _add_bytes(tf, f"{prefix}/run.sh", _lf_bytes(PORTABLE_RUN_SH), 0o755, mtime)
        _add_bytes(tf, f"{prefix}/install.sh", _lf_bytes(INSTALL_SH), 0o755, mtime)
        _add_bytes(tf, f"{prefix}/peerstream-bin", _lf_bytes(LAUNCHER_SH), 0o755, mtime)
        _add_bytes(tf, f"{prefix}/peerstream.desktop", _lf_bytes(DESKTOP_FILE), 0o644, mtime)
        _add_bytes(tf, f"{prefix}/PKGBUILD", _lf_bytes(ARCH_PKGBUILD), 0o644, mtime)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    DIST.mkdir(parents=True, exist_ok=True)
    ARCH_DIR.mkdir(parents=True, exist_ok=True)
    mtime = int(time.time())

    missing = [rel for rel in APP_FILES if not (ROOT / rel).is_file()]
    if missing:
        print("ERROR: Missing required files:", missing)
        return 1

    deb_path = DIST / f"{PKG_NAME}_{VERSION}_all.deb"
    tar_path = DIST / f"peerstream-linux-{VERSION}.tar.gz"
    pkgbuild_path = ARCH_DIR / "PKGBUILD"
    sha_path = DIST / "peerstream-linux.sha256"

    build_deb(deb_path, mtime)
    build_portable_tar(tar_path, mtime)
    pkgbuild_path.write_bytes(_lf_bytes(ARCH_PKGBUILD))

    lines = [
        f"{sha256_file(deb_path)}  {deb_path.name}",
        f"{sha256_file(tar_path)}  {tar_path.name}",
    ]
    sha_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Built Debian/Ubuntu package: {deb_path} ({deb_path.stat().st_size / 1024:.1f} KB)")
    print(f"Built Arch/portable tarball: {tar_path} ({tar_path.stat().st_size / 1024:.1f} KB)")
    print(f"Wrote Arch PKGBUILD:         {pkgbuild_path}")
    print("\nSHA-256:\n  " + "\n  ".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
