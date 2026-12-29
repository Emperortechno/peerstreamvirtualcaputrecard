"""
Build a TRUE single-file portable PeerStream.exe (--onefile) via PyInstaller.
Bundles peerstream_auto.html, peerstream_peer.html, vendor/ps-crypto.js,
and cloudflared.exe (if installed locally) RIGHT INSIDE dist/PeerStream.exe,
plus writes a SHA-256 checksum (dist/PeerStream.exe.sha256) so you can move
that single EXE anywhere (Desktop, external SSD, ROG Ally X) without breaking.
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST_EXE = ROOT / "dist" / "PeerStream.exe"
DIST_SHA = ROOT / "dist" / "PeerStream.exe.sha256"

CLOUDFLARED_CANDIDATES = [
    ROOT / "cloudflared.exe",
    Path(r"C:\Program Files (x86)\cloudflared\cloudflared.exe"),
    Path(r"C:\Program Files\cloudflared\cloudflared.exe"),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def find_cloudflared() -> Path | None:
    found = shutil.which("cloudflared")
    if found and Path(found).is_file():
        return Path(found)
    for cand in CLOUDFLARED_CANDIDATES:
        if cand.is_file():
            return cand
    return None


def main() -> int:
    sep = ";" if sys.platform == "win32" else ":"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--onefile",
        "--console",
        "--noconfirm",
        "--clean",
        "--name",
        "PeerStream",
        "--hidden-import",
        "peerstream_relay",
        "--hidden-import",
        "peerstream_stun_turn",
        "--hidden-import",
        "peerstream_tunnel",
        "--add-data",
        f"{ROOT / 'peerstream_auto.html'}{sep}.",
        "--add-data",
        f"{ROOT / 'peerstream_peer.html'}{sep}.",
        "--add-data",
        f"{ROOT / 'vendor'}{sep}vendor",
        "--add-data",
        f"{ROOT / 'fix_firewall_windows.bat'}{sep}.",
    ]

    cf_path = find_cloudflared()
    if cf_path:
        cmd.extend(["--add-binary", f"{cf_path}{sep}."])
        print(f"Embedding cloudflared.exe from {cf_path}")
    else:
        print("Note: cloudflared.exe not found locally — building without embedded cloudflared.")

    cmd.append(str(ROOT / "peerstream_exe_main.py"))

    print("Running:", " ".join(cmd))
    res = subprocess.run(cmd, cwd=str(ROOT))
    if res.returncode != 0:
        return res.returncode

    if not DIST_EXE.is_file():
        print(f"ERROR: Expected EXE not found at {DIST_EXE}")
        return 1

    digest = sha256_file(DIST_EXE)
    DIST_SHA.write_text(f"{digest}  {DIST_EXE.name}\n", encoding="utf-8")
    size_mb = DIST_EXE.stat().st_size / (1024 * 1024)
    print(f"\nBuilt single-file portable EXE: {DIST_EXE} ({size_mb:.1f} MB)")
    print(f"SHA-256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
