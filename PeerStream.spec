# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['C:/Users/techn/OneDrive/Desktop/PeerStream_Meld_Fixed_v5/peerstream_exe_main.py'],
    pathex=[],
    binaries=[('C:/Program Files (x86)/cloudflared/cloudflared.EXE', '.')],
    datas=[('C:/Users/techn/OneDrive/Desktop/PeerStream_Meld_Fixed_v5/peerstream_auto.html', '.'), ('C:/Users/techn/OneDrive/Desktop/PeerStream_Meld_Fixed_v5/peerstream_peer.html', '.'), ('C:/Users/techn/OneDrive/Desktop/PeerStream_Meld_Fixed_v5/vendor', 'vendor'), ('C:/Users/techn/OneDrive/Desktop/PeerStream_Meld_Fixed_v5/fix_firewall_windows.bat', '.')],
    hiddenimports=['peerstream_relay', 'peerstream_stun_turn', 'peerstream_tunnel'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='PeerStream',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
