@echo off
title PeerStream Virtual (Two-Way PeerJS + Cloudflare Tunnel)
cd /d "%~dp0"

for %%F in (peerstream_relay.py peerstream_auto.html peerstream_peer.html peerstream_tunnel.py vendor\ps-crypto.js) do (
  if not exist "%%F" (
    echo Missing %%F in "%cd%".
    echo Extract the whole PeerStream folder and start the launcher from inside it.
    pause
    exit /b 1
  )
)

set "PY="
where py >nul 2>nul && (py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)" >nul 2>nul && set "PY=py -3")
if "%PY%"=="" (
  where python >nul 2>nul && (python -c "import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)" >nul 2>nul && set "PY=python")
)

if "%PY%"=="" (
  echo Python 3.8 or newer was not found on this PC.
  echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
  pause
  exit /b 1
)

set "CF_FOUND="
where cloudflared >nul 2>nul && set "CF_FOUND=1"
if "%CF_FOUND%"=="" if exist "%~dp0cloudflared.exe" set "CF_FOUND=1"
if "%CF_FOUND%"=="" if exist "C:\Program Files (x86)\cloudflared\cloudflared.exe" set "CF_FOUND=1"
if "%CF_FOUND%"=="" if exist "C:\Program Files\cloudflared\cloudflared.exe" set "CF_FOUND=1"
if "%CF_FOUND%"=="" (
  echo Note: cloudflared was not found on PATH or standard Program Files folders.
  echo To enable Cloudflare HTTPS Tunnels across networks, install it with:
  echo   winget install --id Cloudflare.cloudflared
  echo PeerStream Virtual will still open in two-way PeerJS LAN mode.
  echo.
)

%PY% peerstream_relay.py --tunnel --mode peer %*
set "STATUS=%ERRORLEVEL%"

echo.
echo PeerStream Virtual has stopped (exit code %STATUS%).
pause
exit /b %STATUS%
