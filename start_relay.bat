@echo off
title PeerStream Relay
cd /d "%~dp0"

for %%F in (peerstream_relay.py peerstream_auto.html vendor\ps-crypto.js) do (
  if not exist "%%F" (
    echo Missing %%F in "%cd%".
    echo Extract the whole PeerStream folder and start the relay from inside it.
    pause
    exit /b 1
  )
)

if not exist "peerstream_stun_turn.py" (
  echo Note: peerstream_stun_turn.py is missing; built-in STUN/TURN will be unavailable.
)

set "PY="
where py >nul 2>nul && (py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)" >nul 2>nul && set "PY=py -3")
if "%PY%"=="" (
  where python >nul 2>nul && (python -c "import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)" >nul 2>nul && set "PY=python")
)

if "%PY%"=="" (
  echo.
  echo Python 3.8 or newer was not found on this PC.
  echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
  echo Then double-click this file again.
  pause
  exit /b 1
)

%PY% peerstream_relay.py %*
set "STATUS=%ERRORLEVEL%"

echo.
echo The PeerStream relay has stopped (exit code %STATUS%). Read any message above.
echo If the receiving PC cannot connect, set your network to Private and allow Python/browser on Private networks.
pause
exit /b %STATUS%
