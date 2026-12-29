@echo off
title PeerStream Relay (ROG Ally X)
cd /d "%~dp0"

where py >nul 2>nul && (py -3 peerstream_relay.py & goto done)
where python >nul 2>nul && (python peerstream_relay.py & goto done)

echo.
echo Python 3 was not found on this PC.
echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
echo Then double-click this file again.

:done
echo.
echo The PeerStream relay has stopped. Read any message above.
pause
