@echo off
title PeerStream Windows Firewall Setup (Private Network Only)
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Requesting Administrator permission to add Private-network firewall rules...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

echo Adding PeerStream Private-network inbound rules (HTTP 8765 + STUN/TURN 3478)...
netsh advfirewall firewall delete rule name="PeerStream Relay TCP 8765" >nul 2>&1
netsh advfirewall firewall delete rule name="PeerStream STUN/TURN UDP 3478" >nul 2>&1
netsh advfirewall firewall delete rule name="PeerStream STUN/TURN TCP 3478" >nul 2>&1

netsh advfirewall firewall add rule name="PeerStream Relay TCP 8765" dir=in action=allow protocol=TCP localport=8765 profile=private
netsh advfirewall firewall add rule name="PeerStream STUN/TURN UDP 3478" dir=in action=allow protocol=UDP localport=3478 profile=private
netsh advfirewall firewall add rule name="PeerStream STUN/TURN TCP 3478" dir=in action=allow protocol=TCP localport=3478 profile=private

echo.
echo Done! Windows Firewall now allows PeerStream on your Private home network.
pause
