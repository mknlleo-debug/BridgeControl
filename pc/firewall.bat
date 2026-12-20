@echo off
rem Allow Bridge Control on the private network only: TCP 8787 (phone link)
rem and UDP 8788 (discovery). Run as administrator. Safe to run twice.
netsh advfirewall firewall delete rule name="Bridge Control" >nul 2>&1
netsh advfirewall firewall delete rule name="BridgeControl" >nul 2>&1
netsh advfirewall firewall delete rule name="BridgeControl discovery" >nul 2>&1
netsh advfirewall firewall add rule name="BridgeControl" dir=in action=allow protocol=TCP localport=8787 profile=private remoteip=localsubnet
netsh advfirewall firewall add rule name="BridgeControl discovery" dir=in action=allow protocol=UDP localport=8788 profile=private remoteip=localsubnet
echo Done. If it failed, right-click this file and run as administrator.
pause
