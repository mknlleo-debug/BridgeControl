@echo off
rem Restart only this Bridge Control, not every python.exe on the PC.
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"
powershell -NoProfile -Command "$f=Join-Path '%ROOT%' 'bridge.pid'; if(Test-Path $f){ $id=[int](Get-Content $f | Select-Object -First 1); $p=Get-CimInstance Win32_Process -Filter \"ProcessId=$id\"; if($p -and $p.CommandLine -like '*bridge.py*'){ Stop-Process -Id $id -Force } }"
timeout /t 1 /nobreak >nul
start "Bridge Control" /d "%ROOT%" "%ROOT%\run.bat" --force
