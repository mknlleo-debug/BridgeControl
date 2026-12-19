@echo off
rem Stop only this Bridge Control (the pid it wrote, verified by command line),
rem never every python.exe on the PC. The DISABLED flag keeps it stopped.
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"
echo Stopped by STOP.bat > DISABLED
powershell -NoProfile -Command "$f=Join-Path '%ROOT%' 'bridge.pid'; if(Test-Path $f){ $id=[int](Get-Content $f | Select-Object -First 1); $p=Get-CimInstance Win32_Process -Filter \"ProcessId=$id\"; if($p -and $p.CommandLine -like '*bridge.py*'){ Stop-Process -Id $id -Force; Write-Host 'Bridge Control stopped.' } else { Write-Host 'That pid is not Bridge Control; nothing was killed.' } } else { Write-Host 'No bridge.pid found; the DISABLED flag is set anyway.' }"
pause
