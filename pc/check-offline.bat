@echo off
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"
echo === Python (bundled, no install, no internet) ===
"%ROOT%\py\python.exe" --version || echo PYTHON MISSING
echo === adb (bundled platform-tools) ===
"%ROOT%\platform-tools\adb.exe" version || echo ADB MISSING
if exist "%ROOT%\platform-tools\AdbWinApi.dll" (echo AdbWinApi.dll OK) else (echo AdbWinApi.dll MISSING)
if exist "%ROOT%\platform-tools\AdbWinUsbApi.dll" (echo AdbWinUsbApi.dll OK) else (echo AdbWinUsbApi.dll MISSING)
echo === bridge.py syntax + web page ===
"%ROOT%\py\python.exe" -m py_compile bridge.py && echo bridge.py OK
if exist "%ROOT%\web\index.html" (echo web\index.html OK) else (echo web\index.html MISSING)
echo === PowerShell + .NET screen library (built into Windows) ===
powershell -NoProfile -NonInteractive -Command "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; Write-Output Screen-library-OK"
echo No pip packages are needed: bridge.py uses only the Python standard library.
pause
