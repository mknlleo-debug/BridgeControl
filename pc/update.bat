@echo off
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"
title Bridge Control
if not exist "%ROOT%\bridge.py" (
  echo bridge.py is missing in this folder. Nothing was started.
  pause
  exit /b 1
)
if exist "%ROOT%\py\python.exe" (
  "%ROOT%\py\python.exe" -m py_compile "%ROOT%\bridge.py"
) else (
  python -m py_compile "%ROOT%\bridge.py"
)
if errorlevel 1 (
  echo The new bridge.py does not compile. Nothing was started.
  pause
  exit /b 1
)
call "%ROOT%\run.bat" --force
