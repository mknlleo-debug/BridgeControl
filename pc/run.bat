@echo off
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"
title Bridge Control
if exist "%ROOT%\py\python.exe" (
  "%ROOT%\py\python.exe" "%ROOT%\bridge.py" %*
) else (
  where python >nul 2>&1
  if %errorlevel%==0 (
    python "%ROOT%\bridge.py" %*
  ) else (
    where py >nul 2>&1
    if %errorlevel%==0 (
      py -3 "%ROOT%\bridge.py" %*
    ) else (
      echo Python was not found and the bundled py folder is missing.
    )
  )
)
pause
