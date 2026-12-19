@echo off
rem Start again after the kill switch (clears the DISABLED flag).
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"
call "%ROOT%\run.bat" --force
