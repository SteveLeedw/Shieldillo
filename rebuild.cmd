@echo off
rem Builds again from the sources and starts the program. Use this after changing anything under src.
cd /d "%~dp0"
call build.cmd nopause
if errorlevel 1 (
  start "" notepad build-log.txt
  exit /b 1
)
start "" bin\Shieldillo.exe
