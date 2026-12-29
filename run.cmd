@echo off
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist bin\Shieldillo.exe start "" bin\Shieldillo.exe
