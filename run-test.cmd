@echo off
rem Starts Shieldillo with its settings, logs and quarantine kept in the test-data folder next to this file.
rem Use it to try things out without touching your normal settings and records.
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
start "" bin\Shieldillo.exe --data "%~dp0test-data"
