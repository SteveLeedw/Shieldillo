@echo off
rem Tests personal-data move tracking with real file operations inside track-test-work (made-up test documents only).
rem Writes the result to track-test-result.txt. Takes about 40 seconds.
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist track-test-result.txt del /q track-test-result.txt
start "" /wait bin\Shieldillo.exe --track-test "%~dp0track-test-work" --source "%~dp0pii-test" --out "%~dp0track-test-result.txt"
