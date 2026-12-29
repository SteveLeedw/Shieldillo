@echo off
rem Scans the pii-test folder (made-up numbers only) and writes the masked result to pii-test-result.txt.
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist pii-test-result.txt del /q pii-test-result.txt
start "" /wait bin\Shieldillo.exe --pii-scan "%~dp0pii-test" --out "%~dp0pii-test-result.txt"
