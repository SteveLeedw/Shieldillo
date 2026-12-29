@echo off
rem Tests the "send traces" record: clipboard copies of personal data and reading the file-dialog recent list.
rem NOTE: this replaces the clipboard contents with made-up test text while it runs.
rem Writes the result to send-test-result.txt. Takes about 15 seconds.
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist send-test-result.txt del /q send-test-result.txt
start "" /wait bin\Shieldillo.exe --send-test --source "%~dp0pii-test" --out "%~dp0send-test-result.txt"
