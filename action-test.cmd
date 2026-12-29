@echo off
rem Tests the undo paths of the "Undo center" for real: quarantine and restore a harmless temp file, allow and un-allow,
rem turn a made-up autorun name off and on again (a value under HKCU StartupApproved that no real autorun uses; removed at the end).
rem Writes the result to action-test-result.txt. Takes a few seconds.
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist action-test-result.txt del /q action-test-result.txt
start "" /wait bin\Shieldillo.exe --action-test --out "%~dp0action-test-result.txt"
