@echo off
rem Tests file-read auditing for real. Windows asks for administrator approval (the test needs it).
rem What it changes, and puts back when it ends: the audit policy "File System" (restored to its earlier value)
rem and an audit entry on one made-up test file in the temp folder (the file is deleted).
rem It makes Windows' findstr.exe read that file and checks that the read shows up in the move log under that program's name.
rem Writes the result to read-audit-result.txt. Takes about 20 seconds.
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist read-audit-result.txt del /q read-audit-result.txt
start "" /wait bin\Shieldillo.exe --read-audit-test --source "%~dp0pii-test" --out "%~dp0read-audit-result.txt"
