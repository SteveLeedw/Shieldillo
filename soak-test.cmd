@echo off
rem Soak test: runs the real-time watch without a window for the given minutes (default 30) and measures
rem this program's own memory, handles, threads and CPU every 30 seconds. Read-only. The result holds numbers only.
rem Usage: soak-test.cmd [minutes]
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
set "MIN=%~1"
if "%MIN%"=="" set "MIN=30"
if exist soak-test-result.txt del /q soak-test-result.txt
rem With the test documents (made-up numbers) in pii-test, a few documents and one 8 MB text file are dropped into a temporary
rem watched folder every minute, so the document-reading path is exercised too. The temporary folder is removed at the end.
if exist pii-test (start "" /wait bin\Shieldillo.exe --soak-test %MIN% --source "%~dp0pii-test" --out "%~dp0soak-test-result.txt") else (start "" /wait bin\Shieldillo.exe --soak-test %MIN% --out "%~dp0soak-test-result.txt")
if exist soak-test-result.txt (type soak-test-result.txt) else (echo The soak test did not produce a result.)
if not "%~2"=="nopause" pause
