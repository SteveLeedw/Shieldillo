@echo off
rem Builds the program, runs its self-test on this PC and opens the result in Notepad.
rem Also scans a small sample (the bin folder and notepad.exe) and writes scan-sample.csv / scan-sample.html,
rem and runs a quick scan without the window, writing audit-sample.txt / audit-sample.html.
rem Add the word eicar to also test with an EICAR test file:  selftest.cmd eicar
rem Add the word quiet to skip opening Notepad:               selftest.cmd quiet
setlocal
cd /d "%~dp0"
if exist selftest-result.txt del selftest-result.txt
if exist audit-sample.txt del audit-sample.txt
if exist selftest-done.txt del selftest-done.txt
call build.cmd nopause
if errorlevel 1 (
  echo build failed> selftest-done.txt
  if /i not "%~1"=="quiet" start "" notepad build-log.txt
  exit /b 1
)
set "MODE=--selftest"
if /i "%~1"=="eicar" set "MODE=--selftest-eicar-file"
start "" /wait bin\Shieldillo.exe %MODE% --out "%~dp0selftest-result.txt"
start "" /wait bin\Shieldillo.exe --scan "%~dp0bin" --scan "%WINDIR%\System32\notepad.exe" --csv "%~dp0scan-sample.csv" --html "%~dp0scan-sample.html"
start "" /wait bin\Shieldillo.exe --audit quick --out "%~dp0audit-sample.txt" --html "%~dp0audit-sample.html"
start "" /wait bin\Shieldillo.exe --fonttest "%~dp0font-test.png"
echo done> selftest-done.txt
if /i not "%~1"=="quiet" if exist selftest-result.txt start "" notepad selftest-result.txt
exit /b 0
