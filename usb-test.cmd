@echo off
rem Tests personal-data move alerts on a real USB drive (first removable drive found).
rem Creates one folder named Shieldillo-test-xxxxxxxx on that drive with made-up test documents and deletes it when done.
rem Writes the result to usb-test-result.txt. Takes about 40 seconds.
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist usb-test-result.txt del /q usb-test-result.txt
start "" /wait bin\Shieldillo.exe --place-test usb --source "%~dp0pii-test" --out "%~dp0usb-test-result.txt"
