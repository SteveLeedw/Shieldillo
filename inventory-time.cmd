@echo off
rem Measures how long "indexing personal-data files" takes on this PC's real Documents, Desktop and Downloads folders.
rem It reads the folders twice: first with nothing remembered, then again (only changed files are read).
rem Read-only. The result holds counts, seconds and file extensions only - no file names, no contents.
rem Writes the result to inventory-time-result.txt. The first pass can take a long time if there are many documents.
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist inventory-time-result.txt del /q inventory-time-result.txt
start "" /wait bin\Shieldillo.exe --inventory-time --out "%~dp0inventory-time-result.txt"
