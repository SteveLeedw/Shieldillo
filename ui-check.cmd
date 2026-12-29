@echo off
rem Screen check: builds every page in Korean and in English (off-screen, for a moment) and lists clipped text,
rem untranslated text and crowded button rows. Nothing is scanned or changed. Uses a temporary data folder.
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist ui-check-result.txt del /q ui-check-result.txt
set "UIDATA=%TEMP%\Shieldillo-ui-check-%RANDOM%"
start "" /wait bin\Shieldillo.exe --ui-check --data "%UIDATA%" --out "%~dp0ui-check-result.txt"
rmdir /s /q "%UIDATA%" >nul 2>&1
if exist ui-check-result.txt (type ui-check-result.txt) else (echo The screen check did not produce a result.)
if not "%~1"=="nopause" pause
