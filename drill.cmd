@echo off
rem Runs the "fix drill" inside Windows Sandbox (a disposable copy of Windows that is thrown away when closed).
rem The drill deliberately puts 8 security settings into a bad state, lets Shieldillo fix them, checks the result,
rem undoes the fix and checks again. Nothing on this PC is changed: all of it happens inside the sandbox.
rem The result is written to drill-out\drill-result.txt. The sandbox shuts itself down when the drill has finished.
setlocal
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if not exist bin\Shieldillo.exe exit /b 1
if not exist drill-out mkdir drill-out
if exist drill-out\drill-result.txt del /q drill-out\drill-result.txt
if exist "%SystemRoot%\System32\WindowsSandbox.exe" goto :have
echo SANDBOX-MISSING> drill-out\drill-status.txt
echo Windows Sandbox is not turned on on this PC.
echo Turn on "Windows Sandbox" in "Turn Windows features on or off", restart Windows, then run drill.cmd again.
echo (Windows Sandbox needs Windows 10/11 Pro, Enterprise or Education.)
timeout /t 20
exit /b 2
:have
> drill.wsb echo ^<Configuration^>
>> drill.wsb echo   ^<Networking^>Disable^</Networking^>
>> drill.wsb echo   ^<MappedFolders^>
>> drill.wsb echo     ^<MappedFolder^>^<HostFolder^>%~dp0bin^</HostFolder^>^<SandboxFolder^>C:\Shieldillo^</SandboxFolder^>^<ReadOnly^>true^</ReadOnly^>^</MappedFolder^>
>> drill.wsb echo     ^<MappedFolder^>^<HostFolder^>%~dp0drill-out^</HostFolder^>^<SandboxFolder^>C:\DrillOut^</SandboxFolder^>^<ReadOnly^>false^</ReadOnly^>^</MappedFolder^>
>> drill.wsb echo   ^</MappedFolders^>
>> drill.wsb echo   ^<LogonCommand^>^<Command^>cmd.exe /c start /wait "" C:\Shieldillo\Shieldillo.exe --fix-drill C:\DrillOut\drill-result.txt ^&amp; shutdown /s /f /t 5^</Command^>^</LogonCommand^>
>> drill.wsb echo ^</Configuration^>
echo STARTED> drill-out\drill-status.txt
start "" drill.wsb
exit /b 0
