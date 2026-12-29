@echo off
rem Builds bin\Shieldillo.exe with the C# compiler that ships with Windows (.NET Framework 4.x).
rem No extra tools are needed. Output of the compiler is saved to build-log.txt.
rem The icon (assets\Shieldillo.ico) becomes the icon of the exe file and is also embedded for the window and tray.
rem The program may be running (for example the real-time guard in the tray). A running exe cannot be
rem overwritten but it can be renamed, so the new build is written to a temporary name and swapped in.
setlocal
cd /d "%~dp0"
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo [ERROR] csc.exe was not found under %WINDIR%\Microsoft.NET. .NET Framework 4.x is required.
  echo [ERROR] csc.exe not found> build-log.txt
  if not "%~1"=="nopause" pause
  exit /b 1
)
if not exist bin mkdir bin
if exist bin\Shieldillo.new.exe del /q bin\Shieldillo.new.exe >nul 2>&1
"%CSC%" /nologo /noconfig /langversion:5 /codepage:65001 /utf8output /target:winexe /platform:anycpu /optimize+ /warn:4 /win32manifest:app.manifest /win32icon:assets\Shieldillo.ico /resource:assets\Shieldillo.ico,Shieldillo.ico /resource:assets\logo.png,logo.png /resource:assets\fonts\Pretendard-Regular.ttf,Pretendard-Regular.ttf /resource:assets\fonts\Pretendard-Bold.ttf,Pretendard-Bold.ttf /out:bin\Shieldillo.new.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Management.dll /r:System.Xml.dll /r:System.IO.Compression.dll /recurse:src\*.cs > build-log.txt 2>&1
if errorlevel 1 (
  type build-log.txt
  echo [BUILD FAILED] See build-log.txt
  if not "%~1"=="nopause" pause
  exit /b 1
)
del /q bin\Shieldillo.old-*.exe >nul 2>&1
if exist bin\Shieldillo.exe del /q bin\Shieldillo.exe >nul 2>&1
if exist bin\Shieldillo.exe ren bin\Shieldillo.exe Shieldillo.old-%RANDOM%.exe
ren bin\Shieldillo.new.exe Shieldillo.exe
if errorlevel 1 (
  echo [BUILD FAILED] could not replace bin\Shieldillo.exe>> build-log.txt
  echo [BUILD FAILED] could not replace bin\Shieldillo.exe
  if not "%~1"=="nopause" pause
  exit /b 1
)
rem The program was called Svalinn.exe up to 0.5.0 and SecurityCheck.exe up to 0.2.0. Remove old files so only one exe remains.
if exist bin\Svalinn.exe del /q bin\Svalinn.exe >nul 2>&1
del /q bin\Svalinn.old-*.exe >nul 2>&1
if exist bin\SecurityCheck.exe del /q bin\SecurityCheck.exe >nul 2>&1
del /q bin\SecurityCheck.old-*.exe >nul 2>&1
rem Optional code signing. If a file named sign.cmd exists next to this file, it is called with the full path of the new exe.
rem See sign.example.cmd. Without sign.cmd the exe is simply left unsigned.
set "SIGNED="
if exist sign.cmd call sign.cmd "%~dp0bin\Shieldillo.exe"
if exist sign.cmd if errorlevel 1 set "SIGNED=FAILED"
if exist sign.cmd if not defined SIGNED set "SIGNED=OK"
echo [BUILD OK]>> build-log.txt
if defined SIGNED echo [SIGN %SIGNED%]>> build-log.txt
echo [BUILD OK] bin\Shieldillo.exe
if not "%~1"=="nopause" pause
exit /b 0
