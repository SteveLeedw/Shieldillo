@echo off
rem Checks that the optional hash reputation lookup can reach its server from this PC.
rem No file of this PC is used: only two public test values are looked up (the hash of an empty file and a made-up value).
cd /d "%~dp0"
if not exist bin\Shieldillo.exe call build.cmd nopause
if exist reputation-test.txt del /q reputation-test.txt
start "" /wait bin\Shieldillo.exe --reputation-test "%~dp0reputation-test.txt"
