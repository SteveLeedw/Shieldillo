@echo off
rem Example of a signing step for Shieldillo. Copy this file to sign.cmd and fill in your own values.
rem build.cmd calls sign.cmd with one argument: the full path of bin\Shieldillo.exe.
rem
rem A code signing certificate cannot be created by this project. You have to obtain one in your own name:
rem   - Microsoft Artifact Signing (formerly Trusted Signing), Public Trust profile, or
rem   - an OV/EV code signing certificate from a certificate authority (kept on a hardware token or cloud HSM).
rem signtool.exe comes with the Windows SDK.
rem
rem Example A: Artifact Signing (check the current Microsoft guide for the exact file names and options)
rem   signtool sign /v /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 ^
rem     /dlib "C:\path\to\Azure.CodeSigning.Dlib.dll" /dmdf "C:\path\to\metadata.json" "%~1"
rem
rem Example B: certificate in the Windows certificate store or on a token (selected by its SHA-1 thumbprint)
rem   signtool sign /v /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /sha1 YOUR_CERT_THUMBPRINT "%~1"
rem
rem After signing, verify:  signtool verify /pa /v "%~1"
echo sign.example.cmd is only an example. Copy it to sign.cmd and edit it.
exit /b 1
