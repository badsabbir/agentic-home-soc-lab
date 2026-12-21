@echo off
rem Final demo recording: start the lab, then open ONLY the SOC Console and Discord (docs/09-final-demo.md).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-SocLab.ps1" -Demo
pause
