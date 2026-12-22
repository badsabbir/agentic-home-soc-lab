@echo off
rem Final demo recording: start the lab, then open ONLY the SOC Console and Discord (docs/09-final-demo.md).
rem At READY, press any key: this window closes and the SSH terminals open (no "pause": the script waits itself).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-SocLab.ps1" -Demo
