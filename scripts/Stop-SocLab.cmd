@echo off
rem Double-click this file to shut down the SOC lab cleanly (siem last).
rem Add -Force to allow a hard power-off of a stuck VM: Stop-SocLab.cmd -Force
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Stop-SocLab.ps1" %*
pause
