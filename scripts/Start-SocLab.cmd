@echo off
rem Double-click this file to start the SOC lab and check it.
rem Add -CheckOnly to only check: Start-SocLab.cmd -CheckOnly
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-SocLab.ps1" %*
pause
