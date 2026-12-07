@echo off
rem Shows the bait folders, whether the watcher is running, and the latest log.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0BaitGuard.ps1" Status
pause