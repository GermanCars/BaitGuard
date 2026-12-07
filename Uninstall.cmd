@echo off
rem Removes everything BaitGuard added. Windows will ask for admin rights.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0BaitGuard.ps1" Uninstall