@echo off
rem Installs BaitGuard. Windows will ask for admin rights.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0BaitGuard.ps1" Install