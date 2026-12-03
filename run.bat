@echo off
REM STREX x VaultGuard Suite - one-click launcher for Windows
cd /d "%~dp0"
py -m pip install -r requirements.txt
py app.py
pause
