@echo off
rem Timestamped local backup of data\ - see README, "Backups".
py "%~dp0scripts\backup_data.py" %*
if errorlevel 1 pause
