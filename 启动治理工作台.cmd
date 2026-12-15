@echo off
cd /d "%~dp0"
python -X utf8 -m demo.workbench --open
if errorlevel 1 pause
