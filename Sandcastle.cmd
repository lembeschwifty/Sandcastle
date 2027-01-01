@echo off
rem Double-click to open the Sandcastle dashboard in its own window.
title Sandcastle
cd /d "%~dp0"
where py >nul 2>nul && (py -3 -m sandcastle.cli desktop %* & goto done)
where python >nul 2>nul && (python -m sandcastle.cli desktop %* & goto done)
echo Sandcastle needs Python 3.9 or newer: https://www.python.org/downloads/
pause
exit /b 1
:done
if errorlevel 1 pause
