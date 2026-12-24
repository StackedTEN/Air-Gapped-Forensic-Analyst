@echo off
rem Starts the Air-Gapped Forensic Analyst and opens its page in the browser. Close the window to stop it.
setlocal
title Air-Gapped Forensic Analyst
set "AFA_HERE=%~dp0"
set "AFA_CHECK=import sys; sys.exit(sys.version_info < (3, 10))"

"%AFA_HERE%.venv\Scripts\python.exe" -c "%AFA_CHECK%" >nul 2>&1
if not errorlevel 1 (
    "%AFA_HERE%.venv\Scripts\python.exe" "%AFA_HERE%afa\start.py" %*
    goto ended
)
py -3 -c "%AFA_CHECK%" >nul 2>&1
if not errorlevel 1 (
    py -3 "%AFA_HERE%afa\start.py" %*
    goto ended
)
python -c "%AFA_CHECK%" >nul 2>&1
if not errorlevel 1 (
    python "%AFA_HERE%afa\start.py" %*
    goto ended
)
echo.
echo   AFA needs Python 3.10 or newer, and there is none on this computer.
echo   Get it from python.org. In its installer, tick "Add python.exe to PATH". Then start this again.
echo.
pause
exit /b 1

:ended
set "AFA_END=%errorlevel%"
if not "%AFA_END%"=="0" pause
exit /b %AFA_END%
