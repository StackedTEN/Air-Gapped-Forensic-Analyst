@echo off
rem Starts the Air-Gapped Forensic Analyst and opens its page in the browser. Close the window to stop it.
setlocal
title Air-Gapped Forensic Analyst
set "AFA_START=%~dp0afa\start.py"
set "AFA_OWN=%~dp0.venv\Scripts\python.exe"
set "AFA_READY=import sys, typer, rich, requests, fastapi, uvicorn, tzdata; sys.exit(sys.version_info < (3, 10))"
set "AFA_NEW=import sys; sys.exit(sys.version_info < (3, 10))"

rem first a Python that has everything AFA needs, then any that is new enough
for %%C in ("%AFA_READY%" "%AFA_NEW%") do (
    "%AFA_OWN%" -c %%C >nul 2>&1 && goto own
    python -c %%C >nul 2>&1 && goto python
    py -3 -c %%C >nul 2>&1 && goto py
)
echo.
echo   AFA needs Python 3.10 or newer, and there is none on this computer.
echo   Get it from python.org. In its installer, tick "Add python.exe to PATH". Then start this again.
echo.
pause
exit /b 1

:own
"%AFA_OWN%" "%AFA_START%" %*
goto ended
:python
python "%AFA_START%" %*
goto ended
:py
py -3 "%AFA_START%" %*

:ended
set "AFA_END=%errorlevel%"
if not "%AFA_END%"=="0" pause
exit /b %AFA_END%
