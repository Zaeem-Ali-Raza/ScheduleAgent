@echo off
title ScheduleAgent Server (Keep This Window Open)
cd /d "%~dp0"

rem Pick a Python interpreter: project venv first, then the py launcher,
rem then python on PATH. No machine-specific paths.
set "PY_EXE="
if exist "%~dp0.venv\Scripts\python.exe" set "PY_EXE=%~dp0.venv\Scripts\python.exe"
if not defined PY_EXE if exist "%~dp0venv\Scripts\python.exe" set "PY_EXE=%~dp0venv\Scripts\python.exe"
if not defined PY_EXE (
    where py >nul 2>nul && set "PY_EXE=py"
)
if not defined PY_EXE (
    where python >nul 2>nul && set "PY_EXE=python"
)
if not defined PY_EXE (
    echo [ERROR] Python not found. Create a venv first:
    echo     py -m venv .venv
    echo     .venv\Scripts\python.exe -m pip install -r requirements.txt
    pause
    exit /b 1
)

rem For a local viva/demo with Guest Preview, uncomment the next line
rem (or set DEMO_MODE=true in your .env). Leave it off otherwise.
rem set "DEMO_MODE=true"

echo [ScheduleAgent] Starting server at http://localhost:8000 ...
start "" /min powershell -NoProfile -ExecutionPolicy Bypass -Command "for ($i=0; $i -lt 30; $i++) { Start-Sleep -Milliseconds 500; try { (New-Object System.Net.WebClient).DownloadString('http://127.0.0.1:8000/health') | Out-Null; Start-Process 'http://localhost:8000'; break } catch {} }"

"%PY_EXE%" -m uvicorn app.main:app --host 127.0.0.1 --port 8000

echo.
echo [ScheduleAgent] Server stopped. Press any key to close.
pause >nul
