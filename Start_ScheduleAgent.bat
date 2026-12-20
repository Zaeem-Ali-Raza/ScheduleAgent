@echo off
title ScheduleAgent Server (Keep This Window Open)
cd /d "%~dp0"

set "PY_EXE=Z:\4th Semester\AI\Project_Files_VS_Code\venv\Scripts\python.exe"
if not exist "%PY_EXE%" (
    echo [ERROR] Python venv not found at: %PY_EXE%
    pause
    exit /b 1
)

echo [ScheduleAgent] Checking port 8000...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"

echo [ScheduleAgent] Starting server at http://localhost:8000 ...
start "" /min powershell -NoProfile -ExecutionPolicy Bypass -Command "for ($i=0; $i -lt 30; $i++) { Start-Sleep -Milliseconds 500; try { (New-Object System.Net.WebClient).DownloadString('http://127.0.0.1:8000/health') | Out-Null; Start-Process 'http://localhost:8000'; break } catch {} }"

"%PY_EXE%" -m uvicorn app.main:app --host 127.0.0.1 --port 8000

echo.
echo [ScheduleAgent] Server stopped. Press any key to close.
pause >nul
