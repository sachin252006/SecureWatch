@echo off
title SecureWatch — http://localhost:5000
echo.
echo  ============================================
echo   SecureWatch starting on http://0.0.0.0:5000
echo   Local:   http://127.0.0.1:5000
echo   Network: http://%COMPUTERNAME%:5000
echo  ============================================
echo.

cd /d "%~dp0"

:: clear stale bytecode so the latest code is always loaded
if exist "src\securewatch\__pycache__" (
    del /q "src\securewatch\__pycache__\*.pyc" 2>nul
)

set SW_SECRET=dev-secret-key-change-in-production-00000000000000
set SW_DEMO=1
set SW_HOST=127.0.0.1
set SW_PORT=5000

python run.py

echo.
echo  Server stopped. Press any key to close.
pause >nul
