@echo off
setlocal
cd /d "%~dp0.."

echo.
echo ==========================================
echo     Gmail Phishing Detector 2.0
echo ==========================================
echo.

if not exist ".venv\Scripts\python.exe" (
    echo ERROR: Python environment not found.
    echo Please run scripts\setup.bat first.
    pause
    exit /b 1
)

if not exist "backend\app.py" (
    echo ERROR: Backend application file not found.
    pause
    exit /b 1
)

if not exist "backend\.env" (
    echo WARNING: backend\.env file not found.
    echo Gemini summarization may not work.
    echo.
)

echo Starting Gmail Phishing Detector backend...
echo API documentation: http://127.0.0.1:8000/docs
echo Press CTRL+C to stop the backend.
echo.

".venv\Scripts\python.exe" -m uvicorn backend.app:app --host 127.0.0.1 --port 8000

if errorlevel 1 (
    echo.
    echo ERROR: Backend stopped or failed to start.
    echo Check whether port 8000 is already in use.
    pause
)

