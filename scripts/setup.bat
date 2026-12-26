
@echo off
setlocal
cd /d "%~dp0.."

set "PYTHON_EXE=%LocalAppData%\Programs\Python\Python313\python.exe"

if not exist "%PYTHON_EXE%" (
    set "PYTHON_EXE="
    where py >nul 2>&1
    if not errorlevel 1 (
        py -3.13 -c "import sys" >nul 2>&1
        if not errorlevel 1 set "PYTHON_EXE=py -3.13"
    )
)

if not defined PYTHON_EXE (
    echo ERROR: Python 3.13 could not be found.
    exit /b 1
)

echo.
echo ==========================================
echo     Gmail Phishing Detector 2.0 Setup
echo ==========================================
echo.

echo [1/4] Checking Python installation...
if "%PYTHON_EXE%"=="py -3.13" (
    py -3.13 --version
) else (
    "%PYTHON_EXE%" --version
)

echo.
echo [2/4] Creating virtual environment...

if not exist ".venv\Scripts\python.exe" (
    if "%PYTHON_EXE%"=="py -3.13" (
        py -3.13 -m venv .venv
    ) else (
        "%PYTHON_EXE%" -m venv .venv
    )
    if errorlevel 1 (
        echo ERROR: Virtual environment creation failed.
        exit /b 1
    )
) else (
    echo Existing virtual environment found.
)

".venv\Scripts\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3,13) else 1)"
if errorlevel 1 (
    echo ERROR: Existing environment does not use Python 3.13.
    exit /b 1
)

echo.
echo [3/4] Installing dependencies...

".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 exit /b 1

".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Dependency installation failed.
    exit /b 1
)

echo.
echo [4/4] Checking Gemini API configuration...

if not exist "backend\.env" (
    echo GEMINI_API_KEY=your_gemini_api_key_here> backend\.env
    echo Add your own Gemini API key to backend\.env.
) else (
    echo backend\.env already exists.
)

".venv\Scripts\python.exe" -m pip check
if errorlevel 1 (
    echo ERROR: Dependency verification failed.
    exit /b 1
)

echo.
echo Setup completed successfully!
exit /b 0
