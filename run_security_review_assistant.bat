@echo off
setlocal

cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" (
    set "PYTHON_EXE=.venv\Scripts\python.exe"
) else if exist "venv\Scripts\python.exe" (
    set "PYTHON_EXE=venv\Scripts\python.exe"
) else (
    set "PYTHON_EXE=python"
)

echo Starting Security Review Assistant...
"%PYTHON_EXE%" -m streamlit run app.py

if errorlevel 1 (
    echo.
    echo The app did not start successfully.
    echo Make sure Python and dependencies are installed.
    pause
)

endlocal