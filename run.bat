@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"

set "PY_CMD="
where python >nul 2>nul && set "PY_CMD=python"
if not defined PY_CMD (
    where py >nul 2>nul && set "PY_CMD=py -3"
)

if not defined PY_CMD (
    echo [ERROR] Python not found in PATH.
    echo Please install Python 3.10+ and check "Add python.exe to PATH".
    echo Then run: pip install PyYAML
    echo.
    <nul set /p "=Press any key to exit..."
    pause >nul
    echo.
    exit /b 1
)

%PY_CMD% "%~dp0ip_batch_check.py" --interactive
set "RC=%ERRORLEVEL%"
pause >nul
echo.
exit /b %RC%
