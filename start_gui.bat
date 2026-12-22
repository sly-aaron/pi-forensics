@echo off
chcp 65001 >nul
setlocal EnableExtensions
title pi-forensics GUI

rem Switch to the project root (folder containing this bat).
cd /d "%~dp0"

set "TASK=%~1"
if "%TASK%"=="" set "TASK=demo-case"
set "PORT=%~2"
if "%PORT%"=="" set "PORT=8765"
set "TOKEN=%~3"

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] python not found. Add Python to PATH or edit this bat.
  pause
  exit /b 1
)

if "%TOKEN%"=="" (
  for /f "delims=" %%i in ('python -I -X utf8 -c "import secrets;print(secrets.token_urlsafe(12))"') do set "TOKEN=%%i"
)
if "%TOKEN%"=="" (
  echo [ERROR] failed to generate token.
  pause
  exit /b 1
)

set "OPENFLAG=--open"
if /i "%PF_NO_BROWSER%"=="1" set "OPENFLAG="

echo.
echo ============================================================
echo   pi-forensics Control GUI
echo ------------------------------------------------------------
echo   Task  : %TASK%
echo   Port  : %PORT%
echo   Token : %TOKEN%
echo.
echo   Local : http://127.0.0.1:%PORT%/
echo   LAN   : http://^<this-host-ip^>:%PORT%/   (listed below)
echo   Login : http://127.0.0.1:%PORT%/?token=%TOKEN%
echo.
echo   Enter the token on first open.
echo   Close this window to stop the GUI server.
echo ============================================================
echo.

python -I -X utf8 gui\server.py --task "%TASK%" --port %PORT% --lan --token "%TOKEN%" %OPENFLAG%

echo.
echo [GUI exited]
pause
endlocal
