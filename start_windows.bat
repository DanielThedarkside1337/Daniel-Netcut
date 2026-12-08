@echo off
REM ============================================================
REM  Daniel Network - Launcher (Windows)
REM  Menjalankan Daniel Network sebagai Administrator
REM ============================================================

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Daniel Network butuh hak Administrator.
    echo     Menjalankan ulang sebagai Administrator...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

set "BIN=%~dp0NetControl\bin\Release\net8.0\DanielNetwork.exe"
if exist "%BIN%" (
    echo [OK] Menjalankan Daniel Network...
    start "" "%BIN%"
    exit /b 0
)

if exist "%USERPROFILE%\.dotnet\dotnet.exe" set "PATH=%PATH%;%USERPROFILE%\.dotnet"
where dotnet >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Daniel Network belum dibangun dan dotnet tidak ditemukan.
    echo         Jalankan install_windows.bat dulu.
    pause
    exit /b 1
)

echo [OK] Menjalankan Daniel Network dari sumber...
cd /d "%~dp0NetControl"
dotnet run --configuration Release
