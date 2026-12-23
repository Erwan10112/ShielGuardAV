@echo off
title Build ShieldGuardAV.exe
color 0B
echo ======================================================
echo   ShieldGuard AV - Automatic Windows .EXE Builder
echo ======================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python is not installed or not added to PATH!
    echo Please download Python 3.12 from: https://www.python.org/downloads/
    echo IMPORTANT: Check the box "Add python.exe to PATH" during install.
    echo Then double-click build_exe.bat again!
    echo.
    pause
    exit /b 1
)

echo [1/3] Checking/installing PyInstaller...
python -m pip install --upgrade pip pyinstaller
if errorlevel 1 (
    echo [ERROR] Failed to install PyInstaller. Check your internet connection.
    pause
    exit /b 1
)

echo.
echo [2/3] Building standalone ShieldGuardAV.exe...
if exist shieldguard.ico (
    python -m PyInstaller --noconfirm --clean --onefile --windowed --name ShieldGuardAV --icon=shieldguard.ico --add-data "shieldguard.ico;." shieldguard_av.py
) else (
    python -m PyInstaller --noconfirm --clean --onefile --windowed --name ShieldGuardAV shieldguard_av.py
)

if errorlevel 1 (
    echo [ERROR] Build failed! Check the messages above.
    pause
    exit /b 1
)

echo.
echo [3/3] Done! Your executable is ready at:
echo       %~dp0dist\ShieldGuardAV.exe
echo.
if exist "%~dp0dist\ShieldGuardAV.exe" (
    explorer "%~dp0dist"
)
pause
