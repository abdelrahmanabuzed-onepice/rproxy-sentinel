@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "PY_EXE="
set "PY_ARG="
if exist "C:\Program Files\Python312\python.exe" (
    set "PY_EXE=C:\Program Files\Python312\python.exe"
) else (
    py -3.12 --version >nul 2>nul
    if not errorlevel 1 (
        set "PY_EXE=py"
        set "PY_ARG=-3.12"
    ) else if exist "C:\Program Files\Python311\python.exe" (
        set "PY_EXE=C:\Program Files\Python311\python.exe"
    ) else (
        py -3.11 --version >nul 2>nul
        if not errorlevel 1 (
            set "PY_EXE=py"
            set "PY_ARG=-3.11"
        ) else (
            where py >nul 2>nul
            if not errorlevel 1 (
                set "PY_EXE=py"
                set "PY_ARG=-3"
            ) else (
                where python >nul 2>nul
                if not errorlevel 1 set "PY_EXE=python"
            )
        )
    )
)

if not defined PY_EXE (
    echo [ERROR] Python 3.11 or 3.12 was not found on this system.
    pause
    exit /b 1
)

if "%~1"=="" (
    echo ============================================================
    echo  RProxy Sentinel -- Asyncio TCP Reverse Proxy ^& Load Balancer
    echo ============================================================
    echo.
    "!PY_EXE!" !PY_ARG! -m rproxy_sentinel --help
    echo.
    echo ============================================================
    echo  [1] Validate config.example.json (--check^)
    echo  [2] Start Reverse Proxy (--config config.example.json^)
    echo  [3] Exit
    echo ============================================================
    set /p "CHOICE=Select option [1-3]: "
    if "!CHOICE!"=="1" (
        "!PY_EXE!" !PY_ARG! -m rproxy_sentinel --config config.example.json --check
        pause
        exit /b !errorlevel!
    ) else if "!CHOICE!"=="2" (
        "!PY_EXE!" !PY_ARG! -m rproxy_sentinel --config config.example.json
        set "EC=!errorlevel!"
        if not "!EC!"=="0" pause
        exit /b !EC!
    ) else (
        exit /b 0
    )
) else (
    "!PY_EXE!" !PY_ARG! -m rproxy_sentinel %*
    exit /b !errorlevel!
)
