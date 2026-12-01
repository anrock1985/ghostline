@echo off
setlocal

rem Usage: run-collect.cmd <pid of l2.exe>
rem Edit CDB_PATH if cdb.exe lives somewhere else.

set "CDB_PATH=C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe"
set "OUT_DIR=C:\ghostline-data"
set "SCRIPT=%~dp0collect.txt"

if "%~1"=="" (
    echo Usage: run-collect.cmd ^<pid^>
    exit /b 1
)

if not exist "%CDB_PATH%" (
    echo cdb.exe not found: %CDB_PATH%
    exit /b 1
)

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

"%CDB_PATH%" -p %~1 -cf "%SCRIPT%"
