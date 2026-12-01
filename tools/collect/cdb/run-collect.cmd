@echo off
chcp 65001 >nul
setlocal

rem Usage: run-collect.cmd <pid of l2.exe>
rem Задайте CDB_PATH, если x86-версия cdb.exe лежит в другом каталоге.

if not defined CDB_PATH set "CDB_PATH=%ProgramFiles(x86)%\Windows Kits\10\Debuggers\x86\cdb.exe"
set "OUT_DIR=C:\ghostline-data"
set "SCRIPT=%~dp0collect.txt"

if "%~1"=="" (
    echo Usage: run-collect.cmd ^<pid^>
    exit /b 1
)

if not exist "%CDB_PATH%" (
    echo cdb.exe не найден: "%CDB_PATH%"
    echo Установите Debugging Tools for Windows или задайте CDB_PATH для x86 cdb.exe.
    exit /b 1
)

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
if not exist "%OUT_DIR%\" exit /b 1

"%CDB_PATH%" -p "%~1" -cf "%SCRIPT%"
exit /b %errorlevel%
