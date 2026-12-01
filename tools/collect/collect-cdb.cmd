@echo off
chcp 65001 >nul
rem ===========================================================================
rem  ghostline: сбор через cdb без GUI (уровень 4)
rem  Двойной клик. Требуются Debugging Tools for Windows (x86 cdb.exe).
rem ===========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "CDB_PATH=C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe"
set "PROCESS_NAME=l2"

fltmc >nul 2>&1
if errorlevel 1 (
    echo Требуются права администратора. Открываю запрос UAC...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo.
echo === ghostline: cdb collector ===
echo.

call :pick_pid
if not defined PID (
    echo [!] Процесс %PROCESS_NAME%.exe не запущен.
    goto :finish
)
echo [+] Найден %PROCESS_NAME%.exe, PID=%PID%

if not exist "%CDB_PATH%" (
    echo [!] cdb.exe не найден: %CDB_PATH%
    echo     Установите Debugging Tools for Windows или укажите путь в cdb\run-collect.cmd.
    goto :finish
)

echo.
echo [+] Запускаю cdb. Лог: C:\ghostline-data\cdb.log
echo     Для выхода из cdb: q  (клиент останется работать).
echo.
call "%~dp0cdb\run-collect.cmd" %PID%

:finish
echo.
pause
endlocal
exit /b

rem ===========================================================================
rem  Подпрограммы
rem ===========================================================================

:pick_pid
set "PID="
set "PID_FILE=%TEMP%\ghostline-pid.txt"
if exist "%PID_FILE%" del "%PID_FILE%" >nul 2>&1

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0lib\select-process.ps1" -Name %PROCESS_NAME% -OutFile "%PID_FILE%"
if errorlevel 1 exit /b 1
if not exist "%PID_FILE%" exit /b 1

set /p PID=<"%PID_FILE%"
del "%PID_FILE%" >nul 2>&1
if not defined PID exit /b 1
exit /b 0
