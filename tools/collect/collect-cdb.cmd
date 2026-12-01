@echo off
chcp 65001 >nul
rem ===========================================================================
rem  ghostline: сбор через cdb без GUI (уровень 4)
rem  Двойной клик. Требуются Debugging Tools for Windows (x86 cdb.exe).
rem ===========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "PROCESS_NAME=l2"
set "COLLECT_LAUNCHER=%~f0"
set "RESULT=1"

fltmc >nul 2>&1
if errorlevel 1 (
    echo Требуются права администратора. Открываю запрос UAC...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:COLLECT_LAUNCHER -Verb RunAs"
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

echo.
echo [+] Журнал CDB появится в C:\ghostline-data. В имени будут PID, дата и время.
echo     Для выхода нажмите Ctrl+C в окне CDB. Когда появится приглашение, введите qd и нажмите Enter.
echo     CDB отсоединится, и игра продолжит работу.
echo.
call "%~dp0cdb\run-collect.cmd" "%PID%"
set "RESULT=%errorlevel%"

:finish
echo.
pause
exit /b %RESULT%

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
