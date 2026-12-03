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

rem --- Приватный каталог временных файлов этого вызова ----------------------
rem Параллельные вызовы не должны делить файл выбора PID (шаг 9 плана 12).
call :make_scratch
if not defined SCRATCH (
    echo [!] Не удалось создать временный каталог.
    goto :finish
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
if defined SCRATCH rmdir /s /q "%SCRATCH%" >nul 2>&1
echo.
pause
exit /b %RESULT%

rem ===========================================================================
rem  Подпрограммы
rem ===========================================================================

:make_scratch
set "SCRATCH="
set /a "__scratch_try=0"
:make_scratch_loop
set /a "__scratch_try+=1"
set "SCRATCH=%TEMP%\ghostline-%RANDOM%-%RANDOM%-%RANDOM%"
mkdir "%SCRATCH%" >nul 2>&1
if not errorlevel 1 exit /b 0
if %__scratch_try% lss 20 goto :make_scratch_loop
set "SCRATCH="
exit /b 1

:pick_pid
set "PID="
set "PID_FILE=%SCRATCH%\pid.txt"
if exist "%PID_FILE%" del "%PID_FILE%" >nul 2>&1

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0lib\select-process.ps1" -Name %PROCESS_NAME% -OutFile "%PID_FILE%"
if errorlevel 1 exit /b 1
if not exist "%PID_FILE%" exit /b 1

set /p PID=<"%PID_FILE%"
del "%PID_FILE%" >nul 2>&1
if not defined PID exit /b 1
exit /b 0
