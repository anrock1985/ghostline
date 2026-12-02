@echo off
chcp 65001 >nul
rem ===========================================================================
rem  ghostline: приёмочный прогон этапа 1 (инжект адаптера + наблюдение потока)
rem  Двойной щелчок по этому файлу. Права администратора запрашиваются сами.
rem  Все файлы комплекта (ghostline-ctl.exe, ghostline-loader-x86.exe,
rem  ghostline_adapter_x86.dll, ghostline-probe.exe) должны лежать рядом с этим
rem  файлом. Скрипт сам определяет рабочий каталог. Результаты — в logs\.
rem ===========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "RUN_LAUNCHER=%~f0"
set "RUN_SCRIPT=%~dp0run-stage1.ps1"
set "RESULT=1"

rem --- Самоподъём прав -------------------------------------------------------
fltmc >nul 2>&1
if errorlevel 1 (
    echo Требуются права администратора. Открываю запрос UAC...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:RUN_LAUNCHER -Verb RunAs"
    exit /b
)

if not exist "%RUN_SCRIPT%" (
    echo [!] Не найден run-stage1.ps1 рядом с этим файлом.
    echo     Скопируйте весь комплект целиком.
    pause
    exit /b 1
)

echo.
echo === ghostline: приёмочный прогон этапа 1 ===
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%RUN_SCRIPT%" %*
set "RESULT=%ERRORLEVEL%"

echo.
if "%RESULT%"=="0" (
    echo [+] Прогон завершён. Артефакты — в папке logs этой папки комплекта.
) else (
    echo [!] Прогон завершился с кодом %RESULT%. Смотрите сообщения выше
    echo     и раздел 6 файла INSTRUCTIONS.md.
)
echo.
pause
exit /b %RESULT%
