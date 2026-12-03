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

rem --- Debug logger ON by default (можно отключить: set GHOSTLINE_DEBUG=0) ---
set "GHOSTLINE_DEBUG=1"
set "GHOSTLINE_DEBUG_LEVEL=trace"

rem --- Send recon mode (включить body probes для send-пути: set GHOSTLINE_SEND_RECON=1) ---
if defined GHOSTLINE_SEND_RECON (
    echo [i] GHOSTLINE_SEND_RECON=%GHOSTLINE_SEND_RECON% — send path body probes ENABLED
) else (
    echo [i] GHOSTLINE_SEND_RECON не задан — send path body probes DISABLED (set GHOSTLINE_SEND_RECON=1 to enable)
)

set "RUN_LAUNCHER=%~f0"
set "RUN_SCRIPT=%~dp0run-stage1.ps1"
set "RESULT=1"

rem --- Самоподъём прав -------------------------------------------------------
rem  Запускаем PowerShell-скрипт НАПРЯМУЮ с правами админа через Start-Process.
rem  Это надёжнее, чем перезапуск cmd.exe через Start-Process.
fltmc >nul 2>&1
if not errorlevel 1 goto :elevated

echo Требуются права администратора. Открываю запрос UAC...

rem  Передаём GHOSTLINE_SEND_RECON через файл в рабочей папке
if defined GHOSTLINE_SEND_RECON (
    set "SEND_RECON_FILE=%~dp0send_recon.txt"
    echo %GHOSTLINE_SEND_RECON% > "%SEND_RECON_FILE%"
)

rem  Запускаем PowerShell-скрипт НАПРЯМУЮ с правами админа через Start-Process
rem  Аргументы передаём через ArgumentList как массив (PS 5.1 требует массив)
set "PS_ARGS=@("
if defined GHOSTLINE_SEND_RECON (
    set "PS_ARGS=%PS_ARGS% '--send-recon-file="%~dp0send_recon.txt%'" "
)
for %%A in (%*) do set "PS_ARGS=%PS_ARGS% '%%A' "
set "PS_ARGS=%PS_ARGS%)"

powershell -NoProfile -ExecutionPolicy Bypass -Command "$p = @{ FilePath = 'powershell.exe'; Verb = 'RunAs'; PassThru = $true; Wait = $true; ArgumentList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '%~dp0run-stage1.ps1') + %PS_ARGS% }; $proc = Start-Process @p; exit $proc.ExitCode"
set "RESULT=%ERRORLEVEL%"
if exist "%~dp0send_recon.txt" del "%~dp0send_recon.txt"
goto :finish

:elevated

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

:finish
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