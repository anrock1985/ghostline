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

set "RUN_LAUNCHER=%~f0"
set "RUN_SCRIPT=%~dp0run-stage1.ps1"
set "RESULT=1"

rem --- Самоподъём прав -------------------------------------------------------
rem  Без прав администратора перезапускаем себя через UAC, ДОЖИДАЕМСЯ дочернего
rem  процесса и возвращаем его код в исходный терминал. Исходные аргументы
rem  (`%*`, включая -DurationMs) передаются как есть одной строкой, поэтому
rem  границы аргументов и пути с пробелами сохраняются.
fltmc >nul 2>&1
if not errorlevel 1 goto :elevated

echo Требуются права администратора. Открываю запрос UAC...
set "RUN_CHILD_ARGS=%*"
rem  Хэш-таблица splatting: `ArgumentList` добавляется только когда есть
rem  аргументы, иначе Start-Process в PowerShell 5.1 отвергает пустую
rem  коллекцию (`Cannot validate argument on parameter 'ArgumentList'`).
rem  Код выхода читаем ВНЕ блока `( )`: внутри него `%ERRORLEVEL%` подставляется
rem  при разборе и вернул бы код `fltmc`, а не дочернего процесса.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$p = @{ FilePath = $env:RUN_LAUNCHER; Verb = 'RunAs'; PassThru = $true; Wait = $true }; if ($env:RUN_CHILD_ARGS) { $p['ArgumentList'] = $env:RUN_CHILD_ARGS }; $proc = Start-Process @p; exit $proc.ExitCode"
set "RESULT=%ERRORLEVEL%"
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
