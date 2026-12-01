@echo off
chcp 65001 >nul
rem ===========================================================================
rem  ghostline: статический сбор данных о клиенте (уровень 0)
rem  Двойной клик по этому файлу. Права администратора запрашиваются сами.
rem  Пути по умолчанию можно изменить ниже или ввести при запуске.
rem ===========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "L2_PATH=E:\L2CAT\system\l2.exe"
set "ENGINE_PATH=E:\L2CAT\system\Engine.dll"
set "OUT_DIR=C:\ghostline-data"

rem --- Самоподъём прав -------------------------------------------------------
fltmc >nul 2>&1
if errorlevel 1 (
    echo Требуются права администратора. Открываю запрос UAC...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

rem --- Параметры запуска -----------------------------------------------------
echo.
echo === ghostline: статический сбор ===
echo.
set /p "L2_PATH=Путь к l2.exe [%L2_PATH%]: "
set /p "ENGINE_PATH=Путь к Engine.dll [%ENGINE_PATH%]: "
set /p "OUT_DIR=Каталог результатов [%OUT_DIR%]: "
echo.

if not exist "%L2_PATH%" (
    echo [!] Файл не найден: %L2_PATH%
    echo     Проверьте путь и запустите заново.
    goto :finish
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0collect-static.ps1" ^
    -L2Path "%L2_PATH%" ^
    -EnginePath "%ENGINE_PATH%" ^
    -OutDir "%OUT_DIR%"

if errorlevel 1 (
    echo.
    echo [!] Скрипт завершился с ошибкой. Смотрите сообщения выше.
    goto :finish
)

echo.
echo [+] Готово. Результат: %OUT_DIR%
if exist "%OUT_DIR%\00-summary.txt" (
    echo [+] Открываю 00-summary.txt - читать начинайте с него.
    start "" notepad "%OUT_DIR%\00-summary.txt"
    start "" explorer "%OUT_DIR%"
)

:finish
echo.
pause
endlocal
