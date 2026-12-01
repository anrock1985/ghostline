@echo off
chcp 65001 >nul
rem ===========================================================================
rem  ghostline: статический сбор данных о клиенте (уровень 0)
rem  Двойной клик по этому файлу. Права администратора запрашиваются сами.
rem  Путь к l2.exe определяется автоматически или выбирается в окне проводника.
rem ===========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "L2_PATH="
set "ENGINE_PATH="
set "GAME_DIR="
set "OUT_DIR=C:\ghostline-data"
set "COLLECT_LAUNCHER=%~f0"
set "RESULT=1"

rem --- Самоподъём прав -------------------------------------------------------
fltmc >nul 2>&1
if errorlevel 1 (
    echo Требуются права администратора. Открываю запрос UAC...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:COLLECT_LAUNCHER -Verb RunAs"
    exit /b
)

echo.
echo === ghostline: статический сбор ===
echo.

rem --- Поиск клиента ---------------------------------------------------------
call :pick_client
if errorlevel 1 (
    echo [!] Клиент не выбран. Введите путь вручную.
    set /p "L2_PATH=Путь к l2.exe: "
    if not defined L2_PATH goto :finish
    call :derive_engine
)

:confirm_client
set "CLIENT_OK=1"
if not exist "%L2_PATH%" set "CLIENT_OK="
if exist "%L2_PATH%\" set "CLIENT_OK="
if not defined CLIENT_OK (
    echo [!] Нужен файл l2.exe, а не каталог: "%L2_PATH%"
    set "L2_PATH="
    set /p "L2_PATH=Укажите путь к l2.exe: "
    if not defined L2_PATH goto :finish
    call :derive_engine
    goto :confirm_client
)

echo.
echo   l2.exe:     "%L2_PATH%"
echo   Engine.dll: "%ENGINE_PATH%"
if not exist "%ENGINE_PATH%" (
    echo   [!] Engine.dll рядом с l2.exe не найден. Продолжаю без его хеша.
)
echo.
set "ANSWER="
set /p "ANSWER=Enter - начать сбор, B - выбрать другой l2.exe: "
if not defined ANSWER goto :collect
if /i "%ANSWER:"=%"=="B" (
    call :pick_client browse
    goto :confirm_client
)

:collect
set /p "OUT_DIR=Каталог результатов [%OUT_DIR%]: "
set "OUT_DIR=%OUT_DIR:"=%"
echo.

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
echo [+] Готово. Результат: "%OUT_DIR%"
if exist "%OUT_DIR%\00-summary.txt" (
    echo [+] Открываю 00-summary.txt - читать начинайте с него.
    start "" notepad "%OUT_DIR%\00-summary.txt"
    start "" explorer "%OUT_DIR%"
)
set "RESULT=0"

:finish
echo.
pause
exit /b %RESULT%

rem ===========================================================================
rem  Подпрограммы
rem ===========================================================================

:pick_client
rem %1 = browse - принудительно открыть диалог выбора файла.
set "PICK_RESULT=%TEMP%\ghostline-client.txt"
if exist "%PICK_RESULT%" del "%PICK_RESULT%" >nul 2>&1

if /i "%~1"=="browse" (
    powershell -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0lib\pick-path.ps1" -Kind client -OutFile "%PICK_RESULT%" -Browse
) else (
    powershell -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0lib\pick-path.ps1" -Kind client -OutFile "%PICK_RESULT%"
)

if errorlevel 1 exit /b 1
if not exist "%PICK_RESULT%" exit /b 1

set "L2_PATH="
set /p L2_PATH=<"%PICK_RESULT%"
del "%PICK_RESULT%" >nul 2>&1

if not defined L2_PATH exit /b 1
call :derive_engine
exit /b 0

:derive_engine
rem Пользователь может вставить путь вместе с кавычками - убираем их.
set "L2_PATH=%L2_PATH:"=%"
for %%I in ("%L2_PATH%") do set "GAME_DIR=%%~dpI"
set "ENGINE_PATH=%GAME_DIR%Engine.dll"
exit /b 0
