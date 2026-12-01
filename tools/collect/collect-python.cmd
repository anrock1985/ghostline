@echo off
chcp 65001 >nul
rem ===========================================================================
rem  ghostline: Python-коллектор пакетов (уровень 3)
rem  Двойной клик. Сам находит l2.exe, сам запускает x32dbg через плагин.
rem  Требуется установленный плагин x64dbg-automate и пакет x64dbg_automate.
rem ===========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "X32DBG=C:\tools\x64dbg\release\x32\x32dbg.exe"
set "OUT_DIR=C:\ghostline-data\packets"
set "PROCESS_NAME=l2"

echo.
echo === ghostline: Python-коллектор пакетов ===
echo.

set "PID_FILE=%TEMP%\ghostline-pid.txt"
powershell -NoProfile -Command "$p = Get-Process %PROCESS_NAME% -ErrorAction SilentlyContinue | Select-Object -First 1; if ($p) { $p.Id }" > "%PID_FILE%" 2>nul
set /p PID=<"%PID_FILE%"
del "%PID_FILE%" >nul 2>&1

if not defined PID (
    echo [!] Процесс %PROCESS_NAME%.exe не запущен.
    echo     Сначала запустите клиент и войдите в мир.
    goto :finish
)
echo [+] Найден %PROCESS_NAME%.exe, PID=%PID%

if not exist "%X32DBG%" (
    set /p "X32DBG=Путь к x32dbg.exe [%X32DBG%]: "
)
if not exist "%X32DBG%" (
    echo [!] x32dbg не найден. Выход.
    goto :finish
)

set "SYMBOL=ws2_32.send"
set /p "SYMBOL=Точка останова (ws2_32.send или ws2_32.recv) [%SYMBOL%]: "

echo.
echo Длину пакета можно узнать из лога collect-both.txt.
echo Если оставить пустым, коллектор будет останавливаться на каждом пакете
echo и заметно замедлит клиент.
set "PACKET_LEN="
set /p "PACKET_LEN=Останавливаться только на длине (Enter = все): "

if defined PACKET_LEN (
    set "LEN_ARGS=--stop-on-len %PACKET_LEN%"
) else (
    set "LEN_ARGS="
)

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

echo.
echo [+] Запускаю коллектор. Attach занимает несколько секунд...
python "%~dp0automate\collect_packets.py" --pid %PID% --x64dbg "%X32DBG%" --symbol "%SYMBOL%" --out "%OUT_DIR%" %LEN_ARGS%

if errorlevel 1 (
    echo.
    echo [!] Коллектор завершился с ошибкой. Проверьте:
    echo     - установлен ли плагин x64dbg-automate в plugins x32dbg;
    echo     - установлен ли пакет: pip install -r automate\requirements.txt;
    echo     - запущен ли клиент под теми же правами, что и отладчик.
)

echo.
echo [+] Результат: %OUT_DIR%
if exist "%OUT_DIR%" start "" explorer "%OUT_DIR%"

:finish
echo.
pause
endlocal
