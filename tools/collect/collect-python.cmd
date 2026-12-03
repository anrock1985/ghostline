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
set "RESULT=1"

rem --- Приватный каталог временных файлов этого вызова ----------------------
rem Параллельные вызовы не должны делить файлы выбора PID или пути
rem (шаг 9 плана 12).
call :make_scratch
if not defined SCRATCH (
    echo [!] Не удалось создать временный каталог.
    goto :finish
)

echo.
echo === ghostline: Python-коллектор пакетов ===
echo.

python -c "from x64dbg_automate import X64DbgClient; from x64dbg_automate.events import EventType"
if errorlevel 1 (
    echo [!] Не удалось загрузить Python-коллектор. На Windows ARM64 используйте Python 3.13 x64.
    echo     Установка зависимостей: python -m pip install -r automate\requirements.txt
    goto :finish
)

call :pick_pid
if not defined PID (
    echo [!] Процесс %PROCESS_NAME%.exe не запущен.
    echo     Сначала запустите клиент и войдите в мир.
    goto :finish
)
echo [+] Найден %PROCESS_NAME%.exe, PID=%PID%

if exist "%X32DBG%" goto :x32dbg_ready

echo.
echo [!] x32dbg не найден в стандартном месте. Открываю выбор файла...
call :pick_x32dbg
if errorlevel 1 set /p "X32DBG=Путь к x32dbg.exe: "

:x32dbg_ready
rem Пользователь может вставить путь вместе с кавычками - убираем их.
set "X32DBG=%X32DBG:"=%"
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

set "LEN_ARGS="
if not defined PACKET_LEN goto :collect
set LEN_ARGS=--stop-on-len "%PACKET_LEN:"=%"

:collect
echo.
echo [+] Запускаю коллектор. Attach занимает несколько секунд...
python "%~dp0automate\collect_packets.py" --pid "%PID%" --x64dbg "%X32DBG%" --symbol "%SYMBOL:"=%" --out "%OUT_DIR%" %LEN_ARGS%
set "RESULT=%errorlevel%"

if not "%RESULT%"=="0" (
    echo.
    echo [!] Коллектор завершился с ошибкой. Проверьте:
    echo     - установлен ли плагин x64dbg-automate в plugins x32dbg;
    echo     - запущен ли клиент под теми же правами, что и отладчик.
    goto :finish
)

echo.
echo [+] Результат: %OUT_DIR%
if exist "%OUT_DIR%" start "" explorer "%OUT_DIR%"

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

:pick_x32dbg
set "PICK_RESULT=%SCRATCH%\x32dbg.txt"
if exist "%PICK_RESULT%" del "%PICK_RESULT%" >nul 2>&1

powershell -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0lib\pick-path.ps1" -Kind x32dbg -OutFile "%PICK_RESULT%"
if errorlevel 1 exit /b 1
if not exist "%PICK_RESULT%" exit /b 1

set "X32DBG="
set /p X32DBG=<"%PICK_RESULT%"
del "%PICK_RESULT%" >nul 2>&1

if not defined X32DBG exit /b 1
exit /b 0
