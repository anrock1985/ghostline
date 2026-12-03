@echo off
chcp 65001 >nul
rem ===========================================================================
rem  ghostline: найти PID клиента и открыть x32dbg для ручного подключения
rem  Двойной клик. Права администратора запрашиваются сами.
rem  При запуске через -p в проверенной сборке x32dbg зависала команда Pause.
rem ===========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "X32DBG=C:\tools\x64dbg\release\x32\x32dbg.exe"
set "PROCESS_NAME=l2"
set "OUT_DIR=C:\ghostline-data"
set "COLLECT_LAUNCHER=%~f0"
set "RESULT=1"

fltmc >nul 2>&1
if errorlevel 1 (
    echo Требуются права администратора. Открываю запрос UAC...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:COLLECT_LAUNCHER -Verb RunAs"
    exit /b
)

rem --- Приватный каталог временных файлов этого вызова ----------------------
rem Параллельные вызовы не должны делить файлы выбора PID или пути
rem (шаг 9 плана 12).
call :make_scratch
if not defined SCRATCH (
    echo [!] Не удалось создать временный каталог.
    goto :finish
)

echo.
echo === ghostline: x32dbg + l2.exe ===
echo.
echo Подготовьте клиент игры перед выбором сценария:
echo   Запустите игру обычным способом и войдите персонажем в игровой мир.
echo   Дождитесь загрузки мира и оставьте окно игры открытым.
echo   До запуска сценария оставьте персонажа на месте.
echo.

call :pick_pid
if not defined PID (
    echo [!] Процесс %PROCESS_NAME%.exe не запущен.
    echo     Сначала запустите клиент и войдите в мир, потом повторите.
    goto :finish
)

echo [+] Найден %PROCESS_NAME%.exe, PID=%PID%

if exist "%X32DBG%" goto :x32dbg_ready

echo.
echo [!] x32dbg не найден в стандартном месте. Открываю выбор файла...
call :pick_x32dbg
if errorlevel 1 set /p "X32DBG=Укажите полный путь к x32dbg.exe: "

:x32dbg_ready
rem Пользователь может вставить путь вместе с кавычками - убираем их.
set "X32DBG=%X32DBG:"=%"
if not exist "%X32DBG%" (
    echo [!] Файл не найден. Выход.
    goto :finish
)

rem --- Что загрузить в отладчике --------------------------------------------
echo.
echo Выберите сценарий и запомните файл:
echo   1. collect-both.txt    - лог отправки и приёма (начать с него)
echo   2. collect-send.txt    - лог только отправки
echo   3. collect-recv.txt    - лог только приёма
echo   4. capture-send.txt    - остановка и полный буфер отправки
echo   5. capture-recv.txt    - остановка и полный буфер приёма
echo   6. dump-stack.txt      - остановка и стек вызовов
echo.
set "CHOICE=1"
set /p "CHOICE=Номер сценария [1]: "

set "SCRIPT_FILE="
if "%CHOICE:"=%"=="2" set "SCRIPT_FILE=collect-send.txt"
if "%CHOICE:"=%"=="3" set "SCRIPT_FILE=collect-recv.txt"
if "%CHOICE:"=%"=="4" set "SCRIPT_FILE=capture-send.txt"
if "%CHOICE:"=%"=="5" set "SCRIPT_FILE=capture-recv.txt"
if "%CHOICE:"=%"=="6" set "SCRIPT_FILE=dump-stack.txt"
if not defined SCRIPT_FILE set "SCRIPT_FILE=collect-both.txt"

set "SCRIPT_PATH=%~dp0x64dbg\%SCRIPT_FILE%"
echo.
echo [+] Скрипт: "%SCRIPT_PATH%"
if not exist "%SCRIPT_PATH%" (
    echo Файл сценария отсутствует. Распакуйте архив проекта целиком и повторите запуск.
    goto :finish
)
powershell -NoProfile -Command "Set-Clipboard -Value $env:SCRIPT_PATH -ErrorAction Stop"
if errorlevel 1 (
    echo     Буфер обмена недоступен. Выберите файл по пути, указанному выше.
) else (
    echo     Полный путь скопирован в буфер обмена. Сам файл уже лежит в папке x64dbg рядом с ярлыком.
)

echo [+] Открываю x32dbg. Для подключения выберите File -^> Attach и PID %PID%.
start "" "%X32DBG%"
if errorlevel 1 goto :finish
set "RESULT=0"

echo.
echo Дальше в отладчике:
echo   1. Выберите File -^> Attach. Дважды щёлкните по строке с PID %PID%.
echo      Когда в заголовке появится PID %PID%, проверьте статус в левом нижнем углу.
echo      Если там Running, выберите Debug -^> Pause.
echo      Продолжайте, когда внизу появится Paused.
echo      Если осталось Running, запишите новые строки в Log после Debug -^> Pause и статус внизу.
echo      Если статус остался Running и вы завершаете сеанс, выберите File -^> Detach.
echo      Дождитесь строки Detached! в Log.
echo   2. Во вкладке Script щёлкните правой кнопкой: Load Script -^> Open...
echo      Вставьте путь в поле имени файла или выберите "%SCRIPT_PATH%". Нажмите Open.
echo      Во вкладке Script появятся команды из %SCRIPT_FILE%.
echo   3. Щёлкните правой кнопкой по строкам скрипта и выберите Run. Откройте вкладку Log.
echo      Когда увидите ready в Log и Running внизу, щёлкните по заголовку окна игры.
echo      Один раз щёлкните левой кнопкой по свободному полу в нескольких шагах от персонажа.
echo      Вернитесь в Log. Если в сценариях 4-6 уже Paused, сразу проверьте результат.
echo   4. Сценарии 1-3: дождитесь новой строки SND или RCV в Log. Выберите Debug -^> Pause.
echo      Когда появится Paused, сохраните журнал через правый клик в Log -^> Select All -^> Copy.
echo   5. Сценарии 4-6: дождитесь Paused. Для 4-5 проверьте captured в Log и файл рядом с x32dbg.
echo      Для сценария 6 откройте Call Stack: в таблице должны быть видны кадры стека.
echo   6. Сохраните результат в "%OUT_DIR%". Если внизу Paused, выберите Debug -^> Run.
echo      Когда внизу появится Running, выберите File -^> Detach. Дождитесь строки Detached! в Log.
echo      Вернитесь в игру и откройте инвентарь мышью, чтобы проверить отклик клиента.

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
