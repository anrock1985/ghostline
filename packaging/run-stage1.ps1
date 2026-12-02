# Приёмочный прогон этапа 1 на Windows: инжект адаптера и наблюдение потока.
#
# Сценарий запускается из `run-stage1.cmd` (двойной щелчок). Скрипт:
#   1. находит PID клиента;
#   2. ставит хук (`attach --backend engine_packet`);
#   3. ждёт оператора и наблюдает поток (`ghostline-probe watch`, только чтение).
# Всё, что печатается, дублируется в отдельный журнал прогона под `logs\`, чтобы
# два запуска подряд сохранялись независимо друг от друга.
#
# Ничего в игре не меняется: `watch` отправляет только `Hello`/`Ping`
# (`INV-GL-24`). Вмешательство ограничено установкой хука адаптером.

[CmdletBinding()]
param(
    [int]$DurationMs = 60000,
    [string]$Backend = 'engine_packet',
    [string]$ProcessName = 'l2.exe'
)

$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logDir = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir "run-$stamp.log"
$probeDump = Join-Path $logDir "watch-$stamp.log"

function Write-Log {
    param([string]$Text)
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text
    Write-Host $line
    Add-Content -LiteralPath $log -Value $line
}

# Запускает программу из каталога комплекта, печатает её вывод и дублирует его в
# журнал. Возвращает код выхода и строки вывода.
function Invoke-Bundle {
    param([string]$Exe, [string[]]$StepArgs)
    Write-Log (">> {0} {1}" -f $Exe, ($StepArgs -join ' '))
    $output = & (Join-Path $root $Exe) @StepArgs 2>&1
    $code = $LASTEXITCODE
    foreach ($line in @($output)) {
        $text = [string]$line
        Write-Host $text
        Add-Content -LiteralPath $log -Value $text
    }
    Write-Log ('<< exit code {0}' -f $code)
    [pscustomobject]@{ Code = $code; Output = @($output) }
}

Write-Log ('ghostline: приёмочный прогон этапа 1; каталог комплекта {0}' -f $root)
Write-Log ('backend={0} duration_ms={1} process={2}' -f $Backend, $DurationMs, $ProcessName)

# Проверить, что весь комплект на месте.
$required = 'ghostline-ctl.exe', 'ghostline-loader-x86.exe', 'ghostline_adapter_x86.dll', 'ghostline-probe.exe'
$missing = $required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $root $_)) }
if ($missing) {
    Write-Log ('[!] В каталоге комплекта не хватает файлов: {0}' -f ($missing -join ', '))
    Write-Log '    Скопируйте весь комплект целиком и повторите.'
    exit 6
}

# Шаг 1. Найти клиент.
$status = Invoke-Bundle 'ghostline-ctl.exe' @('status', '--process', $ProcessName)
$pidLine = $status.Output | Where-Object { $_ -match '^pid=\d+$' } | Select-Object -First 1
if ($status.Code -ne 0 -or -not $pidLine) {
    Write-Log '[!] Клиент не найден. Запустите l2.exe, войдите в мир и повторите.'
    Write-Log '    Если у клиента другое имя, перезапустите с параметром -ProcessName <имя.exe>.'
    exit 2
}
$clientPid = [int]($pidLine -replace '^pid=', '')
Write-Log ('клиент найден: pid={0}' -f $clientPid)

# Шаг 2. Инжект адаптера с игровым бэкендом (ставит хук Engine.dll).
$attach = Invoke-Bundle 'ghostline-ctl.exe' @('attach', '--pid', "$clientPid", '--backend', $Backend)
if ($attach.Code -ne 0) {
    Write-Log '[!] attach не удался. Смотрите код выхода и сообщение выше.'
    Write-Log '    Расшифровка кодов — в INSTRUCTIONS.md, раздел 6.'
    exit 3
}

# Шаг 3. Убедиться, что канал поднят.
$ready = Invoke-Bundle 'ghostline-ctl.exe' @('status', '--pid', "$clientPid")
$readyLine = $ready.Output | Where-Object { $_ -match '^pipe_ready=\d+$' } | Select-Object -First 1
if ($readyLine -notmatch 'pipe_ready=1') {
    Write-Log '[!] Канал ещё не готов (pipe_ready!=1). Смотрите лог адаптера:'
    Write-Log ('    {0}\logs\ghostline-adapter-{1}.log' -f $root, $clientPid)
    Write-Log ('    (запасной путь: {0}\ghostline-adapter-{1}.log)' -f $env:TEMP, $clientPid)
    exit 4
}

# Шаг 4. Наблюдение потока во время действий в игре.
Write-Host ''
Write-Host 'Сейчас войдите в мир (если ещё не вошли) и подготовьтесь к действиям:'
Write-Host 'шаг по полу, удар по NPC, открытие инвентаря, отправка сообщения в чат.'
Write-Host 'Наблюдение включится сразу после нажатия Enter и продлится столько времени,'
Write-Host ('сколько указано параметром -DurationMs (сейчас {0} мс).' -f $DurationMs)
[void](Read-Host 'Нажмите Enter, чтобы начать наблюдение')

$probe = Invoke-Bundle 'ghostline-probe.exe' @(
    'watch', '--pid', "$clientPid", '--duration-ms', "$DurationMs", '--dump', $probeDump
)
if ($probe.Code -ne 0) {
    Write-Log '[!] Наблюдение завершилось с ошибкой. Смотрите сообщение выше.'
    exit 5
}

# Шаг 5. Итог и артефакты.
Write-Log 'Готово. Артефакты для разбора:'
Write-Log ('  дамп probe:    {0}' -f $probeDump)
Write-Log ('  лог адаптера:  {0}\logs\ghostline-adapter-{1}.log' -f $root, $clientPid)
Write-Log ('                 (запасной путь: {0}\ghostline-adapter-{1}.log)' -f $env:TEMP, $clientPid)
Write-Log ('  журнал прогона: {0}' -f $log)
Write-Log 'Отправьте эти файлы разработчику (см. INSTRUCTIONS.md, раздел 7).'
exit 0
