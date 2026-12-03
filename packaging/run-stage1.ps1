# Приёмочный прогон этапа 1 на Windows: инжект адаптера и наблюдение потока.
#
# Сценарий запускается из `run-stage1.cmd` (двойной щелчок). Скрипт:
#   1. находит PID клиента;
#   2. ставит хук (`attach --backend engine_packet`);
#   3. ждёт оператора и наблюдает поток (`ghostline-probe watch --json`);
#   4. вычисляет итог пакетной приёмки и возвращает ненулевой код при провале.
# Всё, что печатается, дублируется в отдельный журнал прогона под `logs\`, чтобы
# два запуска подряд сохранялись независимо друг от друга.
#
# Ничего в игре не меняется: `watch` отправляет только `Hello`/`Ping`
# (`INV-GL-24`). Вмешательство ограничено установкой хука адаптером.
#
# Итог приёмки вычисляет чистая функция `Get-AcceptanceVerdict` (без запуска
# процессов), поэтому её можно проверить на фиксированных данных:
#   .\run-stage1.ps1 -SelfTest

[CmdletBinding()]
param(
    [int]$DurationMs = 60000,
    [string]$Backend = 'engine_packet',
    [string]$ProcessName = 'l2.exe',
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'

# ===========================================================================
# Итог пакетной приёмки (чистая функция).
# ===========================================================================

function Test-NumericField {
    param($Object, [string]$Name)
    $prop = $Object.PSObject.Properties[$Name]
    if (-not $prop -or $null -eq $prop.Value) { return $false }
    $value = $prop.Value
    return ($value -is [int] -or $value -is [long] -or $value -is [int64] -or $value -is [double])
}

function Test-FieldPresent {
    param($Object, [string]$Name)
    $prop = $Object.PSObject.Properties[$Name]
    if (-not $prop) { return $false }
    if ($null -eq $prop.Value) { return $false }
    return $true
}

# Переводит результат probe, запрошенный PID, ожидаемые версии и режим в решение
# приёмки. Возвращает объект: Ok (bool), ExitCode (int), Lines (список строк).
#
# Таблица решений (сверху вниз, docs/stage1/11-watch-acceptance-fix-plan.md):
#   1. ошибка процесса/формата/дампа/несовместимый HelloAck  -> ошибка;
#   2. канал закрылся раньше окна или ошибки протокола        -> прогон неполный;
#   3. требуемый бит IN/OUT снят                              -> направление не поддержано;
#   4. возможность объявлена, но за окно 0 пакетов            -> «получено 0»;
#   5. окно по времени, PID и версии подтверждены, оба
#      направления поддержаны и дали пакеты с байтами, дамп
#      записан, ошибок нет                                   -> приёмка пройдена.
function Get-AcceptanceVerdict {
    param(
        [Parameter(Mandatory)] $Probe,
        [Parameter(Mandatory)] [int] $RequestedPid,
        [Parameter(Mandatory)] [int] $ExpectedProtocol,
        [Parameter(Mandatory)] [int] $ExpectedAbi,
        [Parameter(Mandatory)] [string] $Mode,
        [Parameter(Mandatory)] [bool] $DumpWritten
    )

    $lines = New-Object System.Collections.Generic.List[string]
    $fail = $false
    $failReason = ''

    $add = {
        param([string]$label, [string]$text)
        $lines.Add(('{0}: {1}' -f $label, $text))
    }

    # --- Разбор отчёта: обязательные поля и их типы -----------------------
    $numericRequired = @(
        'pid', 'packet_in', 'packet_out', 'in_bytes', 'out_bytes', 'window_events',
        'session_states', 'pings', 'pongs', 'errors', 'decode_errors', 'capabilities',
        'elapsed_ms', 'connect_ms', 'close_ms'
    )
    $missing = @()
    foreach ($name in $numericRequired) {
        if (-not (Test-NumericField -Object $Probe -Name $name)) { $missing += $name }
    }
    if (-not (Test-FieldPresent -Object $Probe -Name 'status')) { $missing += 'status' }
    if (-not (Test-FieldPresent -Object $Probe -Name 'stop_reason')) { $missing += 'stop_reason' }
    $helloProp = $Probe.PSObject.Properties['hello_ack']
    if (-not $helloProp -or $null -eq $helloProp.Value) { $missing += 'hello_ack' }
    # requested_ms допустимо null только без ограничения времени; в пакетном
    # прогоне длительность всегда задана.
    if (-not (Test-NumericField -Object $Probe -Name 'requested_ms')) { $missing += 'requested_ms' }

    if ($missing.Count -gt 0) {
        $add.Invoke('Формат', ('в отчёте нет обязательных полей: ' + ($missing -join ', ')))
        $add.Invoke('Итог', 'ошибка формата отчёта; приёмка не выполнена')
        return [pscustomobject]@{ Ok = $false; ExitCode = 5; Lines = $lines }
    }

    if ($Probe.status -ne 'ok') {
        $message = if ($Probe.PSObject.Properties['message']) { [string]$Probe.message } else { '<без сообщения>' }
        $add.Invoke('Процесс', ('probe вернул status={0}: {1}' -f $Probe.status, $message))
        $add.Invoke('Итог', 'ошибка прогона; приёмка не выполнена')
        return [pscustomobject]@{ Ok = $false; ExitCode = 5; Lines = $lines }
    }

    # --- Соединение: HelloAck, PID и версии -------------------------------
    $connectionOk = $true
    if (-not $Probe.hello_ack) {
        $add.Invoke('Соединение', 'HelloAck не получен (адаптер не ответил)')
        $connectionOk = $false
    }
    elseif (-not (Test-NumericField -Object $Probe -Name 'host_pid')) {
        $add.Invoke('Соединение', 'в HelloAck нет host_pid')
        $connectionOk = $false
    }
    elseif ([int64]$Probe.host_pid -ne $RequestedPid) {
        $add.Invoke('Соединение', ('чужой PID: ожидался {0}, получен {1}' -f $RequestedPid, $Probe.host_pid))
        $connectionOk = $false
    }
    elseif ([int64]$Probe.protocol -ne $ExpectedProtocol -or [int64]$Probe.abi -ne $ExpectedAbi) {
        $add.Invoke('Соединение', ('несовместимые версии: protocol={0}/abi={1}, ожидалось {2}/{3}' -f `
            $Probe.protocol, $Probe.abi, $ExpectedProtocol, $ExpectedAbi))
        $connectionOk = $false
    }
    else {
        $add.Invoke('Соединение', ('подтверждено: pid={0} protocol={1} abi={2} generation={3} session={4:x8} elapsed_ms={5}' -f `
            $Probe.host_pid, $Probe.protocol, $Probe.abi, $Probe.generation, [int64]$Probe.session_id, $Probe.elapsed_ms))
    }

    if (-not $connectionOk) {
        $add.Invoke('Итог', 'соединение не подтверждено; приёмка не выполнена')
        return [pscustomobject]@{ Ok = $false; ExitCode = 5; Lines = $lines }
    }

    # --- Диагностический режим: пакетная проверка не выполняется -----------
    if ($Mode -ne 'engine_packet') {
        $add.Invoke('Входящие', 'пакетная проверка не выполнялась (backend=' + $Mode + ')')
        $add.Invoke('Исходящие', 'пакетная проверка не выполнялась (backend=' + $Mode + ')')
        $add.Invoke('Дамп', $(if ($DumpWritten) { 'записан' } else { 'не записан' }))
        $add.Invoke('Итог', 'диагностический режим: соединение подтверждено, пакеты не проверялись')
        return [pscustomobject]@{ Ok = $true; ExitCode = 0; Lines = $lines }
    }

    # --- Полнота прогона ---------------------------------------------------
    if ($Probe.errors -gt 0 -or $Probe.decode_errors -gt 0) {
        $add.Invoke('Протокол', ('ошибки: errors={0} decode_errors={1}' -f $Probe.errors, $Probe.decode_errors))
        $fail = $true
        $failReason = 'канал неполный: ошибки протокола или декодирования'
    }
    elseif ($Probe.stop_reason -ne 'duration_elapsed') {
        $add.Invoke('Окно', ('наблюдение завершилось не по времени: stop_reason={0}' -f $Probe.stop_reason))
        $fail = $true
        $failReason = 'канал закрылся раньше конца окна'
    }

    # --- Направления -------------------------------------------------------
    $inBit = ([int64]$Probe.capabilities -band 0x04) -ne 0
    $outBit = ([int64]$Probe.capabilities -band 0x08) -ne 0

    if (-not $inBit) {
        $add.Invoke('Входящие', 'не поддерживаются этой сборкой (бит CAP_PACKET_IN снят)')
        $fail = $true
        if (-not $failReason) { $failReason = 'не поддерживается входящее направление' }
    }
    elseif ($Probe.packet_in -gt 0 -and $Probe.in_bytes -gt 0) {
        $add.Invoke('Входящие', ('подтверждены: packet_in={0}, in_bytes={1}' -f $Probe.packet_in, $Probe.in_bytes))
    }
    else {
        $add.Invoke('Входящие', 'за время наблюдения получено 0')
        $fail = $true
        if (-not $failReason) { $failReason = 'по входящему направлению получено 0 пакетов' }
    }

    if (-not $outBit) {
        $add.Invoke('Исходящие', 'не поддерживаются этой сборкой (бит CAP_PACKET_OUT снят)')
        $fail = $true
        if (-not $failReason) { $failReason = 'не поддерживается исходящее направление' }
    }
    elseif ($Probe.packet_out -gt 0 -and $Probe.out_bytes -gt 0) {
        $add.Invoke('Исходящие', ('подтверждены: packet_out={0}, out_bytes={1}' -f $Probe.packet_out, $Probe.out_bytes))
    }
    else {
        $add.Invoke('Исходящие', 'за время наблюдения получено 0')
        $fail = $true
        if (-not $failReason) { $failReason = 'по исходящему направлению получено 0 пакетов' }
    }

    $add.Invoke('Дамп', $(if ($DumpWritten) { 'записан' } else { 'не записан' }))
    if (-not $DumpWritten) {
        $fail = $true
        if (-not $failReason) { $failReason = 'дамп не записан' }
    }

    if ($fail) {
        $add.Invoke('Итог', ('приёмка не пройдена: ' + $failReason))
        return [pscustomobject]@{ Ok = $false; ExitCode = 5; Lines = $lines }
    }

    $add.Invoke('Итог', 'пакетное наблюдение прошло')
    return [pscustomobject]@{ Ok = $true; ExitCode = 0; Lines = $lines }
}

# Самопроверка чистой функции на фиксированных данных (без клиента и Windows).
# Запуск: .\run-stage1.ps1 -SelfTest
function Invoke-SelfTest {
    $model = @'
{
  "status": "ok", "command": "watch", "pid": 16576,
  "hello_ack": true, "host_pid": 16576, "protocol": 1, "abi": 1,
  "generation": 1, "session_id": 88307766, "capabilities": 15,
  "packet_in": 0, "packet_out": 0, "in_bytes": 0, "out_bytes": 0,
  "window_events": 3, "session_states": 0, "pings": 2, "pongs": 1,
  "rtt_ms": 13200, "errors": 0, "decode_errors": 0,
  "requested_ms": 60000, "elapsed_ms": 128000, "connect_ms": 0, "close_ms": 0,
  "stop_reason": "duration_elapsed"
}
'@

    $cases = @()

    # 1. Известный прогон 16576: пустая выборка -> приёмка не пройдена.
    $cases += [pscustomobject]@{ Name = '16576 пустой прогон'; Expect = $false; Probe = $model; Pid = 16576; Mode = 'engine_packet'; Dump = $true }

    # 2. Положительный контроль: оба направления, пакеты с байтами -> пройдено.
    $positive = @'
{
  "status": "ok", "pid": 16576, "hello_ack": true, "host_pid": 16576,
  "protocol": 1, "abi": 1, "generation": 1, "session_id": 88307766, "capabilities": 15,
  "packet_in": 1, "packet_out": 1, "in_bytes": 3, "out_bytes": 4,
  "window_events": 0, "session_states": 0, "pings": 57, "pongs": 57, "rtt_ms": 3,
  "errors": 0, "decode_errors": 0, "requested_ms": 60000, "elapsed_ms": 60000,
  "connect_ms": 0, "close_ms": 60000, "stop_reason": "duration_elapsed"
}
'@
    $cases += [pscustomobject]@{ Name = 'положительный контроль'; Expect = $true; Probe = $positive; Pid = 16576; Mode = 'engine_packet'; Dump = $true }

    # 3. Маска 0x07 (OUT снят), но входящий кадр есть -> общий провал.
    $mask07 = @'
{
  "status": "ok", "pid": 16576, "hello_ack": true, "host_pid": 16576,
  "protocol": 1, "abi": 1, "generation": 1, "session_id": 1, "capabilities": 7,
  "packet_in": 1, "packet_out": 0, "in_bytes": 3, "out_bytes": 0,
  "window_events": 0, "session_states": 0, "pings": 5, "pongs": 5, "rtt_ms": 3,
  "errors": 0, "decode_errors": 0, "requested_ms": 60000, "elapsed_ms": 60000,
  "connect_ms": 0, "close_ms": 60000, "stop_reason": "duration_elapsed"
}
'@
    $cases += [pscustomobject]@{ Name = 'OUT снят'; Expect = $false; Probe = $mask07; Pid = 16576; Mode = 'engine_packet'; Dump = $true }

    # 4. Нет HelloAck.
    $noAck = $model -replace '"hello_ack": true', '"hello_ack": false' -replace '"host_pid": 16576', '"host_pid": null'
    $cases += [pscustomobject]@{ Name = 'нет HelloAck'; Expect = $false; Probe = $noAck; Pid = 16576; Mode = 'engine_packet'; Dump = $true }

    # 5. Чужой PID.
    $cases += [pscustomobject]@{ Name = 'чужой PID'; Expect = $false; Probe = $positive; Pid = 1111; Mode = 'engine_packet'; Dump = $true }

    # 6. Обрыв после первого пакета.
    $broken = $model -replace '"stop_reason": "duration_elapsed"', '"stop_reason": "peer_closed"'
    $cases += [pscustomobject]@{ Name = 'обрыв канала'; Expect = $false; Probe = $broken; Pid = 16576; Mode = 'engine_packet'; Dump = $true }

    # 7. Старый отчёт без новых полей.
    $old = '{"status":"ok","command":"watch","pid":16576,"hello_ack":true,"capabilities":15,"packet_in":0,"packet_out":0,"window_events":0,"session_states":0,"pings":1,"pongs":1,"errors":0,"decode_errors":0}'
    $cases += [pscustomobject]@{ Name = 'старый JSON'; Expect = $false; Probe = $old; Pid = 16576; Mode = 'engine_packet'; Dump = $true }

    # 8. Диагностический режим: пакеты не проверяются.
    $cases += [pscustomobject]@{ Name = 'режим none'; Expect = $true; Probe = $model; Pid = 16576; Mode = 'none'; Dump = $true }

    $failed = 0
    foreach ($case in $cases) {
        $probe = if ($case.Probe -is [string]) { $case.Probe | ConvertFrom-Json } else { $case.Probe | ConvertFrom-Json }
        $verdict = Get-AcceptanceVerdict -Probe $probe -RequestedPid $case.Pid -ExpectedProtocol 1 -ExpectedAbi 1 -Mode $case.Mode -DumpWritten $case.Dump
        $ok = ($verdict.Ok -eq $case.Expect)
        if (-not $ok) { $failed++ }
        $mark = if ($ok) { 'PASS' } else { 'FAIL' }
        Write-Host ('[{0}] {1} -> Ok={2} (ожидалось {3})' -f $mark, $case.Name, $verdict.Ok, $case.Expect)
        if (-not $ok) {
            foreach ($line in $verdict.Lines) { Write-Host ('        ' + $line) }
        }
    }

    if ($failed -gt 0) {
        Write-Host ('Самопроверка провалена: {0} из {1}' -f $failed, $cases.Count)
        exit 1
    }
    Write-Host ('Самопроверка пройдена: {0} случаев' -f $cases.Count)
    exit 0
}

if ($SelfTest) {
    Invoke-SelfTest
    return
}

# ===========================================================================
# Прогон на клиенте.
# ===========================================================================

$root = $PSScriptRoot
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logDir = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir "run-$stamp.log"
$probeDump = Join-Path $logDir "watch-$stamp.log"
# Общий идентификатор прогона: и журнал, и дамп, и лог адаптера привязываются к
# одному run-id (совпадает с отметкой времени в именах файлов).
$runId = $stamp

function Write-Log {
    param([string]$Text)
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text
    Write-Host $line
    Add-Content -LiteralPath $log -Value $line
}

# Запускает программу из каталога комплекта, печатает смешанный вывод и дублирует
# его в журнал. Возвращает код выхода и строки вывода.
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

# Запускает программу, сохраняя stdout и stderr раздельно (требуется для разбора
# JSON). Возвращает код выхода и оба потока.
function Invoke-BundleCapture {
    param([string]$Exe, [string[]]$StepArgs)
    Write-Log (">> {0} {1}" -f $Exe, ($StepArgs -join ' '))
    $outFile = Join-Path $env:TEMP ('ghostline-out-' + [guid]::NewGuid().ToString('N') + '.txt')
    $errFile = Join-Path $env:TEMP ('ghostline-err-' + [guid]::NewGuid().ToString('N') + '.txt')
    & (Join-Path $root $Exe) @StepArgs 1> $outFile 2> $errFile
    $code = $LASTEXITCODE
    $stdout = if (Test-Path -LiteralPath $outFile) { @(Get-Content -LiteralPath $outFile) } else { @() }
    $stderr = if (Test-Path -LiteralPath $errFile) { @(Get-Content -LiteralPath $errFile) } else { @() }
    Remove-Item -LiteralPath $outFile, $errFile -ErrorAction SilentlyContinue
    foreach ($line in $stdout) { Write-Host $line; Add-Content -LiteralPath $log -Value $line }
    foreach ($line in $stderr) { Write-Host $line; Add-Content -LiteralPath $log -Value $line }
    Write-Log ('<< exit code {0}' -f $code)
    [pscustomobject]@{ Code = $code; Stdout = $stdout; Stderr = $stderr }
}

Write-Log ('ghostline: приёмочный прогон этапа 1; каталог комплекта {0}' -f $root)
Write-Log ('run_id={0} backend={1} duration_ms={2} process={3}' -f $runId, $Backend, $DurationMs, $ProcessName)

# Проверить, что весь комплект на месте.
$required = 'ghostline-ctl.exe', 'ghostline-loader-x86.exe', 'ghostline_adapter_x86.dll', 'ghostline-probe.exe'
$missing = $required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $root $_)) }
if ($missing) {
    Write-Log ('[!] В каталоге комплекта не хватает файлов: {0}' -f ($missing -join ', '))
    Write-Log '    Скопируйте весь комплект целиком и повторите.'
    exit 6
}

# Шаг 5.1: привязать прогон к конкретной сборке файлов на диске. Версия, ревизия
# и признак грязного дерева — из BUILD-INFO.txt; SHA-256 бинарников считаем сами.
function Write-BuildContext {
    $info = Join-Path $root 'BUILD-INFO.txt'
    if (Test-Path -LiteralPath $info) {
        $fields = @{}
        foreach ($line in Get-Content -LiteralPath $info) {
            if ($line -match '^([^=]+)=(.*)$') { $fields[$Matches[1]] = $Matches[2] }
        }
        Write-Log ('сборка: version={0} git_rev={1} git_dirty={2} date={3}' -f `
            $fields['version'], $fields['git_rev'], $fields['git_dirty'], $fields['date'])
    }
    else {
        Write-Log 'сборка: BUILD-INFO.txt отсутствует — версия и ревизия неизвестны'
    }
    foreach ($name in 'ghostline-probe.exe', 'ghostline_adapter_x86.dll') {
        $path = Join-Path $root $name
        if (Test-Path -LiteralPath $path) {
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            Write-Log ('sha256: {0} = {1}' -f $name, $hash.ToLower())
        }
    }
}

Write-BuildContext

# Ожидаемые версии протокола/ABI берём у самого комплекта.
$expectedProtocol = 0
$expectedAbi = 0
$version = Invoke-Bundle 'ghostline-ctl.exe' @('version')
$protocolLine = $version.Output | Where-Object { $_ -match '^protocol=\d+$' } | Select-Object -First 1
$abiLine = $version.Output | Where-Object { $_ -match '^abi=\d+$' } | Select-Object -First 1
if ($protocolLine) { $expectedProtocol = [int]($protocolLine -replace '^protocol=', '') }
if ($abiLine) { $expectedAbi = [int]($abiLine -replace '^abi=', '') }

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

# Если адаптер уже был загружен, SHA-256 файла на диске НЕ описывает тот
# экземпляр, что работает в процессе: с версией ранее загруженной DLL по нему
# судить нельзя (`docs/stage1/11-watch-acceptance-fix-plan.md`, шаг 5.1).
$alreadyLine = $attach.Output | Where-Object { $_ -match '^already_attached=\d+$' } | Select-Object -First 1
if ($alreadyLine -eq 'already_attached=1') {
    Write-Log 'версия: already_attached=1 — в процессе работает ранее загруженный экземпляр;'
    Write-Log '      хеш файла на диске относится к этой версии, но не к загруженному модулю.'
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

$probe = Invoke-BundleCapture 'ghostline-probe.exe' @(
    'watch', '--pid', "$clientPid", '--duration-ms', "$DurationMs", '--json', '--dump', $probeDump
)

# Разбор JSON выполняем строго: повреждённый или пропущенный обязательный отчёт
# не должен молча превращаться в ноль.
$probeObject = $null
$reportText = ($probe.Stdout -join "`n").Trim()
if ($reportText) {
    try { $probeObject = $reportText | ConvertFrom-Json } catch { $probeObject = $null }
}

$dumpWritten = (Test-Path -LiteralPath $probeDump) -and ((Get-Item -LiteralPath $probeDump).Length -gt 0)

if ($probe.Code -ne 0 -and $null -eq $probeObject) {
    Write-Log '[!] Наблюдение завершилось с ошибкой до формирования отчёта. Смотрите сообщение выше.'
    exit 5
}
if ($null -eq $probeObject) {
    Write-Log '[!] Отчёт probe повреждён или пуст — приёмка не выполнена.'
    exit 5
}

$verdict = Get-AcceptanceVerdict -Probe $probeObject -RequestedPid $clientPid `
    -ExpectedProtocol $expectedProtocol -ExpectedAbi $expectedAbi -Mode $Backend -DumpWritten $dumpWritten
foreach ($line in $verdict.Lines) { Write-Log $line }

# Шаг 5. Итог и артефакты.
Write-Log 'Артефакты для разбора:'
Write-Log ('  дамп probe:    {0}' -f $probeDump)
Write-Log ('  лог адаптера:  {0}\logs\ghostline-adapter-{1}.log' -f $root, $clientPid)
Write-Log ('                 (запасной путь: {0}\ghostline-adapter-{1}.log)' -f $env:TEMP, $clientPid)
Write-Log ('  журнал прогона: {0}' -f $log)
Write-Log 'Отправьте эти файлы разработчику (см. INSTRUCTIONS.md, раздел 7).'

if (-not $verdict.Ok) {
    Write-Log ('[!] Приёмка не пройдена (код {0}).' -f $verdict.ExitCode)
}
exit $verdict.ExitCode
