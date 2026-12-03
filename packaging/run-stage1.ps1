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
    [int]$DurationMs = 30000,
    [string]$Backend = 'engine_packet',
    [string]$ProcessName = 'l2.exe',
    [switch]$SelfTest,
    [string]$SendReconFile = ''
)

$ErrorActionPreference = 'Continue'

# ===========================================================================
# Итог пакетной приёмки (чистая функция).
# ===========================================================================

# Проверяет, что поле присутствует и содержит целое число (не bool, не строку,
# не дробь, не null). Различает отсутствие, null, строку и дробь: в Windows
# PowerShell 5.1 приведение типов иначе незаметно превращает их в 0.
function Test-IntegerField {
    param($Object, [string]$Name)
    $prop = $Object.PSObject.Properties[$Name]
    if (-not $prop -or $null -eq $prop.Value) { return $false }
    $value = $prop.Value
    if ($value -is [bool]) { return $false }
    return (
        $value -is [int] -or $value -is [long] -or $value -is [int64] -or
        $value -is [int16] -or $value -is [uint16] -or $value -is [uint32] -or
        $value -is [uint64] -or $value -is [byte] -or $value -is [sbyte]
    )
}

function Test-FieldPresent {
    param($Object, [string]$Name)
    $prop = $Object.PSObject.Properties[$Name]
    if (-not $prop) { return $false }
    if ($null -eq $prop.Value) { return $false }
    return $true
}

# Поле присутствует, содержит целое число и не отрицательно.
function Test-NonNegativeIntegerField {
    param($Object, [string]$Name)
    if (-not (Test-IntegerField -Object $Object -Name $Name)) { return $false }
    return ([int64]$Object.PSObject.Properties[$Name].Value -ge 0)
}

# Поле присутствует и содержит настоящее JSON-булево, а не строку "true"/"false".
function Test-BooleanField {
    param($Object, [string]$Name)
    $prop = $Object.PSObject.Properties[$Name]
    if (-not $prop -or $null -eq $prop.Value) { return $false }
    return ($prop.Value -is [bool])
}

# Состояние дампа probe для приёмки: файл отсутствует, есть только заголовок или
# есть строки данных. Число строк различается по направлениям, чтобы сверить его
# с отчётом probe. Функция только читает файл — процессы не запускаются.
function Get-DumpState {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{ State = 'absent'; RowsIn = 0; RowsOut = 0 }
    }
    if ((Get-Item -LiteralPath $Path).Length -eq 0) {
        return [pscustomobject]@{ State = 'absent'; RowsIn = 0; RowsOut = 0 }
    }
    $rowsIn = 0
    $rowsOut = 0
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '\bIN\b') { $rowsIn++ }
        elseif ($line -match '\bOUT\b') { $rowsOut++ }
    }
    $state = if (($rowsIn + $rowsOut) -gt 0) { 'data' } else { 'header_only' }
    [pscustomobject]@{ State = $state; RowsIn = $rowsIn; RowsOut = $rowsOut }
}

# Переводит результат probe, запрошенный PID, ожидаемые версии, режим, состояние
# дампа, запрошенную длительность и код дочернего процесса в решение приёмки.
# Возвращает объект: Ok (bool), ExitCode (int), Lines (список строк).
#
# Таблица решений (сверху вниз, docs/stage1/12-review-and-run-7136-fix-plan.md):
#   1. ненулевой код probe, ошибка формата, status=error или несовместимый
#      HelloAck                                            -> ошибка, 5;
#   2. канал закрылся раньше окна, ошибки протокола/декода  -> прогон неполный, 5;
#   3. требуемый бит IN/OUT снят                            -> направление не поддержано, 5;
#   4. возможность объявлена, но за окно 0 пакетов/байт     -> «получено 0», 5;
#   5. окно по времени, PID/версии подтверждены, оба
#      направления объявлены и дали пакеты с байтами, дамп
#      записан, ошибок нет                                 -> приёмка пройдена, 0.
function Get-AcceptanceVerdict {
    param(
        [Parameter(Mandatory)] $Probe,
        [Parameter(Mandatory)] [int] $RequestedPid,
        [Parameter(Mandatory)] [int] $ExpectedProtocol,
        [Parameter(Mandatory)] [int] $ExpectedAbi,
        [Parameter(Mandatory)] [string] $Mode,
        [Parameter(Mandatory)] $DumpState,
        [Parameter(Mandatory)] [int] $RequestedMs,
        [int] $ChildExitCode = 0
    )

    $lines = New-Object System.Collections.Generic.List[string]
    $fail = $false
    $failReason = ''

    $add = {
        param([string]$label, [string]$text)
        $lines.Add(('{0}: {1}' -f $label, $text))
    }

    # --- Код дочернего процесса -------------------------------------------
    # Любой ненулевой код probe означает ошибку прогона, даже если отчёт
    # выглядит успешным (docs/stage1/12-review-and-run-7136-fix-plan.md, шаг 3.1).
    if ($ChildExitCode -ne 0) {
        $add.Invoke('Процесс', ('probe завершился с кодом {0}' -f $ChildExitCode))
        $add.Invoke('Итог', 'ошибка прогона; приёмка не выполнена')
        return [pscustomobject]@{ Ok = $false; ExitCode = 5; Lines = $lines }
    }

    # --- Разбор отчёта: обязательные поля и их типы -----------------------
    # Числовые поля, которые должны быть целыми и неотрицательными.
    $numericRequired = @(
        'pid', 'packet_in', 'packet_out', 'in_bytes', 'out_bytes', 'window_events',
        'session_states', 'pings', 'pongs', 'errors', 'decode_errors', 'capabilities',
        'requested_ms', 'elapsed_ms', 'connect_ms', 'close_ms'
    )
    $missing = @()
    foreach ($name in $numericRequired) {
        if (-not (Test-NonNegativeIntegerField -Object $Probe -Name $name)) { $missing += $name }
    }
    if (-not (Test-FieldPresent -Object $Probe -Name 'status')) { $missing += 'status' }
    if (-not (Test-FieldPresent -Object $Probe -Name 'stop_reason')) { $missing += 'stop_reason' }
    if (-not (Test-FieldPresent -Object $Probe -Name 'command')) { $missing += 'command' }
    if (-not (Test-BooleanField -Object $Probe -Name 'hello_ack')) { $missing += 'hello_ack' }

    if ($missing.Count -gt 0) {
        $add.Invoke('Формат', ('в отчёте нет обязательных полей или типы неверны: ' + ($missing -join ', ')))
        $add.Invoke('Итог', 'ошибка формата отчёта; приёмка не выполнена')
        return [pscustomobject]@{ Ok = $false; ExitCode = 5; Lines = $lines }
    }

    if ($Probe.status -ne 'ok') {
        $message = if ($Probe.PSObject.Properties['message']) { [string]$Probe.message } else { '<без сообщения>' }
        $add.Invoke('Процесс', ('probe вернул status={0}: {1}' -f $Probe.status, $message))
        $add.Invoke('Итог', 'ошибка прогона; приёмка не выполнена')
        return [pscustomobject]@{ Ok = $false; ExitCode = 5; Lines = $lines }
    }

    if ($Probe.command -ne 'watch') {
        $add.Invoke('Формат', ('command={0}, ожидалось watch' -f $Probe.command))
        $add.Invoke('Итог', 'ошибка формата отчёта; приёмка не выполнена')
        return [pscustomobject]@{ Ok = $false; ExitCode = 5; Lines = $lines }
    }

    # --- Соединение: HelloAck, PID, версии, поколение и сеанс -------------
    $connectionOk = $true
    if (-not $Probe.hello_ack) {
        $add.Invoke('Соединение', 'HelloAck не получен (адаптер не ответил)')
        $connectionOk = $false
    }
    elseif (-not (Test-IntegerField -Object $Probe -Name 'host_pid')) {
        $add.Invoke('Соединение', 'в HelloAck нет целого host_pid')
        $connectionOk = $false
    }
    elseif ([int64]$Probe.host_pid -ne $RequestedPid) {
        $add.Invoke('Соединение', ('чужой PID: ожидался {0}, получен {1}' -f $RequestedPid, $Probe.host_pid))
        $connectionOk = $false
    }
    elseif (-not (Test-IntegerField -Object $Probe -Name 'protocol') -or
            -not (Test-IntegerField -Object $Probe -Name 'abi')) {
        $add.Invoke('Соединение', 'в HelloAck нет целых protocol/abi')
        $connectionOk = $false
    }
    elseif ([int64]$Probe.protocol -ne $ExpectedProtocol -or [int64]$Probe.abi -ne $ExpectedAbi) {
        $add.Invoke('Соединение', ('несовместимые версии: protocol={0}/abi={1}, ожидалось {2}/{3}' -f `
            $Probe.protocol, $Probe.abi, $ExpectedProtocol, $ExpectedAbi))
        $connectionOk = $false
    }
    elseif (-not (Test-NonNegativeIntegerField -Object $Probe -Name 'generation')) {
        $add.Invoke('Соединение', 'в HelloAck нет целого generation')
        $connectionOk = $false
    }
    elseif (-not (Test-IntegerField -Object $Probe -Name 'session_id') -or [int64]$Probe.session_id -le 0) {
        $add.Invoke('Соединение', 'session_id отсутствует или нулевой')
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

    # --- Длительность окна -------------------------------------------------
    # Запрошенное время должно совпасть с отчётом, а фактическое — уложиться в
    # допуск стенда [requested; requested + 1000] мс. stop_reason сам по себе
    # длительность не подтверждает (план 12, шаг 3.3).
    if ([int64]$Probe.requested_ms -ne $RequestedMs) {
        $add.Invoke('Окно', ('requested_ms={0}, ожидалось {1}' -f $Probe.requested_ms, $RequestedMs))
        $fail = $true
        $failReason = 'расхождение запрошенной длительности'
    }
    elseif ([int64]$Probe.elapsed_ms -lt $RequestedMs -or [int64]$Probe.elapsed_ms -gt ($RequestedMs + 1000)) {
        $add.Invoke('Окно', ('elapsed_ms={0} вне допуска [{1}; {2}]' -f `
            $Probe.elapsed_ms, $RequestedMs, ($RequestedMs + 1000)))
        $fail = $true
        $failReason = 'фактическая длительность вышла за допуск'
    }
    # Внешние монотонные часы (шаг 7.4 плана 12): если поле присутствует —
    # целое и неотрицательное, оно тоже должно уложиться в допуск. Зависшее
    # системное завершение покажет превышение здесь, даже если внутренний
    # `elapsed_ms` соврал. Отсутствие поля (старый отчёт) не штрафуется.
    elseif (Test-NonNegativeIntegerField -Object $Probe -Name 'external_elapsed_ms') {
        $external = [int64]$Probe.external_elapsed_ms
        if ($external -lt $RequestedMs -or $external -gt ($RequestedMs + 1000)) {
            $add.Invoke('Окно', ('external_elapsed_ms={0} вне допуска [{1}; {2}]' -f `
                $external, $RequestedMs, ($RequestedMs + 1000)))
            $fail = $true
            $failReason = 'внешние часы показали выход за допуск'
        }
    }

    # --- Полнота прогона ---------------------------------------------------
    if ($Probe.errors -gt 0 -or $Probe.decode_errors -gt 0) {
        $add.Invoke('Протокол', ('ошибки: errors={0} decode_errors={1}' -f $Probe.errors, $Probe.decode_errors))
        $fail = $true
        if (-not $failReason) { $failReason = 'канал неполный: ошибки протокола или декодирования' }
    }
    elseif ($Probe.stop_reason -ne 'duration_elapsed') {
        $add.Invoke('Окно', ('наблюдение завершилось не по времени: stop_reason={0}' -f $Probe.stop_reason))
        $fail = $true
        if (-not $failReason) { $failReason = 'канал закрылся раньше конца окна' }
    }

    # --- Диагностический режим: пакетная проверка не выполняется -----------
    if ($Mode -ne 'engine_packet') {
        $dumpOk = ($DumpState.State -ne 'absent')
        $add.Invoke('Входящие', 'пакетная проверка не выполнялась (backend=' + $Mode + ')')
        $add.Invoke('Исходящие', 'пакетная проверка не выполнялась (backend=' + $Mode + ')')
        $add.Invoke('Дамп', $(if ($dumpOk) { 'записан' } else { 'не записан' }))
        if (-not $dumpOk) {
            $fail = $true
            if (-not $failReason) { $failReason = 'дамп не записан' }
        }
        if ($fail) {
            $add.Invoke('Итог', ('диагностический режим неполон: ' + $failReason))
            return [pscustomobject]@{ Ok = $false; ExitCode = 5; Lines = $lines }
        }
        $add.Invoke('Итог', 'диагностический режим: соединение подтверждено, пакеты не проверялись')
        return [pscustomobject]@{ Ok = $true; ExitCode = 0; Lines = $lines }
    }

    # --- Дамп: только заголовок недостаточен при объявленных направлениях --
    $dumpHasData = ($DumpState.State -eq 'data')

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

    $add.Invoke('Дамп', $(if ($dumpHasData) { 'записан' } else { 'не записан' }))
    if (-not $dumpHasData) {
        $fail = $true
        if (-not $failReason) { $failReason = 'дамп не записан' }
    }
    elseif ($DumpState.RowsIn -ne [int64]$Probe.packet_in -or $DumpState.RowsOut -ne [int64]$Probe.packet_out) {
        # Сверка числа строк данных по направлениям с отчётом probe
        # (план 12, шаг 3.4).
        $add.Invoke('Дамп', ('число строк не совпало: файл IN/OUT={0}/{1}, отчёт={2}/{3}' -f `
            $DumpState.RowsIn, $DumpState.RowsOut, $Probe.packet_in, $Probe.packet_out))
        $fail = $true
        if (-not $failReason) { $failReason = 'число строк дампа не совпало с отчётом' }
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
    # Фикстура прогона 20261203-034844 (PID 7136) из
    # docs/stage1/12-review-and-run-7136-fix-plan.md, раздел 1.
    $fixture7136 = @'
{
  "status": "ok", "command": "watch", "pid": 7136,
  "hello_ack": true, "protocol": 1, "abi": 1, "capabilities": 7,
  "host_pid": 7136, "generation": 1, "session_id": 121292830,
  "packet_in": 0, "packet_out": 0, "in_bytes": 0, "out_bytes": 0,
  "window_events": 1, "session_states": 0, "pings": 59, "pongs": 59,
  "rtt_ms": 1, "errors": 0, "decode_errors": 0,
  "requested_ms": 60000, "elapsed_ms": 60007, "connect_ms": 0, "close_ms": 497,
  "stop_reason": "duration_elapsed"
}
'@

    # База положительного контроля — копия фикстуры 7136, в которой заданы
    # capability=15, по одному событию в каждую сторону и файл с данными.
    $positive = $fixture7136 `
        -replace '"capabilities": 7', '"capabilities": 15' `
        -replace '"packet_in": 0, "packet_out": 0, "in_bytes": 0, "out_bytes": 0', `
                 '"packet_in": 1, "packet_out": 1, "in_bytes": 3, "out_bytes": 4'

    # Состояния дампа для проверок: только заголовок и две строки данных.
    $dumpHeader = [pscustomobject]@{ State = 'header_only'; RowsIn = 0; RowsOut = 0 }
    $dumpData = [pscustomobject]@{ State = 'data'; RowsIn = 1; RowsOut = 1 }
    $dumpAbsent = [pscustomobject]@{ State = 'absent'; RowsIn = 0; RowsOut = 0 }

    $cases = @()

    # --- Фикстура 7136: IN пуст, OUT не поддержан, только заголовок -------
    $cases += [pscustomobject]@{ Name = '7136 пустой прогон, только заголовок';
        Expect = $false; Probe = $fixture7136; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    # --- Положительный контроль: оба направления, данные в дампе ----------
    $cases += [pscustomobject]@{ Name = 'положительный контроль';
        Expect = $true; Probe = $positive; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpData; RequestedMs = 60000; Child = 0 }

    # --- Ненулевой код дочернего процесса при успешном stdout -------------
    $cases += [pscustomobject]@{ Name = 'код дочернего процесса 9';
        Expect = $false; Probe = $positive; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpData; RequestedMs = 60000; Child = 9 }
    # Сторожевой таймаут пускового сценария: процесс остановлен, отчёт может
    # выглядеть полным, но приёмка обязана провалиться.
    $cases += [pscustomobject]@{ Name = 'probe остановлен по сторожевому таймауту';
        Expect = $false; Probe = $positive; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpData; RequestedMs = 60000; Child = 124 }

    # --- Расхождение фактической длительности -----------------------------
    $short = $fixture7136 -replace '"elapsed_ms": 60007', '"elapsed_ms": 1'
    $cases += [pscustomobject]@{ Name = 'elapsed_ms=1';
        Expect = $false; Probe = $short; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }
    $long = $fixture7136 -replace '"elapsed_ms": 60007', '"elapsed_ms": 128000'
    $cases += [pscustomobject]@{ Name = 'elapsed_ms=128000';
        Expect = $false; Probe = $long; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    # --- Расхождение запрошенной длительности -----------------------------
    $reqMismatch = $fixture7136 -replace '"requested_ms": 60000', '"requested_ms": 1'
    $cases += [pscustomobject]@{ Name = 'requested_ms=1 при фактических 60007';
        Expect = $false; Probe = $reqMismatch; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    # --- Отдельные обязательные поля соединения ---------------------------
    $noGen = [ordered]@{}
    ($fixture7136 | ConvertFrom-Json).PSObject.Properties |
        Where-Object { $_.Name -ne 'generation' } |
        ForEach-Object { $noGen[$_.Name] = $_.Value }
    $cases += [pscustomobject]@{ Name = 'нет generation';
        Expect = $false; Probe = ($noGen | ConvertTo-Json -Compress); Pid = 7136;
        Mode = 'engine_packet'; Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    $zeroSession = $fixture7136 -replace '"session_id": 121292830', '"session_id": 0'
    $cases += [pscustomobject]@{ Name = 'нулевой session_id';
        Expect = $false; Probe = $zeroSession; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    $cases += [pscustomobject]@{ Name = 'чужой host_pid';
        Expect = $false; Probe = $fixture7136; Pid = 1111; Mode = 'engine_packet';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    $stringBool = $fixture7136 -replace '"hello_ack": true', '"hello_ack": "false"'
    $cases += [pscustomobject]@{ Name = 'hello_ack как строка';
        Expect = $false; Probe = $stringBool; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    $missingPid = [ordered]@{}
    ($fixture7136 | ConvertFrom-Json).PSObject.Properties |
        Where-Object { $_.Name -ne 'host_pid' } |
        ForEach-Object { $missingPid[$_.Name] = $_.Value }
    $cases += [pscustomobject]@{ Name = 'нет host_pid';
        Expect = $false; Probe = ($missingPid | ConvertTo-Json -Compress); Pid = 7136;
        Mode = 'engine_packet'; Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    # --- Дамп: успешные счётчики, но только заголовок ---------------------
    $cases += [pscustomobject]@{ Name = 'счётчики есть, дамп пуст';
        Expect = $false; Probe = $positive; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    # --- Дамп: ошибка финального сброса -> статус error и код 1 -----------
    $flushError = $positive -replace '"status": "ok"', '"status": "error"' -replace `
        '}',
        ',"message":"сброс дампа: flush отказал"}'
    $cases += [pscustomobject]@{ Name = 'ошибка сброса дампа';
        Expect = $false; Probe = $flushError; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpData; RequestedMs = 60000; Child = 1 }

    # --- Диагностический режим none ---------------------------------------
    $cases += [pscustomobject]@{ Name = 'none, полное окно, заголовок';
        Expect = $true; Probe = $fixture7136; Pid = 7136; Mode = 'none';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }
    $peerClosed = $fixture7136 -replace '"stop_reason": "duration_elapsed"', '"stop_reason": "peer_closed"'
    $cases += [pscustomobject]@{ Name = 'none, обрыв канала';
        Expect = $false; Probe = $peerClosed; Pid = 7136; Mode = 'none';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }
    $decodeErr = $fixture7136 -replace '"decode_errors": 0', '"decode_errors": 2'
    $cases += [pscustomobject]@{ Name = 'none, ошибка декодирования';
        Expect = $false; Probe = $decodeErr; Pid = 7136; Mode = 'none';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }
    $cases += [pscustomobject]@{ Name = 'none, нет файла дампа';
        Expect = $false; Probe = $fixture7136; Pid = 7136; Mode = 'none';
        Dump = $dumpAbsent; RequestedMs = 60000; Child = 0 }

    # --- Старый отчёт без новых полей -------------------------------------
    $old = '{"status":"ok","command":"watch","pid":7136,"hello_ack":true,"capabilities":15,"packet_in":0,"packet_out":0,"window_events":0,"session_states":0,"pings":1,"pongs":1,"errors":0,"decode_errors":0}'
    $cases += [pscustomobject]@{ Name = 'старый JSON';
        Expect = $false; Probe = $old; Pid = 7136; Mode = 'engine_packet';
        Dump = $dumpHeader; RequestedMs = 60000; Child = 0 }

    $failed = 0
    foreach ($case in $cases) {
        $probe = $case.Probe | ConvertFrom-Json
        $verdict = Get-AcceptanceVerdict -Probe $probe -RequestedPid $case.Pid `
            -ExpectedProtocol 1 -ExpectedAbi 1 -Mode $case.Mode -DumpState $case.Dump `
            -RequestedMs $case.RequestedMs -ChildExitCode $case.Child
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

    # Отрицательный контроль самой самопроверки (риск 5 шага 8 плана 12): если
    # бы приёмка всегда возвращала успех, проверки выше прошли бы «все». Явно
    # убеждаемся, что приёмка ловит заведомое расхождение: положительный случай
    # с чужим PID обязан дать отказ.
    $positive = $cases | Where-Object { $_.Expect } | Select-Object -First 1
    if ($null -eq $positive) {
        Write-Host 'Отрицательный контроль невозможен: нет положительного случая'
        exit 1
    }
    $positiveProbe = $positive.Probe | ConvertFrom-Json
    $mismatch = Get-AcceptanceVerdict -Probe $positiveProbe -RequestedPid ([int]$positive.Pid + 1) `
        -ExpectedProtocol 1 -ExpectedAbi 1 -Mode $positive.Mode -DumpState $positive.Dump `
        -RequestedMs $positive.RequestedMs -ChildExitCode $positive.Child
    if ($mismatch.Ok) {
        Write-Host 'Отрицательный контроль не поймал чужой PID — самопроверка недействительна'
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

# Send recon mode: создать флаг-файл в каталоге логов, если задан параметр --send-recon-file
$sendReconFlag = Join-Path $logDir 'send_recon.flag'
if ($SendReconFile -and (Test-Path -LiteralPath $SendReconFile)) {
    $value = Get-Content -LiteralPath $SendReconFile -Raw
    Write-Log "[i] --send-recon-file задан ($value) — создаю флаг $sendReconFlag"
    New-Item -ItemType File -Force -Path $sendReconFlag | Out-Null
    Remove-Item -LiteralPath $SendReconFile -Force -ErrorAction SilentlyContinue
} else {
    Write-Log "[i] --send-recon-file не задан — send path body probes DISABLED"
    # Удалить флаг если остался от прошлого запуска
    if (Test-Path -LiteralPath $sendReconFlag) {
        Remove-Item -LiteralPath $sendReconFlag -Force -ErrorAction SilentlyContinue
    }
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

# Собирает командную строку для Start-Process: аргументы с пробелами или
# кавычками должны дойти до дочернего процесса без потери границ.
function Format-ProcessArguments {
    param([string[]]$Arguments)
    ($Arguments | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join ' '
}

# Запускает программу с ограничением времени, сохраняя stdout и stderr раздельно.
# Зависший наблюдатель не должен вешать весь приёмочный прогон: по таймауту
# процесс останавливается, а вызывающий код получает код 124 и признак TimedOut.
function Invoke-BundleCaptureWithTimeout {
    param([string]$Exe, [string[]]$StepArgs, [int]$TimeoutMs)
    Write-Log (">> {0} {1}" -f $Exe, ($StepArgs -join ' '))
    $outFile = Join-Path $env:TEMP ('ghostline-out-' + [guid]::NewGuid().ToString('N') + '.txt')
    $errFile = Join-Path $env:TEMP ('ghostline-err-' + [guid]::NewGuid().ToString('N') + '.txt')

    $process = $null
    try {
        $process = Start-Process -FilePath (Join-Path $root $Exe) `
            -ArgumentList (Format-ProcessArguments $StepArgs) `
            -RedirectStandardOutput $outFile -RedirectStandardError $errFile `
            -NoNewWindow -PassThru
        # Касание Handle заставляет .NET сохранить дескриптор процесса. Без него
        # Windows PowerShell 5.1 возвращает null из ExitCode даже после выхода:
        # геттер проверяет наличие Handle и при его отсутствии отдаёт null.
        [void]$process.Handle
    }
    catch {
        Write-Log ('[!] Не удалось запустить {0}: {1}' -f $Exe, $_.Exception.Message)
    }

    $timedOut = $false
    $code = 1
    if ($null -eq $process) {
        Write-Log ('[!] {0} не был запущен — код возврата неизвестен' -f $Exe)
    }
    else {
        $timedOut = -not $process.WaitForExit($TimeoutMs)
        if ($timedOut) {
            Write-Log ('[!] {0} не завершился за {1} мс — процесс остановлен' -f $Exe, $TimeoutMs)
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
            [void]$process.WaitForExit(5000)
            $code = 124
        }
        else {
            # Повторное ожидание без таймаута дописывает перенаправленный вывод,
            # после чего ExitCode гарантированно доступен.
            $process.WaitForExit()
            $code = $process.ExitCode
        }
        if ($null -eq $code) {
            Write-Log ('[!] Не удалось получить код возврата {0}; считаем прогон неуспешным' -f $Exe)
            $code = 1
        }
    }

    $stdout = if (Test-Path -LiteralPath $outFile) { @(Get-Content -LiteralPath $outFile) } else { @() }
    $stderr = if (Test-Path -LiteralPath $errFile) { @(Get-Content -LiteralPath $errFile) } else { @() }
    Remove-Item -LiteralPath $outFile, $errFile -ErrorAction SilentlyContinue
    foreach ($line in $stdout) { Write-Host $line; Add-Content -LiteralPath $log -Value $line }
    foreach ($line in $stderr) { Write-Host $line; Add-Content -LiteralPath $log -Value $line }
    Write-Log ('<< exit code {0}' -f $code)
    [pscustomobject]@{ Code = $code; Stdout = $stdout; Stderr = $stderr; TimedOut = $timedOut }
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
# Ограничение длительности проверяем до запуска процессов.
if ($DurationMs -le 0) {
    Write-Log ('[!] Недопустимая длительность -DurationMs={0}: нужно положительное число.' -f $DurationMs)
    exit 2
}
Write-Host ''
Write-Host 'Сейчас войдите в мир (если ещё не вошли) и подготовьтесь к действиям:'
Write-Host 'шаг по полу, удар по NPC, открытие инвентаря, отправка сообщения в чат.'
Write-Host 'Наблюдение включится сразу после нажатия Enter и продлится столько времени,'
Write-Host ('сколько указано параметром -DurationMs (сейчас {0} мс).' -f $DurationMs)
[void](Read-Host 'Нажмите Enter, чтобы начать наблюдение')

# Запас на подключение и закрытие: приёмка всё равно отдельно проверяет окно,
# а сторож не даёт зависшему probe удержать весь прогон.
$probeWatchdogMs = $DurationMs + 30000
$probe = Invoke-BundleCaptureWithTimeout 'ghostline-probe.exe' @(
    'watch', '--pid', "$clientPid", '--duration-ms', "$DurationMs", '--json', '--dump', $probeDump,
    '--run-id', $runId
) -TimeoutMs $probeWatchdogMs
if ($probe.TimedOut) {
    Write-Log ('[!] Наблюдатель не завершился за {0} мс (запрошено {1} мс) и был остановлен.' -f `
        $probeWatchdogMs, $DurationMs)
}

# Разбор JSON выполняем строго: повреждённый или пропущенный обязательный отчёт
# не должен молча превращаться в ноль.
$probeObject = $null
$reportText = ($probe.Stdout -join "`n").Trim()
if ($reportText) {
    try { $probeObject = $reportText | ConvertFrom-Json } catch { $probeObject = $null }
}

$dumpState = Get-DumpState -Path $probeDump

if ($probe.Code -ne 0 -and $null -eq $probeObject) {
    Write-Log '[!] Наблюдение завершилось с ошибкой до формирования отчёта. Смотрите сообщение выше.'
    exit 5
}
if ($null -eq $probeObject) {
    Write-Log '[!] Отчёт probe повреждён или пуст — приёмка не выполнена.'
    exit 5
}

# Ненулевой код дочернего процесса и status=error с коротким JSON сохраняем как
# исходную ошибку: приёмка обязана вернуть 5 даже при пустом наборе полей.
$verdict = Get-AcceptanceVerdict -Probe $probeObject -RequestedPid $clientPid `
    -ExpectedProtocol $expectedProtocol -ExpectedAbi $expectedAbi -Mode $Backend `
    -DumpState $dumpState -RequestedMs $DurationMs -ChildExitCode $probe.Code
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
