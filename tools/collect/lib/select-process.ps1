<#
.SYNOPSIS
    Выбор запущенного процесса клиента Lineage 2 для скриптов ghostline.

.DESCRIPTION
    Порядок выбора:
      1. если запущен один процесс - берётся он;
      2. если запущено несколько - сначала пробуем совпадение с путём,
         сохранённым ранее в %APPDATA%\ghostline\paths.ini;
      3. если совпадения нет - показываем нумерованный список и просим
         выбрать номер или PID.

    Выбранный PID записывается в файл -OutFile (одна строка).

.PARAMETER Name
    Имя процесса без расширения, по умолчанию l2.

.PARAMETER OutFile
    Файл, в который записывается PID.

.OUTPUTS
    Код возврата 0 - процесс выбран, 1 - процесс не найден или выбор отменён.
#>
[CmdletBinding()]
param(
    [string]$Name = 'l2',

    [Parameter(Mandatory = $true)]
    [string]$OutFile
)

$ErrorActionPreference = 'Stop'

$configPath = Join-Path (Join-Path $env:APPDATA 'ghostline') 'paths.ini'

function Read-SavedClientPath {
    if (-not (Test-Path -LiteralPath $configPath)) {
        return $null
    }

    foreach ($line in Get-Content -LiteralPath $configPath -Encoding UTF8 -ErrorAction SilentlyContinue) {
        # Windows PowerShell может добавить BOM в первую строку файла.
        $cleanLine = $line.TrimStart([char]0xFEFF)
        if ($cleanLine.StartsWith('client=')) {
            return $cleanLine.Substring('client='.Length)
        }
    }

    return $null
}

function Get-ClientProcesses {
    $found = @()
    foreach ($process in (Get-Process -Name $Name -ErrorAction SilentlyContinue)) {
        # Путь может быть недоступен для защищённого процесса - такую копию пропускаем.
        $path = $null
        try {
            $path = $process.Path
        }
        catch {
            continue
        }

        if (-not $path) {
            continue
        }

        $startedAt = $null
        try {
            $startedAt = $process.StartTime
        }
        catch {
            $startedAt = $null
        }

        $found += [pscustomobject]@{
            Id        = $process.Id
            Path      = $path
            StartTime = $startedAt
        }
    }

    return $found | Sort-Object -Property Id
}

function Write-SelectedPid {
    param([int]$ProcessId)

    $utf8WithoutBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($OutFile, [string]$ProcessId, $utf8WithoutBom)
    Write-Host "Выбран процесс PID=$ProcessId"
}

$processes = @(Get-ClientProcesses)
if ($processes.Count -eq 0) {
    exit 1
}

if ($processes.Count -eq 1) {
    Write-SelectedPid -ProcessId $processes[0].Id
    exit 0
}

# Несколько копий клиента: сначала пробуем сохранённый путь.
$savedClientPath = Read-SavedClientPath
if ($savedClientPath) {
    $matched = @($processes | Where-Object {
        $_.Path -and [string]::Equals($_.Path, $savedClientPath, [StringComparison]::OrdinalIgnoreCase)
    })

    if ($matched.Count -eq 1) {
        Write-SelectedPid -ProcessId $matched[0].Id
        exit 0
    }
}

Write-Host 'Запущено несколько копий клиента:'
for ($index = 0; $index -lt $processes.Count; $index++) {
    $process = $processes[$index]
    $startedAt = try {
        $process.StartTime.ToString('HH:mm:ss')
    }
    catch {
        '?'
    }
    Write-Host ("  [{0}] PID={1}  {2}  {3}" -f ($index + 1), $process.Id, $startedAt, $process.Path)
}

$selection = Read-Host 'Введите номер из списка или PID'
if (-not $selection) {
    exit 1
}

$selected = $null
$number = 0
if ([int]::TryParse($selection, [ref]$number)) {
    if ($number -ge 1 -and $number -le $processes.Count) {
        $selected = $processes[$number - 1]
    }
    else {
        $selected = $processes | Where-Object { $_.Id -eq $number } | Select-Object -First 1
    }
}

if (-not $selected) {
    Write-Host "Процесс не выбран: $selection"
    exit 1
}

Write-SelectedPid -ProcessId $selected.Id
exit 0
