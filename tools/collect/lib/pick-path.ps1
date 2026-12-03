<#
.SYNOPSIS
    Выбор пути к клиенту Lineage 2 или к x32dbg для скриптов ghostline.

.DESCRIPTION
    Порядок выбора:
      1. запущенный процесс l2.exe (если не указан -Browse);
      2. сохранённый ранее путь из %APPDATA%\ghostline\paths.ini;
      3. диалог выбора файла Windows.

    Выбранный путь записывается в файл -OutFile (одна строка, без перевода
    строки), чтобы .cmd мог прочитать его через set /p.

.PARAMETER Kind
    client - ищем l2.exe, x32dbg - ищем x32dbg.exe.

.PARAMETER OutFile
    Файл, в который записывается выбранный путь.

.PARAMETER Browse
    Всегда открывать диалог, даже если клиент уже запущен.

.PARAMETER PidFile
    Если задан и путь выбран у работающего клиента, сюда записывается его PID.
    Это позволяет вызывающему .cmd связать хеш, модули и подписи с одним и тем
    же экземпляром (шаг 9.2 плана 12).

.OUTPUTS
    Код возврата 0 - путь выбран, 2 - пользователь отменил выбор.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('client', 'x32dbg')]
    [string]$Kind,

    [Parameter(Mandatory = $true)]
    [string]$OutFile,

    [switch]$Browse,

    [string]$PidFile = ''
)

$ErrorActionPreference = 'Stop'

$configDir = Join-Path $env:APPDATA 'ghostline'
$configPath = Join-Path $configDir 'paths.ini'

function Read-SavedPaths {
    $saved = @{}
    if (-not (Test-Path -LiteralPath $configPath)) {
        return $saved
    }

    foreach ($line in Get-Content -LiteralPath $configPath -Encoding UTF8 -ErrorAction SilentlyContinue) {
        # Windows PowerShell может добавить BOM в первую строку файла.
        $cleanLine = $line.TrimStart([char]0xFEFF)
        $separator = $cleanLine.IndexOf('=')
        if ($separator -gt 0) {
            $key = $cleanLine.Substring(0, $separator)
            $value = $cleanLine.Substring($separator + 1)
            $saved[$key] = $value
        }
    }

    return $saved
}

function Save-PathValue {
    param(
        [hashtable]$Saved,
        [string]$Key,
        [string]$Value
    )

    $Saved[$Key] = $Value
    if (-not (Test-Path -LiteralPath $configDir)) {
        New-Item -ItemType Directory -Force -Path $configDir | Out-Null
    }

    $lines = foreach ($name in $Saved.Keys) {
        "$name=$($Saved[$name])"
    }

    # Пишем без BOM, чтобы файл одинаково читался любой версией PowerShell.
    $utf8WithoutBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($configPath, [string[]]$lines, $utf8WithoutBom)
}

function Get-RunningClient {
    # Возвращает [pscustomobject]@{ Path; Id } работающего клиента либо $null.
    # При нескольких копиях совпадение ищется по сохранённому пути, чтобы
    # связать выбор PID и пути с одним экземпляром (шаг 9.2 плана 12).
    param([string]$SavedPath)

    $processes = @()
    foreach ($process in (Get-Process -Name 'l2' -ErrorAction SilentlyContinue)) {
        # Путь может быть недоступен для защищённого процесса - такую копию пропускаем.
        $path = $null
        try {
            $path = $process.Path
        }
        catch {
            continue
        }

        if ($path) {
            $processes += [pscustomobject]@{ Id = $process.Id; Path = $path }
        }
    }

    if ($processes.Count -eq 1) {
        return $processes[0]
    }

    if ($processes.Count -gt 1 -and $SavedPath) {
        $matched = $processes | Where-Object {
            [string]::Equals($_.Path, $SavedPath, [StringComparison]::OrdinalIgnoreCase)
        } | Select-Object -First 1
        if ($matched) {
            return $matched
        }
    }

    return $null
}

function Select-FileWithDialog {
    param(
        [string]$Title,
        [string]$Filter,
        [string]$InitialDirectory
    )

    Add-Type -AssemblyName System.Windows.Forms | Out-Null

    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    $dialog.Title = $Title
    $dialog.Filter = $Filter
    $dialog.CheckFileExists = $true
    $dialog.Multiselect = $false

    if ($InitialDirectory -and (Test-Path -LiteralPath $InitialDirectory)) {
        $dialog.InitialDirectory = $InitialDirectory
    }

    if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
        return $null
    }

    return $dialog.FileName
}

$savedPaths = Read-SavedPaths
$candidate = $null
$candidatePid = 0

if ($Kind -eq 'client') {
    if (-not $Browse) {
        $running = Get-RunningClient -SavedPath $savedPaths['client']
        if ($running) {
            $candidate = $running.Path
            $candidatePid = $running.Id
        }
    }

    if (-not $Browse -and -not $candidate -and $savedPaths['client'] -and (Test-Path -LiteralPath $savedPaths['client'])) {
        $candidate = $savedPaths['client']
    }

    $title = 'Выберите l2.exe'
    $filter = 'Клиент Lineage 2 (l2.exe)|l2.exe|Исполняемые файлы (*.exe)|*.exe|Все файлы (*.*)|*.*'
    $initialDirectory = if ($savedPaths['client']) {
        Split-Path -Parent $savedPaths['client']
    }
    else {
        'E:\L2CAT\system'
    }
}
else {
    if (-not $Browse -and -not $candidate -and $savedPaths['x32dbg'] -and (Test-Path -LiteralPath $savedPaths['x32dbg'])) {
        $candidate = $savedPaths['x32dbg']
    }

    $title = 'Выберите x32dbg.exe'
    $filter = 'x32dbg (x32dbg.exe)|x32dbg.exe|Исполняемые файлы (*.exe)|*.exe|Все файлы (*.*)|*.*'
    $initialDirectory = if ($savedPaths['x32dbg']) {
        Split-Path -Parent $savedPaths['x32dbg']
    }
    else {
        'C:\tools\x64dbg\release\x32'
    }
}

if (-not $candidate) {
    $candidate = Select-FileWithDialog -Title $title -Filter $filter -InitialDirectory $initialDirectory
    if (-not $candidate) {
        exit 2
    }
}

Save-PathValue -Saved $savedPaths -Key $Kind -Value $candidate

$utf8WithoutBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($OutFile, $candidate, $utf8WithoutBom)

# PID пишем только когда путь действительно взят у работающего процесса.
# Для пути из диалога или сохранённого в конфиге PID неизвестен (0).
if ($PidFile) {
    [System.IO.File]::WriteAllText($PidFile, [string]$candidatePid, $utf8WithoutBom)
}

Write-Host "Выбрано: $candidate"
exit 0
