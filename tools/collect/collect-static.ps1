<#
.SYNOPSIS
    Статический сбор данных о клиенте Lineage 2 для ghostline (этап 1).

.DESCRIPTION
    Собирает всё, что можно узнать без отладчика:
      - SHA-256 l2.exe и Engine.dll;
      - заголовки PE (ImageBase, ASLR, упаковка);
      - импорты и экспорты;
      - список модулей работающего клиента и поиск модулей защиты.

    Результат складывается в $OutDir. Главный файл для чтения — 00-summary.txt.
    Клиент при этом не изменяется: скрипт только читает файлы и память процесса.

.PARAMETER L2Path
    Путь к l2.exe. Если не задан, берётся у запущенного клиента.

.PARAMETER EnginePath
    Путь к Engine.dll. Если не задан, берётся из каталога l2.exe.

.PARAMETER OutDir
    Каталог для результатов.

.PARAMETER ProcessName
    Имя процесса клиента без расширения (по умолчанию l2).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\collect-static.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\collect-static.ps1 -OutDir D:\ghostline-data
#>
[CmdletBinding()]
param(
    [string]$L2Path = '',
    [string]$EnginePath = '',
    [string]$OutDir = 'C:\ghostline-data',
    [string]$ProcessName = 'l2'
)

$ErrorActionPreference = 'Stop'

# Прямой запуск без параметров: берём путь у запущенного клиента.
if (-not $L2Path) {
    $runningClient = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue |
        Where-Object { $_.Path } |
        Select-Object -First 1
    if (-not $runningClient) {
        throw "Укажите -L2Path 'путь\к\l2.exe' или запустите клиент, либо используйте collect-static.cmd."
    }
    $L2Path = $runningClient.Path
}

# Engine.dll всегда лежит рядом с l2.exe, если не задан явно.
if (-not $EnginePath) {
    $EnginePath = Join-Path (Split-Path -Parent $L2Path) 'Engine.dll'
}

# Модули, по которым узнаётся активная защита клиента.
$protectionPattern = 'GameGuard|nProtect|XignCode|xigncode|SmartGuard|npgg|npk|LGUARD|LameGuard|Strix|ASIML|HackShield|Protect'

function Get-DumpbinPath {
    $command = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }

    $installerRoot = ${env:ProgramFiles(x86)}
    if (-not $installerRoot) {
        $installerRoot = $env:ProgramFiles
    }

    if ($installerRoot) {
        $vswhere = Join-Path $installerRoot 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
            try {
                $installedDumpbins = & $vswhere -products '*' -find 'VC\Tools\MSVC\*\bin\Host*\*\dumpbin.exe'
            }
            catch {
                Write-Verbose "Не удалось запустить vswhere: $_"
                $installedDumpbins = @()
            }

            $architecture = $env:PROCESSOR_ARCHITEW6432
            if (-not $architecture) {
                $architecture = $env:PROCESSOR_ARCHITECTURE
            }

            $hostDirectories = switch ($architecture) {
                'ARM64' { 'HostARM64', 'Hostx64', 'Hostx86' }
                'AMD64' { 'Hostx64', 'Hostx86' }
                default { 'Hostx86' }
            }
            foreach ($hostDirectory in $hostDirectories) {
                $found = $installedDumpbins |
                    Where-Object { $_ -like "*\$hostDirectory\*\dumpbin.exe" } |
                    Select-Object -First 1
                if ($found) {
                    return $found
                }
            }
        }
    }

    $patterns = @(
        "$env:ProgramFiles\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x86\dumpbin.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x86\dumpbin.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2019\*\VC\Tools\MSVC\*\bin\Hostx64\x86\dumpbin.exe",
        "$env:ProgramFiles\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx86\x86\dumpbin.exe"
    )

    foreach ($pattern in $patterns) {
        $found = Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) {
            return $found.FullName
        }
    }

    return $null
}

function Read-ClientModules {
    param([int]$ClientId)

    $readModules = {
        param([int]$TargetId)
        $ErrorActionPreference = 'Stop'
        foreach ($module in (Get-Process -Id $TargetId -ErrorAction Stop).Modules) {
            # На x86 старший бит адреса входит в знаковый Int32. Форматируем до передачи в другой процесс.
            $address = if ([IntPtr]::Size -eq 4) { $module.BaseAddress.ToInt32() } else { $module.BaseAddress.ToInt64() }
            [pscustomobject]@{
                ModuleName = $module.ModuleName
                ModuleMemorySize = $module.ModuleMemorySize
                Address = '0x{0:X8}' -f $address
                FileName = $module.FileName
            }
        }
    }

    $modules = @(& $readModules $ClientId)
    if ([Environment]::Is64BitProcess -and $modules.ModuleName -contains 'wow64.dll') {
        $powershell32 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
        $modules = @(& $powershell32 -NoProfile -NonInteractive -Command $readModules -Args $ClientId)
        if ($LASTEXITCODE -ne 0) {
            throw "32-разрядный PowerShell завершился с кодом $LASTEXITCODE."
        }
    }
    $modules | Sort-Object ModuleName
}

function Add-Lines {
    param(
        [string]$Path,
        [string[]]$Lines
    )

    Add-Content -LiteralPath $Path -Value $Lines -Encoding UTF8
}

function Invoke-Dumpbin {
    param(
        [string]$DumpbinPath,
        [string]$Argument,
        [string]$File,
        [string]$OutFile,
        [string]$Title
    )

    Add-Lines -Path $OutFile -Lines @("", "=== $Title ===", "")
    & $DumpbinPath $Argument $File 2>&1 | ForEach-Object { Add-Content -LiteralPath $OutFile -Value $_ -Encoding UTF8 }
    if ($LASTEXITCODE -ne 0) {
        throw "dumpbin завершился с кодом ${LASTEXITCODE} ($Argument, $File). Вывод сохранён в $OutFile."
    }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$summaryFile = Join-Path $OutDir '00-summary.txt'
$hashesFile = Join-Path $OutDir '01-hashes.txt'
$headersFile = Join-Path $OutDir '02-headers.txt'
$importsFile = Join-Path $OutDir '03-imports.txt'
$exportsFile = Join-Path $OutDir '04-exports.txt'
$modulesFile = Join-Path $OutDir '05-modules.txt'

foreach ($file in @($summaryFile, $hashesFile, $headersFile, $importsFile, $exportsFile, $modulesFile)) {
    Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
}

$summary = [System.Collections.Generic.List[string]]::new()
$summary.Add("# ghostline: статический сбор данных")
$summary.Add("# дата: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$summary.Add("# компьютер: $env:COMPUTERNAME")
$summary.Add("")

# --- 1. Хеши ---------------------------------------------------------------

Add-Lines -Path $hashesFile -Lines @("# ghostline: хеши", "")
$summary.Add("=== ФАЙЛЫ ===")

foreach ($pair in @(@('l2.exe', $L2Path), @('Engine.dll', $EnginePath))) {
    $name = $pair[0]
    $path = $pair[1]

    if (-not (Test-Path -LiteralPath $path)) {
        Add-Lines -Path $hashesFile -Lines @("$name : НЕ НАЙДЕН ($path)")
        $summary.Add("$name НЕ НАЙДЕН: $path")
        continue
    }

    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $info = Get-Item -LiteralPath $path

    Add-Lines -Path $hashesFile -Lines @(
        "$name",
        "  путь:    $path",
        "  размер:  $($info.Length) байт",
        "  изменён: $($info.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))",
        "  sha256:  $hash",
        ""
    )

    $summary.Add("$name sha256: $hash")
}

$summary.Add("")

# --- 2. dumpbin ------------------------------------------------------------

$dumpbin = Get-DumpbinPath
$summary.Add("=== РАЗБОР PE ===")

if (-not $dumpbin) {
    $summary.Add("dumpbin НЕ НАЙДЕН: установите Visual Studio Build Tools с компонентом MSVC C++ x64/x86")
    Add-Lines -Path $headersFile -Lines @("dumpbin не найден")
    Add-Lines -Path $importsFile -Lines @("dumpbin не найден")
    Add-Lines -Path $exportsFile -Lines @("dumpbin не найден")
}
else {
    $summary.Add("dumpbin: $dumpbin")

    if (Test-Path -LiteralPath $EnginePath) {
        Invoke-Dumpbin -DumpbinPath $dumpbin -Argument '/headers' -File $EnginePath -OutFile $headersFile -Title 'Engine.dll /headers'
    }

    if (Test-Path -LiteralPath $L2Path) {
        Invoke-Dumpbin -DumpbinPath $dumpbin -Argument '/imports' -File $L2Path -OutFile $importsFile -Title 'l2.exe /imports'
    }

    if (Test-Path -LiteralPath $EnginePath) {
        Invoke-Dumpbin -DumpbinPath $dumpbin -Argument '/imports' -File $EnginePath -OutFile $importsFile -Title 'Engine.dll /imports'
        Invoke-Dumpbin -DumpbinPath $dumpbin -Argument '/exports' -File $EnginePath -OutFile $exportsFile -Title 'Engine.dll /exports'
    }

    # ASLR определяется по строке "Dynamic base" в блоке DLL characteristics.
    if (Test-Path -LiteralPath $headersFile) {
        $headerText = Get-Content -LiteralPath $headersFile -Raw
        if ($headerText -match 'Dynamic base') {
            $summary.Add("ASLR Engine.dll: включён (Dynamic base)")
        }
        else {
            $summary.Add("ASLR Engine.dll: не обнаружен")
        }
    }

    # Способ отправки и приёма: send/recv или WSASend/WSARecv.
    if (Test-Path -LiteralPath $importsFile) {
        $importText = Get-Content -LiteralPath $importsFile -Raw
        $summary.Add("импорт send:    $(if ($importText -match '(?i)\bsend\b') { 'есть' } else { 'нет' })")
        $summary.Add("импорт recv:    $(if ($importText -match '(?i)\brecv\b') { 'есть' } else { 'нет' })")
        $summary.Add("импорт WSASend: $(if ($importText -match '(?i)\bWSASend\b') { 'есть' } else { 'нет' })")
        $summary.Add("импорт WSARecv: $(if ($importText -match '(?i)\bWSARecv\b') { 'есть' } else { 'нет' })")
    }
}

$summary.Add("")

# --- 3. Модули работающего клиента ----------------------------------------

$summary.Add("=== МОДУЛИ ПРОЦЕССА ===")
Add-Lines -Path $modulesFile -Lines @("# ghostline: модули процесса", "")

$process = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue | Select-Object -First 1

if (-not $process) {
    $summary.Add("процесс '$ProcessName' не запущен")
    Add-Lines -Path $modulesFile -Lines @("процесс '$ProcessName' не запущен")
}
else {
    $summary.Add("процесс: $($process.ProcessName) (PID $($process.Id))")
    $summary.Add("путь:    $($process.Path)")

    $modules = @()
    try {
        $modules = @(Read-ClientModules -ClientId $process.Id)
    }
    catch {
        $summary.Add("Не удалось прочитать список модулей: $($_.Exception.Message)")
    }

    foreach ($module in $modules) {
        Add-Lines -Path $modulesFile -Lines @(
            ("{0,-32} {1,10} {2}  {3}" -f $module.ModuleName, $module.ModuleMemorySize, $module.Address, $module.FileName)
        )
    }

    $summary.Add("модулей всего: $($modules.Count)")

    # Работающий игровой клиент использует kernel32.dll. Одних модулей среды WoW64 недостаточно для проверки.
    $incomplete = $modules.ModuleName -notcontains 'kernel32.dll'
    if ($incomplete) {
        $warning = "Список модулей неполный: kernel32.dll не видна. Проверка модулей защиты не завершена."
        $summary.Add($warning)
        Add-Lines -Path $modulesFile -Lines @($warning)
    }
    $suspicious = $modules | Where-Object { $_.ModuleName -match $protectionPattern }
    if ($suspicious) {
        $summary.Add("")
        $summary.Add("ПОДОЗРИТЕЛЬНЫЕ МОДУЛИ (возможна защита клиента):")
        foreach ($module in $suspicious) {
            $summary.Add("  $($module.ModuleName)")
        }
    }
    elseif (-not $incomplete) {
        $summary.Add("Среди перечисленных модулей совпадений по именам модулей защиты не найдено.")
    }
}

$summary | Set-Content -LiteralPath $summaryFile -Encoding UTF8

Write-Host ""
Write-Host "Готово. Результат в: $OutDir"
Write-Host "Начните с файла: $summaryFile"
