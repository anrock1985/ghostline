param(
    [ValidateRange(0, 10000)][int]$Samples = 100,
    [switch]$Watch,
    [string]$RunsDir = ''
)

$ErrorActionPreference = 'Stop'

function Resolve-BundleRoot([string]$StartDir) {
    $dir = $StartDir
    for ($i = 0; $i -lt 4 -and -not [string]::IsNullOrEmpty($dir); $i++) {
        if ((Test-Path -LiteralPath (Join-Path $dir 'BUILD-INFO.txt')) -or
            (Test-Path -LiteralPath (Join-Path $dir 'run-matrix.ps1'))) {
            return $dir
        }
        $parent = Split-Path -Path $dir -Parent
        if ($parent -eq $dir) {
            break
        }
        $dir = $parent
    }
    return $null
}

function Get-VariantTag([string]$BundleRoot, [string]$ScriptDir) {
    if ([string]::IsNullOrEmpty($BundleRoot)) {
        return ''
    }
    $normRoot = [IO.Path]::GetFullPath($BundleRoot).TrimEnd('\', '/')
    $normScript = [IO.Path]::GetFullPath($ScriptDir).TrimEnd('\', '/')
    $prefix = $normRoot + [IO.Path]::DirectorySeparatorChar
    if (-not $normScript.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        return ''
    }
    $rel = $normScript.Substring($prefix.Length).TrimStart('\', '/')
    return ($rel -replace '[\\/]+', '-')
}

$bundleRoot = Resolve-BundleRoot $PSScriptRoot
$runsBase = if ([string]::IsNullOrWhiteSpace($RunsDir)) {
    if ($bundleRoot) { Join-Path $bundleRoot 'runs' } else { Join-Path $PSScriptRoot 'runs' }
} else {
    $RunsDir
}
$scenarioTag = if ($Watch) { 'watch' } else { 'run' }
$variantTag = Get-VariantTag $bundleRoot $PSScriptRoot
$idParts = @([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'), $scenarioTag)
if ($variantTag) {
    $idParts += $variantTag
}
$idParts += [Guid]::NewGuid().ToString('N').Substring(0, 8)
$runId = $idParts -join '-'
$root = Join-Path $runsBase $runId
New-Item -ItemType Directory -Path $root -Force | Out-Null
$debugLog = Join-Path $root 'debug.log'
$success = $false
$hostProcess = $null
$igProcess = $null
$igStarted = $false
$igStreams = @()
$igCopies = @()
$hostCpu = $null
$hostPrivate = $null
$igCpu = $null
$igPeak = $null
$igPrivateMax = $null
$igWorkingSetMax = $null

function Write-DebugLine([string]$Line) {
    Add-Content -LiteralPath $debugLog -Value $Line -Encoding UTF8
}

function Stop-RunProcess($Process, [bool]$TryCloseWindow) {
    if ($null -eq $Process -or $Process.HasExited) {
        return
    }
    if ($TryCloseWindow -and $Process.CloseMainWindow() -and $Process.WaitForExit(3000)) {
        return
    }
    $Process.Kill()
    $Process.WaitForExit()
}

try {
    $mode = if ($Watch) { 'watch' } else { 'auto' }
    $loader = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'loader.txt') -Raw).Trim()
    Write-DebugLine "run=$runId loader=$loader mode=$mode samples=$Samples os=$([Environment]::OSVersion.Version) shell=$($PSVersionTable.PSVersion)"
    foreach ($file in @('stage0.exe', 'stage0-ig.exe', 'stage0_adapter.dll')) {
        $hash = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file) -Algorithm SHA256).Hash
        Write-DebugLine "binary=$file sha256=$hash"
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $hostProcess = Start-Process -FilePath (Join-Path $PSScriptRoot 'stage0.exe') -WorkingDirectory $PSScriptRoot `
        -RedirectStandardOutput (Join-Path $root 'host.stdout.log') `
        -RedirectStandardError (Join-Path $root 'host.stderr.log') -PassThru
    $igOutput = Join-Path $root 'ig.stdout.log'
    foreach ($path in @($igOutput, (Join-Path $root 'ig.stderr.log'))) {
        # Буфер размером в один байт позволяет читать диагностический вывод во время прогона.
        $igStreams += [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write,
            [IO.FileShare]::ReadWrite, 1, $true)
    }
    $igProcess = [Diagnostics.Process]::new()
    $igProcess.StartInfo.FileName = Join-Path $PSScriptRoot 'stage0-ig.exe'
    $igProcess.StartInfo.WorkingDirectory = $PSScriptRoot
    $igProcess.StartInfo.Arguments = "$($hostProcess.Id) $Samples $mode"
    $igProcess.StartInfo.UseShellExecute = $false
    $igProcess.StartInfo.CreateNoWindow = $true
    $igProcess.StartInfo.RedirectStandardOutput = $true
    $igProcess.StartInfo.RedirectStandardError = $true
    $igStarted = $igProcess.Start()
    if (-not $igStarted) {
        throw 'ERR-STAGE0-032 could not start IG'
    }
    $igCopies += $igProcess.StandardOutput.BaseStream.CopyToAsync($igStreams[0])
    $igCopies += $igProcess.StandardError.BaseStream.CopyToAsync($igStreams[1])
    Write-DebugLine "phase=processes_started host_pid=$($hostProcess.Id) ig_pid=$($igProcess.Id) elapsed_ms=$($timer.ElapsedMilliseconds)"
    $timeout = 30000 + 100 * $Samples
    if ($Watch) {
        $readyDeadline = $timer.ElapsedMilliseconds + $timeout
        while (-not $igProcess.HasExited -and $timer.ElapsedMilliseconds -lt $readyDeadline) {
            if ((Get-Content -LiteralPath $igOutput -Raw) -match 'phase=watch_ready') {
                Write-Host 'Confirm Marker 731 in the host window, then minimize and restore it.'
                break
            }
            Start-Sleep -Milliseconds 200
        }
        $timeout += 60000
    }
    $igDeadline = $timer.ElapsedMilliseconds + $timeout
    while (-not $igProcess.HasExited -and $timer.ElapsedMilliseconds -lt $igDeadline) {
        try {
            $igProcess.Refresh()
            if ($null -eq $igPrivateMax -or $igProcess.PrivateMemorySize64 -gt $igPrivateMax) {
                $igPrivateMax = $igProcess.PrivateMemorySize64
            }
            if ($null -eq $igWorkingSetMax -or $igProcess.WorkingSet64 -gt $igWorkingSetMax) {
                $igWorkingSetMax = $igProcess.WorkingSet64
            }
            if ($null -eq $igPeak -or $igProcess.PeakWorkingSet64 -gt $igPeak) {
                $igPeak = $igProcess.PeakWorkingSet64
            }
        } catch {
        }
        Start-Sleep -Milliseconds 50
    }
    if (-not $igProcess.WaitForExit(1000)) {
        throw 'ERR-STAGE0-030 timed out waiting for IG'
    }
    $igExitCode = $igProcess.ExitCode
    if ($null -eq $igExitCode) {
        throw 'ERR-STAGE0-032 IG exit code unavailable'
    }
    Write-DebugLine "phase=ig_exited exit=$igExitCode elapsed_ms=$($timer.ElapsedMilliseconds)"
    if ($igExitCode -ne 0) {
        throw "ERR-STAGE0-031 IG exited with code $igExitCode"
    }
    $success = $true
} catch {
    Write-DebugLine "phase=failed error=$($_.Exception.Message)"
    Write-Warning $_.Exception.Message
} finally {
    if ($null -ne $hostProcess -and -not $hostProcess.HasExited) {
        try {
            $hostProcess.Refresh()
            $hostCpu = $hostProcess.TotalProcessorTime.TotalMilliseconds
            $hostPrivate = $hostProcess.PrivateMemorySize64
            Write-DebugLine "host_cpu_ms=$hostCpu host_private_bytes=$hostPrivate host_working_set_bytes=$($hostProcess.WorkingSet64) host_threads=$($hostProcess.Threads.Count) host_handles=$($hostProcess.HandleCount)"
        } catch {
            Write-DebugLine "phase=host_metrics_unavailable error=$($_.Exception.Message)"
        }
    }
    if ($igStarted) {
        try {
            $igCpu = $igProcess.TotalProcessorTime.TotalMilliseconds
            Write-DebugLine "ig_cpu_ms=$igCpu"
            if ($null -eq $igPeak) {
                Write-DebugLine 'phase=ig_peak_memory_unavailable'
            } else {
                Write-DebugLine "ig_peak_working_set_bytes=$igPeak ig_private_bytes_max=$igPrivateMax ig_working_set_bytes_max=$igWorkingSetMax"
            }
        } catch {
            Write-DebugLine "phase=ig_metrics_unavailable error=$($_.Exception.Message)"
        }
    }
    $startedIg = if ($igStarted) { $igProcess } else { $null }
    foreach ($entry in @(@{Process = $startedIg; Close = $false}, @{Process = $hostProcess; Close = $true})) {
        try {
            Stop-RunProcess $entry.Process $entry.Close
        } catch {
            $success = $false
            Write-DebugLine "phase=cleanup_failed error=$($_.Exception.Message)"
        }
    }
    try {
        foreach ($copy in $igCopies) {
            if (-not $copy.Wait(3000)) {
                throw 'Timed out waiting for IG output'
            }
        }
    } catch {
        $success = $false
        Write-DebugLine "phase=log_copy_failed error=$($_.Exception.Message)"
    } finally {
        foreach ($stream in $igStreams) {
            $stream.Dispose()
        }
        if ($null -ne $igProcess) {
            $igProcess.Dispose()
        }
    }
    $igOutput = Join-Path $root 'ig.stdout.log'
    if (Test-Path -LiteralPath $igOutput) {
        $values = @(Get-Content -LiteralPath $igOutput |
            ForEach-Object {
                if ($_ -match 'operation=3 id=(\d+) value=\d+ rtt_us=(\d+)' -and [int]$Matches[1] -ge 3) {
                    [long]$Matches[2]
                }
            } |
            Sort-Object)
        if ($values.Count -gt 0) {
            $p50 = $values[[int][Math]::Ceiling($values.Count * 0.50) - 1]
            $p95 = $values[[int][Math]::Ceiling($values.Count * 0.95) - 1]
            $p99 = $values[[int][Math]::Ceiling($values.Count * 0.99) - 1]
            Write-DebugLine "summary snapshot_count=$($values.Count) p50_us=$p50 p95_us=$p95 p99_us=$p99"
        }
    }
    foreach ($log in @('host.stdout.log', 'host.stderr.log', 'ig.stdout.log', 'ig.stderr.log')) {
        $path = Join-Path $root $log
        if (Test-Path -LiteralPath $path) {
            Write-DebugLine "stream=$log"
            Get-Content -LiteralPath $path | Add-Content -LiteralPath $debugLog -Encoding UTF8
        }
    }
    Write-DebugLine "result=$success"
    Write-Host "Report: $debugLog"
}

if (-not $success) {
    exit 1
}
