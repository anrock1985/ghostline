param(
    [ValidateRange(0, 10000)][int]$Samples = 100,
    [switch]$AutoWindowEvents,
    [switch]$SkipFaults,
    [switch]$SkipIsolation,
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
$variantTag = Get-VariantTag $bundleRoot $PSScriptRoot
# Ожидаемый язык адаптера выводится из пути варианта (`go\...` или `rust\...`):
# приёмка должна сверить его с языком, который назвала сама DLL, а не доверять
# расположению файлов (шаг 11 плана 12). Если путь не распознан, сверка
# пропускается и это отмечается в журнале.
$expectedLang = ''
if ($variantTag -match '(^|[-\\/])go([-\\/]|$)') {
    $expectedLang = 'go'
}
if ($variantTag -match '(^|[-\\/])rust([-\\/]|$)') {
    $expectedLang = 'rust'
}
$idParts = @([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'), 'acceptance')
if ($variantTag) {
    $idParts += $variantTag
}
$idParts += [Guid]::NewGuid().ToString('N').Substring(0, 8)
$runId = $idParts -join '-'
$root = Join-Path $runsBase $runId
New-Item -ItemType Directory -Path $root -Force | Out-Null
$debugLog = Join-Path $root 'debug.log'
$script:failedSteps = 0
$script:stepResults = @()

Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class Stage0Native
{
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder text, int count);

    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);

    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int command);

    [DllImport("user32.dll")]
    public static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();

    [DllImport("kernel32.dll")]
    public static extern bool IsWow64Process(IntPtr process, out bool wow64);

    [DllImport("kernel32.dll")]
    public static extern IntPtr GetCurrentProcess();

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    public static IntPtr FindLargestWindow(uint pid)
    {
        IntPtr best = IntPtr.Zero;
        long bestArea = 0;
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam)
        {
            uint owner;
            GetWindowThreadProcessId(hWnd, out owner);
            if (owner == pid && IsWindowVisible(hWnd))
            {
                RECT rect;
                GetWindowRect(hWnd, out rect);
                long area = (long)(rect.Right - rect.Left) * (rect.Bottom - rect.Top);
                if (area > bestArea)
                {
                    bestArea = area;
                    best = hWnd;
                }
            }
            return true;
        }, IntPtr.Zero);
        return best;
    }
}
"@
[Stage0Native]::SetProcessDPIAware() | Out-Null

function Write-DebugLine([string]$Line) {
    Add-Content -LiteralPath $debugLog -Value $Line -Encoding UTF8
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw "ASSERT $Message"
    }
}

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -ne $Actual) {
        throw "ASSERT $Message expected=$Expected actual=$Actual"
    }
}

function Assert-Match([string]$Text, [string]$Pattern, [string]$Message) {
    if ($Text -notmatch $Pattern) {
        throw "ASSERT $Message pattern=$Pattern"
    }
}

function Assert-NotMatch([string]$Text, [string]$Pattern, [string]$Message) {
    if ($Text -match $Pattern) {
        throw "ASSERT $Message unexpected_pattern=$Pattern"
    }
}

function Assert-AdapterLang([string]$Text) {
    # Сверяет язык адаптера, названный DLL, с языком варианта по пути (шаг 11
    # плана 12). Если язык варианта не распознан, проверка не делается.
    $match = [regex]::Match($Text, 'ig phase=adapter lang=(\w+)')
    if (-not $match.Success) {
        throw 'ASSERT adapter language is present pattern=ig phase=adapter lang='
    }
    if ($script:expectedLang -and $match.Groups[1].Value -ne $script:expectedLang) {
        throw "ASSERT adapter language expected=$($script:expectedLang) actual=$($match.Groups[1].Value)"
    }
    Write-DebugLine "adapter_lang=$($match.Groups[1].Value) expected_lang=$($script:expectedLang)"
}

function Start-Captured([string]$FilePath, [string]$Arguments, [string]$Name, [string]$WorkingDirectory = '') {
    $outPath = Join-Path $root ($Name + '.stdout.log')
    $errPath = Join-Path $root ($Name + '.stderr.log')
    $outStream = [IO.FileStream]::new($outPath, [IO.FileMode]::Create, [IO.FileAccess]::Write,
        [IO.FileShare]::ReadWrite, 1, $true)
    $errStream = [IO.FileStream]::new($errPath, [IO.FileMode]::Create, [IO.FileAccess]::Write,
        [IO.FileShare]::ReadWrite, 1, $true)
    $process = New-Object Diagnostics.Process
    $process.StartInfo.FileName = $FilePath
    $process.StartInfo.Arguments = $Arguments
    $process.StartInfo.WorkingDirectory = if ($WorkingDirectory) { $WorkingDirectory } else { $PSScriptRoot }
    $process.StartInfo.UseShellExecute = $false
    $process.StartInfo.CreateNoWindow = $true
    $process.StartInfo.RedirectStandardOutput = $true
    $process.StartInfo.RedirectStandardError = $true
    try {
        if (-not $process.Start()) {
            throw "ERR-STAGE0-032 cannot start $Name"
        }
    } catch {
        $outStream.Dispose()
        $errStream.Dispose()
        throw
    }
    $copies = @(
        $process.StandardOutput.BaseStream.CopyToAsync($outStream),
        $process.StandardError.BaseStream.CopyToAsync($errStream)
    )
    return New-Object PSObject -Property @{
        Process = $process
        OutPath = $outPath
        ErrPath = $errPath
        Streams = @($outStream, $errStream)
        Copies = $copies
        Name = $Name
        Stopped = $false
    }
}

function Read-SharedText([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return ''
    }
    $stream = [IO.FileStream]::new(
        $Path,
        [IO.FileMode]::Open,
        [IO.FileAccess]::Read,
        [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    )
    try {
        $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
        try {
            return $reader.ReadToEnd()
        } finally {
            $reader.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

function Read-Captured($Context) {
    return Read-SharedText $Context.OutPath
}

function Read-CapturedError($Context) {
    return Read-SharedText $Context.ErrPath
}

function Wait-Captured($Context, [int]$TimeoutMs = 60000) {
    try {
        if (-not $Context.Process.WaitForExit($TimeoutMs)) {
            Stop-Captured $Context
            throw "ERR-STAGE0-030 $($Context.Name) timed out after $TimeoutMs ms"
        }
        foreach ($copy in $Context.Copies) {
            if (-not $copy.Wait(5000)) {
                Stop-Captured $Context
                throw "ERR-STAGE0-033 $($Context.Name) output was not collected"
            }
        }
        foreach ($stream in $Context.Streams) {
            $stream.Dispose()
        }
        $Context.Stopped = $true
        $Context.Process.Refresh()
        return $Context.Process.ExitCode
    } catch {
        Stop-Captured $Context
        throw
    }
}

function Stop-Captured($Context) {
    if ($null -eq $Context -or $Context.Stopped) {
        return
    }
    try {
        if (-not $Context.Process.HasExited) {
            $Context.Process.Kill()
            $Context.Process.WaitForExit()
        }
    } catch {
    }
    foreach ($copy in $Context.Copies) {
        try { $copy.Wait(2000) | Out-Null } catch { }
    }
    foreach ($stream in $Context.Streams) {
        try { $stream.Dispose() } catch { }
    }
    $Context.Stopped = $true
}

function Wait-ForPattern($Context, [string]$Pattern, [int]$TimeoutMs = 30000) {
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    while ([DateTime]::UtcNow -lt $deadline) {
        $text = Read-Captured $Context
        if ($text -match $Pattern) {
            return $true
        }
        if ($Context.Process.HasExited) {
            return $false
        }
        Start-Sleep -Milliseconds 100
    }
    return $false
}

function Start-Host([string]$Name) {
    $context = Start-Captured (Join-Path $PSScriptRoot 'stage0.exe') '' $Name
    try {
        if (-not (Wait-ForPattern $context 'phase=pipe_ready' 15000)) {
            $exitCode = if ($context.Process.HasExited) { Wait-Captured $context 5000 } else { 'running' }
            throw "ERR-STAGE0-050 host did not become ready exit=$exitCode"
        }
        return $context
    } catch {
        Stop-Host $context
        throw
    }
}

function Stop-Host($Context) {
    if ($null -eq $Context -or $Context.Stopped) {
        return
    }
    try {
        if (-not $Context.Process.HasExited) {
            $Context.Process.CloseMainWindow() | Out-Null
            if (-not $Context.Process.WaitForExit(3000)) {
                $Context.Process.Kill()
                $Context.Process.WaitForExit()
            }
        }
    } catch {
    }
    Stop-Captured $Context
}

function Get-HostWindow([int]$ProcessId) {
    $handle = [Stage0Native]::FindLargestWindow([uint32]$ProcessId)
    if ($handle -eq [IntPtr]::Zero) {
        throw "ERR-STAGE0-051 window not found pid=$ProcessId"
    }
    return New-Object PSObject -Property @{
        Handle = $handle
        Title = (Get-WindowTitle $handle)
    }
}

function Get-WindowTitle([IntPtr]$Handle) {
    $builder = New-Object Text.StringBuilder 512
    [Stage0Native]::GetWindowTextW($Handle, $builder, $builder.Capacity) | Out-Null
    return $builder.ToString()
}

function Save-WindowScreenshot([IntPtr]$Handle, [string]$Path) {
    $rect = [Stage0Native+RECT]::new()
    [Stage0Native]::GetWindowRect($Handle, [ref]$rect) | Out-Null
    $width = $rect.Right - $rect.Left
    $height = $rect.Bottom - $rect.Top
    if ($width -le 0 -or $height -le 0) {
        throw "ERR-STAGE0-052 invalid window rect ${width}x${height}"
    }
    $bitmap = New-Object System.Drawing.Bitmap $width, $height
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $bitmap.Size)
    } finally {
        $graphics.Dispose()
    }
    try {
        $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $bitmap.Dispose()
    }
}

function Invoke-IG(
    [string]$Name,
    [string]$Arguments,
    [int]$TimeoutMs = 60000,
    [string]$ReadyPattern = '',
    [scriptblock]$OnReady = $null
) {
    $context = Start-Captured (Join-Path $PSScriptRoot 'stage0-ig.exe') $Arguments $Name
    try {
        if ($ReadyPattern -ne '') {
            if (-not (Wait-ForPattern $context $ReadyPattern 30000)) {
                $exitCode = if ($context.Process.HasExited) { Wait-Captured $context 5000 } else { 'running' }
                throw "ERR-STAGE0-053 $Name did not reach $ReadyPattern exit=$exitCode"
            }
            if ($null -ne $OnReady) {
                & $OnReady $context
            }
        }
        $exitCode = Wait-Captured $context $TimeoutMs
        return New-Object PSObject -Property @{
            ExitCode = $exitCode
            Stdout = Read-Captured $context
            Stderr = Read-CapturedError $context
            Context = $context
        }
    } catch {
        Stop-Captured $context
        throw
    }
}

function Get-SessionIds([string]$Text) {
    $matches = [regex]::Matches($Text, 'ig phase=session generation=(\d+) id=([0-9a-f]{8})')
    return @($matches | ForEach-Object { $_.Groups[2].Value })
}

function Get-FirstSession([string]$Text) {
    $sessions = @(Get-SessionIds $Text)
    Assert-True ($sessions.Count -gt 0) 'session id is present'
    return $sessions[0]
}

function Invoke-Step([string]$Name, [scriptblock]$Body) {
    Write-DebugLine "step=$Name phase=begin tick_ms=$([Environment]::TickCount)"
    try {
        & $Body
        Write-DebugLine "step=$Name result=True"
        Write-Host "PASS $Name"
        $script:stepResults += [pscustomobject]@{ Step = $Name; Result = $true; Detail = '' }
    } catch {
        $script:failedSteps += 1
        Write-DebugLine "step=$Name result=False error=$($_.Exception.Message)"
        Write-Host "FAIL $Name : $($_.Exception.Message)"
        $script:stepResults += [pscustomobject]@{ Step = $Name; Result = $false; Detail = $_.Exception.Message }
    }
}

$loader = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'loader.txt') -Raw).Trim()
Write-DebugLine "run=$runId kind=acceptance loader=$loader samples=$Samples os=$([Environment]::OSVersion.Version) shell=$($PSVersionTable.PSVersion) auto_window_events=$AutoWindowEvents"
foreach ($file in @('stage0.exe', 'stage0-ig.exe', 'stage0_adapter.dll', 'stage0-fault.exe', 'stage0_bad_abi.dll')) {
    $hash = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file) -Algorithm SHA256).Hash
    Write-DebugLine "binary=$file sha256=$hash"
}

Invoke-Step 'basic-auto' {
    $hostProcess = Start-Host 'basic-host'
    try {
        $ig = Invoke-IG 'basic-ig' "$($hostProcess.Process.Id) $Samples auto" (30000 + 100 * $Samples)
        Assert-Equal 0 $ig.ExitCode 'basic IG exit'
        Assert-Match $ig.Stdout 'ig phase=passed' 'basic passed'
        Assert-Match $ig.Stdout 'generation=2' 'reconnect generation'
        # Язык отвечающей DLL должен совпасть с языком варианта (шаг 11 плана 12).
        Assert-AdapterLang $ig.Stdout
        $sessions = @(Get-SessionIds $ig.Stdout)
        Assert-True ($sessions.Count -ge 2) 'two sessions'
        Assert-True ($sessions[0] -ne $sessions[1]) 'session id changed'
        $lastSnapshotId = 4 + $Samples
        Assert-Match $ig.Stdout "ig phase=response operation=3 id=$lastSnapshotId value=731" 'last snapshot response'
    } finally {
        Stop-Host $hostProcess
    }
}

Invoke-Step 'panel-restart-visible' {
    $hostProcess = Start-Host 'restart-host'
    try {
        $window = Get-HostWindow $hostProcess.Process.Id
        $markerOne = 1001
        $first = Invoke-IG 'restart-visible-1' "$($hostProcess.Process.Id) 0 visible $markerOne 5000 6000" 60000 'phase=marker_visible' {
            param($context)
            $title = Get-WindowTitle $window.Handle
            Write-DebugLine "restart title_during_marker_1=$title"
            Assert-Match $title "Marker $markerOne" 'first marker visible in title'
            Save-WindowScreenshot $window.Handle (Join-Path $root 'restart-marker-1001.png')
        }
        Assert-Equal 0 $first.ExitCode 'first visible exit'
        Assert-Match $first.Stdout 'ig phase=marker_cleared' 'first marker cleared'
        Assert-Match (Get-WindowTitle $window.Handle) 'Marker cleared' 'first title cleared'

        $snapshotOne = Invoke-IG 'restart-snapshot-1' "$($hostProcess.Process.Id) 0 snapshot" 30000
        Assert-Equal 0 $snapshotOne.ExitCode 'first snapshot exit'
        Assert-Match $snapshotOne.Stdout 'ig phase=snapshot value=0' 'first snapshot cleared'

        $markerTwo = 1002
        $second = Invoke-IG 'restart-visible-2' "$($hostProcess.Process.Id) 0 visible $markerTwo 5000 3000" 60000 'phase=marker_visible' {
            param($context)
            $title = Get-WindowTitle $window.Handle
            Write-DebugLine "restart title_during_marker_2=$title"
            Assert-Match $title "Marker $markerTwo" 'second marker visible in title'
            Save-WindowScreenshot $window.Handle (Join-Path $root 'restart-marker-1002.png')
        }
        Assert-Equal 0 $second.ExitCode 'second visible exit'
        Assert-Match $second.Stdout 'ig phase=marker_cleared' 'second marker cleared'

        $snapshotTwo = Invoke-IG 'restart-snapshot-2' "$($hostProcess.Process.Id) 0 snapshot" 30000
        Assert-Equal 0 $snapshotTwo.ExitCode 'second snapshot exit'
        Assert-Match $snapshotTwo.Stdout 'ig phase=snapshot value=0' 'second snapshot cleared'
        Assert-True ((Get-FirstSession $snapshotOne.Stdout) -ne (Get-FirstSession $snapshotTwo.Stdout)) 'panel restart session changed'
    } finally {
        Stop-Host $hostProcess
    }
}

Invoke-Step 'window-events' {
    $hostProcess = Start-Host 'watch-host'
    try {
        $window = Get-HostWindow $hostProcess.Process.Id
        $marker = 2001
        $ig = Invoke-IG 'watch-ig' "$($hostProcess.Process.Id) 10 watch $marker 5000 1000" 180000 'phase=watch_ready' {
            param($context)
            if ($AutoWindowEvents) {
                [Stage0Native]::ShowWindow($window.Handle, 6) | Out-Null
                Start-Sleep -Milliseconds 500
                [Stage0Native]::ShowWindow($window.Handle, 9) | Out-Null
            } else {
                Write-Host 'Minimize and restore the host window now...'
            }
        }
        Assert-Equal 0 $ig.ExitCode 'watch IG exit'
        Assert-Match $ig.Stdout 'sequence=1 minimized=1' 'minimize event'
        Assert-Match $ig.Stdout 'sequence=2 minimized=0' 'restore event'
        Assert-Match $ig.Stdout 'ig phase=marker_cleared' 'watch marker cleared'
    } finally {
        Stop-Host $hostProcess
    }
}

Invoke-Step 'host-loss-during-request' {
    $hostProcess = Start-Host 'loss-host'
    try {
        $ig = Invoke-IG 'loss-ig' "$($hostProcess.Process.Id) 0 hold 731 5000 60000" 30000 'phase=hold_sent' {
            param($context)
            Write-DebugLine "loss killing_host pid=$($hostProcess.Process.Id)"
            Stop-Host $hostProcess
        }
        Assert-Equal 22 $ig.ExitCode 'host loss IG exit'
        Assert-Match $ig.Stdout 'ig phase=request_outcome=unknown' 'host loss outcome unknown'
        Assert-Match $ig.Stdout 'ig phase=connection_lost' 'host loss connection lost'
    } finally {
        Stop-Host $hostProcess
    }
}

Invoke-Step 'missing-dll' {
    # Негативная проверка идёт в изолированной временной копии: рабочая DLL
    # комплекта не меняется, поэтому её хеш сохраняется даже при прерывании
    # между подменой и восстановлением (шаг 11 плана 12).
    $sandbox = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ("stage0-neg-missing-" + [Guid]::NewGuid().ToString('N').Substring(0, 8)))
    try {
        foreach ($name in @('stage0.exe', 'stage0_adapter.dll')) {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $sandbox.FullName
        }
        $sandboxAdapter = Join-Path $sandbox.FullName 'stage0_adapter.dll'
        Remove-Item -LiteralPath $sandboxAdapter -Force
        try {
            $context = Start-Captured (Join-Path $sandbox.FullName 'stage0.exe') '--smoke' 'missing-dll' $sandbox.FullName
            $exitCode = Wait-Captured $context 15000
            $stderr = Read-CapturedError $context
            Write-DebugLine "missing_dll loader=$loader exit=$exitCode stderr=$stderr sandbox=$($sandbox.FullName)"
            if ($loader -eq 'runtime') {
                Assert-Equal 2 $exitCode 'missing DLL runtime exit'
                Assert-Match $stderr 'ERR-STAGE0-002' 'missing DLL runtime diagnostic'
            } else {
                Assert-True ($exitCode -ne 0) 'missing DLL import exit'
            }
        } catch {
            if ($loader -ne 'import') {
                throw
            }
            Write-DebugLine "missing_dll loader=import start_error=$($_.Exception.Message)"
        }
        # Рабочая DLL комплекта осталась нетронутой.
        Assert-True (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'stage0_adapter.dll')) 'bundle adapter preserved'
    } finally {
        Remove-Item -LiteralPath $sandbox.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Invoke-Step 'incompatible-dll' {
    # Та же изоляция: подмена ABI несовместимой DLL выполняется в копии.
    $sandbox = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ("stage0-neg-abi-" + [Guid]::NewGuid().ToString('N').Substring(0, 8)))
    try {
        foreach ($name in @('stage0.exe', 'stage0_adapter.dll')) {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $sandbox.FullName
        }
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'stage0_bad_abi.dll') -Destination (Join-Path $sandbox.FullName 'stage0_adapter.dll') -Force
        $context = Start-Captured (Join-Path $sandbox.FullName 'stage0.exe') '--smoke' 'bad-abi' $sandbox.FullName
        $exitCode = Wait-Captured $context 15000
        $stderr = Read-CapturedError $context
        Write-DebugLine "bad_abi loader=$loader exit=$exitCode stderr=$stderr sandbox=$($sandbox.FullName)"
        Assert-Equal 2 $exitCode 'bad ABI exit'
        Assert-Match $stderr 'ERR-STAGE0-002' 'bad ABI diagnostic'
        Assert-True (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'stage0_adapter.dll')) 'bundle adapter preserved'
    } finally {
        Remove-Item -LiteralPath $sandbox.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (-not $SkipFaults) {
    Invoke-Step 'frame-size-faults' {
        $hostProcess = Start-Host 'frames-host'
        try {
            $partial = Start-Captured (Join-Path $PSScriptRoot 'stage0-fault.exe') "partial $($hostProcess.Process.Id)" 'fault-partial'
            $partialExit = Wait-Captured $partial 10000
            Assert-Equal 0 $partialExit 'partial probe exit'
            Start-Sleep -Milliseconds 500
            Assert-Match (Read-CapturedError $hostProcess) 'ERR-STAGE0-011' 'partial frame diagnostic'

            $oversize = Start-Captured (Join-Path $PSScriptRoot 'stage0-fault.exe') "oversize $($hostProcess.Process.Id)" 'fault-oversize'
            $oversizeExit = Wait-Captured $oversize 10000
            Assert-Equal 0 $oversizeExit 'oversize probe exit'
            Start-Sleep -Milliseconds 500
            Assert-Match (Read-CapturedError $hostProcess) 'ERR-STAGE0-012' 'oversize frame diagnostic'

            $recovery = Invoke-IG 'frames-recovery' "$($hostProcess.Process.Id) 10 auto" 60000
            Assert-Equal 0 $recovery.ExitCode 'frame recovery exit'
            Assert-Match $recovery.Stdout 'ig phase=passed' 'frame recovery passed'
        } finally {
            Stop-Host $hostProcess
        }
    }

    Invoke-Step 'slow-receiver' {
        $hostProcess = Start-Host 'slow-host'
        try {
            $window = Get-HostWindow $hostProcess.Process.Id
            $ig = Invoke-IG 'slow-ig' "$($hostProcess.Process.Id) 0 slow 731 5000 3000" 30000 'phase=slow_ready' {
                param($context)
                for ($index = 0; $index -lt 40; $index++) {
                    [Stage0Native]::ShowWindow($window.Handle, 6) | Out-Null
                    Start-Sleep -Milliseconds 30
                    [Stage0Native]::ShowWindow($window.Handle, 9) | Out-Null
                    Start-Sleep -Milliseconds 30
                }
            }
            $hostError = Read-CapturedError $hostProcess
            Write-DebugLine "slow host_stderr=$hostError"
            Assert-Match $hostError 'ERR-STAGE0-014' 'slow receiver host overflow'
            Assert-Equal 23 $ig.ExitCode 'slow receiver IG exit'
            Assert-Match $ig.Stdout 'ig phase=slow_connection_lost' 'slow receiver session lost'

            $recovery = Invoke-IG 'slow-recovery' "$($hostProcess.Process.Id) 10 auto" 60000
            Assert-Equal 0 $recovery.ExitCode 'slow recovery exit'
            Assert-Match $recovery.Stdout 'ig phase=passed' 'slow recovery passed'
        } finally {
            Stop-Host $hostProcess
        }
    }
}

if (-not $SkipIsolation) {
    Invoke-Step 'two-window-isolation' {
        $hostA = $null
        $hostB = $null
        $igA = $null
        $igB = $null
        try {
            $hostA = Start-Host 'isolation-a-host'
            $hostB = Start-Host 'isolation-b-host'
            $windowA = Get-HostWindow $hostA.Process.Id
            $windowB = Get-HostWindow $hostB.Process.Id
            $markerA = 3001
            $markerB = 3002
            $igA = Start-Captured (Join-Path $PSScriptRoot 'stage0-ig.exe') "$($hostA.Process.Id) 0 visible $markerA 5000 10000" 'isolation-a-ig'
            $igB = Start-Captured (Join-Path $PSScriptRoot 'stage0-ig.exe') "$($hostB.Process.Id) 0 visible $markerB 5000 10000" 'isolation-b-ig'
            Assert-True (Wait-ForPattern $igA 'phase=marker_visible' 15000) 'window A marker ready'
            Assert-True (Wait-ForPattern $igB 'phase=marker_visible' 15000) 'window B marker ready'

            $titleA = Get-WindowTitle $windowA.Handle
            $titleB = Get-WindowTitle $windowB.Handle
            Write-DebugLine "isolation title_a=$titleA title_b=$titleB"
            Assert-Match $titleA "Marker $markerA" 'window A marker'
            Assert-Match $titleB "Marker $markerB" 'window B marker'
            Assert-NotMatch $titleA "$markerB" 'window A has no foreign marker'
            Assert-NotMatch $titleB "$markerA" 'window B has no foreign marker'
            Save-WindowScreenshot $windowA.Handle (Join-Path $root 'isolation-a-3001.png')
            Save-WindowScreenshot $windowB.Handle (Join-Path $root 'isolation-b-3002.png')

            Assert-Equal 0 (Wait-Captured $igA 30000) 'window A visible exit'
            Assert-Equal 0 (Wait-Captured $igB 30000) 'window B visible exit'
            Assert-Match (Get-WindowTitle $windowA.Handle) 'Marker cleared' 'window A cleared'
            Assert-Match (Get-WindowTitle $windowB.Handle) 'Marker cleared' 'window B cleared'
            $sessionA = Get-FirstSession (Read-Captured $igA)
            $sessionB = Get-FirstSession (Read-Captured $igB)
            Assert-True ($sessionA -ne $sessionB) 'window sessions differ'

            $snapshotA = Invoke-IG 'isolation-a-snapshot' "$($hostA.Process.Id) 0 snapshot" 30000
            $snapshotB = Invoke-IG 'isolation-b-snapshot' "$($hostB.Process.Id) 0 snapshot" 30000
            Assert-Equal 0 $snapshotA.ExitCode 'window A snapshot exit'
            Assert-Equal 0 $snapshotB.ExitCode 'window B snapshot exit'
            Assert-Match $snapshotA.Stdout 'ig phase=snapshot value=0' 'window A snapshot cleared'
            Assert-Match $snapshotB.Stdout 'ig phase=snapshot value=0' 'window B snapshot cleared'
            Assert-True ((Get-FirstSession $snapshotA.Stdout) -ne (Get-FirstSession $snapshotB.Stdout)) 'window snapshot sessions differ'
        } finally {
            Stop-Captured $igA
            Stop-Captured $igB
            Stop-Host $hostA
            Stop-Host $hostB
        }
    }
}

Invoke-Step 'rerun-and-residuals' {
    $hostProcess = Start-Host 'rerun-host'
    try {
        $first = Invoke-IG 'rerun-1' "$($hostProcess.Process.Id) 20 auto" 60000
        Assert-Equal 0 $first.ExitCode 'first rerun exit'
        Assert-Match $first.Stdout 'ig phase=passed' 'first rerun passed'
        $second = Invoke-IG 'rerun-2' "$($hostProcess.Process.Id) 20 auto" 60000
        Assert-Equal 0 $second.ExitCode 'second rerun exit'
        Assert-Match $second.Stdout 'ig phase=passed' 'second rerun passed'
        Assert-True ((Get-FirstSession $first.Stdout) -ne (Get-FirstSession $second.Stdout)) 'rerun session changed'
    } finally {
        Stop-Host $hostProcess
    }
    $residual = @(Get-Process -Name 'stage0', 'stage0-ig' -ErrorAction SilentlyContinue)
    Assert-Equal 0 $residual.Count 'no residual stage0 processes'
}

$result = $script:failedSteps -eq 0
Write-DebugLine "result=$result failed_steps=$($script:failedSteps)"
foreach ($step in $script:stepResults) {
    Write-DebugLine "summary step=$($step.Step) result=$($step.Result) detail=$($step.Detail)"
}
Write-Host "Report: $debugLog"
if (-not $result) {
    exit 1
}
