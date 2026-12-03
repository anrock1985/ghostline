param(
    [int]$TargetPid = 0,
    [string]$ProcessName = 'l2',
    [ValidateSet('go', 'rust')][string]$Lang = 'go',
    [ValidateRange(0, 10000)][int]$Samples = 100,
    [int]$Marker = 0,
    [ValidateRange(100, 600000)][int]$TimeoutMs = 5000,
    [ValidateRange(1, 600000)][int]$HoldMs = 10000,
    [switch]$SkipInjection,
    [switch]$DestructiveKill,
    [switch]$AutoWindowEvents,
    [string]$RunsDir = ''
)

$ErrorActionPreference = 'Stop'

if ($PSBoundParameters.ContainsKey('TargetPid')) {
    if ($TargetPid -le 0) {
        [Console]::Error.WriteLine("ERR-STAGE0-065 invalid TargetPid: $TargetPid")
        exit 2
    }
} else {
    $lookupName = $ProcessName -replace '\.exe$', ''
    $procs = @(Get-Process -Name $lookupName -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 1) {
        $TargetPid = $procs[0].Id
        Write-Host "Auto-detected $lookupName.exe (PID: $TargetPid)"
    } elseif ($procs.Count -gt 1) {
        Write-Host "Multiple $lookupName.exe processes found:"
        foreach ($p in $procs) {
            Write-Host "  PID $($p.Id)  Title: $($p.MainWindowTitle)"
        }
        [Console]::Error.WriteLine("ERR-STAGE0-066 multiple $lookupName.exe processes found; specify -TargetPid <PID>")
        exit 2
    } else {
        [Console]::Error.WriteLine("ERR-STAGE0-060 process $lookupName.exe not found; start $lookupName.exe or pass -TargetPid <PID>")
        exit 2
    }
}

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

$bundleRoot = Resolve-BundleRoot $PSScriptRoot
$runsBase = if ([string]::IsNullOrWhiteSpace($RunsDir)) {
    if ($bundleRoot) { Join-Path $bundleRoot 'runs' } else { Join-Path $PSScriptRoot 'runs' }
} else {
    $RunsDir
}
$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + "-inject-$Lang-" + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$root = Join-Path $runsBase $runId
New-Item -ItemType Directory -Path $root -Force | Out-Null
$debugLog = Join-Path $root 'debug.log'
$script:failedSteps = 0
$script:stepResults = @()
$script:clientWindow = $null
$script:clientPath = ''
$script:clientHash = ''
$script:clientVersion = 'unknown'
$script:clientArch = 'unknown'
$script:adapterLog = $null
$script:adapterLogStatus = 'not_selected'
$script:adapterLogDir = ''
$script:adapterLogBaseline = 0
$script:contractProtocol = 0
$script:contractAbi = 0
$script:igPath = Join-Path $PSScriptRoot ($Lang + '\stage0-ig_x86.exe')
$script:adapterPath = Join-Path $PSScriptRoot ($Lang + '\stage0_adapter_' + $Lang + '_x86.dll')
$script:injectorPath = Join-Path $PSScriptRoot 'stage0-injector.exe'

if ($Marker -le 0) {
    # Уникальная метка отличает этот прогон от предыдущих записей в том же окне.
    $Marker = 1000 + [int]([DateTime]::UtcNow.Ticks % 800000)
}

Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class Stage0InjectNative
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
    public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr handle);

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    public static IntPtr FindClientWindow(uint pid)
    {
        IntPtr best = IntPtr.Zero;
        long bestArea = 0;
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam)
        {
            uint owner;
            GetWindowThreadProcessId(hWnd, out owner);
            if (owner == pid && IsWindowVisible(hWnd))
            {
                StringBuilder title = new StringBuilder(512);
                GetWindowTextW(hWnd, title, title.Capacity);
                if (title.Length > 0)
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
            }
            return true;
        }, IntPtr.Zero);
        return best;
    }

    public static string DescribeArchitecture(uint pid)
    {
        IntPtr handle = OpenProcess(0x1000, false, pid);
        if (handle == IntPtr.Zero)
        {
            handle = OpenProcess(0x0400, false, pid);
        }
        if (handle == IntPtr.Zero)
        {
            return "unknown: OpenProcess " + Marshal.GetLastWin32Error();
        }
        try
        {
            bool wow64;
            if (!IsWow64Process(handle, out wow64))
            {
                return "unknown: IsWow64Process " + Marshal.GetLastWin32Error();
            }
            if (wow64)
            {
                return "x86";
            }
            return Environment.Is64BitOperatingSystem ? "x64" : "x86";
        }
        finally
        {
            CloseHandle(handle);
        }
    }
}
"@
[Stage0InjectNative]::SetProcessDPIAware() | Out-Null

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

function Start-Captured([string]$FilePath, [string]$Arguments, [string]$Name) {
    $outPath = Join-Path $root ($Name + '.stdout.log')
    $errPath = Join-Path $root ($Name + '.stderr.log')
    $outStream = [IO.FileStream]::new($outPath, [IO.FileMode]::Create, [IO.FileAccess]::Write,
        [IO.FileShare]::ReadWrite, 1, $true)
    $errStream = [IO.FileStream]::new($errPath, [IO.FileMode]::Create, [IO.FileAccess]::Write,
        [IO.FileShare]::ReadWrite, 1, $true)
    $process = New-Object Diagnostics.Process
    $process.StartInfo.FileName = $FilePath
    $process.StartInfo.Arguments = $Arguments
    $process.StartInfo.WorkingDirectory = $PSScriptRoot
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
        $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
        $privateMax = $null
        $wsMax = $null
        $peakWs = $null
        while (-not $Context.Process.HasExited -and [DateTime]::UtcNow -lt $deadline) {
            try {
                $Context.Process.Refresh()
                if ($null -eq $privateMax -or $Context.Process.PrivateMemorySize64 -gt $privateMax) {
                    $privateMax = $Context.Process.PrivateMemorySize64
                }
                if ($null -eq $wsMax -or $Context.Process.WorkingSet64 -gt $wsMax) {
                    $wsMax = $Context.Process.WorkingSet64
                }
                if ($null -eq $peakWs -or $Context.Process.PeakWorkingSet64 -gt $peakWs) {
                    $peakWs = $Context.Process.PeakWorkingSet64
                }
            } catch {
            }
            Start-Sleep -Milliseconds 50
        }
        if (-not $Context.Process.WaitForExit(1000)) {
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
        try {
            $cpuMs = $Context.Process.TotalProcessorTime.TotalMilliseconds
            Write-DebugLine "process_metrics name=$($Context.Name) pid=$($Context.Process.Id) cpu_ms=$cpuMs private_bytes_max=$privateMax working_set_bytes_max=$wsMax peak_working_set_bytes=$peakWs"
        } catch {
        }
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

function Write-ClientMetrics([string]$Phase) {
    try {
        $proc = Get-Process -Id $TargetPid -ErrorAction Stop
        $proc.Refresh()
        $cpu = $proc.TotalProcessorTime.TotalMilliseconds
        Write-DebugLine "client_metrics phase=$Phase pid=$TargetPid cpu_ms=$cpu private_bytes=$($proc.PrivateMemorySize64) working_set_bytes=$($proc.WorkingSet64) threads=$($proc.Threads.Count) handles=$($proc.HandleCount)"
    } catch {
        Write-DebugLine "client_metrics phase=$Phase pid=$TargetPid unavailable=$($_.Exception.Message)"
    }
}

function Write-SnapshotPercentiles([string]$Label, [string]$Stdout) {
    $values = @($Stdout -split "`r?`n" |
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
        $max = $values[$values.Count - 1]
        Write-DebugLine "snapshot_summary label=$Label count=$($values.Count) p50_us=$p50 p95_us=$p95 p99_us=$p99 max_us=$max"
    }
}

function Get-ClientProcess() {
    $process = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
    if ($null -eq $process) {
        throw "ERR-STAGE0-060 target process $TargetPid is not running"
    }
    return $process
}

function Get-ClientPath($Process) {
    try {
        return $Process.MainModule.FileName
    } catch {
        $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$TargetPid" -ErrorAction SilentlyContinue
        if ($null -ne $cim -and $cim.ExecutablePath) {
            return $cim.ExecutablePath
        }
        throw "ERR-STAGE0-061 cannot resolve executable path: $($_.Exception.Message)"
    }
}

function Get-WindowTitle([IntPtr]$Handle) {
    $builder = New-Object Text.StringBuilder 512
    [Stage0InjectNative]::GetWindowTextW($Handle, $builder, $builder.Capacity) | Out-Null
    return $builder.ToString()
}

function Get-ClientWindow() {
    $handle = [Stage0InjectNative]::FindClientWindow([uint32]$TargetPid)
    if ($handle -eq [IntPtr]::Zero) {
        throw "ERR-STAGE0-062 no visible window for pid=$TargetPid"
    }
    $rect = [Stage0InjectNative+RECT]::new()
    [Stage0InjectNative]::GetWindowRect($handle, [ref]$rect) | Out-Null
    return New-Object PSObject -Property @{
        Handle = $handle
        Title = (Get-WindowTitle $handle)
        Rect = $rect
    }
}

function Save-WindowScreenshot([IntPtr]$Handle, [string]$Path) {
    [Stage0InjectNative]::ShowWindow($Handle, 9) | Out-Null
    [Stage0InjectNative]::SetForegroundWindow($Handle) | Out-Null
    Start-Sleep -Milliseconds 400
    $rect = [Stage0InjectNative+RECT]::new()
    [Stage0InjectNative]::GetWindowRect($Handle, [ref]$rect) | Out-Null
    $width = $rect.Right - $rect.Left
    $height = $rect.Bottom - $rect.Top
    if ($width -le 0 -or $height -le 0) {
        throw "ERR-STAGE0-063 invalid window rect ${width}x${height}"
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

function Copy-AdapterLog([string]$Reason) {
    if ($null -eq $script:adapterLog) {
        Write-DebugLine "adapter_log reason=$Reason status=missing"
        return
    }
    # Берём только файл текущего пользователя и текущей длины. Журналы других
    # профилей не ищутся по маске (шаг 11 плана 12).
    if (-not (Test-Path -LiteralPath $script:adapterLog)) {
        Write-DebugLine "adapter_log reason=$Reason status=missing path=$script:adapterLog"
        return
    }
    $source = $script:adapterLog
    $destination = Join-Path $root ("adapter-$TargetPid-$Reason.log")
    # Отсечка отмечает, где журнал был до этого прогона: строки прошлого
    # использования того же PID не приписываются текущему прогону.
    $baseline = [int]$script:adapterLogBaseline
    $bytes = [IO.File]::ReadAllBytes($source)
    if ($baseline -gt 0 -and $baseline -lt $bytes.Length) {
        $tail = $bytes[$baseline..($bytes.Length - 1)]
    } else {
        $tail = $bytes
    }
    $encoding = New-Object Text.UTF8Encoding $false
    [IO.File]::WriteAllText($destination, $encoding.GetString($tail), $encoding)
    Write-DebugLine "adapter_log reason=$Reason status=selected source=$source destination=$destination baseline=$baseline tail_bytes=$($tail.Length)"
}

function Invoke-IG(
    [string]$Name,
    [string]$Arguments,
    [int]$TimeoutMs = 60000,
    [string]$ReadyPattern = '',
    [scriptblock]$OnReady = $null
) {
    $context = Start-Captured $script:igPath $Arguments $Name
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

Write-DebugLine "run=$runId kind=ls-injection target_pid=$TargetPid lang=$Lang samples=$Samples marker=$Marker timeout_ms=$TimeoutMs hold_ms=$HoldMs auto_window_events=$AutoWindowEvents skip_injection=$SkipInjection destructive_kill=$DestructiveKill os=$([Environment]::OSVersion.Version) shell=$($PSVersionTable.PSVersion)"
foreach ($file in @($script:igPath, $script:adapterPath, $script:injectorPath)) {
    if (-not (Test-Path -LiteralPath $file)) {
        throw "ERR-STAGE0-064 missing artifact: $file"
    }
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    Write-DebugLine "binary=$([IO.Path]::GetFileName($file)) path=$file sha256=$hash"
}

Invoke-Step 'client-identity' {
    $process = Get-ClientProcess
    $script:clientPath = Get-ClientPath $process
    $script:clientHash = (Get-FileHash -LiteralPath $script:clientPath -Algorithm SHA256).Hash
    try {
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($script:clientPath)
        $script:clientVersion = "file=$($version.FileVersion) product=$($version.ProductVersion) company=$($version.CompanyName)"
    } catch {
        $script:clientVersion = "unknown: $($_.Exception.Message)"
    }
    $script:clientArch = [Stage0InjectNative]::DescribeArchitecture([uint32]$TargetPid)
    $script:clientWindow = Get-ClientWindow
    # Каталог журнала адаптера — из окружения текущего пользователя. Файл
    # выбирается однократно и запоминается. Журналы других профилей не читаются
    # по маске (шаг 11 плана 12).
    $logDir = $env:TEMP
    if ([string]::IsNullOrWhiteSpace($logDir)) {
        $logDir = [IO.Path]::GetTempPath()
    }
    $script:adapterLogDir = $logDir
    $script:adapterLog = Join-Path $logDir ("lineage2-stage0-adapter-$TargetPid.log")
    # Отсечка по длине фиксируется после инъекции, перед первым снятием копии:
    # строки, доставшиеся от прежнего использования того же PID, не попадут в
    # отчёт текущего прогона (шаг 11 плана 12).
    if (Test-Path -LiteralPath $script:adapterLog) {
        $script:adapterLogBaseline = (Get-Item -LiteralPath $script:adapterLog).Length
    } else {
        $script:adapterLogBaseline = 0
    }
    $script:adapterLogStatus = 'selected'

    Write-DebugLine "client_pid=$TargetPid path=$script:clientPath sha256=$script:clientHash"
    Write-DebugLine "client_version=$script:clientVersion"
    Write-DebugLine "client_arch=$script:clientArch os64=$([Environment]::Is64BitOperatingSystem)"
    Write-DebugLine "client_window hwnd=$($script:clientWindow.Handle) title=$($script:clientWindow.Title)"
    Write-ClientMetrics 'before_inject'
    Assert-True ($script:clientArch -eq 'x86') 'target process is 32-bit for x86 adapter'
    Assert-True ((Test-Path -LiteralPath $script:clientPath)) 'client executable path exists'
}

Invoke-Step 'inject' {
    if ($SkipInjection) {
        Write-DebugLine 'inject result=skipped'
    } else {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $context = Start-Captured $script:injectorPath "$TargetPid `"$script:adapterPath`"" 'injector'
        $exitCode = Wait-Captured $context 30000
        $stdout = Read-Captured $context
        $stderr = Read-CapturedError $context
        Write-DebugLine "injector_exit=$exitCode elapsed_ms=$($timer.ElapsedMilliseconds)"
        Write-DebugLine 'injector_stdout:'
        Write-DebugLine $stdout
        if ($stderr -ne '') {
            Write-DebugLine 'injector_stderr:'
            Write-DebugLine $stderr
        }
        Assert-Equal 0 $exitCode 'injector exit'
        Assert-Match $stdout 'Injection successful' 'injector confirmation'
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (Test-Path -LiteralPath $script:adapterLog) {
            break
        }
        Start-Sleep -Milliseconds 100
    }
    $snapshot = Invoke-IG 'inject-snapshot' "$TargetPid 0 snapshot" 30000
    Write-DebugLine "inject_snapshot_exit=$($snapshot.ExitCode)"
    Write-DebugLine $snapshot.Stdout
    if ($snapshot.Stderr -ne '') {
        Write-DebugLine $snapshot.Stderr
    }
    Assert-Equal 0 $snapshot.ExitCode 'snapshot after injection exit'
    Assert-Match $snapshot.Stdout 'ig phase=version protocol=2 adapter_abi=1' 'adapter contract version'
    Assert-Match $snapshot.Stdout "ig phase=adapter lang=$Lang" 'adapter language matches expected'
    Assert-Match $snapshot.Stdout 'ig phase=snapshot value=0' 'fresh adapter marker is cleared'
    Assert-Match $snapshot.Stdout 'ig phase=session generation=1 id=[0-9a-f]{8}' 'adapter session id'
    $script:contractProtocol = 2
    $script:contractAbi = 1
    Write-ClientMetrics 'after_inject'
    Copy-AdapterLog 'inject'
}

Invoke-Step 'visible-marker' {
    Assert-True ($null -ne $script:clientWindow) 'client window resolved'
    $ig = Invoke-IG 'visible-ig' "$TargetPid 0 visible $Marker $TimeoutMs $HoldMs" ($HoldMs + 60000) 'phase=marker_visible' {
        param($context)
        $title = Get-WindowTitle $script:clientWindow.Handle
        Write-DebugLine "visible title=$title marker=$Marker"
        Assert-Match $title "Marker $Marker" 'marker visible in client title'
        Save-WindowScreenshot $script:clientWindow.Handle (Join-Path $root "marker-$Marker.png")
        $record = "timestamp=$([DateTime]::UtcNow.ToString('o'))`r`npid=$TargetPid`r`nhwnd=$($script:clientWindow.Handle)`r`nmarker=$Marker`r`ntitle=$title`r`n"
        Set-Content -LiteralPath (Join-Path $root "marker-$Marker.txt") -Value $record -Encoding UTF8
    }
    Write-DebugLine "visible_exit=$($ig.ExitCode)"
    Write-DebugLine $ig.Stdout
    if ($ig.Stderr -ne '') {
        Write-DebugLine $ig.Stderr
    }
    Assert-Equal 0 $ig.ExitCode 'visible marker exit'
    Assert-Match $ig.Stdout "ig phase=marker_visible value=$Marker" 'marker visible event'
    Assert-Match $ig.Stdout "ig phase=marker_snapshot value=$Marker" 'marker snapshot after hold'
    Assert-Match $ig.Stdout 'ig phase=marker_cleared' 'marker cleared event'
    $finalTitle = Get-WindowTitle $script:clientWindow.Handle
    Write-DebugLine "visible final_title=$finalTitle"
    Assert-Match $finalTitle 'Marker cleared' 'client title cleared after marker'
    Copy-AdapterLog 'visible'
}

Invoke-Step 'watch-events' {
    Assert-True ($null -ne $script:clientWindow) 'client window resolved'
    $ig = Invoke-IG 'watch-ig' "$TargetPid $Samples watch $Marker $TimeoutMs $HoldMs" 180000 'phase=watch_ready' {
        param($context)
        if ($AutoWindowEvents) {
            [Stage0InjectNative]::ShowWindow($script:clientWindow.Handle, 6) | Out-Null
            Start-Sleep -Milliseconds 700
            [Stage0InjectNative]::ShowWindow($script:clientWindow.Handle, 9) | Out-Null
            Start-Sleep -Milliseconds 700
        } else {
            Write-Host 'Minimize and restore the game window now...'
        }
    }
    Write-DebugLine "watch_exit=$($ig.ExitCode)"
    Write-DebugLine $ig.Stdout
    if ($ig.Stderr -ne '') {
        Write-DebugLine $ig.Stderr
    }
    Assert-Equal 0 $ig.ExitCode 'watch exit'
    Assert-Match $ig.Stdout 'ig event=window_state sequence=1 minimized=1' 'minimize event'
    Assert-Match $ig.Stdout 'ig event=window_state sequence=2 minimized=0' 'restore event'
    Assert-Match $ig.Stdout 'ig phase=marker_cleared' 'watch marker cleared'
    Write-SnapshotPercentiles 'watch' $ig.Stdout
    Copy-AdapterLog 'watch'
}

Invoke-Step 'panel-restart' {
    Assert-True ($null -ne $script:clientWindow) 'client window resolved'
    $markerA = $Marker + 1
    $markerB = $Marker + 2
    $first = Invoke-IG 'restart-visible-a' "$TargetPid 0 visible $markerA $TimeoutMs 2000" 60000
    Write-DebugLine "restart_a_exit=$($first.ExitCode)"
    Write-DebugLine $first.Stdout
    Assert-Equal 0 $first.ExitCode 'first panel run exit'
    Assert-Match $first.Stdout "ig phase=marker_visible value=$markerA" 'first panel marker'
    Assert-Match $first.Stdout 'ig phase=marker_cleared' 'first panel cleared'

    $snapshotOne = Invoke-IG 'restart-snapshot-a' "$TargetPid 0 snapshot" 30000
    Write-DebugLine "restart_snapshot_a_exit=$($snapshotOne.ExitCode)"
    Write-DebugLine $snapshotOne.Stdout
    Assert-Equal 0 $snapshotOne.ExitCode 'first snapshot after panel exit'
    Assert-Match $snapshotOne.Stdout 'ig phase=snapshot value=0' 'first snapshot marker cleared'

    $second = Invoke-IG 'restart-visible-b' "$TargetPid 0 visible $markerB $TimeoutMs 2000" 60000
    Write-DebugLine "restart_b_exit=$($second.ExitCode)"
    Write-DebugLine $second.Stdout
    Assert-Equal 0 $second.ExitCode 'second panel run exit'
    Assert-Match $second.Stdout "ig phase=marker_visible value=$markerB" 'second panel marker'
    Assert-Match $second.Stdout 'ig phase=marker_cleared' 'second panel cleared'

    $snapshotTwo = Invoke-IG 'restart-snapshot-b' "$TargetPid 0 snapshot" 30000
    Write-DebugLine "restart_snapshot_b_exit=$($snapshotTwo.ExitCode)"
    Write-DebugLine $snapshotTwo.Stdout
    Assert-Equal 0 $snapshotTwo.ExitCode 'second snapshot after panel exit'
    Assert-Match $snapshotTwo.Stdout 'ig phase=snapshot value=0' 'second snapshot marker cleared'
    Assert-True ((Get-FirstSession $snapshotOne.Stdout) -ne (Get-FirstSession $snapshotTwo.Stdout)) 'session id changed after panel restart'
    Assert-Match (Get-WindowTitle $script:clientWindow.Handle) 'Marker cleared' 'client title cleared after panel restarts'
    Copy-AdapterLog 'panel-restart'
}

Invoke-Step 'repeat-clean' {
    $first = Invoke-IG 'repeat-auto-1' "$TargetPid $Samples auto $Marker $TimeoutMs" 60000
    Write-DebugLine "repeat_1_exit=$($first.ExitCode)"
    Write-DebugLine $first.Stdout
    if ($first.Stderr -ne '') {
        Write-DebugLine $first.Stderr
    }
    Assert-Equal 0 $first.ExitCode 'first repeat exit'
    Assert-Match $first.Stdout 'ig phase=passed' 'first repeat passed'
    Assert-Match $first.Stdout 'ig phase=session generation=1 id=[0-9a-f]{8}' 'first repeat first session'
    Assert-Match $first.Stdout 'ig phase=session generation=2 id=[0-9a-f]{8}' 'first repeat second session'

    $second = Invoke-IG 'repeat-auto-2' "$TargetPid $Samples auto $Marker $TimeoutMs" 60000
    Write-DebugLine "repeat_2_exit=$($second.ExitCode)"
    Write-DebugLine $second.Stdout
    if ($second.Stderr -ne '') {
        Write-DebugLine $second.Stderr
    }
    Assert-Equal 0 $second.ExitCode 'second repeat exit'
    Assert-Match $second.Stdout 'ig phase=passed' 'second repeat passed'

    $sessions = @(Get-SessionIds $first.Stdout) + @(Get-SessionIds $second.Stdout)
    Assert-Equal 4 $sessions.Count 'four sessions across two repeats'
    $unique = @($sessions | Sort-Object -Unique)
    Assert-Equal 4 $unique.Count 'all repeat sessions are distinct'
    Assert-NotMatch $second.Stdout 'sequence=' 'repeat does not replay window events'
    Assert-Match (Get-WindowTitle $script:clientWindow.Handle) 'Marker cleared' 'client title cleared after repeats'
    Write-SnapshotPercentiles 'repeat-1' $first.Stdout
    Write-SnapshotPercentiles 'repeat-2' $second.Stdout
    Write-ClientMetrics 'after_exchange'
    Copy-AdapterLog 'repeat'
}

if ($DestructiveKill) {
    # Разрушительный шаг живёт только в этом явном режиме и завершает клиент,
    # созданный тестом. Обычный запуск и неверный PID не трогают пользовательские
    # процессы (шаг 11 плана 12).
    Invoke-Step 'client-termination' {
        Assert-True ($null -ne $script:clientWindow) 'client window resolved'
        $ig = Invoke-IG 'termination-ig' "$TargetPid 0 hold $Marker $TimeoutMs 60000" 30000 'phase=hold_sent' {
            param($context)
            Write-DebugLine "termination killing_client pid=$TargetPid"
            Stop-Process -Id $TargetPid -Force
        }
        Write-DebugLine "termination_exit=$($ig.ExitCode)"
        Write-DebugLine $ig.Stdout
        if ($ig.Stderr -ne '') {
            Write-DebugLine $ig.Stderr
        }
        Assert-Equal 22 $ig.ExitCode 'client termination outcome unknown exit'
        Assert-Match $ig.Stdout 'ig phase=hold_sent' 'hold request was sent'
        Assert-Match $ig.Stdout 'ig phase=connection_lost' 'connection lost while request pending'
        Assert-Match $ig.Stdout 'ig phase=request_outcome=unknown' 'termination outcome is unknown'
        Assert-True ($null -eq (Get-Process -Id $TargetPid -ErrorAction SilentlyContinue)) 'client process is gone'
    }
}

Invoke-Step 'residuals' {
    $residual = @(Get-Process -Name 'stage0-ig_x86', 'stage0-ig', 'stage0-injector' -ErrorAction SilentlyContinue)
    Assert-Equal 0 $residual.Count 'no residual stage0 processes'
    Copy-AdapterLog 'final'
}

$result = $script:failedSteps -eq 0
Write-DebugLine "result=$result failed_steps=$($script:failedSteps)"
foreach ($step in $script:stepResults) {
    Write-DebugLine "summary step=$($step.Step) result=$($step.Result) detail=$($step.Detail)"
}
Write-DebugLine "client_summary pid=$TargetPid path=$script:clientPath sha256=$script:clientHash version=$script:clientVersion arch=$script:clientArch protocol=$script:contractProtocol abi=$script:contractAbi adapter_lang=$Lang lang=$Lang marker=$Marker"
Write-Host "Report: $debugLog"
if (-not $result) {
    exit 1
}
