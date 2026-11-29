param(
    [ValidateRange(0, 10000)][int]$Samples = 100,
    [ValidateRange(1, 5)][int]$RepeatsPerBlock = 1,
    [string]$RunsDir = ''
)

$ErrorActionPreference = 'Stop'
$matrix = @{
    A = 'go\import'
    B = 'go\runtime'
    C = 'rust\import'
    D = 'rust\runtime'
}
$orders = @('ABDC', 'BCAD', 'CDBA', 'DACB')
$shell = (Get-Process -Id $PID).Path
$failed = 0
foreach ($order in $orders) {
    for ($repeat = 0; $repeat -lt $RepeatsPerBlock; $repeat++) {
        foreach ($cell in $order.ToCharArray()) {
            $label = [string]$cell
            $variant = $matrix[$label]
            $runner = Join-Path $PSScriptRoot (Join-Path $variant 'run.ps1')
            Write-Host "Block $order, repeat $($repeat + 1), variant $label"
            $runArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runner, '-Samples', $Samples)
            if (-not [string]::IsNullOrWhiteSpace($RunsDir)) {
                $runArgs += @('-RunsDir', $RunsDir)
            }
            & $shell @runArgs
            if ($LASTEXITCODE -ne 0) {
                $failed++
            }
        }
    }
}
Write-Host "Failed runs: $failed"
if ($failed -ne 0) {
    exit 1
}