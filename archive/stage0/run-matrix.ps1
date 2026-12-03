param(
    [ValidateRange(0, 10000)][int]$Samples = 100,
    [ValidateRange(1, 5)][int]$RepeatsPerBlock = 1,
    [string]$RunsDir = ''
)

$ErrorActionPreference = 'Stop'
$matrix = @{
    A = @{ Path = 'go\import'; Lang = 'go' }
    B = @{ Path = 'go\runtime'; Lang = 'go' }
    C = @{ Path = 'rust\import'; Lang = 'rust' }
    D = @{ Path = 'rust\runtime'; Lang = 'rust' }
}
$orders = @('ABDC', 'BCAD', 'CDBA', 'DACB')
$shell = (Get-Process -Id $PID).Path
$failed = 0
foreach ($order in $orders) {
    for ($repeat = 0; $repeat -lt $RepeatsPerBlock; $repeat++) {
        foreach ($cell in $order.ToCharArray()) {
            $label = [string]$cell
            $variant = $matrix[$label]
            $runner = Join-Path $PSScriptRoot (Join-Path $variant.Path 'run.ps1')
            Write-Host "Block $order, repeat $($repeat + 1), variant $label (lang=$($variant.Lang))"
            # Ожидаемый язык передаётся из ячейки матрицы: run.ps1 сверит его с
            # языком, который назвала сама DLL. Перепутанная пара Go/Rust даёт
            # ненулевой код (шаг 11 плана 12).
            $runArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runner,
                '-Samples', $Samples, '-ExpectedLang', $variant.Lang)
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