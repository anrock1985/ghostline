@echo off
chcp 65001 >nul
setlocal
set "GHOSTLINE_DOWNLOADER=%~f0"
powershell.exe -NoLogo -NoProfile -Command "$ErrorActionPreference = 'Stop'; $source = Get-Content -LiteralPath $env:GHOSTLINE_DOWNLOADER -Raw -Encoding UTF8; $parts = $source -split '(?m)^# PowerShell\r?$', 2; & ([scriptblock]::Create($parts[1]))"
set "FETCH_RESULT=%ERRORLEVEL%"
echo.
pause
exit /b %FETCH_RESULT%
# PowerShell
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$archiveUrl = 'https://github.com/anrock1985/ghostline/archive/refs/heads/master.zip'
$destinationRoot = (Get-Location).ProviderPath
$staging = Join-Path $destinationRoot ('.ghostline-download-' + [guid]::NewGuid().ToString('N'))

try {
    [void][IO.Directory]::CreateDirectory($staging)
    $archive = Join-Path $staging 'ghostline.zip'
    $extracted = Join-Path $staging 'extracted'

    Write-Host 'Скачиваю свежую копию ghostline из ветки master…'
    Invoke-WebRequest -UseBasicParsing -Uri $archiveUrl -OutFile $archive -TimeoutSec 120
    Expand-Archive -LiteralPath $archive -DestinationPath $extracted

    $sourceDirectory = Join-Path $extracted 'ghostline-master'
    $manifest = Join-Path $sourceDirectory 'Cargo.toml'
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
        throw 'В архиве отсутствует ожидаемый каталог ghostline-master с файлом Cargo.toml.'
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmssfff'
    $destination = Join-Path $destinationRoot "ghostline-master-$stamp"
    [IO.Directory]::Move($sourceDirectory, $destination)
    Write-Host "Готово. Свежая копия находится в $destination"
}
catch {
    Write-Host "Ошибка загрузки: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    if (Test-Path -LiteralPath $staging) {
        Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
    }
}
