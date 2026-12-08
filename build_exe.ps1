param(
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$pyi = Join-Path $PSScriptRoot ".venv\Scripts\pyinstaller.exe"

if (-not (Test-Path $py)) {
    throw "Не найден .venv\Scripts\python.exe"
}
if (-not (Test-Path $pyi)) {
    throw "Не найден PyInstaller (.venv\Scripts\pyinstaller.exe). Выполните: uv pip install --python .venv\Scripts\python.exe pyinstaller"
}

$needIcon = (-not (Test-Path "assets\zeronoise.ico")) -or (-not (Test-Path "assets\zeronoise.png"))
if (-not $needIcon -and (Test-Path "scripts\generate_icon.py")) {
    $genTime = (Get-Item "scripts\generate_icon.py").LastWriteTimeUtc
    $icoTime = (Get-Item "assets\zeronoise.ico").LastWriteTimeUtc
    if ($genTime -gt $icoTime) { $needIcon = $true }
}
if ($needIcon) {
    Write-Host "Генерация иконок assets\zeronoise.ico и assets\zeronoise.png..." -ForegroundColor Cyan
    & $py scripts\generate_icon.py
}

$distRoot = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $PSScriptRoot $OutDir }
if (-not (Test-Path $distRoot)) {
    New-Item -ItemType Directory -Path $distRoot -Force | Out-Null
}
$oldAppDir = Join-Path $distRoot "ZeroNoise"
if (Test-Path $oldAppDir) {
    Remove-Item $oldAppDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "=== Сборка единого ZeroNoise.exe (--onefile, VPN-parallel) в $distRoot ===" -ForegroundColor Cyan
$pyiArgs = @("--noconfirm", "--clean", "--distpath", $distRoot)
if ($OutDir -ne "dist") {
    $workRoot = Join-Path $PSScriptRoot "build_staging"
    $pyiArgs += @("--workpath", $workRoot)
}
$pyiArgs += "zeronoise.spec"
& $pyi @pyiArgs
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller завершился с кодом $LASTEXITCODE"
}

$version = (& $py -c "import zeronoise; print(zeronoise.__version__)").Trim()
if (-not $version) { $version = "0.3.0" }

$exePath = Join-Path $distRoot "ZeroNoise.exe"
if (-not (Test-Path $exePath)) {
    throw "Не собран $exePath"
}

Write-Host "=== Self-test собранного ZeroNoise.exe (v$version) ===" -ForegroundColor Cyan
$selfOut = Join-Path $distRoot "self_test.json"
if (Test-Path $selfOut) { Remove-Item $selfOut -Force }
$p = Start-Process -FilePath $exePath -ArgumentList "--self-test", "--self-test-out", $selfOut -Wait -PassThru
if ($p.ExitCode -ne 0) {
    throw "Self-test провалился с кодом $($p.ExitCode)"
}
Get-Content $selfOut

$distExe = Join-Path $distRoot "ZeroNoise-v$version-win64.exe"
Copy-Item -Path $exePath -Destination $distExe -Force

$zipPath = Join-Path $distRoot "ZeroNoise-v$version-win64.zip"
if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
}
for ($attempt = 1; $attempt -le 5; $attempt++) {
    Start-Sleep -Milliseconds 800
    try {
        Compress-Archive -Path $distExe -DestinationPath $zipPath -Force -ErrorAction Stop
        break
    } catch {
        if ($attempt -eq 5) { throw }
    }
}
Write-Host "Готово: $exePath, $distExe и архив $zipPath" -ForegroundColor Green
