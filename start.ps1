param(
    [switch]$WithShell,
    [switch]$WithCensor,
    [switch]$WithSensors
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    throw "Не найден интерпретатор .venv\Scripts\python.exe. Выполните: uv sync --python C:\Users\cvind\AppData\Local\Python\pythoncore-3.14-64\python.exe"
}

if (-not (Test-Path ".env") -and (Test-Path ".env.example")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Создан .env из .env.example." -ForegroundColor Yellow
}

$procs = @()
try {
    Write-Host "=== Запуск ZeroNoise Core + CoreDataHub + MCP (http://127.0.0.1:8765) ===" -ForegroundColor Cyan
    $coreProc = Start-Process -FilePath $py -ArgumentList @("-m", "uvicorn", "zeronoise.main:app", "--host", "127.0.0.1", "--port", "8765") -PassThru -NoNewWindow
    $procs += $coreProc

    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        if ($coreProc.HasExited) {
            throw "Ядро ZeroNoise завершилось раньше времени с кодом $($coreProc.ExitCode)."
        }
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/health" -TimeoutSec 1
            if ($h.status -eq "ok") {
                $ready = $true
                break
            }
        } catch {}
        Start-Sleep -Milliseconds 250
    }

    if (-not $ready) {
        throw "Таймаут ожидания готовности http://127.0.0.1:8765/api/health (10 сек)."
    }

    if ($WithCensor) {
        Write-Host "[Render/Light] Запуск лёгкого цензора пространства (WDA_EXCLUDEFROMCAPTURE)..." -ForegroundColor Green
        $procs += Start-Process -FilePath $py -ArgumentList @("-m", "zeronoise.win_cli", "censor") -PassThru -NoNewWindow
    }
    if ($WithSensors) {
        Write-Host "[Sensors] Запуск сенсоров Windows (WinEventHook + UIA v2 + WGC/OCR)..." -ForegroundColor Green
        $procs += Start-Process -FilePath $py -ArgumentList @("-m", "zeronoise.win_cli", "sensors") -PassThru -NoNewWindow
    }
    if ($WithShell) {
        Write-Host "[Shell/Heavy] Запуск внешней рамки и левого чата (Ctrl+Alt+Z)..." -ForegroundColor Green
        $procs += Start-Process -FilePath $py -ArgumentList @("-m", "zeronoise.win_cli", "shell") -PassThru -NoNewWindow
    }

    Write-Host "Ядро готово. Дашборд: http://127.0.0.1:8765 | Левая панель/чат: http://127.0.0.1:8765/shell | MCP: http://127.0.0.1:8765/mcp" -ForegroundColor Green
    Write-Host "Нажмите Ctrl+C для остановки..." -ForegroundColor DarkGray
    Wait-Process -Id $coreProc.Id
}
finally {
    foreach ($p in $procs) {
        if ($p -and -not $p.HasExited) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Host "ZeroNoise остановлен." -ForegroundColor Yellow
}
