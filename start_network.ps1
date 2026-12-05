$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    throw "Не найден интерпретатор .venv\Scripts\python.exe. Выполните: uv sync --extra network --python C:\Users\cvind\AppData\Local\Python\pythoncore-3.14-64\python.exe"
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Режим WinDivert (Level 3) требует запуска PowerShell от имени Администратора."
}

& $py -m zeronoise.net_cli run
exit $LASTEXITCODE
