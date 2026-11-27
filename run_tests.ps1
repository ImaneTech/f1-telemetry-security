# run_tests.ps1 — Run the full test suite via the venv Python interpreter.
# Usage: .\run_tests.ps1
# No need to activate the venv manually beforehand.

$script_dir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$venv_python = Join-Path $script_dir "venv\Scripts\python.exe"

if (-not (Test-Path $venv_python)) {
    Write-Error "venv not found. Please run: python -m venv venv && venv\Scripts\pip install -r requirements.txt"
    exit 1
}

Write-Host "Running test suite with $venv_python ..."
& $venv_python -m pytest tests/ -v
exit $LASTEXITCODE