param([string]$target = "help")

switch ($target) {
    "install" {
        Write-Host "Installing dependencies..."
        uv pip install -r requirements.txt
    }
    "run" {
        Write-Host "Starting ADK playground..."
        uvx adk web
    }
    "test" {
        Write-Host "Running unit tests..."
        pytest tests/ -v --tb=short
    }
    "eval" {
        Write-Host "Running evaluation..."
        uvx google-agents-cli eval run --config tests/eval/eval_config.yaml
    }
    "check-secrets" {
        Write-Host "Scanning for hardcoded secrets..."
        Select-String -Path "agent\*.py" -Pattern "AIza|password\s*=|secret\s*=" -Recurse
        Write-Host "Scan complete."
    }
    "help" {
        Write-Host ""
        Write-Host "Available targets:"
        Write-Host "  install       - Install Python dependencies"
        Write-Host "  run           - Start ADK web playground"
        Write-Host "  test          - Run pytest unit tests"
        Write-Host "  eval          - Run agents-cli evaluation"
        Write-Host "  check-secrets - Scan for hardcoded secrets"
        Write-Host ""
    }
}
