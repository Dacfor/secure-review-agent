param([string]$target = "help")

switch ($target) {
    "install" {
        Write-Host "Installing dependencies..."
        uv venv
        uv pip install -r requirements-dev.txt
    }
    "run" {
        Write-Host "Starting ADK playground..."
        .venv\Scripts\adk web
    }
    "mcp" {
        Write-Host "Starting MCP stdio server..."
        .venv\Scripts\python agent/mcp_server.py
    }
    "test" {
        Write-Host "Running unit tests..."
        .venv\Scripts\python -m pytest tests/ -v --tb=short
    }
    "lint" {
        Write-Host "Checking the code with ruff..."
        .venv\Scripts\python -m ruff check agent tests scripts
    }
    "eval" {
        Write-Host "Running evaluation..."
        .venv\Scripts\python -m tests.eval.test_eval_runner
    }
    "check-secrets" {
        Write-Host "Scanning for hardcoded secrets..."
        Select-String -Path "agent\*.py" -Pattern "AIza|password\s*=|secret\s*=" -Recurse
        Write-Host "Scan complete."
    }
    "help" {
        Write-Host ""
        Write-Host "Available targets:"
        Write-Host "  install       - Create .venv and install dependencies"
        Write-Host "  run           - Start ADK web playground"
        Write-Host "  mcp           - Start the MCP stdio server"
        Write-Host "  test          - Run the pytest suite"
        Write-Host "  lint          - Check the code with ruff"
        Write-Host "  eval          - Run the evaluation scorecard"
        Write-Host "  check-secrets - Scan for hardcoded secrets"
        Write-Host ""
    }
}
