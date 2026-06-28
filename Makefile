# Makefile for SecureReview Agent

.PHONY: setup install test eval run mcp clean help

# Default target
help:
	@echo "SecureReview Agent - Development Shortcuts"
	@echo "=========================================="
	@echo "make setup    - Install uv package manager"
	@echo "make install  - Create venv and install dependencies"
	@echo "make test     - Run complete pytest suite"
	@echo "make eval     - Run programmatic evaluation scorecard"
	@echo "make run      - Run ADK dev server (playground UI)"
	@echo "make mcp      - Run MCP stdio server"
	@echo "make clean    - Remove build and test cache folders"

setup:
	curl -LsSf https://astral.sh/uv/install.sh | sh

install:
	uv venv
	uv pip install -r requirements.txt
	uv pip install pytest pytest-asyncio pyyaml mcp pydantic-settings

test:
	.venv/bin/pytest tests/ -v --tb=short

eval:
	.venv/bin/python -m tests.eval.test_eval_runner

run:
	.venv/bin/adk web

mcp:
	.venv/bin/python agent/mcp_server.py

clean:
	rm -rf .pytest_cache
	rm -rf agent/__pycache__
	rm -rf agent/nodes/__pycache__
	rm -rf tests/unit/__pycache__
	rm -rf tests/eval/__pycache__
	rm -rf .adk
