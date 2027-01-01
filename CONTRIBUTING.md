# Contributing to SecureReview Agent

Thank you for contributing to SecureReview Agent! To ensure code quality and consistency, please adhere to the following onboarding guidelines.

---

## 1. Setup Environment

Please use the provided `Makefile` (on Unix/macOS) or `make.ps1` (on Windows) to configure your development environment:

```bash
# Setup on Unix/macOS
make install

# Setup on Windows
.\make.ps1 install
```

This will set up a virtual environment (`.venv`) and install all required runtime, testing and lint dependencies ([requirements-dev.txt](requirements-dev.txt)). [uv](https://astral.sh/uv) must be installed (`make setup` installs it on Unix/macOS).

Optionally, enable the git hooks (whitespace fixes, ruff, secret scan):
```bash
uv pip install pre-commit
.venv/bin/pre-commit install
```

---

## 2. Coding Guidelines

*   **Python Version**: All files must target Python 3.11+.
*   **Type Hinting**: Provide complete type annotations for all function arguments and return types.
*   **Configuration**: Do not hardcode configurations. Always map new settings through [config.py](agent/config.py).
*   **Schema Safety**: All graph nodes exchanging state objects must define matching Pydantic v2 schemas in [schemas.py](agent/schemas.py).
*   **Secrets Isolation**: Never commit `.env` containing local API keys. Use `.env.example` as a template for environment settings.
*   **Lint**: `make lint` (or `.venv/bin/ruff check agent tests scripts`) must pass. The rules are in [ruff.toml](ruff.toml).
*   **Fail Closed**: When something cannot be fetched, parsed or validated, the result must be "not analyzed" or "manual review", never "clean", and no fix may be generated without a human "yes". Untrusted text (file content, model output, request fields) must be escaped before it reaches the report or the logs.

---

## 3. Test Requirements

Every new node or pipeline modification must have accompanying tests before staging. A security fix needs a test that fails without the fix.

*   **Location**: Unit tests reside in [tests/unit/](tests/unit/). Tests that run the whole graph reside in [tests/integration/](tests/integration/) and use the helpers in [harness.py](tests/integration/harness.py), which replace the two models with stand-ins that record what they receive.
*   **Mocking**: Never make real network requests or LLM calls in tests. Use `unittest.mock` to mock `requests` and `ctx.run_node` responses.
*   **Test Commands**:
    ```bash
    # Run the whole suite
    .venv/bin/pytest tests/ -v

    # Lint
    .venv/bin/ruff check agent tests scripts

    # Run evaluation scorecard
    .venv/bin/python -m tests.eval.test_eval_runner
    ```
*   **Manual check with a real model**: `scripts/live_check.py` runs the demo files through the graph with the model configured in `.env`. It is not part of the automated tests.
*   **Evaluation Dataset**: If adding a new vulnerability scenario, append the test payload to [dataset.json](tests/eval/dataset.json) and run the scorecard to check routing and containment metrics.

---

## 4. Submitting Pull Requests

1.  Create a branch with a descriptive name (e.g. `feat/add-jwt-scanner` or `fix/hitl-timeout`).
2.  Ensure that the complete test suite passes: `pytest tests/ -v`.
3.  Ensure that `make lint` passes and that both evaluation scorecard metrics pass.
4.  Commit your changes using conventional commits (e.g. `feat: add jwt scan option`).
5.  Submit a Pull Request targeting the `main` branch.
