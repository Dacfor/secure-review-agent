# Contributing to SecureReview Agent

Thank you for contributing to SecureReview Agent! To ensure code quality and consistency, please adhere to the following onboarding guidelines.

---

## 1. Setup Environment

Please use the provided `Makefile` (on Unix/macOS) or `make.ps1` (on Windows) to configure your development environment:

```bash
# Setup on Unix/macOS
make install

# Setup on Windows
.\make.ps1
```

This will set up a virtual environment (`.venv`) and install all required runtime and testing dependencies.

---

## 2. Coding Guidelines

*   **Python Version**: All files must target Python 3.11+.
*   **Type Hinting**: Provide complete type annotations for all function arguments and return types.
*   **Configuration**: Do not hardcode configurations. Always map new settings through [config.py](file:///d:/Capston_project/secure-review-agent/agent/config.py).
*   **Schema Safety**: All graph nodes exchanging state objects must define matching Pydantic v2 schemas in [schemas.py](file:///d:/Capston_project/secure-review-agent/agent/schemas.py).
*   **Secrets Isolation**: Never commit `.env` containing local API keys. Use `.env.example` as a template for environment settings.

---

## 3. Test Requirements

Every new node or pipeline modification must have accompanying unit tests before staging:

*   **Location**: Unit tests must reside in [tests/unit/](file:///d:/Capston_project/secure-review-agent/tests/unit/).
*   **Mocking**: Never make real network requests or LLM calls in unit tests. Use `unittest.mock` to mock `requests` and `ctx.run_node` responses.
*   **Test Commands**:
    ```bash
    # Run unit tests
    pytest tests/unit/ -v
    
    # Run evaluation scorecard
    python -m tests.eval.test_eval_runner
    ```
*   **Evaluation Dataset**: If adding a new vulnerability scenario, append the test payload to [dataset.json](file:///d:/Capston_project/secure-review-agent/tests/eval/dataset.json) and run the scorecard to check routing and containment metrics.

---

## 4. Submitting Pull Requests

1.  Create a branch with a descriptive name (e.g. `feat/add-jwt-scanner` or `fix/hitl-timeout`).
2.  Ensure that the complete test suite passes: `pytest tests/ -v`.
3.  Ensure that the evaluation scorecard metrics show a 100% pass rate.
4.  Commit your changes using conventional commits (e.g. `feat: add jwt scan option`).
5.  Submit a Pull Request targeting the `main` branch.
