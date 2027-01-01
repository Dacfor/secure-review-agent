# SecureReview Agent

> Local-first AI agent that reviews code for security vulnerabilities — powered by **Gemma 4 via Ollama**. With the default configuration the model runs on your machine and the code under review is not sent to a model service.

**Kaggle Capstone Project** — [5-Day AI Agents: Intensive Vibe Coding Course with Google](https://www.kaggle.com/competitions/vibecoding-agents-capstone-project)

---

## What It Does

SecureReview Agent is a multi-agent system built with **Google ADK 2.0** that:

1. Fetches one source file from a GitHub repository through the GitHub REST API
2. Screens it for secrets, PII and prompt injection attempts (pure Python, no LLM)
3. Analyzes the screened code for vulnerabilities using a local **Gemma 4** model via Ollama
4. Routes by severity: LOW / MEDIUM / CRITICAL, from the CVSS score given by the model
5. Requests **human approval** before generating any fix (human-in-the-loop)
6. Outputs a structured Markdown security report

### Why Local-First?

Many code review tools send your source code to external APIs. With the default settings SecureReview Agent talks to an Ollama server on your own machine, so the code is analyzed locally. The only network call is the download of the file from GitHub.

Two settings change this, and the report footer tells you which case you are in:
*   `USE_LOCAL_MODEL=false` sends the code (after redaction) to the Gemini API;
*   an `OLLAMA_BASE_URL` that is not `localhost` sends it to that host.

This is a course project, not an audited product: read the [Limitations](#limitations) before relying on it.

---

## 📊 Visual Walkthrough (Playground Demo)

### 🎥 Live Workflow Graph Execution (Full View)
![A review of the SQL example running in the ADK playground](docs/media/playground-demo.webp)

### 📸 Completed Vulnerability Review Report
![Completed graph and final report in the ADK playground](docs/media/playground-final-report.png)

> Recorded on 2026-06-28 in the ADK 2.3.0 playground with an earlier version of the project. Three things differ today: the graph has additional routes, the wording of the report has changed (fix heading, human review line, footer), and the fix shown in the recording was a hardcoded demo patch for the SQL example. That patch has been removed: fixes now always come from the model, so the text you get will differ.

---

## Architecture

```
[input_validator] → [code_fetcher (GitHub REST API)]
        ↓
[security_screen]   ←─ Pure Python: secret/PII redaction + injection check
   │        \
   │ OK      BLOCKED (injection) / ERROR (file not fetched) ──→ [report_writer]
   ↓
[llm_analyzer (Gemma 4 local)]
        ↓
[severity_router]   ←─ Pure Python: CVSS score → LOW / MEDIUM / CRITICAL
   │        \
   │         LOW / MANUAL_REVIEW ──→ [report_writer]
   ↓ MEDIUM / CRITICAL
[hitl_approval]     ←─ A human answers yes / no / escalate
   │        \
   │ yes     no / escalate / late answer ──→ [report_writer]
   ↓
[fix_generator (Gemma 4 local)]
        ↓
[report_writer]
```

The graph has 8 nodes. Every path ends in `report_writer`, and the models only ever receive the screened code, never the raw file. Details are in [ARCHITECTURE.md](ARCHITECTURE.md).

### ADK 2.0 Features Used
- Graph Workflow API with conditional routes
- Two `LlmAgent` nodes (analyzer and fix generator)
- Human-in-the-loop via `RequestInput`
- A `Runner` driven from the MCP server, which pauses and resumes the graph on human input

---

## Stack

| Component | Technology |
|---|---|
| Agent Framework | Google ADK 2.0 |
| LLM (local, default) | Gemma 4 via Ollama (`gemma4:e4b`, or another tag set in `LOCAL_MODEL`), reached through LiteLLM |
| LLM (optional, manual switch) | Gemini API, model set in `GEMINI_MODEL` |
| Code fetching | GitHub REST API (`requests`) |
| Security screen | Python standard library (`re`, `unicodedata`, `base64`) |
| MCP server | FastMCP (`mcp` package), stdio |
| Schemas | Pydantic v2 |
| Testing | pytest, pytest-asyncio |
| Eval | Custom scorecard runner (no model involved) |
| Lint | ruff |

---

## Setup

### Prerequisites
- Python 3.11+
- [Ollama](https://ollama.com) installed
- [uv](https://astral.sh/uv) installed

### Install
```bash
# 1. Pull Gemma 4
ollama pull gemma4:e4b

# 2. Clone repo
git clone https://github.com/Dacfor/secure-review-agent.git
cd secure-review-agent

# 3. Setup env
copy .env.example .env   # Windows
# cp .env.example .env   # Linux/Mac
# Edit .env with your values

# 4. Create the virtual environment and install dependencies
uv venv
uv pip install -r requirements.txt

# 5. Run ADK playground
.venv\Scripts\adk web     # Windows
# .venv/bin/adk web       # Linux/Mac (or: make run)
```

Then open `http://127.0.0.1:8000/dev-ui/?app=agent`, create a session and send a request as JSON:
```json
{"repo_url": "https://github.com/local-mock/test", "file_path": "sql.py", "requester_id": "tester"}
```
`https://github.com/local-mock/test` is a built-in demo repository: the file comes from [agent/demo_fixtures.py](agent/demo_fixtures.py) and GitHub is not contacted. Replace it with a real `https://github.com/<owner>/<repo>` URL to review a real file (`.py`, `.cpp`, `.h`, `.js` or `.ts`, up to 500 KB). Set `GITHUB_TOKEN` in `.env` for private repositories.

### Run MCP Server
You can run the SecureReview Agent as a standard MCP Server (Model Context Protocol) to expose the code review tool directly to Cursor, Claude Desktop, or other editors:
```bash
.venv\Scripts\python agent/mcp_server.py   # Windows
# .venv/bin/python agent/mcp_server.py     # Linux/Mac (or: make mcp)
```
The server exposes one tool, `review_code_repository`, and returns the Markdown report. It never approves a fix by itself: the approval question is forwarded to the user of the MCP client (MCP elicitation). If the client cannot ask, or the user declines, the report contains the findings without a fix.

### Run Tests
```bash
# Install the test and lint tools (requirements.txt + ruff)
uv pip install -r requirements-dev.txt

# Run the test suite
.venv/bin/pytest tests/ -v          # Windows: .venv\Scripts\pytest tests/ -v

# Lint
.venv/bin/ruff check agent tests scripts

# Run evaluation scorecard
.venv/bin/python -m tests.eval.test_eval_runner
# Or on Unix
make test && make lint && make eval
```

The suite has 325 test cases (counted as pytest reports them, i.e. each parametrized input is one case): 287 unit, 32 integration and 6 for the scorecard. None of them needs Ollama, a model or the network: the models are replaced by stand-ins, GitHub responses are mocked, and one test runs the real LiteLLM client against a throwaway HTTP server on localhost to check what would be sent to Ollama.

The evaluation scorecard runs 6 small cases through the real security screen and the real severity thresholds, with a keyword stand-in instead of the analyzer. It measures routing and containment only; it says nothing about how good a model is at finding vulnerabilities or writing fixes.

---

## Limitations

*   **Not verified against a real model in this state.** The automated tests never call Ollama or Gemini. The demo recording above was made with an earlier version. After changing the code, run `scripts/live_check.py` with Ollama running to check the whole flow with your model.
*   **The prompt-injection check is a tripwire, not a guarantee.** It recognises 9 phrase patterns, 8 phrases with all separators removed, and chat-template control tokens, after undoing some disguises (Unicode look-alikes, zero-width characters, string concatenation, `\x`/`\u` escapes, one level of base64). A paraphrase, another language, leetspeak or another encoding (hex, ROT13) gets through. The second line of defense is the analyzer prompt, which is only as reliable as the model.
*   **It also has false positives.** `print("You are now logged in")`, a function called `ignore_previous_results` or code that builds chat prompts with tokens such as `<|im_start|>` are blocked and reported as prompt injection.
*   **Severity comes from the model.** The CVSS score is whatever the model answers. An answer that cannot be parsed, or a score outside 0–10, is reported as "manual review required" and never as clean, but a wrong or manipulated LOW score goes straight to the report without human approval.
*   **Secret redaction is pattern-based** (13 patterns: common key formats, quoted values assigned to names such as `password` or `api_key`, PEM private keys, passwords in URLs, JWTs, emails, private IPv4 addresses). A secret in a variable with a neutral name (`key = "..."`), passed as a function argument, or in a format not listed is sent to the model as is. Names, phone numbers, public and IPv6 addresses are not redacted.
*   **Human approval covers generating a fix, not the fix.** The reviewer answers before the fix exists. The generated code is never reviewed, tested or applied by the tool, and the report says so.
*   **"Escalate" only marks the report.** Nobody is notified.
*   **The approval timeout is checked when the answer arrives.** There is no background timer: an unanswered review stays paused.
*   **Over MCP, approval depends on the client.** If the client does not support elicitation the answer is "no". If a client answered elicitation requests automatically, no human would be involved; the server cannot tell.
*   **Fetched code is stored locally before redaction.** By default `adk web` saves the session events in `agent/.adk/session.db` (ignored by git), and the output of `code_fetcher` is the raw file, secrets included. Delete that folder to remove them.
*   **One file per request**, one finding per file, and the fix is always rendered as a `python` code block whatever the language.

---

## 🛠️ Developer Documentation

Additional documentation is available for developers:
*   [USER_GUIDE.md](USER_GUIDE.md): Concepts, setup and the three ways to run a review.
*   [ARCHITECTURE.md](ARCHITECTURE.md): Technical details on graph nodes and routes, the checks in `security_screen`, and the HITL timeout logic.
*   [CONTRIBUTING.md](CONTRIBUTING.md): Onboarding guide, coding standards, Pydantic schemas, and local test setup instructions.
*   [DEPLOYMENT.md](DEPLOYMENT.md): Notes on what a Google Cloud Run deployment would need. It has not been built or deployed.
*   [Makefile](Makefile) / [make.ps1](make.ps1): Shortcuts for setup, tests, lint, evaluation, the playground and the MCP server.

---

## 🚀 CI/CD
Two separate GitHub Actions workflows are configured:
*   [.github/workflows/test.yml](.github/workflows/test.yml): Lints the code with ruff and runs the full pytest suite (unit, integration and scorecard tests).
*   [.github/workflows/eval.yml](.github/workflows/eval.yml): Runs the evaluation scorecard and fails if routing or containment drop below their thresholds.

Both run on pushes and pull requests to `main`, without a model.

---

## Track
Agents for Business

---

## License
Apache 2.0
