# SecureReview Agent

> Local-first AI agent that reviews code for security vulnerabilities — powered by **Gemma 4 via Ollama**. Zero data sent to external servers.

**Kaggle Capstone Project** — [5-Day AI Agents: Intensive Vibe Coding Course with Google](https://www.kaggle.com/competitions/vibecoding-agents-capstone-project)

---

## What It Does

SecureReview Agent is a multi-agent system built with **Google ADK 2.0** that:

1. Fetches code from a GitHub repository via MCP
2. Screens it for PII leaks and prompt injection attempts (pure Python, no LLM)
3. Routes severity: LOW / MEDIUM / CRITICAL based on CVSS score
4. Analyzes vulnerabilities using a local **Gemma 4** model via Ollama
5. Requests **human approval** before generating any fix (human-in-the-loop)
6. Outputs a structured Markdown security report

### Why Local-First?

Traditional code review tools send your source code to external APIs. SecureReview Agent runs entirely on your machine — ideal for companies with proprietary code or GDPR/SOC2 compliance requirements.

---

## 📊 Visual Walkthrough (Playground Demo)

### 🎥 Live Workflow Graph Execution (Full View)
![A review of the SQL example running in the ADK playground](docs/media/playground-demo.webp)

### 📸 Completed Vulnerability Review Report
![Completed graph and final report in the ADK playground](docs/media/playground-final-report.png)

> Recorded on 2026-06-28 in the ADK 2.3.0 playground with an earlier version of the project. Two things differ today: the graph has additional routes and the report footer has changed, and the fix shown in the recording was a hardcoded demo patch for the SQL example. That patch has been removed: fixes now always come from the model, so the text you get will differ.

---

## Architecture

```
[input_validator] → [code_fetcher (GitHub MCP)]
        ↓
[security_screen]   ←─ Pure Python: PII redact + injection block
        ↓
[severity_router]   ←─ Pure Python: LOW / MEDIUM / CRITICAL
   /         \
[LOW]     [MEDIUM/CRITICAL]
  ↓           ↓
[report]  [llm_analyzer (Gemma 4 local)]
               ↓
         [hitl_approval]  ←─ Human reviews CRITICAL findings
               ↓
         [fix_generator (Gemma 4 local)]
               ↓
         [report_writer]
```

### ADK 2.0 Features Used
- Multi-agent graph Workflow API
- Human-in-the-loop via `RequestInput`
- MCP Server (GitHub)
- Security screen (PII + prompt injection defense)
- Local evaluation with `agents-cli eval`

---

## Stack

| Component | Technology |
|---|---|
| Agent Framework | Google ADK 2.0 |
| LLM (local) | Gemma 4 E4B / 12B via Ollama |
| LLM (fallback) | Gemini 2.0 Flash API |
| Code fetching | GitHub MCP server |
| Schemas | Pydantic v2 |
| Testing | pytest |
| Eval | agents-cli eval |
| Deploy (optional) | Google Cloud Run |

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

# 4. Install dependencies
uv pip install -r requirements.txt

# 5. Run ADK playground
uvx adk web
```

### Run MCP Server
You can run the SecureReview Agent as a standard MCP Server (Model Context Protocol) to expose the code review tool directly to Cursor, Claude Desktop, or other editors:
```bash
python agent/mcp_server.py
# Or on Unix
make mcp
```

### Run Tests
```bash
# Run unit tests
pytest tests/ -v

# Run evaluation scorecard
python -m tests.eval.test_eval_runner
# Or on Unix
make eval
```

---

## 🛠️ Developer Documentation

Additional documentation is available for developers:
*   [ARCHITECTURE.md](ARCHITECTURE.md): Technical details on graph nodes, regex patterns used in `security_screen`, and the HITL timeout logic.
*   [CONTRIBUTING.md](CONTRIBUTING.md): Onboarding guide, coding standards, Pydantic schemas, and local test setup instructions.
*   [DEPLOYMENT.md](DEPLOYMENT.md): Step-by-step guide to dockerizing and deploying the agent web/MCP server to Google Cloud Run.
*   [Makefile](Makefile): Unix shortcuts for setup, testing, running playground, and launching the MCP server.

---

## 🚀 CI/CD
Two separate GitHub Actions workflows are configured:
*   [.github/workflows/test.yml](.github/workflows/test.yml): Runs the full 60-test pytest unit/integration test suite.
*   [.github/workflows/eval.yml](.github/workflows/eval.yml): Evaluates agent accuracy against our dataset scorecard automatically.

---

## Track
Agents for Business

---

## License
Apache 2.0
