# 🛡️ SecureReview Agent — Complete User Guide & Explanation

This guide provides a comprehensive explanation of how the SecureReview Agent works, why we use certain technologies (like MCP and ADK), and how to set up and run the system locally.

---

## 📖 1. What is the SecureReview Agent?

SecureReview Agent is a **local-first, security-centric code review system**. It is designed to fetch one file at a time from a GitHub repository, scan it for sensitive information (PII/secrets) and prompt injections, analyze it for vulnerabilities (e.g., SQL Injection, XSS) using a local LLM, and request human approval before asking the model for a fixed version of the code. The result is a Markdown report: the agent never changes the repository.

---

## 🕵️ 2. Key Concepts & Architecture Explained

### 🏠 A. Is it completely local-first?
**By default, yes** for the analysis; the file itself is downloaded from GitHub.
*   It routes LLM requests to your local **Ollama** server hosting the **Gemma 4 (E4B)** model (`gemma4:e4b`). You can choose another Ollama tag with `LOCAL_MODEL` (for example the smaller `gemma4:e2b`).
*   **Privacy Benefit**: With this default the source code is analyzed inside your local environment and is not sent to a cloud model API. Secrets that the security screen recognises are replaced before the model sees the code.
*   **When it is not local**: if you set `USE_LOCAL_MODEL=false` the redacted code is sent to the Gemini API, and if `OLLAMA_BASE_URL` points to another machine it is sent there. The last line of every report tells you where the model ran.

### 🤖 B. What is the Agent Development Kit (ADK), and is it local?
The **Google Agent Development Kit (ADK) 2.0** is an open-source framework for building multi-agent systems and workflow graphs.
*   **Yes, it is entirely local.** It runs a local Python-based state manager and yields structured execution events.
*   **Dev UI Playground**: ADK includes a local Web UI (run via `adk web` or `make run`) mapping to `http://127.0.0.1:8000/`. It stores your conversational traces in a local session database (`agent/.adk/session.db`), showing real-time node highlighting and execution states. Those traces include the file as it was fetched, before redaction: delete the `agent/.adk` folder to remove them.

### 🔌 C. Why do we use the Model Context Protocol (MCP)?
The **Model Context Protocol (MCP)** is an open standard developed by Anthropic that allows developer tools (such as **Cursor**, **Claude Desktop**, or **VS Code**) to securely connect to external data sources and tools.
*   We use the **FastMCP** framework to expose the SecureReview Agent as an MCP tool.
*   By running our MCP server (`python agent/mcp_server.py`), any MCP-compatible IDE can call the `review_code_repository` tool directly.
*   Under the hood, the MCP server instantiates an ADK `Runner` to execute the workflow graph on the requested file. When the graph reaches the Human-in-the-Loop approval stage, the server forwards the question to you through the MCP client (an MCP "elicitation" request). It never approves on its own: if the client cannot show the question, or you decline, no fix is generated and the report contains the findings only.

---

## 🛠️ 3. Installation & Local Setup

### Prerequisites
1.  **Python 3.11+** installed.
2.  **Ollama** installed and running locally.
3.  Install the local Gemma 4 model:
    ```bash
    ollama pull gemma4:e4b
    ```
4.  **[uv](https://astral.sh/uv)** installed (used by `make install` and `make.ps1 install` to create the virtual environment).

### Step-by-Step Installation
1.  **Clone the Repository**:
    ```bash
    git clone https://github.com/Dacfor/secure-review-agent.git
    cd secure-review-agent
    ```

2.  **Configure Environment Variables**:
    Copy `.env.example` to `.env` in the root of the project. The defaults are:
    ```env
    USE_LOCAL_MODEL=true
    LOCAL_MODEL=gemma4:e4b
    OLLAMA_BASE_URL=http://localhost:11434
    HITL_TIMEOUT_SECONDS=300
    ```
    *   `USE_LOCAL_MODEL` must be `true` or `false`. Any other value stops the program at startup instead of silently choosing a model.
    *   `HITL_TIMEOUT_SECONDS`: an approval answer that arrives later than this is treated as "no".
    *   `GITHUB_TOKEN` (optional): needed for private repositories. A fine-grained token with read-only "Contents" permission is enough.
    *   `GEMINI_API_KEY` and `GEMINI_MODEL`: only when `USE_LOCAL_MODEL=false`.

3.  **Install Dependencies**:
    *   **On Windows** (PowerShell):
        ```powershell
        .\make.ps1 install
        ```
    *   **On macOS/Linux**:
        ```bash
        make install
        ```

---

## 🚀 4. How to Run the Project

The project provides three primary interfaces to run reviews:

### Interface A: The ADK Dev UI Playground (Visual Web interface)
1.  Launch the local dev UI server:
    *   **Windows**: `.venv/Scripts/adk web`
    *   **Unix**: `make run`
2.  Open your browser and navigate to: `http://127.0.0.1:8000/dev-ui/?app=agent`
3.  Click **Create Session** on the left.
4.  In the chat input on the bottom, send the JSON request:
    ```json
    {"repo_url": "https://github.com/local-mock/test", "file_path": "sql.py", "requester_id": "tester"}
    ```
    `https://github.com/local-mock/test` is a built-in demo repository that works offline. Its file names select a sample: `clean.py`, `sql.py`, `injection.py`, `secret.py`, `cmdi.py`, `path.py`, `pickle.py`, `ssrf.py`, `xss.py`, `multi.py`. Use a real `https://github.com/<owner>/<repo>` URL to review a real file.
5.  Watch the nodes run. When it pauses on the `hitl_approval` node, type `yes`, `no` or `escalate` in the chat input and click send. With `yes`, the final Markdown report includes the fix written by the model, under "Generated Fix (not reviewed)": check it yourself before using it.

---

### Interface B: The MCP Server (Editor Integration)
To expose the agent to **Cursor** or **Claude Desktop**:
1.  Start the MCP server:
    *   **Windows**: `.venv/Scripts/python agent/mcp_server.py`
    *   **Unix**: `make mcp`
2.  Configure your IDE settings to connect to this server running on `stdio`.
    *   *Cursor Settings Example*:
        *   **Name**: SecureReview Agent
        *   **Type**: `command`
        *   **Command**: `path/to/.venv/bin/python agent/mcp_server.py` (use absolute path)
3.  Ask the assistant in your editor to review a file with the `review_code_repository` tool (arguments: `repo_url`, `file_path`). For MEDIUM and CRITICAL findings your client should show you the approval question. Clients that do not support MCP elicitation cannot show it: in that case you get the report without a fix.

---

### Interface C: Command Line Live Check
`scripts/live_check.py` runs the built-in demo files through the whole graph with the model configured in `.env` and prints the reports. Ollama must be running. When a finding needs approval, the question is asked on the terminal.
```bash
# Windows
.venv\Scripts\python scripts/live_check.py

# Unix
.venv/bin/python scripts/live_check.py

# Other demo files
.venv/bin/python scripts/live_check.py secret.py xss.py
```
This is a manual check, not part of `pytest`.

---

## 📊 5. Visual Demonstration (walkthroughs)

A walkthrough animation and two screenshots are in `docs/media/`.

> Recorded on 2026-06-28 in the ADK 2.3.0 playground with an earlier version of the project. Three things differ today: the graph has additional routes, the wording of the report has changed (fix heading, human review line, footer), and the fix shown in the recording was a hardcoded demo patch for the SQL example. That patch has been removed: fixes now always come from the model, so the text you get will differ.

### Full Root-Level Workflow execution
This animation captures the execution progressing through the entire ADK graph:
![A review of the SQL example running in the ADK playground](docs/media/playground-demo.webp)

### Event list
The events of the same review: the approval route, the fix and the start of the report:
![Event list of a completed review in the ADK playground](docs/media/playground-events.png)

### Completed Vulnerability Report
The completed graph next to the final report:
![Completed graph and final report in the ADK playground](docs/media/playground-final-report.png)
