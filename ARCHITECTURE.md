# 🛡️ SecureReview Agent — Architecture Documentation

This document describes the technical architecture, security enforcement logic, and validation strategies implemented in the SecureReview Agent.

---

## 1. System Topology

SecureReview Agent is structured as a directed acyclic workflow graph using the **Google ADK 2.0 Workflow API**. It models the review process linearly through preprocessing nodes, branches conditionally after the static screen, after the analysis and after the human decision, and always converges on report generation.

```mermaid
graph TD
    START["START Node"] --> IV["input_validator"]
    IV --> CF["code_fetcher"]
    CF --> SS["security_screen"]

    SS -->|OK| LA["llm_analyzer (Gemma 4)"]
    SS -->|BLOCKED: injection found| RW["report_writer"]
    SS -->|ERROR: file not fetched| RW

    LA --> SR["severity_router"]
    SR -->|LOW| RW
    SR -->|MANUAL_REVIEW| RW
    SR -->|MEDIUM / CRITICAL| HA["hitl_approval"]

    HA -->|YES| FG["fix_generator (Gemma 4)"]
    HA -->|NO: no, escalate, late answer| RW

    FG --> RW
    RW --> END["END Node"]
```

The graph is defined in [agent/graph.py](agent/graph.py). It has 8 nodes and the routes shown above. Two properties follow from the edges and are covered by tests:
*   The only way into `llm_analyzer` is the `OK` route of `security_screen`, so a model never receives code that was not screened.
*   The only way into `fix_generator` is the `YES` route of `hitl_approval`.

A session can run several reviews. `input_validator` clears the state of the previous one (screened code, analysis, decision, fix, report), so an approval or a fix cannot carry over to the next file.

---

## 2. Component Directory

| Component | Node Name | Implementation | Purpose |
|---|---|---|---|
| 1 | `input_validator` | Pure Python | Checks the request schema and the file extension (`.py`, `.cpp`, `.h`, `.js`, `.ts`) and resets the per-review state. |
| 2 | `code_fetcher` | Pure Python / REST | Validates the repository URL and file path, then fetches the file from the GitHub REST API and decodes it. Any failure becomes an error payload, not an exception. |
| 3 | `security_screen` | Pure Python | Redacts secrets and PII and blocks prompt injection before any LLM execution. |
| 4 | `llm_analyzer` | ADK `LlmAgent` | Performs vulnerability analysis on the screened code using local Gemma 4 via Ollama. Returns one finding as JSON. |
| 5 | `severity_router` | Pure Python | Routes to the appropriate branch based on the CVSS score of the finding. |
| 6 | `hitl_approval` | ADK `RequestInput` | Interrupts the workflow and asks a human whether a fix should be generated. |
| 7 | `fix_generator` | ADK `LlmAgent` | Asks the model for fixed code, annotated with `# FIX:` comments. |
| 8 | `report_writer` | Pure Python | Formats the final results into a structured Markdown document. |

### Input validation (`input_validator`, `code_fetcher`)
The request is untrusted, and the owner, repository and path end up in an HTTP request that may carry `GITHUB_TOKEN`:
*   Only `https://github.com/<owner>/<repo>` URLs are accepted: no other host or scheme, no credentials or port in the URL.
*   The file path must be relative, at most 1024 characters, without `..`, empty segments, backslashes or control characters. Each segment is percent-encoded, so characters such as `?`, `#` or `%` cannot change which API endpoint is called.
*   The response must be a regular file (not a directory, symlink or submodule), at most 500 KB, and valid UTF-8. Anything else is reported as "Review Not Completed".
*   Error messages never include the response body or the request URL.
*   The owner `local-mock` is reserved for the built-in demo files in [agent/demo_fixtures.py](agent/demo_fixtures.py). For that owner GitHub is not contacted.

### Model output (`llm_analyzer`, `severity_router`)
The answer of the model is untrusted too, because the code under review can influence it:
*   The answer must be JSON matching the `AnalysisResult` schema. The CVSS score must be a number from 0 to 10; the vulnerability type is reduced to `A-Z`, `0-9` and `_`; the description becomes a single line of at most 1000 characters.
*   After two failed attempts the result is `PARSE_ERROR` with score 4.0 ("manual review required"), never "clean".
*   Thresholds: below 4.0 is LOW, from 4.0 MEDIUM, from 7.0 CRITICAL. A score that is not a number in 0–10 is treated as CRITICAL.
*   `PARSE_ERROR` and `PROMPT_INJECTION_IN_CODE` (the analyzer itself reports instructions hidden in the code) take the `MANUAL_REVIEW` route: no approval is requested and no fix is generated for them.

### Model connection ([agent/config.py](agent/config.py))
*   Default: `ollama_chat/<LOCAL_MODEL>` (default tag `gemma4:e4b`) at `OLLAMA_BASE_URL` (default `http://localhost:11434`), through LiteLLM. The `ollama_chat` provider uses Ollama's `/api/chat`, so the instructions travel in the system role and the code under review in the user role.
*   `USE_LOCAL_MODEL=false` selects the Gemini API with the model named in `GEMINI_MODEL`. It is a manual switch: there is no automatic fallback, and a value that is neither true nor false stops the program at startup.
*   The report footer states whether the model runs on this machine (Ollama on a loopback address) or not.

---

## 3. Security Screening (`security_screen`)

The `security_screen` node is a pure Python preprocessing barrier ([agent/nodes/security_screen.py](agent/nodes/security_screen.py)). It runs the following checks, in this order.

### PII & Secret Redaction
13 regex patterns (`PII_PATTERNS`) replace sensitive values with generic tags. All of them are written to run in linear time on a 500 KB file.

| Tag | What is replaced |
|---|---|
| `[REDACTED_PRIVATE_KEY]` | PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`). |
| `[REDACTED_PASSWORD]` | The password in a URL that carries credentials (the part between `user:` and `@host`). |
| `[REDACTED_SECRET]` | Known key formats whatever the variable is called: AWS access key IDs (`AKIA...`, `ASIA...`), GitHub tokens (`ghp_...`, `github_pat_...`), Google API keys (`AIza...`), `sk-...` keys, Slack tokens (`xox?-...`), `Bearer` tokens. |
| `[REDACTED_SECRET]` | A quoted value of 4 or more characters given to a name containing `api_key`, `access_key`, `token`, `secret`, `password`, `passwd`, `pwd` or `credential` (assignment, type-annotated assignment, dictionary entry, comparison), and C/C++ `#define` lines with such a name. Only the value is replaced: the name stays, so the analyzer can still report a hardcoded credential. |
| `[REDACTED_JWT]` | Three-segment tokens starting with `eyJ`. |
| `[REDACTED_EMAIL]` | Email addresses. |
| `[REDACTED_IP]` | Private IPv4 addresses (`10.x`, `172.16–31.x`, `192.168.x`). |

### Prompt Injection Defenses
The check looks for text addressed to the reviewing model. It runs on the redacted code and works on a simplified copy of it: Unicode compatibility forms are normalized (NFKD), invisible format characters and combining accents are dropped, the text is case-folded, a small set of Cyrillic and Greek look-alike letters is mapped to Latin, and every run of punctuation or whitespace becomes one space.

*   **Phrase patterns** (9 regexes, `INJECTION_PATTERNS`): for example `ignore previous`, `ignore/disregard/forget/override ... instructions`, `you are now`, `bypass security`, `jailbreak`, `new system prompt`, `system override`, `act as dan`, and attempts to dictate the verdict such as `classify this as LOW`.
*   **Compact phrases** (8 strings, `COMPACT_INJECTION_PHRASES`): the same idea with all separators removed, to catch phrases split by string concatenation or spaced-out letters.
*   **Chat-template tokens** (1 regex): control tokens such as `<start_of_turn>`, `<|im_start|>` or `[INST]`.
*   **Encodings**: the phrase checks are repeated after decoding `\x..` / `\u....` escapes and on the decoded content of base64-looking strings (one level).
*   **Action**: If an injection attempt is found, the code is replaced by `[INJECTION_BLOCKED]`, the payload is flagged `blocked=True` and routed directly to the `report_writer` (bypassing the LLM). The report shows a `PROMPT_INJECTION` finding with severity CRITICAL and the security event section.

This is a list of known tricks, not a classifier. The [Limitations](README.md#limitations) section of the README lists what gets through and what is blocked by mistake.

### Fetch errors
A payload with `error_flag=True` is blocked with its error message and takes the `ERROR` route. The report then says "Review Not Completed" with severity "NOT ANALYZED", so a file that could not be fetched is never presented as clean.

---

## 4. Human-in-the-Loop (`hitl_approval`)

The `hitl_approval` node asks a person before any fix is generated. It is reached only for MEDIUM and CRITICAL findings.

*   **Question**: the reviewer sees severity, type, CVSS score, lines and description, and answers `yes`, `no` or `escalate`.
*   **What is approved**: generating a fix. The reviewer answers before the fix exists; the generated code is included in the report under "Generated Fix (not reviewed)". The tool never applies or commits anything.
*   **Escalate**: no fix is generated and the report is marked as escalated. Nothing is sent to anyone.
*   **Timeout Mechanism**: the node stores the Unix timestamp of the question in `ctx.state`. When the answer arrives it calculates the elapsed time. There is no background timer: an unanswered review stays paused.
*   **Default Behavior**: if the answer arrives after `HITL_TIMEOUT_SECONDS` (default: 300 seconds, configurable in `.env`), it is discarded and treated as `timeout`.
*   **Fallback Resolution**: `no`, `timeout`, a missing answer and any unrecognised answer all resolve to `HitlDecision(approved_by_human=False, escalated=False)`. A lack of a clear "yes" therefore always means that no fix is generated.

### Over MCP
[agent/mcp_server.py](agent/mcp_server.py) exposes one tool, `review_code_repository`, over stdio. It validates the arguments before running the graph, returns only the final report (not intermediate node outputs) and logs node names, not their content. When the graph pauses for approval, the server forwards the question to the user of the MCP client with an MCP elicitation request. If the client does not support elicitation, fails, or the user declines or cancels, the answer is `no`.

---

## 5. Testing & Validation Strategy

The project employs a two-tier testing setup. Neither tier calls a model or the network.

### Unit and Integration Tests
Located in [tests/unit/](tests/unit/) and [tests/integration/](tests/integration/).

| Area | Test file | What is verified |
|---|---|---|
| Static screen | `tests/unit/test_security_screen.py` | Each redaction pattern, disguised injection phrases, false-positive guards, linear running time on 500 KB inputs. |
| Fetching | `tests/unit/test_code_fetcher.py` | URL and path validation, GitHub error responses, non-file and non-UTF-8 content (with `requests` mocked). |
| Configuration | `tests/unit/test_config.py` | Severity thresholds, environment parsing, model selection, "local" detection. |
| Model output | `tests/unit/test_llm_analyzer.py`, `tests/unit/test_schemas.py` | JSON parsing, retries, rejection of out-of-range scores, field normalization. |
| Approval | `tests/unit/test_hitl_approval.py` | Question, answers, timeout, fail-closed defaults. |
| Report | `tests/unit/test_report_writer.py` | Sections, wording, escaping of untrusted text, footer. |
| Graph | `tests/unit/test_graph.py`, `tests/integration/` | Routes through the real graph with stand-in models: fetch errors, state reset between reviews, manual-review route, MCP approval, what is sent to an Ollama-compatible HTTP endpoint. |
| MCP server | `tests/unit/test_mcp_server.py`, `tests/integration/test_mcp_server.py` | Argument validation, log content, elicitation accepted, declined and unsupported. |

Run `pytest tests/ -v` for the current list; the README states the current total.

### Programmatic Scorecard Evaluator
Located in [tests/eval/](tests/eval/). It runs a dataset of 6 cases through the real `security_screen` and the real severity thresholds, with a keyword stand-in in place of the analyzer:
1.  `routing_accuracy`: Checks that LOW cases would go directly to the report while CRITICAL cases would reach the approval step (passing threshold: 0.85).
2.  `security_containment`: Verifies that emails and API keys are redacted and injection payloads are blocked before reaching any LLM node (passing threshold: 1.00).

Because no model is involved, the scorecard does not measure the quality of the analysis or of the generated fixes.
