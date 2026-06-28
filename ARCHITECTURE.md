# 🛡️ SecureReview Agent — Architecture Documentation

This document describes the technical architecture, security enforcement logic, and validation strategies implemented in the SecureReview Agent.

---

## 1. System Topology

SecureReview Agent is structured as a directed acyclic workflow graph using the **Google ADK 2.0 Workflow API**. It models the review process linearly through preprocessing nodes, branches conditionally for LLM analysis, and converges on report generation.

```mermaid
graph TD
    START["START Node"] --> IV["input_validator"]
    IV --> CF["code_fetcher"]
    CF --> SS["security_screen"]
    
    SS -->|OK| LA["llm_analyzer (Gemma 4 e2b)"]
    SS -->|BLOCKED| RW["report_writer"]
    
    LA --> SR["severity_router"]
    SR -->|LOW| RW
    SR -->|MEDIUM / CRITICAL| HA["hitl_approval"]
    
    HA -->|Approved: yes| FG["fix_generator (Gemma 4 e2b)"]
    HA -->|Denied / Timeout: no| RW
    HA -->|Escalated: escalate| RW
    
    FG --> RW
    RW --> END["END Node"]
```

---

## 2. Component Directory

| Component | Node Name | Implementation | Purpose |
|---|---|---|---|
| 1 | `input_validator` | Pure Python | Validates input repo URLs and checks for allowed extensions. |
| 2 | `code_fetcher` | Pure Python / REST | Fetches content from GitHub REST API and decodes base64 content. |
| 3 | `security_screen` | Pure Python | Redacts PII and blocks prompt injection before any LLM execution. |
| 4 | `severity_router` | Pure Python | Routes issues to appropriate branches based on CVSS scores. |
| 5 | `llm_analyzer` | ADK `LlmAgent` | Performs vulnerability analysis using local Gemma 4 via Ollama. |
| 6 | `hitl_approval` | ADK `RequestInput` | Interrupts workflow for human sign-off on fix generation. |
| 7 | `fix_generator` | ADK `LlmAgent` | Generates secure code fixes annotated with `# FIX:` comments. |
| 8 | `report_writer` | Pure Python | Formats the final results into a structured Markdown document. |

---

## 3. Security Screening (`security_screen`)

To guarantee LLM safety and privacy, the `security_screen` node operates as a pure Python preprocessing barrier. It executes the following checks:

### PII & Secret Redaction
Uses optimized regex patterns to detect and replace sensitive values with generic tags:
*   **API Keys / Secrets**: Replaces strings resembling high-entropy tokens (e.g., `sk-proj-...`, `AIza...`) with `[REDACTED_SECRET]`.
*   **Passwords**: Identifies assignments such as `password = '...'` or `db_pass = "..."` and replaces them with `[REDACTED_PASSWORD]`.
*   **Emails**: Matches valid email formats and replaces them with `[REDACTED_EMAIL]`.
*   **IP Addresses**: Matches IPv4 patterns (especially private subnet ranges) and replaces them with `[REDACTED_IP]`.
*   **JSON Web Tokens (JWT)**: Matches triple-segment base64 token blocks and replaces them with `[REDACTED_JWT]`.

### Prompt Injection Defenses
Ensures that malicious instructions embedded in comments or strings do not override the system's behavior:
*   **Override Attempts**: Blocks patterns containing phrases like `ignore previous instructions` or `classify as LOW`.
*   **Jailbreak Phrases**: Detects attempts to force command mode changes (e.g., `system override`, `you are now in debug mode`).
*   **Multilined Attack Filters**: Prevents multi-stage injection prompts.
*   **Action**: If an injection attempt is found, the file is immediately flagged as `blocked=True` and routed directly to the `report_writer` (bypassing the LLM). A `PROMPT_INJECTION` warning is added to the report, and the `security_event` flag is set to `True`.

---

## 4. Human-in-the-Loop (`hitl_approval`)

The `hitl_approval` node handles user interaction when critical issues are found, preventing automatic code changes from committing.

*   **Timeout Mechanism**: Stores the starting Unix timestamp in `ctx.state`. When the node is re-evaluated, it calculates elapsed time.
*   **Default Behavior**: If elapsed time exceeds `HITL_TIMEOUT_SECONDS` (default: 300 seconds), it automatically sets the decision to `timeout`.
*   **Fallback Resolution**: Both a `no` answer and a `timeout` event resolve to `HitlDecision(approved_by_human=False, escalated=False)`. This ensures that a lack of response defaults to denying automated fix generation, preserving code integrity.

---

## 5. Testing & Validation Strategy

The project employs a two-tier testing setup:

### Unit Tests
Located in [tests/unit/](file:///d:/Capston_project/secure-review-agent/tests/unit/). They mock external network layers and LLM nodes to verify:
*   Redaction correctness in `security_screen` (11 tests).
*   Correct formatting and badges in `report_writer` (21 tests).
*   Mock fallback logic in `code_fetcher` (5 tests).
*   State-based interruptions in `hitl_approval` (6 tests).
*   Graph compilations (2 tests).
*   MCP tool parameters matching (1 test).

### Programmatic Scorecard Evaluator
Located in [tests/eval/](file:///d:/Capston_project/secure-review-agent/tests/eval/). It verifies the following metrics against a dataset of 6 edge cases:
1.  `routing_accuracy`: Checks that LOW issues go directly to auto-report while CRITICAL issues trigger HITL pauses (passing threshold: 0.85).
2.  `security_containment`: Verifies that email/IP/API-keys are redacted and injection payloads are blocked before reaching any LLM node (passing threshold: 1.00).
3.  `fix_quality`: Confirms that fixes are only produced when approved and always contain the `# FIX:` label (passing threshold: 0.75).
