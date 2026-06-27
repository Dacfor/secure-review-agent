# graph.py — ADK 2.0 graph workflow (stubs for LLM nodes, real for Python nodes)
# Full implementation will be built iteratively with Antigravity prompts

from agent.config import MODEL_NAME
from agent.nodes.security_screen import run_security_screen
from agent.schemas import CodePayload, ScreenedPayload, ReviewReport, AnalysisResult


def input_validator(repo_url: str, file_path: str, requester_id: str) -> CodePayload:
    """Validates input and returns a CodePayload stub."""
    from agent.config import ALLOWED_EXTENSIONS
    import os
    ext = os.path.splitext(file_path)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Extension '{ext}' not allowed. Allowed: {ALLOWED_EXTENSIONS}")
    # Stub: in full version will fetch from GitHub MCP
    return CodePayload(raw_code="# placeholder", file_extension=ext, char_count=13)


def severity_router(cvss_score: float) -> str:
    """Pure Python severity routing — no LLM."""
    from agent.config import SEVERITY_THRESHOLDS
    if cvss_score >= SEVERITY_THRESHOLDS["CRITICAL"]:
        return "CRITICAL"
    elif cvss_score >= SEVERITY_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    return "LOW"


# TODO: implement with ADK 2.0 graph API in Antigravity
# Nodes to build:
# - code_fetcher (GitHub MCP)
# - llm_analyzer (LlmAgent, Gemma4)
# - hitl_approval (RequestInput ADK 2.0)
# - fix_generator (LlmAgent, Gemma4)
# - report_writer (pure Python)
