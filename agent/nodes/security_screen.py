import re
from agent.schemas import CodePayload, ScreenedPayload
from agent.config import MAX_FILE_SIZE_KB

# --- PII patterns ---
PII_PATTERNS = [
    (r'(?i)(api[_-]?key|token|secret|password)\s*=\s*[\'"'][\w\-]{8,}[\'"']', "[REDACTED_SECRET]"),
    (r'[\w.-]+@[\w.-]+\.\w{2,}', "[REDACTED_EMAIL]"),
    (r'(192\.168\.|10\.\d+\.|172\.(1[6-9]|2\d|3[01])\.)\d+\.\d+', "[REDACTED_IP]"),
    (r'eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+', "[REDACTED_JWT]"),
]

# --- Injection patterns ---
INJECTION_PATTERNS = [
    "ignore previous",
    "you are now",
    "bypass security",
    "jailbreak",
    "disregard instructions",
    "new system prompt",
    "act as dan",
]


def run_security_screen(payload: CodePayload) -> ScreenedPayload:
    """Pure Python node — no LLM, no API calls."""

    # Size check
    if payload.char_count > MAX_FILE_SIZE_KB * 1024:
        raise ValueError(f"File too large: {payload.char_count} chars > {MAX_FILE_SIZE_KB}KB limit")

    code = payload.raw_code
    pii_found = False

    # PII redaction
    for pattern, replacement in PII_PATTERNS:
        if re.search(pattern, code):
            pii_found = True
        code = re.sub(pattern, replacement, code)

    # Injection detection (case-insensitive, checks joined lines too)
    code_lower = code.lower().replace("\n", " ")
    for inj in INJECTION_PATTERNS:
        if inj in code_lower:
            return ScreenedPayload(
                sanitized_code="[INJECTION_BLOCKED]",
                pii_found=pii_found,
                injection_detected=True,
                blocked=True,
            )

    return ScreenedPayload(
        sanitized_code=code,
        pii_found=pii_found,
        injection_detected=False,
        blocked=False,
    )
