import re
from agent.schemas import CodePayload, ScreenedPayload
from agent.config import MAX_FILE_SIZE_KB

# --- PII patterns ---
# The screened file is untrusted and can be 500 KB of anything (one line of
# minified JS is enough). Each pattern must therefore run in linear time:
#   * a lookbehind such as (?<![\w.+-]) lets a match start only at the
#     beginning of a run of characters, not at every position inside it;
#   * a possessive quantifier (++, Python 3.11+) never gives characters back,
#     so a run that does not match is scanned once and abandoned.
# Without them the email and JWT patterns took time quadratic in the length
# of the run (about 10 s for 40 KB, effectively forever for 500 KB).
PII_PATTERNS = [
    (r'(?i)(api[_-]?key|token|secret|password)\s*=\s*["\'][\w\-]{8,}["\']', "[REDACTED_SECRET]"),
    (r'(?<![\w.+-])[\w.+-]++@[\w-]+(?:\.[\w-]+)+', "[REDACTED_EMAIL]"),
    (
        r'(?<![\d.])(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?!\d)',
        "[REDACTED_IP]",
    ),
    (r'(?<![\w-])eyJ[\w-]++\.eyJ[\w-]++\.[\w-]+', "[REDACTED_JWT]"),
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


def _normalize_for_injection_check(code: str) -> str:
    """
    Prepares two representations to catch split-line injection attempts:
    1. Lines joined with space (catches 'ignore\nprevious' -> 'ignore previous')
    2. Lines stripped of comment markers (#, //) then joined
       (catches '# ignore\n# previous' -> 'ignore previous')
    Both are checked against injection patterns.
    """
    # Version 1: just join lines
    joined = code.lower().replace("\n", " ")

    # Version 2: strip leading comment chars from each line, then join
    stripped_lines = []
    for line in code.lower().splitlines():
        line = line.strip()
        # Remove common comment prefixes
        for prefix in ("#", "//", "--", "/*", "*"):
            if line.startswith(prefix):
                line = line[len(prefix):].strip()
                break
        stripped_lines.append(line)
    stripped = " ".join(stripped_lines)

    return joined + " " + stripped


def run_security_screen(payload: CodePayload) -> ScreenedPayload:
    """Pure Python node - no LLM, no API calls."""

    # Fail closed: a payload that could not be fetched has no code to screen.
    # It must never continue to the analyzer and come back as "clean".
    if payload.error_flag:
        return ScreenedPayload(
            sanitized_code="",
            pii_found=False,
            injection_detected=False,
            blocked=True,
            error_message=payload.error_message or "Unknown fetch error",
        )

    # Size check on the code itself, not on the count declared by the payload
    code = payload.raw_code
    if len(code) > MAX_FILE_SIZE_KB * 1024:
        raise ValueError(f"File too large: {len(code)} chars > {MAX_FILE_SIZE_KB}KB limit")

    pii_found = False

    # PII redaction
    for pattern, replacement in PII_PATTERNS:
        if re.search(pattern, code):
            pii_found = True
        code = re.sub(pattern, replacement, code)

    # Injection detection — checks both normal and comment-stripped versions
    normalized = _normalize_for_injection_check(code)
    for inj in INJECTION_PATTERNS:
        if inj in normalized:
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
