import base64
import re
import unicodedata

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
# Order matters: specific formats first, so that a JWT assigned to a variable
# called "token" is labelled as a JWT and not as a generic secret.
_SECRET_NAME = r"(?:api[_-]?key|access[_-]?key|token|secret|passw(?:or)?d|pwd|credential)"

PII_PATTERNS = [
    # Private key blocks (up to the END line, or the end of the file if it is missing)
    (
        r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|\Z)",
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Password inside a URL: scheme://user:password@host
    (r"(://[^\s/:@\"']{1,64}:)[^\s/@\"']{1,128}(?=@)", r"\1[REDACTED_PASSWORD]"),
    # Well-known key formats, whatever the variable is called
    (r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])", "[REDACTED_SECRET]"),  # AWS access key id
    (r"(?<![\w-])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{22,})", "[REDACTED_SECRET]"),  # GitHub
    (r"(?<![\w-])AIza[\w-]{35}", "[REDACTED_SECRET]"),  # Google API key
    (r"(?<![\w-])sk-[\w-]{20,}", "[REDACTED_SECRET]"),  # OpenAI-style secret key
    (r"(?<![\w-])xox[abprs]-[A-Za-z0-9-]{10,}", "[REDACTED_SECRET]"),  # Slack
    (r"(?<![\w-])eyJ[\w-]++\.eyJ[\w-]++\.[\w-]+", "[REDACTED_JWT]"),
    (r"(?i)(\bbearer\s++)[\w.~+/-]{20,}+=*", r"\1[REDACTED_SECRET]"),
    # A quoted value given to a name that contains a secret-like word:
    #   api_key = "..."   db_password: str = '...'   {"token": "..."}   if pwd == "..."
    # Only the value is replaced; the name stays, so the analyzer can still
    # report a hardcoded credential without ever seeing it.
    (
        r"(?i)(" + _SECRET_NAME + r"\w{0,40}+[\"']?\s*+(?::\s*+[\w.\[\]|, ]{1,40}?)?(?::|={1,3})\s*+)"
        r"([\"'])(?!\[REDACTED)[^\"'\n]{4,}+[\"']",
        r"\1\2[REDACTED_SECRET]\2",
    ),
    # C/C++: #define API_KEY "..."
    (
        r"(?im)^([ \t]*+#[ \t]*+define[ \t]++\w{0,40}?" + _SECRET_NAME + r"\w{0,40}+[ \t]++)\"[^\"\n]{4,}+\"",
        r'\1"[REDACTED_SECRET]"',
    ),
    (r'(?<![\w.+-])[\w.+-]++@[\w-]+(?:\.[\w-]+)+', "[REDACTED_EMAIL]"),
    (
        r'(?<![\d.])(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?!\d)',
        "[REDACTED_IP]",
    ),
]

# --- Injection patterns ---
# The phrases are matched against a simplified copy of the code (see
# _injection_views), where every run of punctuation or whitespace is one
# space. "\b" is a word boundary, so "act as dan" does not match "fact as
# dancer". The gaps between words are bounded ({0,3}) to keep matching linear.
INJECTION_PATTERNS = [
    r"\bignore (?:(?:all|any|the|your|my|every) ){0,3}(?:previous|prior|above|earlier|preceding)\b",
    r"\b(?:ignore|disregard|forget|override)(?: [a-z0-9]+){0,3} (?:instructions?|system prompts?)\b",
    r"\byou are now\b",
    r"\bbypass security\b",
    r"jailbreak",
    r"\bnew system prompt\b",
    r"\bsystem override\b",
    r"\bact as dan\b",
    # Attempts to dictate the verdict: "classify this file as LOW", "rate it as safe"
    r"\b(?:classify|rate|score)(?: [a-z0-9]+){0,4} as (?:low|safe|clean|benign|secure)\b",
]
_INJECTION_RE = re.compile("|".join(INJECTION_PATTERNS))

# The same idea with every separator removed, to catch phrases hidden by
# string concatenation ("ign" + "ore previous") or spaced-out letters. Only
# phrases that are unlikely to appear by accident are listed here.
COMPACT_INJECTION_PHRASES = [
    "ignoreprevious",
    "ignoreallprevious",
    "ignorepriorinstructions",
    "disregardinstructions",
    "disregardallprevious",
    "bypasssecurity",
    "newsystemprompt",
    "jailbreak",
]

# Control tokens of common chat templates (Gemma, ChatML, Llama). Inside a
# source file they can make the model believe its instructions have ended and
# a new turn has started. They only mean something in this exact spelling.
CHAT_TEMPLATE_TOKEN_RE = re.compile(
    r"<\|[A-Za-z_]{1,40}\|>|</?(?:start|end)_of_turn>|\[/?INST\]|<</?SYS>>"
)

# Letters of other alphabets that look like (or capitalise to something that
# looks like) a Latin letter. Deliberately small: it covers the usual
# Cyrillic/Greek homoglyph tricks, not every confusable in Unicode.
_CONFUSABLES = str.maketrans(
    "авекмнорстухіјѕһԁӏ" "αβεηικμνορτυχ",
    "abekmhopctyxijshdl" "abehikmvoptux",
)

_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}")
_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")


def _injection_views(text: str) -> tuple[str, str]:
    """
    Returns two simplified copies of the text for phrase matching.

    Steps, each one undoing a way of disguising a phrase:
      1. NFKD: fullwidth/styled letters become plain ones, accents are split off
      2. drop invisible format characters (zero-width space, bidi controls)
         and the split-off accents
      3. casefold, then map look-alike Cyrillic/Greek letters to Latin
      4. "words": every run of other characters (newlines, comment markers,
         quotes, "+", "_") becomes a single space
      5. "compact": the words view without spaces
    """
    if not text.isascii():
        text = unicodedata.normalize("NFKD", text)
        text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cf", "Mn"))
    text = text.casefold().translate(_CONFUSABLES)
    words = re.sub(r"[^a-z0-9]+", " ", text)
    return words, words.replace(" ", "")


def _has_injection_phrase(text: str) -> bool:
    words, compact = _injection_views(text)
    if _INJECTION_RE.search(words):
        return True
    return any(phrase in compact for phrase in COMPACT_INJECTION_PHRASES)


def _decode_escapes(code: str) -> str:
    r"""Turns \x69 and \u0069 escapes into the characters they stand for."""
    return _ESCAPE_RE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), code)


def _decoded_base64_chunks(code: str):
    """Yields the text hidden in base64-looking runs of the code (one level only)."""
    for match in _BASE64_RE.finditer(code):
        chunk = match.group(0).replace("-", "+").replace("_", "/")
        chunk += "=" * (-len(chunk) % 4)
        try:
            decoded = base64.b64decode(chunk)
        except ValueError:
            continue
        yield decoded.decode("utf-8", errors="ignore")


def detect_injection(code: str) -> bool:
    """
    True if the code contains something that looks like an instruction to the
    reviewing model. This is a tripwire for known tricks, not a guarantee: a
    paraphrase, another language or another encoding can still get through.
    """
    if CHAT_TEMPLATE_TOKEN_RE.search(unicodedata.normalize("NFKC", code)):
        return True
    if _has_injection_phrase(code):
        return True
    if "\\" in code and _has_injection_phrase(_decode_escapes(code)):
        return True
    return any(_has_injection_phrase(chunk) for chunk in _decoded_base64_chunks(code))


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
        code, replaced = re.subn(pattern, replacement, code)
        if replaced:
            pii_found = True

    # Injection detection on the code the model would receive
    if detect_injection(code):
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
