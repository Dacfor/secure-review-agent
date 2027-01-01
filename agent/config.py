import ipaddress
import os
import re
from urllib.parse import urlparse

from dotenv import load_dotenv

load_dotenv()


def env_flag(name: str, default: bool) -> bool:
    """Read a true/false setting. A value that is neither is an error, not a guess."""
    raw = os.getenv(name, "").strip().lower()
    if raw == "":
        return default
    if raw in ("true", "1", "yes"):
        return True
    if raw in ("false", "0", "no"):
        return False
    raise ValueError(f"{name} must be 'true' or 'false', got {raw!r}")


def cloud_model_name() -> str:
    """The Gemini model to use when USE_LOCAL_MODEL=false, read from GEMINI_MODEL.

    There is deliberately no default. Hosted model IDs are retired over time:
    the ID that used to be hardcoded here, gemini-2.0-flash, was shut down on
    2026-06-01, so a fixed name eventually fails at the first request.
    """
    name = os.getenv("GEMINI_MODEL", "").strip()
    if not re.fullmatch(r"gemini-[a-z0-9.-]{1,60}", name):
        raise ValueError(
            "USE_LOCAL_MODEL=false needs GEMINI_MODEL set to a current Gemini model ID "
            f"(starting with 'gemini-'), got {name!r}"
        )
    return name


# --- Model selection: local Ollama by default, Gemini API only when asked ---
# There is no automatic fallback. Before, any value other than "true" (a typo
# included) silently selected the cloud model and sent the code to it.
USE_LOCAL = env_flag("USE_LOCAL_MODEL", default=True)

# LiteLLM provider used for Ollama. "ollama_chat" calls Ollama's /api/chat,
# where our instructions travel in the system role and the code under review
# in the user role. The plain "ollama" provider calls /api/generate and
# flattens both into one text ("### System: ... ### User: ..."), which the
# reviewed code could imitate.
OLLAMA_PROVIDER = "ollama_chat"

if USE_LOCAL:
    MODEL_NAME = f"{OLLAMA_PROVIDER}/{os.getenv('LOCAL_MODEL', 'gemma4:e4b')}"
    OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    os.environ["OLLAMA_API_BASE"] = OLLAMA_BASE_URL
else:
    MODEL_NAME = cloud_model_name()
    OLLAMA_BASE_URL = None


def is_loopback_url(url: str | None) -> bool:
    """True if the URL points at this machine (localhost, 127.x.x.x or ::1)."""
    host = (urlparse(url or "").hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:  # a host name, e.g. "127.example.com"
        return False


# The report states where the code was analyzed. "Local" is claimed only when
# Ollama is used and it listens on this machine: an OLLAMA_BASE_URL pointing
# at another host sends the code over the network just like a cloud API.
MODEL_IS_LOCAL = USE_LOCAL and is_loopback_url(OLLAMA_BASE_URL)

# --- Security thresholds ---
SEVERITY_THRESHOLDS = {
    "LOW": 0.0,
    "MEDIUM": 4.0,
    "CRITICAL": 7.0,
}

def get_severity(cvss_score: float) -> str:
    """Map a CVSS score to a severity. Pure Python, no LLM.

    Fails closed: a value that is not a number in 0-10 (NaN compares False with
    every threshold) is treated as CRITICAL instead of falling through to LOW.
    """
    if not 0.0 <= cvss_score <= 10.0:
        return "CRITICAL"
    if cvss_score >= SEVERITY_THRESHOLDS["CRITICAL"]:
        return "CRITICAL"
    elif cvss_score >= SEVERITY_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    return "LOW"

# --- Input validation ---
MAX_FILE_SIZE_KB = 500
ALLOWED_EXTENSIONS = [".py", ".cpp", ".h", ".js", ".ts"]

# --- Human-in-the-loop ---
def env_seconds(name: str, default: int) -> int:
    """Read a duration in whole seconds. Zero, negative or non-numeric values are errors."""
    raw = os.getenv(name, "").strip()
    if raw == "":
        return default
    if not raw.isdigit() or int(raw) == 0:
        raise ValueError(f"{name} must be a positive whole number of seconds, got {raw!r}")
    return int(raw)


# An answer given later than this is discarded and counts as "no".
HITL_TIMEOUT_SECONDS = env_seconds("HITL_TIMEOUT_SECONDS", default=300)
