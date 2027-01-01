import os
from dotenv import load_dotenv

load_dotenv()

# --- Model selection: Ollama local first, Gemini API as fallback ---
USE_LOCAL = os.getenv("USE_LOCAL_MODEL", "true").lower() == "true"

if USE_LOCAL:
    MODEL_NAME = f"ollama/{os.getenv('LOCAL_MODEL', 'gemma4:e4b')}"
    OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    os.environ["OLLAMA_API_BASE"] = OLLAMA_BASE_URL
else:
    MODEL_NAME = "gemini-2.0-flash"
    OLLAMA_BASE_URL = None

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
HITL_TIMEOUT_SECONDS = 300  # 5 min timeout, default to 'no'
