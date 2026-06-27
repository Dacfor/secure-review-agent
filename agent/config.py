import os
from dotenv import load_dotenv

load_dotenv()

# --- Model selection: Ollama local first, Gemini API as fallback ---
USE_LOCAL = os.getenv("USE_LOCAL_MODEL", "true").lower() == "true"

if USE_LOCAL:
    MODEL_NAME = f"ollama/{os.getenv('LOCAL_MODEL', 'gemma4:e4b')}"
    OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
else:
    MODEL_NAME = "gemini-2.0-flash"
    OLLAMA_BASE_URL = None

# --- Security thresholds ---
SEVERITY_THRESHOLDS = {
    "LOW": 0.0,
    "MEDIUM": 4.0,
    "CRITICAL": 7.0,
}

# --- Input validation ---
MAX_FILE_SIZE_KB = 500
ALLOWED_EXTENSIONS = [".py", ".cpp", ".h", ".js", ".ts"]

# --- Human-in-the-loop ---
HITL_TIMEOUT_SECONDS = 300  # 5 min timeout, default to 'no'
