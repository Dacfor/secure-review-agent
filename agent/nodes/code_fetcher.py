import base64
import os
import re
from urllib.parse import quote, urlparse
import requests
from agent.schemas import InputRequest, CodePayload
from agent.config import ALLOWED_EXTENSIONS, MAX_FILE_SIZE_KB
from agent.demo_fixtures import DEMO_OWNER, get_demo_snippet

GITHUB_HOSTS = {"github.com", "www.github.com"}
# Owner and repository names as GitHub allows them: no slashes, no spaces.
_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}")
MAX_FILE_PATH_LENGTH = 1024


def parse_github_url(url: str) -> tuple[str, str]:
    """Extract owner and repo from an https://github.com/<owner>/<repo> URL.

    Anything else is rejected: the owner and repo end up in a request that
    carries GITHUB_TOKEN, so they must not be attacker-shaped.
    """
    url_str = str(url)
    parsed = urlparse(url_str)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in GITHUB_HOSTS:
        raise ValueError("only https://github.com/<owner>/<repo> URLs are supported")
    if parsed.username or parsed.password or parsed.port:
        raise ValueError("credentials and ports are not allowed in the repository URL")
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError("URL must contain both an owner and a repository")
    owner = parts[0]
    repo = parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    for name in (owner, repo):
        if not _NAME_RE.fullmatch(name) or name in (".", ".."):
            raise ValueError("invalid owner or repository name")
    return owner, repo


def build_contents_path(file_path: str) -> str:
    """Validate a repository-relative path and percent-encode it for the API URL.

    Without this, a path such as ``../../../user?x=.py`` is resolved by the HTTP
    client to a different GitHub API endpoint, called with GITHUB_TOKEN.
    """
    if not file_path or len(file_path) > MAX_FILE_PATH_LENGTH:
        raise ValueError("file path is empty or too long")
    if "\\" in file_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in file_path):
        raise ValueError("file path contains backslashes or control characters")
    segments = file_path.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        raise ValueError("file path must be relative, without empty, '.' or '..' segments")
    # quote() with no safe characters also neutralises '?', '#' and '%'.
    return "/".join(quote(segment, safe="") for segment in segments)


def _error(ext: str, message: str) -> CodePayload:
    """An errored payload: the graph reports it as 'not analyzed'."""
    return CodePayload(
        raw_code="",
        file_extension=ext,
        char_count=0,
        error_flag=True,
        error_message=message,
    )


def fetch_code(request: InputRequest) -> CodePayload:
    """Fetches file content from GitHub using GITHUB_TOKEN."""
    # 1. Check file extension first
    _, ext = os.path.splitext(request.file_path)
    ext = ext.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return _error(ext, f"File extension '{ext}' not in ALLOWED_EXTENSIONS")

    # 2. Validate owner/repo and path
    try:
        owner, repo = parse_github_url(request.repo_url)
        contents_path = build_contents_path(request.file_path)
    except ValueError as e:
        return _error(ext, f"Invalid request: {e}")

    # 3. Offline demo mode: the reserved owner is served from built-in snippets
    if owner == DEMO_OWNER:
        raw_code = get_demo_snippet(request.file_path)
        return CodePayload(
            raw_code=raw_code,
            file_extension=ext,
            char_count=len(raw_code),
            error_flag=False,
            error_message="",
        )

    # 4. Prepare GitHub request
    token = os.getenv("GITHUB_TOKEN")
    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "SecureReviewAgent",
    }
    if token:
        headers["Authorization"] = f"token {token}"

    api_url = f"https://api.github.com/repos/{owner}/{repo}/contents/{contents_path}"

    try:
        response = requests.get(api_url, headers=headers, timeout=10)
    except Exception as e:
        # Only the exception type: its text can contain the full request URL.
        return _error(ext, f"Network error: {type(e).__name__}")

    # The response body is never copied into the error: it is remote-controlled
    # text that would otherwise end up in the report.
    if response.status_code == 401:
        return _error(ext, "Unauthorized (401): Check GITHUB_TOKEN")
    if response.status_code == 404:
        return _error(ext, "File not found (404)")
    if response.status_code != 200:
        return _error(ext, f"GitHub API error ({response.status_code})")

    # 5. Parse content
    try:
        data = response.json()
    except Exception:
        return _error(ext, "Invalid JSON response from GitHub")

    # 6. Check type and size
    if isinstance(data, list):
        return _error(ext, "Path points to a directory, not a file")
    if not isinstance(data, dict) or data.get("type", "file") != "file":
        return _error(ext, "Path is not a regular file (symlink or submodule)")

    size_bytes = data.get("size", 0)
    max_size_bytes = MAX_FILE_SIZE_KB * 1024
    if not isinstance(size_bytes, int) or size_bytes > max_size_bytes:
        return _error(ext, f"File too large: {size_bytes} bytes > {MAX_FILE_SIZE_KB}KB limit")

    # 7. Decode. Anything that is not complete, valid UTF-8 text is an error:
    # analyzing a partial or garbled file would produce a misleading verdict.
    content_b64 = data.get("content")
    if data.get("encoding", "base64") != "base64" or not isinstance(content_b64, str):
        return _error(ext, "GitHub did not return the file content inline")
    try:
        raw_code = base64.b64decode(content_b64).decode("utf-8")
    except ValueError:  # covers binascii.Error and UnicodeDecodeError
        return _error(ext, "File content is not valid base64-encoded UTF-8 text")

    if not raw_code.strip():
        return _error(ext, "File is empty")

    char_count = len(raw_code)
    if char_count > max_size_bytes:
        return _error(ext, f"Decoded file size too large: {char_count} chars > {MAX_FILE_SIZE_KB}KB limit")

    return CodePayload(
        raw_code=raw_code,
        file_extension=ext,
        char_count=char_count,
        error_flag=False,
        error_message="",
    )
