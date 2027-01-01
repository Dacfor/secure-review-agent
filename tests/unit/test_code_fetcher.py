import base64
from unittest.mock import patch, MagicMock
import pytest
from agent.nodes.code_fetcher import build_contents_path, fetch_code, parse_github_url
from agent.schemas import InputRequest


def test_fetch_code_success():
    req = InputRequest(
        repo_url="https://github.com/test-owner/test-repo",
        file_path="main.py",
        requester_id="user-123"
    )
    raw_code = "def hello():\n    print('hello')"
    content_b64 = base64.b64encode(raw_code.encode("utf-8")).decode("utf-8")

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "size": len(raw_code),
        "content": content_b64
    }

    with patch("requests.get", return_value=mock_response) as mock_get:
        payload = fetch_code(req)
        assert payload.error_flag is False
        assert payload.raw_code == raw_code
        assert payload.file_extension == ".py"
        assert payload.char_count == len(raw_code)
        assert payload.error_message == ""
        mock_get.assert_called_once()


def test_fetch_code_404():
    req = InputRequest(
        repo_url="https://github.com/test-owner/test-repo",
        file_path="missing.py",
        requester_id="user-123"
    )

    mock_response = MagicMock()
    mock_response.status_code = 404
    mock_response.text = "Not Found"

    with patch("requests.get", return_value=mock_response) as mock_get:
        payload = fetch_code(req)
        assert payload.error_flag is True
        assert payload.raw_code == ""
        assert payload.char_count == 0
        assert "not found" in payload.error_message.lower()
        mock_get.assert_called_once()


def test_fetch_code_invalid_extension():
    req = InputRequest(
        repo_url="https://github.com/test-owner/test-repo",
        file_path="bad_file.exe",
        requester_id="user-123"
    )

    with patch("requests.get") as mock_get:
        payload = fetch_code(req)
        assert payload.error_flag is True
        assert payload.raw_code == ""
        assert payload.char_count == 0
        assert "not in ALLOWED_EXTENSIONS" in payload.error_message
        mock_get.assert_not_called()


def test_fetch_code_oversized_file():
    req = InputRequest(
        repo_url="https://github.com/test-owner/test-repo",
        file_path="huge.py",
        requester_id="user-123"
    )

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "size": 10000000,  # 10MB
        "content": ""
    }

    with patch("requests.get", return_value=mock_response) as mock_get:
        payload = fetch_code(req)
        assert payload.error_flag is True
        assert payload.raw_code == ""
        assert payload.char_count == 0
        assert "too large" in payload.error_message
        mock_get.assert_called_once()


def test_fetch_code_401_unauthorized():
    req = InputRequest(
        repo_url="https://github.com/test-owner/test-repo",
        file_path="main.py",
        requester_id="user-123"
    )

    mock_response = MagicMock()
    mock_response.status_code = 401
    mock_response.text = "Bad credentials"

    with patch("requests.get", return_value=mock_response) as mock_get:
        payload = fetch_code(req)
        assert payload.error_flag is True
        assert payload.raw_code == ""
        assert "unauthorized" in payload.error_message.lower()
        mock_get.assert_called_once()


# --- Request validation: the request below carries GITHUB_TOKEN ---


def _request(repo_url: str, file_path: str) -> InputRequest:
    return InputRequest(repo_url=repo_url, file_path=file_path, requester_id="user-123")


@pytest.mark.parametrize("file_path", [
    "../../../../user?x=.py",        # climbs out of /repos/<owner>/<repo>/contents/
    "src/../../../../gists/abc.py",
    "./main.py",
    "/etc/passwd.py",
    "src//main.py",
    "src\\..\\main.py",
    "main\n.py",
])
def test_fetch_code_rejects_path_traversal(file_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-token")

    with patch("requests.get") as mock_get:
        payload = fetch_code(_request("https://github.com/test-owner/test-repo", file_path))

    assert payload.error_flag is True
    assert "Invalid request" in payload.error_message
    mock_get.assert_not_called()


@pytest.mark.parametrize("repo_url", [
    "https://evil.example.com/test-owner/test-repo",
    "https://github.com.evil.example.com/test-owner/test-repo",
    "https://github.com@evil.example.com/test-owner/test-repo",
    "https://user:pass@github.com/test-owner/test-repo",
    "http://github.com/test-owner/test-repo",
    "https://github.com/test-owner",
])
def test_fetch_code_rejects_non_github_urls(repo_url, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-token")

    with patch("requests.get") as mock_get:
        payload = fetch_code(_request(repo_url, "main.py"))

    assert payload.error_flag is True
    mock_get.assert_not_called()


def test_fetch_code_percent_encodes_special_characters():
    mock_response = MagicMock(status_code=404)

    with patch("requests.get", return_value=mock_response) as mock_get:
        fetch_code(_request("https://github.com/test-owner/test-repo.git", "src/my file#1?.py"))

    url = mock_get.call_args.args[0]
    assert url == "https://api.github.com/repos/test-owner/test-repo/contents/src/my%20file%231%3F.py"


def test_build_contents_path_keeps_nested_paths():
    assert build_contents_path("src/app/main.py") == "src/app/main.py"


def test_parse_github_url_accepts_www_and_git_suffix():
    assert parse_github_url("https://www.github.com/Owner/my.repo.git") == ("Owner", "my.repo")


# --- Offline demo mode ---


def test_demo_owner_is_served_offline():
    with patch("requests.get") as mock_get:
        payload = fetch_code(_request("https://github.com/local-mock/test", "sql.py"))

    assert payload.error_flag is False
    assert "SELECT * FROM users" in payload.raw_code
    mock_get.assert_not_called()


def test_repo_that_merely_contains_the_demo_name_is_fetched_for_real():
    """'local-mock' used to match anywhere in the URL and shadow real repositories."""
    mock_response = MagicMock(status_code=404)

    with patch("requests.get", return_value=mock_response) as mock_get:
        payload = fetch_code(_request("https://github.com/some-user/local-mock-lib", "sql.py"))

    mock_get.assert_called_once()
    assert payload.error_flag is True


# --- Response validation: never analyze something that is not the file ---


def _ok_response(**fields) -> MagicMock:
    response = MagicMock(status_code=200)
    response.json.return_value = fields
    return response


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@pytest.mark.parametrize("fields, expected", [
    ({"type": "symlink", "size": 10, "target": "other.py"}, "not a regular file"),
    ({"type": "submodule", "size": 0}, "not a regular file"),
    ({"type": "file", "size": 10, "encoding": "none", "content": ""}, "inline"),
    ({"type": "file", "size": 10}, "inline"),
    ({"type": "file", "size": 0, "encoding": "base64", "content": ""}, "empty"),
    ({"type": "file", "size": 4, "encoding": "base64", "content": _b64(b"\xff\xfe\x00\x01")}, "UTF-8"),
])
def test_fetch_code_rejects_unusable_content(fields, expected):
    with patch("requests.get", return_value=_ok_response(**fields)):
        payload = fetch_code(_request("https://github.com/test-owner/test-repo", "main.py"))

    assert payload.error_flag is True
    assert expected in payload.error_message
    assert payload.raw_code == ""


def test_error_message_does_not_echo_the_response_body():
    response = MagicMock(status_code=500, text="<script>alert(1)</script> | injected")

    with patch("requests.get", return_value=response):
        payload = fetch_code(_request("https://github.com/test-owner/test-repo", "main.py"))

    assert payload.error_flag is True
    assert "script" not in payload.error_message
    assert "500" in payload.error_message


def test_network_error_does_not_leak_exception_text():
    with patch("requests.get", side_effect=ConnectionError("https://api.github.com/... token=abc")):
        payload = fetch_code(_request("https://github.com/test-owner/test-repo", "main.py"))

    assert payload.error_message == "Network error: ConnectionError"
