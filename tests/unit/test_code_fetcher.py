import base64
from unittest.mock import patch, MagicMock
from agent.nodes.code_fetcher import fetch_code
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
