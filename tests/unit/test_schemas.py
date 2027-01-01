"""InputRequest is the first thing a request meets: it must refuse free text."""

import pytest
from pydantic import ValidationError

from agent.schemas import InputRequest

REPO = "https://github.com/owner/repo"


@pytest.mark.parametrize("requester_id", ["alice", "alice.smith@example.com", "ci-bot_01", "mcp-client"])
def test_ordinary_requester_ids_are_accepted(requester_id):
    request = InputRequest(repo_url=REPO, file_path="main.py", requester_id=requester_id)
    assert request.requester_id == requester_id


@pytest.mark.parametrize("requester_id", [
    "",
    "a" * 65,
    "alice smith",
    "alice`",
    "alice | admin",
    "alice\nINFO forged log line",
    "<script>",
])
def test_requester_id_must_be_a_short_identifier(requester_id):
    with pytest.raises(ValidationError):
        InputRequest(repo_url=REPO, file_path="main.py", requester_id=requester_id)


@pytest.mark.parametrize("file_path", ["", "a/" * 600 + "x.py"])
def test_file_path_length_is_bounded(file_path):
    with pytest.raises(ValidationError):
        InputRequest(repo_url=REPO, file_path=file_path, requester_id="alice")
