"""A file that could not be fetched must never be reported as clean."""

from unittest.mock import MagicMock, patch

import pytest

from tests.integration.harness import run_review

REAL_REPO = "https://github.com/test-owner/test-repo"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 404, 500])
async def test_http_error_is_reported_as_not_analyzed(models, status):
    response = MagicMock(status_code=status, text="error body")

    with patch("requests.get", return_value=response):
        run = await run_review("missing.py", repo_url=REAL_REPO)

    assert models.all_prompts == [], "nothing was fetched, so no model may be called"
    assert "Review Not Completed" in run.report
    assert "NOT ANALYZED" in run.report
    assert "LOW" not in run.report
    assert "Clean code" not in run.report
    assert run.hitl_prompts == []


@pytest.mark.asyncio
async def test_network_error_is_reported_as_not_analyzed(models):
    with patch("requests.get", side_effect=ConnectionError("dns failure")):
        run = await run_review("main.py", repo_url=REAL_REPO)

    assert models.all_prompts == []
    assert "Review Not Completed" in run.report
    assert "Network error" in run.report
