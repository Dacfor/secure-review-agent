"""The MCP tool, exercised through a real in-memory MCP client session.

The graph and the ADK runner are real, the models are fakes.
"""

import logging

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from agent.mcp_server import mcp
from tests.integration.harness import MOCK_REPO



async def _call_tool(file_path: str, elicitation_callback=None) -> str:
    async with create_connected_server_and_client_session(
        mcp, elicitation_callback=elicitation_callback
    ) as client:
        result = await client.call_tool(
            "review_code_repository",
            {"repo_url": MOCK_REPO, "file_path": file_path, "requester_id": "mcp-test"},
        )
    assert not result.isError
    return result.content[0].text


@pytest.mark.asyncio
async def test_source_code_and_secrets_are_not_logged(models, caplog):
    """The fetched file (before redaction) used to be previewed in the log."""
    caplog.set_level(logging.DEBUG, logger="secure_review_agent")

    await _call_tool("secret.py")

    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert "sk-proj-abc123xyz789" not in logged
    assert "API_KEY" not in logged
    assert "requests.get" not in logged
