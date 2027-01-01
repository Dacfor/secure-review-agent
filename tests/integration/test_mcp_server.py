"""The MCP tool, exercised through a real in-memory MCP client session.

The client decides how to answer the server's approval question, exactly as an
editor would; the graph and the ADK runner are real, the models are fakes.
"""

import logging

import pytest
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session

from agent.mcp_server import mcp
from tests.integration.harness import MOCK_REPO

SQLI_REPLY = '{"vuln_type": "SQL_INJECTION", "cvss_score": 8.5, "line_numbers": [2], "description": "SQL injection"}'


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


def _answer(decision: str, seen: list[str]):
    async def callback(context, params):
        seen.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": decision})

    return callback


@pytest.mark.asyncio
async def test_client_without_elicitation_gets_findings_but_no_fix(models):
    """The server used to answer 'yes' by itself and report a human approval."""
    models.analyzer.reply = SQLI_REPLY

    report = await _call_tool("sql.py")

    assert "SQL_INJECTION" in report
    assert models.fixer.prompts == [], "no human approved, so the fix model must not run"
    assert "Generated Fix" not in report
    assert "The reviewer did not approve generating a fix" in report


@pytest.mark.asyncio
async def test_user_approval_through_the_client_generates_the_fix(models):
    models.analyzer.reply = SQLI_REPLY
    models.fixer.reply = "# FIX: parameterized query"
    questions: list[str] = []

    report = await _call_tool("sql.py", _answer("yes", questions))

    assert len(questions) == 1
    assert "Approve fix generation?" in questions[0]
    assert "SQL_INJECTION" in questions[0]
    assert "# FIX: parameterized query" in report
    assert "Generated Fix" in report


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["no", "maybe", "YES PLEASE"])
async def test_anything_but_yes_does_not_generate_a_fix(models, decision):
    models.analyzer.reply = SQLI_REPLY

    report = await _call_tool("sql.py", _answer(decision, []))

    assert models.fixer.prompts == []
    assert "Generated Fix" not in report


@pytest.mark.asyncio
async def test_user_declining_the_prompt_does_not_generate_a_fix(models):
    models.analyzer.reply = SQLI_REPLY

    async def decline(context, params):
        return types.ElicitResult(action="decline")

    report = await _call_tool("sql.py", decline)

    assert models.fixer.prompts == []
    assert "Generated Fix" not in report


@pytest.mark.asyncio
async def test_clean_file_is_reported_without_asking_anyone(models):
    questions: list[str] = []

    report = await _call_tool("clean.py", _answer("yes", questions))

    assert questions == []
    assert "LOW" in report


@pytest.mark.asyncio
async def test_source_code_and_secrets_are_not_logged(models, caplog):
    """The fetched file (before redaction) used to be previewed in the log."""
    caplog.set_level(logging.DEBUG, logger="secure_review_agent")

    await _call_tool("secret.py")

    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert "sk-proj-abc123xyz789" not in logged
    assert "API_KEY" not in logged
    assert "requests.get" not in logged
