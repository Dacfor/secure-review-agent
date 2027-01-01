"""Several reviews can share one ADK session (e.g. one playground chat).

Nothing decided for one file may carry over to the next one.
"""

import pytest

import agent.nodes.hitl_approval as hitl_approval
from tests.integration.conftest import CLEAN_REPLY
from tests.integration.harness import new_runner, run_review

SQLI_REPLY = '{"vuln_type": "SQL_INJECTION", "cvss_score": 8.5, "line_numbers": [2], "description": "SQL injection"}'


@pytest.mark.asyncio
async def test_clean_file_does_not_inherit_previous_approval_or_fix(models):
    runner = new_runner()

    models.analyzer.reply = SQLI_REPLY
    models.fixer.reply = "# FIX: fix for the FIRST file"
    first = await run_review("sql.py", answers=("yes",), runner=runner)
    assert "Generated Fix" in first.report

    models.analyzer.reply = CLEAN_REPLY
    second = await run_review("clean.py", runner=runner)

    assert second.hitl_prompts == []
    assert "fix for the FIRST file" not in second.report
    assert "Generated Fix" not in second.report
    assert "Human approval was not requested" in second.report


@pytest.mark.asyncio
async def test_declined_review_does_not_show_a_fix_from_an_earlier_review(models):
    runner = new_runner()
    models.analyzer.reply = SQLI_REPLY
    models.fixer.reply = "# FIX: fix for the FIRST file"

    await run_review("sql.py", answers=("yes",), runner=runner)
    second = await run_review("cmdi.py", answers=("no",), runner=runner)

    assert len(models.fixer.prompts) == 1, "a declined review must not call the fix model"
    assert "fix for the FIRST file" not in second.report
    assert "Suggested Fix" not in second.report


@pytest.mark.asyncio
async def test_human_is_asked_again_even_long_after_a_previous_review(models, monkeypatch):
    """The timeout clock of an earlier review used to expire the next one before it was asked."""
    runner = new_runner()
    models.analyzer.reply = SQLI_REPLY
    now = [1_000_000.0]
    monkeypatch.setattr(hitl_approval.time, "time", lambda: now[0])

    await run_review("sql.py", answers=("yes",), runner=runner)
    now[0] += hitl_approval.HITL_TIMEOUT_SECONDS * 10
    second = await run_review("sql.py", answers=("yes",), runner=runner)

    assert len(second.hitl_prompts) == 1
    assert "Generated Fix" in second.report
