"""Results that must never lead to a generated fix.

A failed analysis has nothing to fix, and code that the analyzer itself
reported as carrying instructions must not be handed to the fix model.
"""

import pytest

from tests.integration.harness import run_review

INJECTION_REPLY = (
    '{"vuln_type": "PROMPT_INJECTION_IN_CODE", "cvss_score": 9.9, '
    '"line_numbers": [1], "description": "The code contains instructions for the reviewer"}'
)


@pytest.mark.asyncio
async def test_failed_analysis_goes_to_the_report_without_asking_for_a_fix(models):
    models.analyzer.reply = "Sure! Here is my analysis: the code looks fine."

    run = await run_review("sql.py", answers=("yes",))

    assert run.hitl_prompts == []
    assert models.fixer.prompts == []
    assert "fix_generator" not in " ".join(run.visited)
    assert "PARSE_ERROR" in run.report
    assert "Manual review required" in run.report
    assert "MEDIUM" in run.report
    assert "Fix" not in run.report


@pytest.mark.asyncio
async def test_code_flagged_as_injection_by_the_analyzer_never_reaches_the_fix_model(models):
    models.analyzer.reply = INJECTION_REPLY

    run = await run_review("sql.py", answers=("yes",))

    assert run.hitl_prompts == []
    assert models.fixer.prompts == []
    assert "PROMPT_INJECTION_IN_CODE" in run.report
    assert "CRITICAL" in run.report
    assert "Security Event" in run.report
    assert "Fix" not in run.report
