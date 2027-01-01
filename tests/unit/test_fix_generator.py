import pytest
from unittest.mock import AsyncMock, MagicMock, ANY
from agent.nodes.fix_generator import run_fix_generator
from agent.schemas import AnalysisResult, ScreenedPayload


@pytest.mark.asyncio
async def test_fix_generator_success():
    analysis = AnalysisResult(
        vuln_type="SQL_INJECTION",
        cvss_score=8.5,
        line_numbers=[3],
        description="SQL injection detected"
    )
    payload = ScreenedPayload(
        sanitized_code="def query(usr):\n    db.execute(f'SELECT * FROM users WHERE id={usr}')",
        pii_found=False,
        injection_detected=False,
        blocked=False
    )
    
    mock_ctx = MagicMock()
    # The run_node call will return the mock fixed code string
    mock_fixed = (
        "def query(usr):\n"
        "    # FIX: Use parameterized query to prevent SQL Injection\n"
        "    db.execute('SELECT * FROM users WHERE id=?', (usr,))"
    )
    mock_ctx.run_node = AsyncMock(return_value=mock_fixed)

    result = await run_fix_generator(analysis, payload, mock_ctx)
    assert result == mock_fixed
    
    mock_ctx.run_node.assert_called_once_with(
        ANY,  # Matches the LlmAgent object
        node_input=f"Vulnerability:\n{analysis.model_dump_json()}\n\nOriginal Code:\n{payload.sanitized_code}"
    )


@pytest.mark.asyncio
async def test_no_canned_fix_for_known_snippet():
    """The fix must always come from the model, also for the demo SQL snippet."""
    analysis = AnalysisResult(
        vuln_type="SQL_INJECTION",
        cvss_score=8.5,
        line_numbers=[3],
        description="SQL injection detected"
    )
    payload = ScreenedPayload(
        sanitized_code="def query(usr):\n    db.execute(f'SELECT * FROM users WHERE id={usr}')",
        pii_found=False,
        injection_detected=False,
        blocked=False
    )

    class Ctx:  # not a Mock: exercises the production path
        run_node = AsyncMock(return_value="# FIX: from the model")

    result = await run_fix_generator(analysis, payload, Ctx())
    assert result == "# FIX: from the model"
    Ctx.run_node.assert_called_once()
