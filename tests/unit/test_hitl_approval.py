import time
import pytest
from unittest.mock import MagicMock
from google.adk.events import RequestInput
from agent.nodes.hitl_approval import run_hitl_approval
from agent.schemas import AnalysisResult, HitlDecision
from agent.config import HITL_TIMEOUT_SECONDS


@pytest.fixture
def dummy_analysis():
    return AnalysisResult(
        vuln_type="SQL_INJECTION",
        cvss_score=8.5,
        line_numbers=[5],
        description="SQL injection vulnerability"
    )


@pytest.mark.asyncio
async def test_hitl_approval_request(dummy_analysis):
    mock_ctx = MagicMock()
    mock_ctx.node_path = "test_node"
    mock_ctx.resume_inputs = {}
    mock_ctx.state = {}

    generator = run_hitl_approval(dummy_analysis, mock_ctx)
    yielded = []
    async for item in generator:
        yielded.append(item)

    assert len(yielded) == 1
    assert isinstance(yielded[0], RequestInput)
    assert yielded[0].interrupt_id == f"hitl:{mock_ctx.node_path}"
    assert f"hitl_start_time:{mock_ctx.node_path}" in mock_ctx.state


@pytest.mark.asyncio
async def test_hitl_approval_yes(dummy_analysis):
    mock_ctx = MagicMock()
    mock_ctx.node_path = "test_node"
    interrupt_id = f"hitl:{mock_ctx.node_path}"
    start_time_key = f"hitl_start_time:{mock_ctx.node_path}"

    mock_ctx.resume_inputs = {interrupt_id: "yes"}
    mock_ctx.state = {start_time_key: time.time()}

    generator = run_hitl_approval(dummy_analysis, mock_ctx)
    yielded = []
    async for item in generator:
        yielded.append(item)

    assert len(yielded) == 1
    assert isinstance(yielded[0], HitlDecision)
    assert yielded[0].approved_by_human is True
    assert yielded[0].escalated is False


@pytest.mark.asyncio
async def test_hitl_approval_no(dummy_analysis):
    mock_ctx = MagicMock()
    mock_ctx.node_path = "test_node"
    interrupt_id = f"hitl:{mock_ctx.node_path}"
    start_time_key = f"hitl_start_time:{mock_ctx.node_path}"

    mock_ctx.resume_inputs = {interrupt_id: "no"}
    mock_ctx.state = {start_time_key: time.time()}

    generator = run_hitl_approval(dummy_analysis, mock_ctx)
    yielded = []
    async for item in generator:
        yielded.append(item)

    assert len(yielded) == 1
    assert isinstance(yielded[0], HitlDecision)
    assert yielded[0].approved_by_human is False
    assert yielded[0].escalated is False


@pytest.mark.asyncio
async def test_hitl_approval_escalate(dummy_analysis):
    mock_ctx = MagicMock()
    mock_ctx.node_path = "test_node"
    interrupt_id = f"hitl:{mock_ctx.node_path}"
    start_time_key = f"hitl_start_time:{mock_ctx.node_path}"

    mock_ctx.resume_inputs = {interrupt_id: "escalate"}
    mock_ctx.state = {start_time_key: time.time()}

    generator = run_hitl_approval(dummy_analysis, mock_ctx)
    yielded = []
    async for item in generator:
        yielded.append(item)

    assert len(yielded) == 1
    assert isinstance(yielded[0], HitlDecision)
    assert yielded[0].approved_by_human is False
    assert yielded[0].escalated is True


@pytest.mark.asyncio
async def test_hitl_approval_timeout_by_elapsed(dummy_analysis):
    mock_ctx = MagicMock()
    mock_ctx.node_path = "test_node"
    interrupt_id = f"hitl:{mock_ctx.node_path}"
    start_time_key = f"hitl_start_time:{mock_ctx.node_path}"

    mock_ctx.resume_inputs = {interrupt_id: "yes"}  # User replied, but too late!
    # Set start time to exceed timeout duration
    mock_ctx.state = {start_time_key: time.time() - (HITL_TIMEOUT_SECONDS + 10)}

    generator = run_hitl_approval(dummy_analysis, mock_ctx)
    yielded = []
    async for item in generator:
        yielded.append(item)

    assert len(yielded) == 1
    assert isinstance(yielded[0], HitlDecision)
    assert yielded[0].approved_by_human is False
    assert yielded[0].escalated is False


@pytest.mark.asyncio
async def test_hitl_approval_timeout_by_resume(dummy_analysis):
    mock_ctx = MagicMock()
    mock_ctx.node_path = "test_node"
    interrupt_id = f"hitl:{mock_ctx.node_path}"
    start_time_key = f"hitl_start_time:{mock_ctx.node_path}"

    # We resume, but the interrupt_id contains None (meaning timed out/no input)
    mock_ctx.resume_inputs = {interrupt_id: None}
    mock_ctx.state = {start_time_key: time.time()}

    generator = run_hitl_approval(dummy_analysis, mock_ctx)
    yielded = []
    async for item in generator:
        yielded.append(item)

    assert len(yielded) == 1
    assert isinstance(yielded[0], HitlDecision)
    assert yielded[0].approved_by_human is False
    assert yielded[0].escalated is False


@pytest.mark.asyncio
async def test_hitl_approval_restarts_clock_when_asking(dummy_analysis):
    """A start time left over from an earlier review must not count against this one."""
    mock_ctx = MagicMock()
    mock_ctx.node_path = "test_node"
    start_time_key = f"hitl_start_time:{mock_ctx.node_path}"
    stale = time.time() - (HITL_TIMEOUT_SECONDS * 10)

    mock_ctx.resume_inputs = {}
    mock_ctx.state = {start_time_key: stale}

    yielded = [item async for item in run_hitl_approval(dummy_analysis, mock_ctx)]

    assert isinstance(yielded[0], RequestInput)
    assert mock_ctx.state[start_time_key] > stale


@pytest.mark.asyncio
async def test_hitl_approval_without_start_time_is_denied(dummy_analysis):
    """An answer that cannot be matched to a question is not an approval."""
    mock_ctx = MagicMock()
    mock_ctx.node_path = "test_node"
    mock_ctx.resume_inputs = {f"hitl:{mock_ctx.node_path}": "yes"}
    mock_ctx.state = {}

    yielded = [item async for item in run_hitl_approval(dummy_analysis, mock_ctx)]

    assert yielded == [HitlDecision(approved_by_human=False, escalated=False)]


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", ["y", "YES!", "yes please", "approve", "true", "", "yes\nno"])
async def test_hitl_approval_only_exact_yes_approves(dummy_analysis, answer):
    mock_ctx = MagicMock()
    mock_ctx.node_path = "test_node"
    mock_ctx.resume_inputs = {f"hitl:{mock_ctx.node_path}": answer}
    mock_ctx.state = {f"hitl_start_time:{mock_ctx.node_path}": time.time()}

    yielded = [item async for item in run_hitl_approval(dummy_analysis, mock_ctx)]

    assert yielded[0].approved_by_human is False
