import time
from typing import AsyncGenerator, Union
from google.adk.events import RequestInput
from google.adk.agents import Context
from google.adk.workflow import node
from agent.schemas import AnalysisResult, HitlDecision
from agent.config import HITL_TIMEOUT_SECONDS, get_severity


async def run_hitl_approval(
    analysis: AnalysisResult, ctx: Context
) -> AsyncGenerator[Union[RequestInput, HitlDecision], None]:
    """Requests human approval to generate code fixes.

    The timeout is checked when the answer arrives: an answer given more than
    HITL_TIMEOUT_SECONDS after the question is discarded and treated as "no".
    There is no background timer; an unanswered review simply stays paused.
    """
    interrupt_id = f"hitl:{ctx.node_path}"
    start_time_key = f"hitl_start_time:{ctx.node_path}"

    if interrupt_id not in ctx.resume_inputs:
        # First visit for this review: (re)start the clock and ask the human.
        # The clock is always reset here, so a timestamp left in the session by
        # an earlier review cannot expire this one before it is even asked.
        ctx.state[start_time_key] = time.time()
        severity = get_severity(analysis.cvss_score)
        msg = (
            f"Vulnerability Review Required\n"
            f"=============================\n"
            f"Severity: {severity}\n"
            f"Type: {analysis.vuln_type}\n"
            f"CVSS Score: {analysis.cvss_score}\n"
            f"Line Numbers: {analysis.line_numbers}\n"
            f"Description: {analysis.description}\n"
            f"=============================\n"
            f"Approve fix generation? Type 'yes', 'no', or 'escalate'"
        )
        yield RequestInput(
            interrupt_id=interrupt_id,
            message=msg,
            response_schema=str
        )
        return

    # Resumed with the reviewer's answer. Fail closed: a missing answer, a
    # missing start time or a late answer all count as a timeout, i.e. "no".
    user_input = ctx.resume_inputs[interrupt_id]
    started_at = ctx.state.get(start_time_key)
    is_timeout = (
        user_input is None
        or started_at is None
        or time.time() - started_at > HITL_TIMEOUT_SECONDS
    )
    decision = "timeout" if is_timeout else str(user_input).strip().lower()

    if decision == "yes":
        yield HitlDecision(approved_by_human=True, escalated=False)
    elif decision == "escalate":
        yield HitlDecision(approved_by_human=False, escalated=True)
    else:  # "no", "timeout", or anything else
        yield HitlDecision(approved_by_human=False, escalated=False)


# Exported ADK Node
hitl_approval = node(run_hitl_approval, name="hitl_approval", rerun_on_resume=True)
