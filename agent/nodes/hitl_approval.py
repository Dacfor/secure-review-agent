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
    """Requests human approval to generate code fixes, checking for timeouts."""
    interrupt_id = f"hitl:{ctx.node_path}"
    
    # Store initial hitl start time in node state to check for timeouts later
    start_time_key = f"hitl_start_time:{ctx.node_path}"
    if start_time_key not in ctx.state:
        ctx.state[start_time_key] = time.time()
        
    user_input = ctx.resume_inputs.get(interrupt_id)
    
    # Calculate elapsed time
    elapsed = time.time() - ctx.state[start_time_key]
    
    # Check if timeout has expired or if we are resuming after timeout
    is_timeout = elapsed > HITL_TIMEOUT_SECONDS or (
        user_input is None and start_time_key in ctx.state and interrupt_id in ctx.resume_inputs
    )
    
    if user_input is None and not is_timeout:
        # Generate display info for the human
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

    # Process final choice on resume/timeout
    decision = "timeout" if is_timeout else str(user_input).strip().lower()
    
    if decision == "yes":
        yield HitlDecision(approved_by_human=True, escalated=False)
    elif decision == "escalate":
        yield HitlDecision(approved_by_human=False, escalated=True)
    else:  # "no", "timeout", or anything else
        yield HitlDecision(approved_by_human=False, escalated=False)


# Exported ADK Node
hitl_approval = node(run_hitl_approval, name="hitl_approval", rerun_on_resume=True)
