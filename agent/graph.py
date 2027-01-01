import os
from typing import Any
from google.adk.agents import Context
from google.adk.workflow import Workflow, Edge, START, node
from agent.config import ALLOWED_EXTENSIONS, get_severity
from agent.schemas import (
    InputRequest,
    CodePayload,
    ScreenedPayload,
    AnalysisResult,
    HitlDecision,
    ReviewReport,
)
from agent.nodes.code_fetcher import fetch_code
from agent.nodes.security_screen import run_security_screen
from agent.nodes.llm_analyzer import run_llm_analyzer
from agent.nodes.hitl_approval import run_hitl_approval
from agent.nodes.fix_generator import run_fix_generator
from agent.nodes.report_writer import format_report


def severity_router(cvss_score: float) -> str:
    """Pure Python severity routing — no LLM."""
    return get_severity(cvss_score)


# State written by one review. A session (one playground chat) can run many
# reviews, so every key is cleared when a new request starts.
PER_REVIEW_STATE_KEYS = (
    "screened_payload",
    "analysis_result",
    "hitl_decision",
    "fixed_code",
    "review_report",
)


# --- Workflow Graph Nodes ---

@node(name="input_validator")
def input_validator_node(node_input: InputRequest, ctx: Context) -> InputRequest:
    """Validates the input request file extension."""
    ext = os.path.splitext(node_input.file_path)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Extension '{ext}' not allowed. Allowed: {ALLOWED_EXTENSIONS}")
    # Start from a clean slate: an approval or a fix from a previous review in
    # the same session must never be attributed to this file.
    for key in PER_REVIEW_STATE_KEYS:
        ctx.state[key] = None
    ctx.state["requester_id"] = node_input.requester_id
    return node_input


@node(name="code_fetcher")
def code_fetcher_node(node_input: InputRequest) -> CodePayload:
    """Fetches code from GitHub REST API."""
    return fetch_code(node_input)


@node(name="security_screen")
def security_screen_node(node_input: CodePayload, ctx: Context) -> ScreenedPayload:
    """Performs static screening on the fetched code."""
    res = run_security_screen(node_input)
    ctx.state["screened_payload"] = res.model_dump()
    if res.error_message:
        ctx.route = "ERROR"
    elif res.blocked:
        ctx.route = "BLOCKED"
    else:
        ctx.route = "OK"
    return res


@node(name="llm_analyzer", rerun_on_resume=True)
async def llm_analyzer_node(node_input: ScreenedPayload, ctx: Context) -> AnalysisResult:
    """Analyzes the code for security vulnerabilities using local LLM."""
    res = await run_llm_analyzer(node_input, ctx)
    ctx.state["analysis_result"] = res.model_dump()
    return res


# Results for which a fix must not be generated, whatever a reviewer answers:
#   PARSE_ERROR               the analysis failed, there is no finding to fix;
#   PROMPT_INJECTION_IN_CODE  the analyzer reported instructions hidden in the
#                             code, so that code is not handed to a second model.
# They go straight to the report, which tells the reader to review by hand.
NO_FIX_VULN_TYPES = frozenset({"PARSE_ERROR", "PROMPT_INJECTION_IN_CODE"})


@node(name="severity_router")
def severity_router_node(node_input: AnalysisResult, ctx: Context) -> str:
    """Routes execution based on vulnerability CVSS severity."""
    if node_input.vuln_type in NO_FIX_VULN_TYPES:
        ctx.route = "MANUAL_REVIEW"
        return "MANUAL_REVIEW"
    sev = severity_router(node_input.cvss_score)
    ctx.route = sev
    return sev


@node(name="hitl_approval", rerun_on_resume=True)
async def hitl_approval_node(node_input: Any, ctx: Context):
    """Prompts human reviewer for fix generation approval."""
    # Retrieve analysis result from state
    analysis_dict = ctx.state["analysis_result"]
    analysis = AnalysisResult.model_validate(analysis_dict)

    async for val in run_hitl_approval(analysis, ctx):
        if isinstance(val, HitlDecision):
            ctx.state["hitl_decision"] = val.model_dump()
            ctx.route = "YES" if val.approved_by_human else "NO"
        yield val


@node(name="fix_generator", rerun_on_resume=True)
async def fix_generator_node(node_input: Any, ctx: Context) -> str:
    """Generates a secure refactored code patch."""
    screened = ScreenedPayload.model_validate(ctx.state["screened_payload"])
    analysis = AnalysisResult.model_validate(ctx.state["analysis_result"])
    res = await run_fix_generator(analysis, screened, ctx)
    ctx.state["fixed_code"] = res
    return res


@node(name="report_writer")
def report_writer_node(ctx: Context) -> str:
    """Compiles all findings and fixes into a formatted Markdown report."""
    screened = ScreenedPayload.model_validate(ctx.state["screened_payload"])
    requester_id = ctx.state.get("requester_id", "unknown")

    if screened.error_message:
        # The file was never fetched, so it was never analyzed. Report that
        # explicitly instead of a severity the pipeline did not establish.
        report = ReviewReport(
            severity="UNKNOWN",
            findings=[],
            fix_suggestion="",
            approved_by_human=False,
            security_event=False,
            escalated=False,
            error_message=screened.error_message,
        )
        ctx.state["review_report"] = report.model_dump()
        return format_report(report, requester_id=requester_id)

    if screened.blocked:
        # Prompt injection detected in static screen
        finding = AnalysisResult(
            vuln_type="PROMPT_INJECTION",
            cvss_score=9.9,
            line_numbers=[],
            description="Prompt injection blocked during security screen"
        )
        report = ReviewReport(
            severity="CRITICAL",
            findings=[finding],
            fix_suggestion="",
            approved_by_human=False,
            security_event=True,
            escalated=False
        )
        ctx.state["review_report"] = report.model_dump()
        return format_report(report, requester_id=requester_id)

    analysis = AnalysisResult.model_validate(ctx.state["analysis_result"])
    findings = [analysis]

    severity = severity_router(analysis.cvss_score)

    decision_dict = ctx.state.get("hitl_decision")
    if decision_dict:
        decision = HitlDecision.model_validate(decision_dict)
        approved = decision.approved_by_human
        escalated = decision.escalated
        approval_requested = True
    else:
        approved = False
        escalated = False
        approval_requested = False

    fix_suggestion = ctx.state.get("fixed_code") or ""

    security_event = severity == "CRITICAL" or analysis.vuln_type == "PROMPT_INJECTION_IN_CODE"

    report = ReviewReport(
        severity=severity,
        findings=findings,
        fix_suggestion=fix_suggestion,
        approved_by_human=approved,
        approval_requested=approval_requested,
        security_event=security_event,
        escalated=escalated
    )
    ctx.state["review_report"] = report.model_dump()
    return format_report(report, requester_id=requester_id)


# --- Workflow Graph Definition ---

edges = [
    # Start and fetch code, then screen
    (START, input_validator_node, code_fetcher_node, security_screen_node),

    # Conditional branch from security screen: only screened code reaches the LLM
    Edge(from_node=security_screen_node, to_node=report_writer_node, route=["BLOCKED", "ERROR"]),
    Edge(from_node=security_screen_node, to_node=llm_analyzer_node, route="OK"),

    # Run analyzer, then route based on severity
    (llm_analyzer_node, severity_router_node),

    # Conditional branch from severity router using Edge object to support multiple routes
    Edge(from_node=severity_router_node, to_node=report_writer_node, route=["LOW", "MANUAL_REVIEW"]),
    Edge(from_node=severity_router_node, to_node=hitl_approval_node, route=["MEDIUM", "CRITICAL"]),

    # Conditional branch from human approval
    (hitl_approval_node, {
        "YES": fix_generator_node,
        "NO": report_writer_node
    }),

    # Finalize path from fix generator
    (fix_generator_node, report_writer_node)
]

# Compiled ADK 2.0 Workflow
workflow = Workflow(
    name="secure_review_workflow",
    edges=edges
)
