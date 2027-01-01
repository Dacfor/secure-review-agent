"""
mcp_server.py — Model Context Protocol (MCP) server for SecureReview Agent.

Exposes the SecureReview Agent workflow graph as a single tool to any MCP
client, over stdio (FastMCP).

The server never approves a fix on its own. When the graph pauses for human
approval, the question is forwarded to the person using the MCP client through
MCP elicitation. If the client cannot ask (or the person declines), the answer
is "no" and the report contains the findings without a generated fix.
"""

import json
import logging
import os
import uuid

from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types
from mcp.server.fastmcp import Context, FastMCP
from pydantic import BaseModel, Field, ValidationError

from agent.config import ALLOWED_EXTENSIONS
from agent.graph import workflow
from agent.schemas import InputRequest

logger = logging.getLogger("secure_review_agent.mcp_server")

# Initialize FastMCP server
mcp = FastMCP("secure-review-agent")

# One review pauses at most once; anything beyond this means something is wrong.
MAX_APPROVAL_ROUNDS = 3
NOT_ANALYZED = "No conclusion about the security of this file can be drawn."


class FixApproval(BaseModel):
    """What the MCP client is asked to collect from its user."""

    decision: str = Field(description="Type 'yes', 'no' or 'escalate'")


async def ask_human(ctx: Context | None, question: str) -> str:
    """Forward the approval question to the human behind the MCP client.

    Fails closed: without a client that can ask, or without an explicit
    accepted answer, the decision is "no".
    """
    if ctx is None:
        return "no"
    try:
        result = await ctx.elicit(message=question, schema=FixApproval)
    except Exception as e:
        logger.info("MCP client could not ask the user (%s); declining fix generation", type(e).__name__)
        return "no"
    if result.action != "accept":
        return "no"
    return result.data.decision


@mcp.tool()
async def review_code_repository(
    repo_url: str,
    file_path: str,
    requester_id: str = "mcp-client",
    ctx: Context | None = None,
) -> str:
    """Review one source file of a GitHub repository for security vulnerabilities.

    Returns a Markdown report. A fix is generated only if the user of the MCP
    client approves it when asked; otherwise the report lists the findings only.

    Args:
        repo_url: https://github.com/<owner>/<repo> (use 'https://github.com/local-mock/test' for the offline demo)
        file_path: Repository-relative path of the file to review (e.g. 'src/app.py')
        requester_id: Identifier of the requester shown in the report (defaults to 'mcp-client')
    """
    # 1. Validate the request before any workflow code runs
    try:
        request = InputRequest(repo_url=repo_url, file_path=file_path, requester_id=requester_id)
    except ValidationError as e:
        fields = ", ".join(sorted({str(err["loc"][0]) for err in e.errors() if err["loc"]}))
        return f"Invalid request: check {fields or 'the arguments'}. {NOT_ANALYZED}"
    extension = os.path.splitext(request.file_path)[1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        return f"Invalid request: only {', '.join(ALLOWED_EXTENSIONS)} files can be reviewed. {NOT_ANALYZED}"

    # The values come from the client: %r keeps a crafted newline from forging log lines.
    logger.info("MCP review requested: repo_url=%r file_path=%r", str(request.repo_url), request.file_path)

    # 2. Set up an ADK runner with a private in-memory session for this call
    runner = Runner(
        node=workflow,
        app_name="secure_review_workflow",
        session_service=InMemorySessionService(),
        auto_create_session=True,
    )
    session_id = f"mcp-session-{uuid.uuid4()}"
    new_message = types.Content(
        role="user",
        parts=[types.Part.from_text(text=request.model_dump_json())],
    )

    invocation_id = None
    final_report = None

    # 3. Run the graph; each loop iteration is one stretch between human answers
    try:
        for _ in range(MAX_APPROVAL_ROUNDS):
            interrupt_id = None
            question = ""

            async for event in runner.run_async(
                user_id="mcp-user",
                session_id=session_id,
                new_message=new_message,
                invocation_id=invocation_id,
            ):
                node_path = event.node_info.path if event.node_info else None
                # Node outputs are not logged: code_fetcher's output is the raw,
                # not yet redacted source file.
                logger.info("Workflow event from %s", node_path)

                # The graph paused on hitl_approval and is waiting for a human
                for part in event.content.parts if event.content and event.content.parts else []:
                    call = part.function_call
                    if call and call.name == "adk_request_input":
                        interrupt_id = call.id
                        invocation_id = event.invocation_id
                        question = str((call.args or {}).get("message", ""))

                # The final Markdown report is the output of the report_writer node
                if _is_report_writer(node_path) and isinstance(event.output, str):
                    final_report = event.output

            if interrupt_id is None:
                break

            decision = await ask_human(ctx, question)
            logger.info("Human approval step answered: approved=%s", decision.strip().lower() == "yes")
            new_message = types.Content(
                role="user",
                parts=[
                    types.Part(
                        function_response=types.FunctionResponse(
                            name="hitl_response",
                            id=interrupt_id,
                            response={"result": decision},
                        )
                    )
                ],
            )
    except Exception as e:
        # Details stay in the server log; the client gets no internals.
        logger.error("Workflow failed: %s", type(e).__name__)
        return f"Review failed: internal error ({type(e).__name__}). {NOT_ANALYZED}"

    if final_report:
        return final_report
    return f"Review failed: the workflow did not produce a report. {NOT_ANALYZED}"


def _is_report_writer(node_path: object) -> bool:
    """True for a path such as 'secure_review_workflow@1/report_writer@1'."""
    if not isinstance(node_path, str):
        return False
    return node_path.rsplit("/", 1)[-1].split("@")[0] == "report_writer"


if __name__ == "__main__":
    # stdout carries the MCP protocol, so logs go to stderr
    logging.basicConfig(level=logging.INFO)
    mcp.run()
