"""
mcp_server.py — Model Context Protocol (MCP) server for SecureReview Agent.

Exposes the SecureReview Agent workflow graph as a tool to any MCP client.
Uses FastMCP to handle stdio communication.
"""

import json
import logging
import uuid
from typing import Any
from mcp.server.fastmcp import FastMCP
from google.genai import types
from google.adk.runners import Runner
from google.adk.cli.utils.service_factory import create_session_service_from_options
from agent.graph import workflow

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("secure_review_agent.mcp_server")

# Initialize FastMCP server
mcp = FastMCP("secure-review-agent")


@mcp.tool()
async def review_code_repository(
    repo_url: str, file_path: str, requester_id: str = "mcp-client"
) -> str:
    """Exposes SecureReview Agent to review code files for security vulnerabilities.

    Args:
        repo_url: The GitHub repository URL (use 'https://github.com/local-mock/test' for local testing)
        file_path: The file path to fetch and review (e.g. 'sql.py', 'secret.py')
        requester_id: Identifier of the requester (defaults to 'mcp-client')
    """
    # The values come from the client: %r keeps a crafted newline from forging log lines.
    logger.info("MCP review requested: repo_url=%r file_path=%r", repo_url, file_path)

    # 1. Setup ADK runner with in-memory session database
    session_service = create_session_service_from_options(
        base_dir=".",
        session_service_uri="memory://",
    )
    runner = Runner(
        node=workflow,
        app_name="secure_review_workflow",
        session_service=session_service,
        auto_create_session=True,
    )

    session_id = f"mcp-session-{uuid.uuid4()}"
    user_id = "mcp-user"

    # Assemble initial input request payload
    input_data = {
        "repo_url": repo_url,
        "file_path": file_path,
        "requester_id": requester_id,
    }
    
    new_message = types.Content(
        role="user",
        parts=[types.Part.from_text(text=json.dumps(input_data))]
    )

    invocation_id = None
    final_report = None

    # 2. Main execution loop (handles graph pauses/HITL)
    while True:
        interrupted = False
        interrupt_id = None

        logger.info("Executing workflow step...")
        async for event in runner.run_async(
            user_id=user_id,
            session_id=session_id,
            new_message=new_message,
            invocation_id=invocation_id,
        ):
            # Node outputs are not logged: code_fetcher's output is the raw,
            # not yet redacted source file.
            logger.info("Workflow event from %s", event.node_info.path if event.node_info else None)


            # If the node is waiting for human input (HITL interruption)
            is_interrupted = False
            if event.content and event.content.parts:
                for p in event.content.parts:
                    if p.function_call and p.function_call.name == "adk_request_input":
                        is_interrupted = True
                        interrupt_id = p.function_call.id
                        break
            
            if is_interrupted:
                logger.info(f"HITL Interruption detected: {interrupt_id}")
                interrupted = True
                invocation_id = event.invocation_id
                break

            # Capture the final Markdown report output by the report_writer node
            if event.output and isinstance(event.output, str) and "SecureReview Report" in event.output:
                final_report = event.output

        if not interrupted:
            break

        # Auto-approve the fix generation to continue the workflow under MCP
        logger.info("Automatically approving HITL fix request...")
        new_message = types.Content(
            role="user",
            parts=[
                types.Part(
                    function_response=types.FunctionResponse(
                        name="hitl_response",
                        id=interrupt_id,
                        response={"result": "yes"},
                    )
                )
            ],
        )

    if final_report:
        return final_report
    else:
        return "SecureReview Agent completed execution, but did not generate a report."


if __name__ == "__main__":
    mcp.run()
