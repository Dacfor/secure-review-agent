"""Manual end-to-end check with the real model. Not part of the automated tests.

Runs the built-in demo files (see agent/demo_fixtures.py) through the whole
graph using the model configured in .env, so Ollama must be running and the
model pulled. When a finding needs approval, the question is asked here on
the terminal, exactly as the playground would ask it.

Usage (from the repository root):
    python scripts/live_check.py                 # clean.py, sql.py, injection.py
    python scripts/live_check.py secret.py xss.py
"""

import asyncio
import json
import os
import sys

sys.path.insert(0, os.getcwd())

from google.adk.runners import Runner  # noqa: E402
from google.adk.sessions import InMemorySessionService  # noqa: E402
from google.genai import types  # noqa: E402

from agent.config import MODEL_NAME  # noqa: E402
from agent.demo_fixtures import DEMO_OWNER  # noqa: E402
from agent.graph import workflow  # noqa: E402

DEFAULT_FILES = ["clean.py", "sql.py", "injection.py"]


async def review(file_path: str) -> str | None:
    """Runs one review, asking on the terminal whenever the graph pauses for approval."""
    runner = Runner(
        node=workflow,
        app_name="secure_review_live_check",
        session_service=InMemorySessionService(),
        auto_create_session=True,
    )
    request = {
        "repo_url": f"https://github.com/{DEMO_OWNER}/test",
        "file_path": file_path,
        "requester_id": "live-check",
    }
    message = types.Content(role="user", parts=[types.Part.from_text(text=json.dumps(request))])
    invocation_id = None
    report = None

    while True:
        question = None
        async for event in runner.run_async(
            user_id="live-check", session_id=file_path, new_message=message, invocation_id=invocation_id
        ):
            for part in (event.content.parts if event.content and event.content.parts else []):
                call = part.function_call
                if call and call.name == "adk_request_input":
                    question = call
                    invocation_id = event.invocation_id
            if isinstance(event.output, str) and "SecureReview Report" in event.output:
                report = event.output

        if question is None:
            return report

        print((question.args or {}).get("message", ""))
        answer = input("> ").strip()
        message = types.Content(
            role="user",
            parts=[
                types.Part(
                    function_response=types.FunctionResponse(
                        name="hitl_response", id=question.id, response={"result": answer}
                    )
                )
            ],
        )


async def main(files: list[str]) -> None:
    print(f"Model: {MODEL_NAME}")
    for file_path in files:
        print("=" * 70)
        print(f"Reviewing demo file: {file_path}")
        print("=" * 70)
        report = await review(file_path)
        print(report or "No report was produced.")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # emoji in the report on Windows consoles
    asyncio.run(main(sys.argv[1:] or DEFAULT_FILES))
