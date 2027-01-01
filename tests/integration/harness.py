"""Helpers to run the real workflow graph without Ollama or the network.

The graph, the ADK Runner and the session service are the real ones. Only the
two model objects are replaced by ``FakeLlm``, which records every request it
receives, so a test can assert exactly what reached (or did not reach) a model.
"""

import json
from dataclasses import dataclass, field

from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_response import LlmResponse
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types
from pydantic import Field

from agent.graph import workflow

MOCK_REPO = "https://github.com/local-mock/test"


class FakeLlm(BaseLlm):
    """Stands in for Gemma: returns a canned reply and records what it was sent."""

    reply: str = ""
    prompts: list[str] = Field(default_factory=list)

    async def generate_content_async(self, llm_request, stream=False):
        text = "\n".join(
            part.text or ""
            for content in llm_request.contents
            for part in (content.parts or [])
        )
        self.prompts.append(text)
        yield LlmResponse(
            content=types.Content(role="model", parts=[types.Part.from_text(text=self.reply)])
        )


@dataclass
class ReviewRun:
    report: str | None = None
    hitl_prompts: list[str] = field(default_factory=list)
    visited: list[str] = field(default_factory=list)


def new_runner() -> Runner:
    return Runner(
        node=workflow,
        app_name="secure_review_test",
        session_service=InMemorySessionService(),
        auto_create_session=True,
    )


async def run_review(
    file_path: str,
    repo_url: str = MOCK_REPO,
    requester_id: str = "tester",
    answers: tuple[str, ...] = (),
    runner: Runner | None = None,
    session_id: str = "session-1",
) -> ReviewRun:
    """Drive one review to completion, answering HITL prompts from ``answers``."""
    runner = runner or new_runner()
    pending_answers = list(answers)
    result = ReviewRun()

    request = {"repo_url": repo_url, "file_path": file_path, "requester_id": requester_id}
    message = types.Content(role="user", parts=[types.Part.from_text(text=json.dumps(request))])
    invocation_id = None

    while True:
        interrupt_id = None
        async for event in runner.run_async(
            user_id="test-user",
            session_id=session_id,
            new_message=message,
            invocation_id=invocation_id,
        ):
            if event.node_info and event.node_info.path:
                node_name = event.node_info.path.rsplit("/", 1)[-1].split("@")[0]
                if not result.visited or result.visited[-1] != node_name:
                    result.visited.append(node_name)
            for part in (event.content.parts if event.content and event.content.parts else []):
                call = part.function_call
                if call and call.name == "adk_request_input":
                    interrupt_id = call.id
                    invocation_id = event.invocation_id
                    result.hitl_prompts.append(str((call.args or {}).get("message", "")))
            if isinstance(event.output, str) and "SecureReview Report" in event.output:
                result.report = event.output

        if interrupt_id is None:
            return result

        assert pending_answers, "workflow asked for human input but the test gave no answer"
        message = types.Content(
            role="user",
            parts=[
                types.Part(
                    function_response=types.FunctionResponse(
                        name="hitl_response",
                        id=interrupt_id,
                        response={"result": pending_answers.pop(0)},
                    )
                )
            ],
        )
