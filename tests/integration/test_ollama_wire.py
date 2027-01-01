"""What actually leaves the process when the model is "local".

The real graph and the real LiteLLM client talk to a stand-in HTTP server that
speaks just enough of the Ollama API. This checks the wiring, not the model:
no Gemma is involved and nothing here says how well a real model answers.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import agent.nodes.fix_generator as fix_generator
import agent.nodes.llm_analyzer as llm_analyzer
from agent.config import OLLAMA_PROVIDER
from tests.integration.harness import run_review

pytest.importorskip("litellm")

ANALYSIS = '{"vuln_type": "HARDCODED_SECRET", "cvss_score": 8.5, "line_numbers": [1], "description": "Hardcoded key"}'


class _FakeOllama(BaseHTTPRequestHandler):
    requests: list[tuple[str, dict]] = []

    def log_message(self, *args):  # keep test output quiet
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.requests.append((self.path, body))
        is_fix = "refactoring expert" in json.dumps(body)
        text = "# FIX: read the key from the environment" if is_fix else ANALYSIS
        reply = {"model": body.get("model"), "done": True, "done_reason": "stop",
                 "message": {"role": "assistant", "content": text}}
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def fake_ollama(monkeypatch):
    _FakeOllama.requests = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeOllama)  # port 0: any free port
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("OLLAMA_API_BASE", f"http://127.0.0.1:{server.server_port}")
    model = f"{OLLAMA_PROVIDER}/test-model"
    monkeypatch.setattr(llm_analyzer.analyzer_agent, "model", model)
    monkeypatch.setattr(fix_generator.fix_agent, "model", model)
    yield _FakeOllama
    server.shutdown()
    server.server_close()


@pytest.mark.asyncio
async def test_only_redacted_code_is_sent_and_instructions_travel_in_the_system_role(fake_ollama):
    run = await run_review("secret.py", answers=("yes",))

    chats = [body for path, body in fake_ollama.requests if path == "/api/chat"]
    assert len(chats) == 2, "one request for the analysis, one for the fix"

    everything_sent = json.dumps([body for _, body in fake_ollama.requests])
    assert "sk-proj-abc123xyz789" not in everything_sent
    assert "[REDACTED_SECRET]" in everything_sent

    for chat in chats:
        roles = [message["role"] for message in chat["messages"]]
        assert roles == ["system", "user"]
        system, user = chat["messages"]
        # The code under review is only ever in the user message.
        assert "API_KEY" not in system["content"]
        assert "API_KEY" in user["content"]

    assert "Generated Fix" in run.report
    assert "# FIX: read the key from the environment" in run.report
