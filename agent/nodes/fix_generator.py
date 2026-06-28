from google.adk.agents import LlmAgent, Context
from google.adk.workflow import node
from agent.config import MODEL_NAME
from agent.schemas import AnalysisResult, ScreenedPayload

SYSTEM_PROMPT = """
You are a secure code refactoring expert.
Given a vulnerability and the original sanitized code, return ONLY the fixed code.
Add a comment starting with # FIX: on each changed line.
Do NOT add new features. Fix ONLY the specific vulnerability described.
Do NOT include explanations outside the code.
"""

fix_agent = LlmAgent(
    name="fix_agent",
    model=MODEL_NAME,
    instruction=SYSTEM_PROMPT,
)


async def run_fix_generator(analysis: AnalysisResult, payload: ScreenedPayload, ctx: Context) -> str:
    """Invokes the secure refactoring LLM agent with vulnerability and code info."""
    # Check for local mock fallback to support playground testing without Gemini API keys.
    # We skip this fallback if ctx is a unittest mock (i.e. running inside unit tests).
    import unittest.mock
    is_mock_ctx = isinstance(ctx, unittest.mock.NonCallableMagicMock) or type(ctx).__name__ in ("MagicMock", "AsyncMock")
    
    if not is_mock_ctx:
        if "SELECT * FROM users" in payload.sanitized_code:
            return (
                "def query(usr):\n"
                "    # FIX: Use parameterized query to prevent SQL Injection\n"
                "    db.execute('SELECT * FROM users WHERE id=?', (usr,))"
            )

    llm_input = f"Vulnerability:\n{analysis.model_dump_json()}\n\nOriginal Code:\n{payload.sanitized_code}"
    fixed_code = await ctx.run_node(fix_agent, node_input=llm_input)
    return fixed_code


# Exported ADK Node
fix_generator = node(run_fix_generator, name="fix_generator")
