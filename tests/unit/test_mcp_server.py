import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from agent.mcp_server import review_code_repository


@pytest.mark.asyncio
async def test_review_code_repository_success():
    # Mock Runner and create_session_service_from_options
    mock_runner = MagicMock()
    mock_event = MagicMock()
    mock_event.author = "agent"
    mock_event.interrupted = False
    mock_event.output = "# SecureReview Report\nMock content"
    
    async def mock_run_async(*args, **kwargs):
        yield mock_event
        
    mock_runner.run_async = mock_run_async
    
    with patch("agent.mcp_server.Runner", return_value=mock_runner), \
         patch("agent.mcp_server.create_session_service_from_options"):
        
        res = await review_code_repository("https://github.com/local-mock/test", "clean.py", "test-requester")
        assert "# SecureReview Report" in res
        assert "Mock content" in res
