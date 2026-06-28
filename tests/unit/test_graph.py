import pytest
from agent.graph import workflow


def test_workflow_compilation():
    """Verify that the workflow compiles and contains all expected nodes."""
    assert workflow is not None
    assert workflow.name == "secure_review_workflow"
    
    node_names = {node.name for node in workflow.graph.nodes}
    expected_nodes = {
        "input_validator",
        "code_fetcher",
        "security_screen",
        "llm_analyzer",
        "severity_router",
        "hitl_approval",
        "fix_generator",
        "report_writer"
    }
    for name in expected_nodes:
        assert name in node_names


def test_workflow_topology_validation():
    """Run ADK 2.0's native graph validator to prove correctness of wiring and routing."""
    assert workflow.graph is not None
    
    # This validates: duplicate node names, reachability from START, duplicate edges,
    # default routes, cycles, schema matching, and chat agent wiring constraints.
    try:
        workflow.graph.validate_graph()
    except Exception as e:
        pytest.fail(f"Graph validation failed: {e}")
