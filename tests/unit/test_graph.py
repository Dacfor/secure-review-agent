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


# --- The two gates: screening before any model, a human "yes" before any fix ---
# These tests read the edges of the compiled graph, so rewiring it by mistake
# (an extra edge into a model node, a missing route) fails here.

def _edges() -> set[tuple[str, str, tuple[str, ...]]]:
    """Every edge as (from, to, routes); an unconditional edge has no routes."""
    result = set()
    for edge in workflow.graph.edges:
        routes = edge.route
        if routes is None:
            routes = ()
        elif isinstance(routes, str):
            routes = (routes,)
        result.add((edge.from_node.name, edge.to_node.name, tuple(sorted(routes))))
    return result


def _edges_into(node_name: str) -> set[tuple[str, tuple[str, ...]]]:
    return {(src, routes) for src, dst, routes in _edges() if dst == node_name}


def test_graph_has_exactly_the_eight_documented_nodes():
    names = sorted(node.name for node in workflow.graph.nodes if node.name != "__START__")
    assert names == sorted([
        "input_validator", "code_fetcher", "security_screen", "llm_analyzer",
        "severity_router", "hitl_approval", "fix_generator", "report_writer",
    ])


def test_analyzer_is_reachable_only_through_a_passed_security_screen():
    assert _edges_into("llm_analyzer") == {("security_screen", ("OK",))}
    assert _edges_into("security_screen") == {("code_fetcher", ())}


def test_fix_generator_is_reachable_only_through_a_human_yes():
    assert _edges_into("fix_generator") == {("hitl_approval", ("YES",))}
    assert _edges_into("hitl_approval") == {("severity_router", ("CRITICAL", "MEDIUM"))}
    assert _edges_into("severity_router") == {("llm_analyzer", ())}


def test_every_other_route_ends_in_the_report():
    assert _edges_into("report_writer") == {
        ("security_screen", ("BLOCKED", "ERROR")),
        ("severity_router", ("LOW", "MANUAL_REVIEW")),
        ("hitl_approval", ("NO",)),
        ("fix_generator", ()),
    }
    assert not any(src == "report_writer" for src, _, _ in _edges()), "the report is the last step"
