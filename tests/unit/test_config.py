import math

import pytest

from agent.config import get_severity


@pytest.mark.parametrize("score, expected", [
    (0.0, "LOW"),
    (3.9, "LOW"),
    (4.0, "MEDIUM"),
    (6.9, "MEDIUM"),
    (7.0, "CRITICAL"),
    (10.0, "CRITICAL"),
])
def test_severity_thresholds(score, expected):
    assert get_severity(score) == expected


@pytest.mark.parametrize("score", [math.nan, math.inf, -math.inf, -0.1, 10.1])
def test_invalid_scores_fail_closed(score):
    """A score that is not in 0-10 must never be routed as LOW."""
    assert get_severity(score) == "CRITICAL"
