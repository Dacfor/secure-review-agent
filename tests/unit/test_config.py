import math

import pytest

from agent.config import env_flag, env_seconds, get_severity, is_loopback_url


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


# --- USE_LOCAL_MODEL: a typo must not silently select the cloud model ---

@pytest.mark.parametrize("raw, expected", [
    ("true", True), ("TRUE", True), ("1", True), (" yes ", True),
    ("false", False), ("False", False), ("0", False), ("no", False),
])
def test_env_flag_accepts_clear_values(monkeypatch, raw, expected):
    monkeypatch.setenv("USE_LOCAL_MODEL", raw)
    assert env_flag("USE_LOCAL_MODEL", default=True) is expected


@pytest.mark.parametrize("default", [True, False])
def test_env_flag_uses_default_when_unset_or_empty(monkeypatch, default):
    monkeypatch.delenv("USE_LOCAL_MODEL", raising=False)
    assert env_flag("USE_LOCAL_MODEL", default=default) is default
    monkeypatch.setenv("USE_LOCAL_MODEL", "")
    assert env_flag("USE_LOCAL_MODEL", default=default) is default


@pytest.mark.parametrize("raw", ["ture", "on", "local", "flase", "2"])
def test_env_flag_rejects_anything_else(monkeypatch, raw):
    """'ture' used to mean 'not true', i.e. send the code to the Gemini API."""
    monkeypatch.setenv("USE_LOCAL_MODEL", raw)
    with pytest.raises(ValueError, match="USE_LOCAL_MODEL"):
        env_flag("USE_LOCAL_MODEL", default=True)


# --- "Local" is claimed only for a model on this machine ---

@pytest.mark.parametrize("url", [
    "http://localhost:11434", "http://127.0.0.1:11434", "http://127.0.1.1:11434", "http://[::1]:11434",
    "http://LOCALHOST:11434",
])
def test_loopback_urls_are_local(url):
    assert is_loopback_url(url) is True


@pytest.mark.parametrize("url", [
    "http://192.168.1.20:11434", "https://ollama.example.com", "http://localhost.example.com:11434",
    "http://127.example.com", "", None, "not a url",
])
def test_other_urls_are_not_local(url):
    assert is_loopback_url(url) is False


# --- HITL_TIMEOUT_SECONDS ---

def test_env_seconds_reads_the_value(monkeypatch):
    monkeypatch.setenv("HITL_TIMEOUT_SECONDS", "60")
    assert env_seconds("HITL_TIMEOUT_SECONDS", default=300) == 60


def test_env_seconds_uses_default_when_unset(monkeypatch):
    monkeypatch.delenv("HITL_TIMEOUT_SECONDS", raising=False)
    assert env_seconds("HITL_TIMEOUT_SECONDS", default=300) == 300


@pytest.mark.parametrize("raw", ["0", "-5", "5m", "1.5", "never"])
def test_env_seconds_rejects_values_that_would_disable_or_break_the_timeout(monkeypatch, raw):
    monkeypatch.setenv("HITL_TIMEOUT_SECONDS", raw)
    with pytest.raises(ValueError, match="HITL_TIMEOUT_SECONDS"):
        env_seconds("HITL_TIMEOUT_SECONDS", default=300)
