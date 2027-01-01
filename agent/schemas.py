import re
from pydantic import BaseModel, Field, HttpUrl, field_validator
from typing import Literal

MAX_DESCRIPTION_LENGTH = 1000


class InputRequest(BaseModel):
    repo_url: HttpUrl
    file_path: str = Field(min_length=1, max_length=1024)
    # Shown in the report and in the logs: a short identifier, not free text.
    requester_id: str = Field(pattern=r"^[A-Za-z0-9._@-]{1,64}$")


class CodePayload(BaseModel):
    raw_code: str
    file_extension: str
    char_count: int
    error_flag: bool = False
    error_message: str = ""


class ScreenedPayload(BaseModel):
    sanitized_code: str
    pii_found: bool
    injection_detected: bool
    blocked: bool
    # Set when the file could not be fetched: there is nothing to analyze.
    error_message: str = ""


class AnalysisResult(BaseModel):
    """One finding. Built from LLM output, so every field is untrusted input."""

    vuln_type: str
    # A score outside 0-10 (or NaN, which compares False with every threshold)
    # is rejected: it would otherwise be routed as LOW and skip human review.
    cvss_score: float = Field(ge=0.0, le=10.0, allow_inf_nan=False)
    line_numbers: list[int] = Field(max_length=500)
    description: str

    @field_validator("vuln_type")
    @classmethod
    def _normalize_vuln_type(cls, value: str) -> str:
        """Reduce the label to A-Z, 0-9 and underscores (e.g. 'SQL Injection' -> 'SQL_INJECTION')."""
        label = re.sub(r"[^A-Z0-9]+", "_", value.upper()).strip("_")[:64]
        if not label:
            raise ValueError("vuln_type must contain letters or digits")
        return label

    @field_validator("description")
    @classmethod
    def _bound_description(cls, value: str) -> str:
        """Single line, bounded length: the text is shown to the reviewer and in the report."""
        return " ".join(value.split())[:MAX_DESCRIPTION_LENGTH]


class ReviewReport(BaseModel):
    # UNKNOWN means the file was never analyzed (see error_message).
    severity: Literal["LOW", "MEDIUM", "CRITICAL", "UNKNOWN"]
    findings: list[AnalysisResult]
    fix_suggestion: str
    # The reviewer said yes to *generating* a fix; the fix itself is not reviewed.
    approved_by_human: bool
    # False when the review never reached the approval step (LOW, blocked, not analyzed).
    approval_requested: bool = False
    security_event: bool = False
    escalated: bool = False
    error_message: str = ""


class HitlDecision(BaseModel):
    approved_by_human: bool
    escalated: bool
