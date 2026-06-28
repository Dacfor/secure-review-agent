from pydantic import BaseModel, HttpUrl
from typing import Literal


class InputRequest(BaseModel):
    repo_url: HttpUrl
    file_path: str
    requester_id: str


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


class AnalysisResult(BaseModel):
    vuln_type: str
    cvss_score: float
    line_numbers: list[int]
    description: str


class ReviewReport(BaseModel):
    severity: Literal["LOW", "MEDIUM", "CRITICAL"]
    findings: list[AnalysisResult]
    fix_suggestion: str
    approved_by_human: bool
    security_event: bool = False
    escalated: bool = False


class HitlDecision(BaseModel):
    approved_by_human: bool
    escalated: bool

