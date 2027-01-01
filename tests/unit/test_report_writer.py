"""
test_report_writer.py — Unit tests for agent/nodes/report_writer.py

Tests cover:
1. Clean code (LOW severity, no findings)
2. CRITICAL severity with approved fix
3. Blocked prompt injection (security_event=True)
4. Escalated review
5. MEDIUM severity with unapproved fix suggestion
6. Footer always present
"""

import pytest
from agent.schemas import AnalysisResult, ReviewReport
from agent.nodes.report_writer import format_report


# ── Fixtures ──────────────────────────────────────────────────────────


def _clean_report() -> ReviewReport:
    """LOW severity, no vulnerabilities found."""
    return ReviewReport(
        severity="LOW",
        findings=[
            AnalysisResult(
                vuln_type="NONE",
                cvss_score=0.0,
                line_numbers=[],
                description="Clean code",
            )
        ],
        fix_suggestion="",
        approved_by_human=False,
        security_event=False,
        escalated=False,
    )


def _critical_approved_report() -> ReviewReport:
    """CRITICAL severity with an approved fix."""
    return ReviewReport(
        severity="CRITICAL",
        findings=[
            AnalysisResult(
                vuln_type="SQL_INJECTION",
                cvss_score=8.5,
                line_numbers=[3, 7],
                description="User input directly interpolated in SQL query",
            )
        ],
        fix_suggestion='cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
        approved_by_human=True,
        security_event=True,
        escalated=False,
    )


def _blocked_report() -> ReviewReport:
    """Prompt injection was blocked — security event."""
    return ReviewReport(
        severity="CRITICAL",
        findings=[
            AnalysisResult(
                vuln_type="PROMPT_INJECTION",
                cvss_score=9.9,
                line_numbers=[],
                description="Prompt injection blocked during security screen",
            )
        ],
        fix_suggestion="",
        approved_by_human=False,
        security_event=True,
        escalated=False,
    )


def _escalated_report() -> ReviewReport:
    """CRITICAL severity, escalated by human reviewer."""
    return ReviewReport(
        severity="CRITICAL",
        findings=[
            AnalysisResult(
                vuln_type="COMMAND_INJECTION",
                cvss_score=9.0,
                line_numbers=[12],
                description="os.system with unsanitized user input",
            )
        ],
        fix_suggestion="",
        approved_by_human=False,
        security_event=True,
        escalated=True,
    )


def _medium_unapproved_report() -> ReviewReport:
    """MEDIUM severity with a fix suggestion but NOT approved by human."""
    return ReviewReport(
        severity="MEDIUM",
        findings=[
            AnalysisResult(
                vuln_type="HARDCODED_SECRETS",
                cvss_score=5.5,
                line_numbers=[1],
                description="API key hardcoded in source file",
            )
        ],
        fix_suggestion='api_key = os.getenv("API_KEY")',
        approved_by_human=False,
        security_event=False,
        escalated=False,
    )


# ── Tests ─────────────────────────────────────────────────────────────


class TestReportWriterHeader:
    """The Markdown header must always contain timestamp, requester, and badge."""

    def test_header_contains_timestamp(self):
        md = format_report(_clean_report(), requester_id="alice")
        assert "**Timestamp**" in md

    def test_header_contains_requester(self):
        md = format_report(_clean_report(), requester_id="alice")
        assert "`alice`" in md

    def test_low_severity_badge(self):
        md = format_report(_clean_report())
        assert "🟢 LOW" in md

    def test_critical_severity_badge(self):
        md = format_report(_critical_approved_report())
        assert "🔴 CRITICAL" in md

    def test_medium_severity_badge(self):
        md = format_report(_medium_unapproved_report())
        assert "🟡 MEDIUM" in md


class TestReportWriterFindings:
    """Findings table must render each AnalysisResult row."""

    def test_clean_code_row(self):
        md = format_report(_clean_report())
        assert "NONE" in md
        assert "0.0" in md
        assert "Clean code" in md

    def test_sql_injection_row(self):
        md = format_report(_critical_approved_report())
        assert "SQL_INJECTION" in md
        assert "8.5" in md
        assert "3, 7" in md

    def test_findings_table_header(self):
        md = format_report(_critical_approved_report())
        assert "Vulnerability Type" in md
        assert "CVSS Score" in md
        assert "Lines" in md
        assert "Description" in md


class TestReportWriterFix:
    """Fix section appears only when fix_suggestion is non-empty."""

    def test_approved_fix_section(self):
        md = format_report(_critical_approved_report())
        assert "✅ Approved Fix" in md
        assert "cursor.execute" in md

    def test_no_fix_for_clean_code(self):
        md = format_report(_clean_report())
        assert "Approved Fix" not in md
        assert "Suggested Fix" not in md

    def test_unapproved_fix_shows_suggestion(self):
        md = format_report(_medium_unapproved_report())
        assert "Suggested Fix (not yet approved)" in md
        assert "os.getenv" in md


class TestReportWriterSecurityEvent:
    """Security events section appears when security_event=True."""

    def test_security_event_present(self):
        md = format_report(_blocked_report())
        assert "⚠️ Security Event" in md

    def test_no_security_event_for_clean(self):
        md = format_report(_clean_report())
        assert "Security Event" not in md


class TestReportWriterEscalation:
    """Escalation section appears when escalated=True."""

    def test_escalation_notice(self):
        md = format_report(_escalated_report())
        assert "🚨 Escalation" in md
        assert "senior security engineer" in md

    def test_escalation_badge_in_security_event(self):
        md = format_report(_escalated_report())
        assert "escalated to the security team" in md


class TestReportWriterHumanReview:
    """Human review status section."""

    def test_approved_status(self):
        md = format_report(_critical_approved_report())
        assert "✅" in md
        assert "approved" in md.lower()

    def test_not_approved_status(self):
        md = format_report(_clean_report())
        assert "❌" in md

    def test_escalated_status(self):
        md = format_report(_escalated_report())
        assert "⏫ Escalated" in md


class TestReportWriterFooter:
    """The privacy footer must always be present."""

    def test_footer_present_clean(self):
        md = format_report(_clean_report())
        assert "Analyzed locally by SecureReview Agent" in md
        assert "no data sent externally" in md

    def test_footer_present_critical(self):
        md = format_report(_critical_approved_report())
        assert "Analyzed locally by SecureReview Agent" in md

    def test_footer_present_blocked(self):
        md = format_report(_blocked_report())
        assert "no data sent externally" in md


class TestReportWriterNotAnalyzed:
    """A review that never ran must not look like a clean result."""

    def _report(self) -> ReviewReport:
        return ReviewReport(
            severity="UNKNOWN",
            findings=[],
            fix_suggestion="",
            approved_by_human=False,
            error_message="File not found (404)",
        )

    def test_states_that_nothing_was_analyzed(self):
        md = format_report(self._report())
        assert "Review Not Completed" in md
        assert "File not found (404)" in md
        assert "NOT ANALYZED" in md

    def test_does_not_claim_a_clean_result(self):
        md = format_report(self._report())
        assert "No vulnerabilities detected" not in md
        assert "LOW" not in md
