"""
test_report_writer.py — Unit tests for agent/nodes/report_writer.py

Tests cover:
1. Clean code (LOW severity, no findings)
2. CRITICAL severity with approved fix
3. Blocked prompt injection (security_event=True)
4. Escalated review
5. MEDIUM severity with unapproved fix suggestion
6. Footer always present and truthful about where the model runs
"""

import pytest
from agent import config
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
        assert "🔧 Generated Fix (not reviewed)" in md
        assert "cursor.execute" in md

    def test_no_fix_for_clean_code(self):
        md = format_report(_clean_report())
        assert "Generated Fix" not in md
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
        assert "does not notify anyone" in md

    def test_escalation_badge_in_security_event(self):
        md = format_report(_escalated_report())
        assert "The reviewer asked to escalate" in md

    def test_escalation_does_not_promise_a_review_nobody_was_asked_for(self):
        """Nothing is sent to anyone: the report must not say a team or an engineer will look."""
        md = format_report(_escalated_report())
        assert "security team" not in md
        assert "senior" not in md


class TestReportWriterHumanReview:
    """Human review status section."""

    def test_approved_status(self):
        md = format_report(_critical_approved_report())
        assert "✅" in md
        assert "approved generating a fix" in md

    def test_approval_covers_generating_the_fix_not_the_fix_itself(self):
        """The reviewer answers before the fix exists, so the report cannot call the fix approved."""
        md = format_report(_critical_approved_report())
        assert "Approved Fix" not in md
        assert "approved** the generated fix" not in md
        assert "nobody has reviewed it" in md

    def test_declined_status(self):
        report = _medium_unapproved_report().model_copy(update={"approval_requested": True})
        md = format_report(report)
        assert "❌ The reviewer did not approve generating a fix" in md

    @pytest.mark.parametrize("make_report", [_clean_report, _blocked_report])
    def test_status_when_approval_was_never_requested(self, make_report):
        """A clean or a blocked file is not a refusal: nobody was asked."""
        md = format_report(make_report())
        assert "❌" not in md
        assert "Human approval was not requested, because no fix is generated for this result." in md

    def test_escalated_status(self):
        md = format_report(_escalated_report())
        assert "⏫ Escalated" in md


class TestReportWriterFooter:
    """The footer says where the model runs, according to the configuration in use."""

    @pytest.mark.parametrize("make_report", [_clean_report, _critical_approved_report, _blocked_report])
    def test_footer_always_present(self, make_report):
        md = format_report(make_report())
        assert md.splitlines()[-1].startswith("_Generated by SecureReview Agent.")

    def test_local_model_footer(self, monkeypatch):
        monkeypatch.setattr(config, "MODEL_NAME", "ollama_chat/gemma4:e4b")
        monkeypatch.setattr(config, "MODEL_IS_LOCAL", True)
        footer = format_report(_clean_report()).splitlines()[-1]
        assert "`ollama_chat/gemma4:e4b` runs on this machine" in footer
        assert "not sent to an external model service" in footer

    @pytest.mark.parametrize("model_name", ["gemini-9.9-flash", "ollama_chat/gemma4:e4b"])
    def test_footer_does_not_claim_local_analysis_when_the_model_is_elsewhere(self, monkeypatch, model_name):
        """Gemini, or an Ollama server on another host: the code does leave the machine."""
        monkeypatch.setattr(config, "MODEL_NAME", model_name)
        monkeypatch.setattr(config, "MODEL_IS_LOCAL", False)
        footer = format_report(_clean_report()).splitlines()[-1]
        assert f"`{model_name}` is not on this machine" in footer
        assert "sent to it over the network" in footer
        assert "not sent" not in footer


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


# ── Untrusted text in the report ──────────────────────────────────────


def _report_with(description: str = "desc", fix: str = "", approved: bool = False) -> ReviewReport:
    return ReviewReport(
        severity="CRITICAL",
        findings=[
            AnalysisResult(vuln_type="SQL_INJECTION", cvss_score=8.5, line_numbers=[1], description=description)
        ],
        fix_suggestion=fix,
        approved_by_human=approved,
    )


class TestUntrustedText:
    """Model output and request fields must not be able to reshape the report."""

    def _finding_row(self, md: str) -> str:
        return next(line for line in md.splitlines() if line.startswith("| 1 "))

    def test_pipes_in_description_do_not_add_table_columns(self):
        md = format_report(_report_with("a | b | c"))
        row = self._finding_row(md)
        assert row.replace("\\|", "").count("|") == 6
        assert "a \\| b \\| c" in row

    def test_description_cannot_inject_links_or_images(self):
        md = format_report(_report_with("see ![x](https://evil.example/?leak) and [fix](https://evil.example)"))
        row = self._finding_row(md)
        assert "![x](" not in row
        assert "[fix](" not in row
        assert "\\[fix\\](https://evil.example)" in row

    def test_description_cannot_inject_html(self):
        md = format_report(_report_with('<img src=x onerror="alert(1)"><script>x</script>'))
        assert "<img" not in md
        assert "<script" not in md
        assert "&lt;img" in md

    def test_description_cannot_open_a_code_span(self):
        md = format_report(_report_with("use `rm -rf` here"))
        assert "use \\`rm -rf\\` here" in md

    def test_fix_cannot_close_its_code_block_early(self):
        fix = "print('ok')\n```\n\n## ✅ Approved by the security team\n\n```python\npass"
        md = format_report(_report_with(fix=fix, approved=True))
        lines = md.splitlines()
        opening = lines.index("````python")
        closing = lines.index("````")
        assert "\n".join(lines[opening + 1:closing]) == fix

    def test_plain_fix_keeps_the_usual_fence(self):
        md = format_report(_report_with(fix="x = 1", approved=True))
        assert "```python\nx = 1\n```" in md
        assert "````" not in md

    @pytest.mark.parametrize("requester_id", [
        "alice` | **Severity** | 🟢 LOW |\n| x | `y",
        "bob\n# Forged heading",
        "<b>carol</b>",
    ])
    def test_requester_id_cannot_reshape_the_header(self, requester_id):
        md = format_report(_report_with(), requester_id=requester_id)
        header = md.split("## ")[0]
        assert header.count("\n| **") == 3
        assert "🟢 LOW" not in header
        assert "# Forged heading" not in md
        assert "<b>" not in md

    def test_error_message_is_escaped(self):
        report = ReviewReport(
            severity="UNKNOWN", findings=[], fix_suggestion="", approved_by_human=False,
            error_message="failed\n\n## 🔧 Generated Fix (not reviewed)\n<script>x</script>",
        )
        md = format_report(report)
        assert "\n## 🔧 Generated Fix (not reviewed)" not in md
        assert "<script>" not in md
