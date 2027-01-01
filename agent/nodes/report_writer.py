"""
report_writer.py — Pure Python node that formats a ReviewReport into Markdown.

Input:  ReviewReport schema
Output: str (formatted Markdown report)
"""

import html
import re
from datetime import datetime, timezone
from agent import config
from agent.schemas import ReviewReport


# Severity badge mapping
SEVERITY_BADGES = {
    "LOW": "🟢 LOW",
    "MEDIUM": "🟡 MEDIUM",
    "CRITICAL": "🔴 CRITICAL",
    "UNKNOWN": "⚪ NOT ANALYZED",
}


# --- Untrusted text ---
# The description comes from the model (which read attacker-controlled code),
# the requester id from the request. Written as-is they could break the table
# or add links, images and HTML to a report that people trust.

def _inline(text: str) -> str:
    """One line of plain text: HTML and the Markdown that builds links, code and tables are escaped."""
    text = html.escape(" ".join(str(text).split()), quote=False)
    return re.sub(r"([\\`|\[\]])", r"\\\1", text)


def _identifier(text: str) -> str:
    """A value shown inside a code span: anything but letters, digits and . _ @ - becomes '_'."""
    return re.sub(r"[^A-Za-z0-9._@-]", "_", str(text))[:64] or "unknown"


def _code_block(code: str, language: str = "python") -> list[str]:
    """A fenced block whose fence is longer than any run of backticks in the code,
    so the code cannot close the block early and continue as Markdown."""
    longest_run = max((len(run) for run in re.findall(r"`+", code)), default=0)
    fence = "`" * max(3, longest_run + 1)
    return [f"{fence}{language}", code, fence]


def format_report(report: ReviewReport, requester_id: str = "unknown") -> str:
    """
    Renders a ReviewReport into a human-readable Markdown string.

    Args:
        report: A fully populated ReviewReport Pydantic model.
        requester_id: The user/requester who initiated the scan.

    Returns:
        A Markdown-formatted string ready for display or storage.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    badge = SEVERITY_BADGES.get(report.severity, report.severity)

    lines: list[str] = []

    # ── Header ──────────────────────────────────────────────────────
    lines.append("# 🛡️ SecureReview Report")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("|-------|-------|")
    lines.append(f"| **Timestamp** | {timestamp} |")
    lines.append(f"| **Requester** | `{_identifier(requester_id)}` |")
    lines.append(f"| **Severity**  | {badge} |")
    lines.append("")

    # ── Review not completed ────────────────────────────────────────
    # Nothing was analyzed, so the report must not look like a clean result.
    if report.error_message:
        lines.append("## ❌ Review Not Completed")
        lines.append("")
        lines.append(f"> The file could not be analyzed: {_inline(report.error_message)}")
        lines.append(">")
        lines.append("> No conclusion about the security of this file can be drawn from this report.")
        lines.append("")
        lines.extend(_footer())
        return "\n".join(lines)

    # ── Security Events ─────────────────────────────────────────────
    if report.security_event:
        lines.append("## ⚠️ Security Event")
        lines.append("")
        if report.escalated:
            lines.append("> 🚨 **The reviewer asked to escalate this finding.**")
        else:
            lines.append(
                "> 🔒 A security-relevant event was detected during analysis."
            )
        lines.append("")

    # ── Findings Table ──────────────────────────────────────────────
    lines.append("## 📋 Findings")
    lines.append("")

    if not report.findings:
        lines.append("_No vulnerabilities detected._")
    else:
        lines.append(
            "| # | Vulnerability Type | CVSS Score | Lines | Description |"
        )
        lines.append(
            "|---|-------------------|------------|-------|-------------|"
        )
        for idx, finding in enumerate(report.findings, start=1):
            line_nums = (
                ", ".join(str(ln) for ln in finding.line_numbers)
                if finding.line_numbers
                else "—"
            )
            lines.append(
                f"| {idx} "
                f"| {finding.vuln_type} "
                f"| {finding.cvss_score:.1f} "
                f"| {line_nums} "
                f"| {_inline(finding.description)} |"
            )
    lines.append("")

    # ── Fix Suggestion ──────────────────────────────────────────────
    # The reviewer approves *generating* a fix, before it exists: the heading
    # must not suggest that somebody has checked the fix itself.
    if report.approved_by_human and report.fix_suggestion:
        lines.append("## 🔧 Generated Fix (not reviewed)")
        lines.append("")
        lines.extend(_code_block(report.fix_suggestion))
        lines.append("")
    elif report.fix_suggestion and not report.approved_by_human:
        lines.append("## 🔧 Suggested Fix (not yet approved)")
        lines.append("")
        lines.extend(_code_block(report.fix_suggestion))
        lines.append("")

    # ── Escalation Notice ───────────────────────────────────────────
    if report.escalated:
        lines.append("## 🚨 Escalation")
        lines.append("")
        lines.append(
            "> The reviewer chose to escalate instead of generating a fix. "
            "This tool does not notify anyone: forward this report to the person who should decide."
        )
        lines.append("")

    # ── Human Approval Status ───────────────────────────────────────
    lines.append("## 👤 Human Review")
    lines.append("")
    if report.approved_by_human:
        lines.append(
            "✅ A human reviewer **approved generating a fix**. The fix was written by the model "
            "after that approval and nobody has reviewed it: check it before applying it."
        )
    elif report.escalated:
        lines.append("⏫ Escalated by the reviewer. No fix was generated.")
    elif report.approval_requested:
        lines.append(
            "❌ The reviewer did not approve generating a fix "
            "(declined, or answered after the timeout)."
        )
    else:
        # LOW findings, blocked files and failed analyses never reach the approval step
        lines.append("➖ Human approval was not requested, because no fix is generated for this result.")
    lines.append("")

    lines.extend(_footer())
    return "\n".join(lines)


def _footer() -> list[str]:
    """States where the model runs, from the configuration in use, instead of
    always promising that nothing left the machine."""
    model = f"`{config.MODEL_NAME.replace('`', '')}`"
    if config.MODEL_IS_LOCAL:
        where = f"Model {model} runs on this machine: the code under review is not sent to an external model service."
    else:
        where = f"Model {model} is not on this machine: the code, after redaction, is sent to it over the network."
    return [
        "---",
        "",
        f"_Generated by SecureReview Agent. {where}_",
    ]
