"""
report_writer.py — Pure Python node that formats a ReviewReport into Markdown.

Input:  ReviewReport schema
Output: str (formatted Markdown report)
"""

from datetime import datetime, timezone
from agent.schemas import ReviewReport


# Severity badge mapping
SEVERITY_BADGES = {
    "LOW": "🟢 LOW",
    "MEDIUM": "🟡 MEDIUM",
    "CRITICAL": "🔴 CRITICAL",
    "UNKNOWN": "⚪ NOT ANALYZED",
}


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
    lines.append(f"| Field | Value |")
    lines.append(f"|-------|-------|")
    lines.append(f"| **Timestamp** | {timestamp} |")
    lines.append(f"| **Requester** | `{requester_id}` |")
    lines.append(f"| **Severity**  | {badge} |")
    lines.append("")

    # ── Review not completed ────────────────────────────────────────
    # Nothing was analyzed, so the report must not look like a clean result.
    if report.error_message:
        lines.append("## ❌ Review Not Completed")
        lines.append("")
        lines.append(f"> The file could not be analyzed: {report.error_message}")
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
            lines.append("> 🚨 **This review was escalated to the security team.**")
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
                f"| {finding.description} |"
            )
    lines.append("")

    # ── Fix Suggestion ──────────────────────────────────────────────
    if report.approved_by_human and report.fix_suggestion:
        lines.append("## ✅ Approved Fix")
        lines.append("")
        lines.append("```python")
        lines.append(report.fix_suggestion)
        lines.append("```")
        lines.append("")
    elif report.fix_suggestion and not report.approved_by_human:
        lines.append("## 🔧 Suggested Fix (not yet approved)")
        lines.append("")
        lines.append("```python")
        lines.append(report.fix_suggestion)
        lines.append("```")
        lines.append("")

    # ── Escalation Notice ───────────────────────────────────────────
    if report.escalated:
        lines.append("## 🚨 Escalation")
        lines.append("")
        lines.append(
            "> This finding has been escalated. "
            "A senior security engineer will review before any changes are merged."
        )
        lines.append("")

    # ── Human Approval Status ───────────────────────────────────────
    lines.append("## 👤 Human Review")
    lines.append("")
    if report.approved_by_human:
        lines.append("✅ A human reviewer **approved** the generated fix.")
    elif report.escalated:
        lines.append("⏫ Escalated — awaiting senior review.")
    else:
        lines.append("❌ No human approval was granted for this review cycle.")
    lines.append("")

    lines.extend(_footer())
    return "\n".join(lines)


def _footer() -> list[str]:
    return [
        "---",
        "",
        "_Analyzed locally by SecureReview Agent — no data sent externally_",
    ]
