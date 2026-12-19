"""GitHub-Flavored Markdown & Step Summary reporter for Janus."""

from __future__ import annotations

from .. import __version__
from ..models import ScanResult, Severity

_SEV_ICON: dict[Severity, str] = {
    Severity.CRITICAL: "🔴 CRITICAL",
    Severity.HIGH: "🟠 HIGH",
    Severity.MEDIUM: "🟡 MEDIUM",
    Severity.LOW: "🔵 LOW",
}


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(
    result: ScanResult,
    fail_on: Severity,
    fail_on_expired_waivers: bool = True,
) -> str:
    """Render a concise GitHub-Flavored Markdown report suitable for PR comments & Job Summaries."""
    passed = result.passed(fail_on, fail_on_expired_waivers=fail_on_expired_waivers)
    verdict = "✅ PASS — Gate Open" if passed else "❌ FAIL — Gate Blocked"

    counts = {s: 0 for s in Severity}
    for f in result.active_findings:
        counts[f.severity] += 1

    lines: list[str] = [
        f"## 🛡️ Janus v{__version__} Security Gate — {verdict}",
        "",
        "| Target | Files | Resources | Rules | Threshold | Active | Waived | Expired Waivers |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| `{_escape_md(result.target)}` | {result.files_scanned} | {result.resources_evaluated} "
        f"| {result.rules_loaded} | `{fail_on.label.upper()}` | {len(result.active_findings)} "
        f"| {len(result.waived_findings)} | {len(result.expired_waivers)} |",
        "",
        f"**Severity Breakdown:** CRITICAL `{counts[Severity.CRITICAL]}` · "
        f"HIGH `{counts[Severity.HIGH]}` · MEDIUM `{counts[Severity.MEDIUM]}` · "
        f"LOW `{counts[Severity.LOW]}`",
        "",
    ]

    if result.expired_waivers:
        lines.append("### ⏰ Expired Waivers")
        lines.append("")
        for w in result.expired_waivers:
            reason = f" — {w.reason}" if w.reason else ""
            lines.append(f"- **`{w.rule_id}`** (`{w.path}`) expired on `{w.expires}`{reason}")
        lines.append("")

    if result.expiring_soon_waivers:
        lines.append("### ⚠️ Waivers Expiring Soon")
        lines.append("")
        for w in result.expiring_soon_waivers:
            reason = f" — {w.reason}" if w.reason else ""
            lines.append(f"- **`{w.rule_id}`** (`{w.path}`) expires on `{w.expires}`{reason}")
        lines.append("")

    if result.active_findings:
        lines.append("### Policy Violations")
        lines.append("")
        lines.append("| Severity | Rule | Location | Finding & Remediation | Frameworks |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in result.active_findings:
            detail = f"**{_escape_md(f.title)}**"
            if f.remediation:
                detail += f"<br/>*Fix:* {_escape_md(f.remediation)}"
            if f.references:
                detail += f"<br/>[Ref]({f.references[0]})"
            loc = f"`{_escape_md(f.file_path)}:{f.line}`<br/>`{_escape_md(f.resource_name)}`"
            fw = ", ".join(f"`{x}`" for x in f.frameworks)
            lines.append(f"| {_SEV_ICON[f.severity]} | `{f.rule_id}` | {loc} | {detail} | {fw} |")
        lines.append("")
    else:
        lines.append("> ✅ No active policy violations detected.")
        lines.append("")

    if result.waived_findings:
        lines.append(f"<details><summary>Waived findings ({len(result.waived_findings)})</summary>")
        lines.append("")
        for f in result.waived_findings:
            reason = f" — {f.waiver_reason}" if f.waiver_reason else ""
            lines.append(f"- `{f.rule_id}` at `{f.file_path}:{f.line}`{reason}")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    if result.unused_waivers:
        lines.append(f"<details><summary>Unused waivers ({len(result.unused_waivers)})</summary>")
        lines.append("")
        for w in result.unused_waivers:
            lines.append(f"- `{w.rule_id}` (`{w.path}`) matched 0 findings")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
