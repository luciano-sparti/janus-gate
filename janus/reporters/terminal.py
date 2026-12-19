"""Rich terminal reporter for Janus Policy-as-Code scan results."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .. import __version__
from ..models import ScanResult, Severity

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
}


def render_terminal(
    result: ScanResult,
    fail_on: Severity,
    fail_on_expired_waivers: bool = True,
    console: Console | None = None,
) -> None:
    """Render colorized summary panel, findings table, and gate verdict."""
    out = console or Console()
    passed = result.passed(fail_on, fail_on_expired_waivers=fail_on_expired_waivers)
    verdict = (
        "[bold green]PASS — Gate Open[/bold green]"
        if passed
        else "[bold red]FAIL — Gate Blocked[/bold red]"
    )

    counts = {s: 0 for s in Severity}
    for finding in result.active_findings:
        counts[finding.severity] += 1

    summary = (
        f"[bold]Janus v{__version__}[/bold] — Policy-as-Code & CI/CD Security Gate\n"
        f"Target: [cyan]{result.target}[/cyan]  |  "
        f"Files: [bold]{result.files_scanned}[/bold]  |  "
        f"Resources: [bold]{result.resources_evaluated}[/bold]  |  "
        f"Rules: [bold]{result.rules_loaded}[/bold]\n"
        f"Findings: "
        f"[bold red]CRITICAL {counts[Severity.CRITICAL]}[/bold red] · "
        f"[red]HIGH {counts[Severity.HIGH]}[/red] · "
        f"[yellow]MEDIUM {counts[Severity.MEDIUM]}[/yellow] · "
        f"[cyan]LOW {counts[Severity.LOW]}[/cyan] · "
        f"[dim]WAIVED {len(result.waived_findings)}[/dim]\n"
        f"Gate Threshold: [bold]{fail_on.label.upper()}[/bold]  |  Verdict: {verdict}"
    )
    out.print(Panel(summary, border_style="green" if passed else "red", expand=False))

    if result.expired_waivers:
        out.print("\n[bold red]Expired Waivers Detected:[/bold red]")
        for w in result.expired_waivers:
            out.print(
                f"  • [bold]{w.rule_id}[/bold] ({w.path}) expired on [red]{w.expires}[/red]"
                + (f" — {w.reason}" if w.reason else "")
            )

    if result.expiring_soon_waivers:
        out.print("\n[bold yellow]Waivers Expiring Soon:[/bold yellow]")
        for w in result.expiring_soon_waivers:
            out.print(
                f"  • [bold]{w.rule_id}[/bold] ({w.path}) expires on [yellow]{w.expires}[/yellow]"
                + (f" — {w.reason}" if w.reason else "")
            )

    if result.active_findings:
        table = Table(title="Policy Violations", show_lines=True, header_style="bold magenta")
        table.add_column("Severity", width=10)
        table.add_column("Rule ID", style="bold", width=16)
        table.add_column("Location", style="cyan")
        table.add_column("Finding & Remediation")
        table.add_column("Frameworks", style="dim")

        for f in result.active_findings:
            style = _SEVERITY_STYLES[f.severity]
            sev_badge = f"[{style}]{f.severity.name}[/{style}]"
            location = f"{f.file_path}:{f.line}\n[dim]{f.resource_name}[/dim]"
            detail = f"[bold]{f.title}[/bold]"
            if f.remediation:
                detail += f"\n[dim]Fix: {f.remediation}[/dim]"
            if f.references:
                detail += f"\n[dim]Ref: {f.references[0]}[/dim]"
            frameworks = ", ".join(f.frameworks)
            table.add_row(sev_badge, f.rule_id, location, detail, frameworks)

        out.print()
        out.print(table)
    else:
        out.print("\n[green]No active policy violations found.[/green]")

    if result.waived_findings:
        out.print(f"\n[dim]Waived findings ({len(result.waived_findings)}):[/dim]")
        for f in result.waived_findings:
            reason = f" — {f.waiver_reason}" if f.waiver_reason else ""
            out.print(f"  [dim]• {f.rule_id} at {f.file_path}:{f.line}{reason}[/dim]")

    if result.unused_waivers:
        out.print(f"\n[yellow]Unused waivers ({len(result.unused_waivers)}):[/yellow]")
        for w in result.unused_waivers:
            out.print(f"  [yellow]• {w.rule_id} ({w.path}) matched 0 findings[/yellow]")

    if result.parse_errors:
        out.print(f"\n[yellow]Parse warnings ({len(result.parse_errors)}):[/yellow]")
        for err in result.parse_errors:
            out.print(f"  [yellow]• {err}[/yellow]")
