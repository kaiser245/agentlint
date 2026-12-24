from __future__ import annotations

from rich.console import Console
from rich.table import Table

from agentlint.models import ScanReport, Severity

COLORS: dict[Severity, str] = {
    Severity.LOW: "cyan",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "red",
    Severity.CRITICAL: "bold white on red",
}


def render_terminal(report: ScanReport, console: Console | None = None) -> None:
    out = console or Console()
    out.print(
        f"[bold]Target:[/bold] {report.target} | "
        f"[bold]Files:[/bold] {report.scanned_files} | "
        f"[bold]Findings:[/bold] {len(report.findings)}"
    )

    if not report.findings:
        out.print("[green]No issues detected.[/green]")
        return

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Severity", width=10)
    table.add_column("Rule")
    table.add_column("Location")
    table.add_column("Message")

    for f in report.findings:
        style = COLORS[f.severity]
        table.add_row(
            f"[{style}]{f.severity.value.upper()}[/{style}]",
            f.rule_id,
            f"{f.file_path}:{f.line}:{f.column}",
            f.message,
        )
    out.print(table)
