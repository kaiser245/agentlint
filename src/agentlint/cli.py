from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer

from agentlint.reporters.json_out import render_json
from agentlint.reporters.terminal import render_terminal
from agentlint.scanner import scan_target

app = typer.Typer(
    help="Offline linter for hidden prompt/agent risks.",
    no_args_is_help=True,
)


@app.command()
def scan(
    target: Annotated[Path, typer.Argument(help="File or directory to scan")],
    as_json: Annotated[bool, typer.Option("--json", help="Output report as JSON")] = False,
) -> None:
    """Scan prompt or agent files locally."""
    report = scan_target(target)
    if as_json:
        typer.echo(render_json(report))
    else:
        render_terminal(report)
    sys.exit(report.exit_code)


@app.command()
def version() -> None:
    """Print AgentLint version."""
    typer.echo("0.1.0")
