from __future__ import annotations

from agentlint.models import ScanReport


def render_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2)
