from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Finding(BaseModel):
    rule_id: str
    detector: str
    severity: Severity
    file_path: str
    line: int = Field(ge=1)
    column: int = Field(ge=1)
    snippet: str
    message: str


class ScanReport(BaseModel):
    target: str
    scanned_files: int = 0
    findings: list[Finding] = Field(default_factory=list)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: SEVERITY_RANK[f.severity]).severity

    @property
    def exit_code(self) -> int:
        highest = self.max_severity
        if highest is None:
            return 0
        if SEVERITY_RANK[highest] >= SEVERITY_RANK[Severity.HIGH]:
            return 2
        return 1
