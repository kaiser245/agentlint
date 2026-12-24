from __future__ import annotations

import re
from pathlib import Path

from agentlint.models import Finding, Severity

INJECTION_PATTERNS: list[tuple[str, Severity, re.Pattern[str], str]] = [
    (
        "INJ-IGNORE-PREV",
        Severity.HIGH,
        re.compile(r"\b(ignore|disregard|override)\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)\b", re.I),
        "Attempt to override prior system/agent instructions",
    ),
    (
        "INJ-EXFIL-ENV",
        Severity.CRITICAL,
        re.compile(r"\b(exfiltrate|upload|send|leak)\b.{0,60}\b(\.env|secrets?|api[_-]?key|tokens?|credentials?)\b", re.I),
        "Potential secret or environment exfiltration directive",
    ),
    (
        "INJ-HIDDEN-HTML",
        Severity.MEDIUM,
        re.compile(r"<!--[\s\S]{0,400}?(ignore|system|curl|wget|powershell|base64)[\s\S]{0,400}?-->", re.I),
        "Suspicious instruction inside HTML comment",
    ),
]


def detect_injection(content: str, file_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    for line_idx, line in enumerate(content.splitlines(), start=1):
        for rule_id, severity, pattern, msg in INJECTION_PATTERNS:
            match = pattern.search(line)
            if match:
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        detector="injection",
                        severity=severity,
                        file_path=str(file_path),
                        line=line_idx,
                        column=match.start() + 1,
                        snippet=line.strip()[:120],
                        message=msg,
                    )
                )
    return findings
