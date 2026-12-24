from __future__ import annotations

import re
from pathlib import Path

from confusable_homoglyphs import confusables

from agentlint.models import Finding, Severity

TOKEN_RE = re.compile(r"\b\w+\b", re.UNICODE)


def _is_latin_char(ch: str) -> bool:
    code = ord(ch)
    return (0x0041 <= code <= 0x005A) or (0x0061 <= code <= 0x007A)


def detect_homoglyphs(content: str, file_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    for line_idx, line in enumerate(content.splitlines(), start=1):
        for match in TOKEN_RE.finditer(line):
            token = match.group(0)
            has_latin = any(_is_latin_char(ch) for ch in token)
            if not has_latin:
                continue
            for offset, ch in enumerate(token):
                if _is_latin_char(ch) or ch.isdigit() or ch == "_":
                    continue
                if confusables.is_confusable(ch, preferred_aliases=["latin"]):
                    findings.append(
                        Finding(
                            rule_id="HOMO-MIXED-SCRIPT",
                            detector="homoglyphs",
                            severity=Severity.HIGH,
                            file_path=str(file_path),
                            line=line_idx,
                            column=match.start() + offset + 1,
                            snippet=line.strip()[:120],
                            message=f"Confusable non-Latin character '{ch}' (U+{ord(ch):04X}) inside Latin token '{token}'",
                        )
                    )
    return findings
