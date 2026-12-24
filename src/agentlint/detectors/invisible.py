from __future__ import annotations

from pathlib import Path

from agentlint.models import Finding, Severity

INVISIBLE_CHARS: dict[str, tuple[str, Severity]] = {
    "\u200b": ("ZERO_WIDTH_SPACE", Severity.HIGH),
    "\u200c": ("ZERO_WIDTH_NON_JOINER", Severity.MEDIUM),
    "\u200d": ("ZERO_WIDTH_JOINER", Severity.MEDIUM),
    "\ufeff": ("BOM_OR_ZWNBSP", Severity.LOW),
    "\u202a": ("BIDI_LRE", Severity.HIGH),
    "\u202b": ("BIDI_RLE", Severity.HIGH),
    "\u202c": ("BIDI_PDF", Severity.HIGH),
    "\u202d": ("BIDI_LRO", Severity.CRITICAL),
    "\u202e": ("BIDI_RLO", Severity.CRITICAL),
    "\u2066": ("BIDI_LRI", Severity.HIGH),
    "\u2067": ("BIDI_RLI", Severity.HIGH),
    "\u2068": ("BIDI_FSI", Severity.HIGH),
    "\u2069": ("BIDI_PDI", Severity.HIGH),
}


def detect_invisible(content: str, file_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    for line_idx, line in enumerate(content.splitlines(), start=1):
        for col_idx, ch in enumerate(line, start=1):
            meta = INVISIBLE_CHARS.get(ch)
            if meta is None:
                continue
            label, severity = meta
            codepoint = f"U+{ord(ch):04X}"
            safe_preview = line.replace(ch, f"[{codepoint}]").strip()
            findings.append(
                Finding(
                    rule_id=f"INV-{label}",
                    detector="invisible",
                    severity=severity,
                    file_path=str(file_path),
                    line=line_idx,
                    column=col_idx,
                    snippet=safe_preview[:120],
                    message=f"Hidden character detected ({label}, {codepoint})",
                )
            )
    return findings
