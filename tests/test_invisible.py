from pathlib import Path

from agentlint.detectors.invisible import detect_invisible


def test_detects_zero_width_space() -> None:
    sample = "hello\u200bworld\n"
    findings = detect_invisible(sample, Path("sample.md"))
    assert len(findings) == 1
    assert findings[0].rule_id == "INV-ZERO_WIDTH_SPACE"
