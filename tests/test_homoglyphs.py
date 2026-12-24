from pathlib import Path

from agentlint.detectors.homoglyphs import detect_homoglyphs


def test_detects_cyrillic_homoglyph_in_latin_token() -> None:
    sample = "visit p\u0430ypal.com now\n"
    findings = detect_homoglyphs(sample, Path("agent.md"))
    assert any(f.detector == "homoglyphs" for f in findings)
