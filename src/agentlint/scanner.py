from __future__ import annotations

from pathlib import Path

from agentlint.detectors.homoglyphs import detect_homoglyphs
from agentlint.detectors.injection import detect_injection
from agentlint.detectors.invisible import detect_invisible
from agentlint.models import Finding, SEVERITY_RANK, ScanReport

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}
TEXT_EXTENSIONS = {".md", ".txt", ".yaml", ".yml", ".json", ".toml", ".prompt", ".rst"}
MAX_FILE_BYTES = 1_000_000


def _iter_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in target.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in TEXT_EXTENSIONS:
            files.append(path)
    return sorted(files)


def scan_target(target_path: str | Path) -> ScanReport:
    target = Path(target_path)
    report = ScanReport(target=str(target))
    if not target.exists():
        return report

    all_findings: list[Finding] = []
    for path in _iter_files(target):
        if path.stat().st_size > MAX_FILE_BYTES:
            continue
        try:
            raw = path.read_bytes()
            if b"\x00" in raw:
                continue
            content = raw.decode("utf-8", errors="replace")
        except OSError:
            continue

        report.scanned_files += 1
        all_findings.extend(detect_invisible(content, path))
        all_findings.extend(detect_homoglyphs(content, path))
        all_findings.extend(detect_injection(content, path))

    all_findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file_path, f.line, f.column)
    )
    report.findings = all_findings
    return report
