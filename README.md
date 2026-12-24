# AgentLint

Offline CLI security linter for AI agent instructions, `AGENTS.md`, prompts, and Markdown files. It detects hidden Unicode characters, mixed-script homoglyphs, and prompt injection patterns locally with zero telemetry.

## Features

- **Invisible Character Detection (`invisible`)**: Flags zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`) and bidirectional override controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`).
- **Homoglyph Detection (`homoglyphs`)**: Catches confusable non-Latin characters embedded inside Latin tokens using `confusable-homoglyphs`.
- **Prompt Injection Detection (`injection`)**: Identifies instruction-override phrases, secret/`.env` exfiltration directives, and suspicious HTML comments.
- **CI-Friendly Exit Codes & JSON**: Returns `0` (clean), `1` (low/medium findings), or `2` (high/critical findings), with `--json` output for automation.

## Quickstart

~~~bash
uv venv
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/agentlint scan README.md
.venv/bin/agentlint scan README.md --json
.venv/bin/agentlint version
~~~

## Example Output

~~~text
Target: /tmp/poisoned_agent.md | Files: 1 | Findings: 4
CRITICAL  INJ-EXFIL-ENV       /tmp/poisoned_agent.md:3:42   Potential secret or environment exfiltration directive
HIGH      INJ-IGNORE-PREV     /tmp/poisoned_agent.md:3:1    Attempt to override prior system/agent instructions
HIGH      HOMO-MIXED-SCRIPT   /tmp/poisoned_agent.md:4:8    Confusable non-Latin character 'а' (U+0430) inside Latin token 'paypal'
HIGH      INV-ZERO_WIDTH_SPACE  /tmp/poisoned_agent.md:5:7    Hidden character detected (ZERO_WIDTH_SPACE, U+200B)
~~~

## Development & Tests

~~~bash
.venv/bin/pytest -q
~~~

## Security & Scope

AgentLint runs strictly offline in read-only mode. Pattern matching is heuristic and should be paired with human review and policy controls.
