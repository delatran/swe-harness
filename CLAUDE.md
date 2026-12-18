# swe-harness

- Done means `bash scripts/check.sh` passes (ruff plus the full pytest suite, the same commands CI runs) and you followed `.claude/skills/verify/SKILL.md`.
- Never normalize line endings or re-save files with a different EOL: the scanner and tests are byte-oriented and the tree mixes LF and CRLF on purpose (`.gitattributes` sets `* -text`).
- A prompt in `prompts/` and its skill in `skills/` must carry byte-identical payloads, because `tests/smoke_test.py` enforces it. Edit both sides together.
- `scripts/check.sh`, `.claude/hooks/` and `.claude/settings.json` decide what passes, so they are off limits during a task. If one looks wrong, stop and say so.
