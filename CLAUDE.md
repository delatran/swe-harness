# swe-harness

- Done means `bash scripts/check.sh` passes (ruff plus the full pytest suite, the same commands CI runs) and you followed `.claude/skills/verify/SKILL.md`.
- Never normalize line endings or re-save files with a different EOL: the scanner and tests are byte-oriented and the tree mixes LF and CRLF on purpose (`.gitattributes` sets `* -text`).
- A prompt in `prompts/` and its skill in `skills/` must carry byte-identical payloads, because `tests/smoke_test.py` enforces it. Edit both sides together.
- Hook stdout and stderr wording, JSON keys, event names and state-file formats are a frozen public surface, because installed user configs and ledgers parse them. Change them only on purpose, update the fixtures in the same change and add a `CHANGELOG.md` entry (see `CONTRIBUTING.md`).
- Leave merging to the owner and never throw away uncommitted work (`git reset --hard`, `git clean`, `git restore`, `git checkout --`, `git stash drop`): the owner merges after review, and uncommitted work from a long session can't be recovered. `.claude/settings.json` denies these, but cloud Project threads don't load it.
- On the owner's machine gh may be signed in as another account. Run gh for this repo as `delatran` (`t=$(gh auth token --user delatran) && GH_TOKEN=$t gh ...`, so a missing login fails instead of falling back to the other account), because other accounts can't push here or read the branch rules.
- `scripts/check.sh`, `.claude/hooks/` and `.claude/settings.json` decide what passes, so they are off limits during a task. If one looks wrong, stop and say so.
