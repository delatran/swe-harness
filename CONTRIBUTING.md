# Contributing

## Verification

CI runs on Ubuntu, macOS, and Windows with Python 3.11 through 3.14. Install the pinned
tools and run the same checks locally:

```sh
python -m pip install --no-input pytest==9.2.0 ruff==0.15.17
python -m ruff check --no-cache --quiet --target-version py311 .
python -B -m pytest -q --tb=short --no-header -p no:cacheprovider tests
```

For a narrow wiring pass while iterating, run only the smoke file:

```sh
python -B -m pytest -q --tb=line --no-header -p no:cacheprovider tests/smoke_test.py
```

A narrow pass does not replace the full CI commands above.

## Byte-exact files

`.gitattributes` sets `* -text` for the whole tree. This disables end-of-line conversion
because the scanner and tests are byte-oriented, include CRLF-sensitive evidence, and the
checked-in tree contains both LF and CRLF text files. Unlike `binary`, `-text` preserves
normal diff and merge behavior.

Preserve the existing bytes of every file you edit. Do not normalize line endings, trim
unrelated whitespace, or re-save whole files through an editor that rewrites them. If a
diff shows an otherwise unchanged file as wholly replaced, fix the line endings before
submitting it.

## Frozen hook surface

Hook output strings and state formats are the frozen public compatibility surface. Do
not change them incidentally. This includes:

- stdout and stderr wording emitted by hooks;
- JSON keys and envelopes such as `decision`, `reason`, `hookSpecificOutput`, and
  `additionalContext`;
- hook event names, matcher shapes, command flags, environment variables, and state-file
  names or schemas;
- workspace artifact formats for `ESCALATIONS.jsonl`, `AUTHORITY_DECISION.md`,
  `.devin-state/DECISIONS.md`, `.devin-state/HOTSTATE.md`, and ledger JSONL records.

An intentional change to any of these is a compatibility change. Make it explicitly,
update the affected fixtures and tests in the same change, and note it in the changelog.

## Prompt/skill byte synchronization

`tests/smoke_test.py` requires each skill body to carry the same payload as its matching
prompt for `authority-principle`, `compressed-audit`, and `escalation-protocol`. In
`prompts/<name>.md`, the payload is the content of the fenced block introduced by
```` ```text ````. In `skills/<name>/SKILL.md`, everything after the front matter must
match that payload after leading and trailing whitespace is stripped; interior whitespace
must match exactly. Preserve line endings under the byte-exactness rule above.

The skill file must start with `---`, and its front matter must contain `name: <name>`
and a `description:` line. When editing either side, copy the payload exactly to the
other side and run the smoke test.
