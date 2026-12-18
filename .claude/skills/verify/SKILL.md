---
name: verify
description: Check a change to swe-harness by running it the way a user does, beyond the unit tests. Use before committing or reporting a change as done.
---

# Verify a change by running it

swe-harness has no server or UI. "Running it" means firing the hooks and the scanner the way Devin would, from a fresh clone, headless, with fixture data only. The hooks and scanner need only the Python 3.11+ standard library and no secrets. `scripts/check.sh` installs the pinned pytest and ruff into `.venv` when they are missing, so the first run needs PyPI (in a cloud environment: Limited network with Allow package managers checked).

Use `python3` on Linux and macOS, `python` on Windows.

## Every change

1. Run the full checks: `bash scripts/check.sh`. It must end with `All checks passed`. pytest collects `tests/smoke_test.py` too, which spawns the hooks as subprocesses the way the manual and plugin installs do. A skipped plugin-hook case means no bare `python` on PATH, not a failure.
2. Scan the repo itself: `python3 -X utf8 -B scanner/contract_scan.py . --no-fail`. Read the report rather than only the exit code.

## Something that should fail

Build the two-file producer/consumer conflict fixture the tests use and scan it without `--no-fail`:

```sh
d=$(mktemp -d)
python3 -B -c "
import sys, pathlib; sys.path[:0] = ['tests', 'hooks']
import test_enforcement_hooks as t
d = pathlib.Path(sys.argv[1])
(d / 'codec.py').write_bytes(t.CODEC_CONFLICT.encode())
(d / 'store.py').write_bytes(t.STORE_CONFLICT.encode())
" "$d"
python3 -X utf8 -B scanner/contract_scan.py "$d"; echo "exit=$?"
rm -rf "$d"
```

Expect `status: 1 conflict(s)`, the locations `store.py:3` and `codec.py:3`, and `exit=1`. If the change touched the scanner, the hooks or the Stop gate, this case must still produce exactly that.

## Then exercise the part that changed

- Scanner change: add a fixture next to the conflict above that hits the new rule, scan it, and show the report lines for it.
- Hook change: pipe a hook event JSON into the hook script (see `fire()` in `tests/test_enforcement_hooks.py` for the payload shape) and show stdout, stderr and the exit code.
- Prompt or skill change: `tests/smoke_test.py` checks prompt/skill byte sync, so step 1 covers it.

Report the commands you ran and their output. Do not normalize line endings anywhere: the tree is byte-exact by design (`.gitattributes` sets `* -text`).
