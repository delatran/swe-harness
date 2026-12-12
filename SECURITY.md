# Security policy

## Scope

This repository provides passive evidence hooks, an opt-in contract completion gate,
and opt-in experimental constraint-memory (`ledger`), Deep Mode, and typed-memory
fragments for local Devin CLI workspaces. The security-relevant surfaces are:

- Hook scripts execute in the user workspace with the CLI user's permissions.
- Closed-envelope probing is an exception to parse-only scanning. When closed-envelope
  authority is in scope, the scanner can compile and execute a constrained pure-Python
  subset of scanned module code in a fresh `python -I -B` worker, then call the consumer
  with witness strings. The worker uses restricted imports/attributes, an audit hook, a
  2-second timeout, and a 256-MiB memory limit on Windows and non-macOS POSIX platforms;
  the worker does not apply that memory limit on macOS. These bounds are not a sandbox.
  Do not scan untrusted code with probe-enabled envelope scanning. See
  [Probe execution and trust boundary](docs/SCANNER.md#probe-execution-and-trust-boundary).
- The Deep Mode fragment parses edited Python, JSON, and TOML without executing it and
  invokes `git` through bounded, non-shell subprocesses. It gates `run_subagent`
  concurrency, ordering, and review budgets but does not itself launch a model or
  subagent. `[no-gate]`/`#nogate` and the four-block fail-open Stop cap mean it is not
  a hard completion control. Review snapshots can copy changed-file contents into
  temporary state.
- The typed-memory fragment reads agent-maintained `.devin-state/DECISIONS.md` and
  writes `.devin-state/HOTSTATE.md` in the workspace. Those artifacts and the temporary
  receipts are agent-writable; typed memory is not an authority record. Do not put
  secrets in decision entries: they can be copied into projections and temporary state.
- The workspace ledger is agent-writable and tamper-evident, not tamper-proof.
- The external anchor under `~/.devin/ledger-anchors/` is a tripwire for ledger
  divergence, not a hard security boundary.
- The hook programs themselves require no credentials or secrets, make no network calls,
  and send no telemetry.

## Reporting

Report vulnerabilities through a private GitHub security advisory for this repository.
If private reporting is unavailable, contact the maintainer through the
[GitHub profile](https://github.com/delatran). Include the workspace layout needed to
reproduce the issue, plus relevant hook output or ledger state
(`.devin/.ledger-state/` when applicable).

## Limitations

These limitations are intentional; [docs/EVIDENCE.md](docs/EVIDENCE.md) documents the
supporting measurements and boundary conditions.

- Memory re-injection improves instruction following in the measured setting, but it is
  not a prompt-injection defense and does not elevate user constraints above system or
  developer instructions.
- An adaptive agent with workspace write access can recompute hash chains. Treat
  `tamper.detected` as a forensic signal, not as prevention.
