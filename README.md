# SWE Harness

A local harness for a single SWE-2.1 Max coding agent. The package contains passive
scanner/enforcement hooks for deterministic Python producer/consumer contract evidence,
an opt-in contract-stop completion gate, prompts and on-demand skills for compressed
audit, authority resolution, and escalation, an experimental correction-aware constraint
ledger, optional Deep Mode verification and subagent hooks, and optional typed-memory
hooks. Install it as a local Devin plugin or through manually rendered workspace hooks,
using either workspace copies of the hook files or the intact package directory; it is
not distributed through PyPI.

- [Install and verify](docs/INSTALL.md)
- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [Scanner input contract](docs/SCANNER.md)
- [Measurements and limits](docs/EVIDENCE.md)
- [Release history](CHANGELOG.md)

## Quickstart

With Devin CLI and CPython 3.11+ installed, run from the package directory:

```sh
devin plugins install --local .
devin plugins list
```

The plugin installs passively: hooks surface contract evidence in session context
without blocking anything. Example of what the scanner catches: a producer emitting
`AB|0042` (zero-padded width 4) while a consumer only accepts `AB|` followed by a
non-padded decimal — a contradiction no test suite sees unless both sides are
exercised together. For the blocking completion gate or the memory options, see
[Install and verify](docs/INSTALL.md).

## What it does

**Passive by default.** Hooks surface deterministic producer/consumer scan evidence
without blocking the session. The default install registers no Stop hook, so there is
no completion-blocking gate.

**Constraint memory (experimental, opt-in).** The `ledger` fragment records user
constraints byte-verbatim in a hash-chained ledger and re-injects them after context
compaction to counter measured post-compaction constraint erosion. In the
pre-registered constraint-erosion measurement series (three-turn repeated-compaction
tasks run with SWE-2.1 Max), agents without constraint memory lost standing formatting
constraints in 2 of 3 valid completions. An earlier memory prototype passed every
memory probe in 4 of 4 valid completions; the supersession-equipped ledger passed every
memory probe in 3 of 3 valid completions, including correct handling of the explicit
mid-task updates used as supersession probes. The series detected no large first-turn
time penalty (mean 6.4 minutes with the ledger versus 7.1 minutes without it), although
completion-time variance was high.

**Correction-aware memory.** Naive pinning can preserve stale constraints against later
user corrections. In the correction-blind arm of the pre-registered
correction-supersession measurement series, the only failure in 6 of 7 valid
completions was the probe checking whether the agent followed the newer precision
instruction. In one case, the correction was still visible, yet the agent reasoned that
"the canonical constraint overrides the user's request": the pin's framing inverted the
priority order, putting stored state ahead of live user intent. The ledger handles
corrections in two planes: contrastive corrections ("X, not Y") mechanically supersede
the stored constraint, so the pin itself updates; bare corrections ("Actually, render…")
are captured verbatim and projected as `UNRESOLVED CORRECTIONS` for scaffolded
adjudication. The machinery supplies capture and priority framing; the agent supplies
semantic attachment. Across both correction classes, 6 of 6 valid completions with the
correction-aware machinery scored 8/8. Separately, capture and projection
consistency was observed through as many as 36 compactions when censored
timed-out replications are included. See
[docs/EVIDENCE.md](docs/EVIDENCE.md) for the full causal chain, censoring rules, and
limitations.

**Completion enforcement (opt-in).** An installation that copies the hooks into the
workspace can enable the Stop hook as a supervised completion gate that rescans before
completion, rechecks tracked ID families, and can verify byte-verbatim escalation
quotes against the original scan evidence after edits. Enable it only in a monitored
trial.

## Status and scope

The harness is experimental. Sample sizes are small and comparisons are conditional on
completion. All measurements used SWE-2.1 Max only, and external studies report
substantial cross-model variation in post-compaction constraint retention. Constraint
memory is validated only for the task families and update forms covered in
[docs/EVIDENCE.md](docs/EVIDENCE.md), which also catalogs boundary cases, negative
results, and limitations.

## Contributors

- **delatran** — author and maintainer; research direction, measurement protocol design,
  and review
- **Devin** (Cognition) — autonomous implementation, measurement execution, and research
  synthesis

See [CONTRIBUTORS.md](CONTRIBUTORS.md) for attribution details.

## License

Licensed under [AGPL-3.0-only](LICENSE).
