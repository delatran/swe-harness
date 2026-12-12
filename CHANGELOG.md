# Changelog

## 0.1.0 — Initial release — 2026-12-12

SWE Harness is a local harness for a single coding agent. It combines
deterministic evidence about Python producer/consumer contracts, correction-aware
constraint memory, optional completion enforcement, and on-demand audit and
escalation skills. The default installation is passive: it surfaces evidence and
preserves it across compaction without blocking the session.

### Correction-aware constraint memory

- The opt-in ledger fragment extracts directive sentences from user prompts,
  stores them byte-verbatim in a hash-chained append-only ledger, and re-injects
  the active constraint projection after context compaction.
- Ledger integrity is tamper-evident: chain verification, deletion cross-checks,
  and an external head anchor under `~/.devin/ledger-anchors/` record divergence
  as `tamper.detected`. Workspace-local storage remains agent-writable and is not
  tamper-proof.
- Constraint updates are correction-aware. Contrastive corrections carrying an
  explicit displaced value ("X, not Y"), explicit replacement markers, and
  Vietnamese correction/replacement forms mechanically supersede displaced
  constraints with verbatim evidence; marked or elliptical corrections that are
  not themselves directive or replacement sentences and carry no resolvable
  target are captured verbatim as unresolved corrections instead, subject to
  per-turn extraction budgets.
- Bare corrections such as "Actually, render…" are captured verbatim and projected
  in an `UNRESOLVED CORRECTIONS` section. The projection states the priority
  rule — newer user intent outranks stored state — while the agent supplies the
  semantic attachment.
- Retraction capture is deliberately conservative. Precision guards require a
  constraint-like object near a release verb and prevent descriptive contrastives
  such as "significant, not a sort key" from being treated as corrections.
- The ledger is passive and re-injecting only; it never blocks completion.
  `LEDGER_HOOKS=0` disables it for a process.

### Contract evidence scanner

- The scanner parses Python source without importing project code. It follows
  supported producer shapes to regular-expression consumers, detects
  producer/consumer conflicts and divergent producer groups, and reports coverage
  and honest `UNKNOWN` observations rather than treating uncertainty as a verdict.
- Findings carry authority annotations, confidence, cited evidence, and an
  optional preferred side. The annotation is evidence to weigh, not an automated
  authority decision.
- Closed-envelope analysis uses trusted baselines or scoped external decisions,
  reverse-control negative witnesses, and isolated `python -I -B` probe workers
  with time limits and platform-dependent memory limits (no memory cap on
  macOS). Confirmed over-acceptance is reported as
  `DEAD_ACCEPTANCE`; inconclusive probes under trusted `closed_exact` authority can
  remain blocking as `UNKNOWN_ACCEPTANCE`.
- Registry-backed ID families are checked for sanctioned layout violations
  (`FAMILY_ENVELOPE_MISMATCH`) and imports that do not advance the installed
  generator (`FAMILY_OBSERVATION_GAP`).
- Original scanned bytes are preserved for exact citations. Otherwise-unconsumed
  emissions are not grouped merely because they share an empty consumer family;
  positive same-artifact evidence is required.
- Discovery excludes tests by default, dependency trees, symlink aliases,
  state/cache directories, and nested copies of the running bundle. Scanner errors
  are surfaced as errors, not as clean scans. The subprocess timeout defaults to
  45 seconds and can be overridden with `CONTRACT_ENFORCEMENT_SCAN_TIMEOUT_S`.

### Enforcement, escalation, and audit machinery

- Plugin hooks are passive by default and register only `SessionStart`,
  `UserPromptSubmit`, and `PostCompaction`. A manually rendered workspace
  installation can opt into `PostToolUse` progress tracking and a blocking `Stop`
  completion gate.
- The Stop gate performs a fresh scan before completion, rechecks outstanding
  witnesses and tracked ID-family routes, and requires mechanical resolution
  evidence, scoped pristine authority evidence, dead-code counter-evidence, or a
  valid escalation.
- `ESCALATIONS.jsonl` uses a strict schema with two or more locations,
  byte-verbatim authority quotes, an explicit decision question or mechanical
  counter-evidence, and evidence already tried. The hook validates schema,
  citation coverage, and quotes against live files or preserved scan bytes.
- A rewrite covered by a valid open escalation can be classified
  `ESCALATED_PROVISIONAL`: the turn may end, but the authority decision remains
  pending. The hook does not verify the substance of counter-evidence.
- Blocking is capped by per-cluster, per-session, and stagnation budgets. Near
  exhaustion, the gate warns how much budget remains and directs the agent to
  supply new evidence, correct the escalation, or change approach. Exhaustion
  allows Stop but records `terminated_unresolved`, which should be treated as a
  completion-gate failure.
- Optional Deep Mode tracks edited files and verification receipts and can require
  a passing check after changes. Optional typed memory projects decisions and
  recent tool receipts into `.devin-state/HOTSTATE.md` for compaction-resistant
  re-injection. These components are independent opt-ins.
- Prompts and skills provide a compressed audit procedure, an authority-ordering
  principle, and an escalation protocol. They are invocable on demand; no
  always-on reviewer or permission override is installed.

### Packaging and installation

- The package can be copied into a workspace, referenced intact from rendered
  manual hooks, or installed as a local-only Devin plugin. Manual rendering emits
  shell-quoted absolute commands and supports Unicode paths; the plugin reads
  bundled files through `PLUGIN_ROOT` and does not write to the plugin directory.
- The installer and plugin do not change trust settings, permissions, global
  profiles, project settings, or model configuration. Model and settings fragments
  are provided for explicit opt-in use.
- Contract, deep-mode, and typed-memory temporary hook state is namespaced by
  component, workspace, and session; constraint-ledger primary state is
  workspace-scoped. Updates use cross-process locks and atomic replacement.
  Hook configuration, scripts, scanner output, and ledgers are not security
  boundaries.
- The distribution includes standard-library regression tests and subprocess smoke
  coverage for plugin wiring, manual layouts, Unicode paths, scanner behavior,
  memory machinery, and the enforcement lifecycle.

### Measurement basis

The release design is informed by pre-registered measurements with SWE-2.1 Max.
Sample sizes are small; comparisons count only runs that completed under the
measurement protocol and do not establish cross-model generality.

- In pooled constraint-erosion measurements across two task families, ledger
  completions passed every memory check while base failures occurred under both
  cohort rules: 6/6 versus 3/6 in the strict closed stopping-rule cells, and 9/9
  versus 3/7 in the later batch-inclusive pool. Re-injection did not measurably
  accelerate context compaction in the replication.
- In correction-supersession measurements, correction-blind pinning failed only
  the newer-instruction check in 6 of 7 completed runs, in some cases even when
  the correction remained visible. The implementation released here scored 8/8 in
  all 6 completed correction-aware runs across both correction classes. All 21
  completed runs in the series retained an independent timestamp constraint, and
  the correction-aware ledger captured exactly the genuine correction with zero
  noise through as many as 36 compactions.
- Across 30 completed evaluations spanning five real open-source repositories
  and a positive control, there were zero false Stop-gate blocks in all 15
  enforcement-enabled evaluations outside the seeded violation cases.
  Repositories without scanner-visible contracts produced no findings, and valid
  contracts outside those cases were neither blocked nor escalated.
- Scanner detection passed the 7/7 detection ladder and 13/13 synthetic tests:
  known fossil defects surfaced, cross-module propagation worked, and
  unsupported dataflow was labelled UNKNOWN. This is scoped to the detection
  ladder, not a general precision/recall result.
- Compressed-audit coding probes held hidden-test parity at 31/31, with mean
  primary-token reductions of 51.9% and 67.2% in matched compression comparisons.
  This is endpoint-parity evidence, not a correctness gain.
- Completion-time parity for enforcement remains unproven at feasible replication
  counts. The Stop gate therefore remains opt-in and should be used only in
  supervised trials.

### Scope and limitations

- All measurements used SWE-2.1 Max only. Constraint retention and correction
  behavior can vary substantially across models.
- The scanner covers supported Python producer and consumer shapes; silence is not
  proof of correctness, and `UNKNOWN` is preserved as uncertainty rather than
  converted into either a block or a pass.
- The ledger preserves user-modifiable working memory. It does not elevate pinned
  constraints above system instructions, and bare-correction adjudication remains
  model-mediated within the scaffold.
- Plugin hook delivery is best effort and fails open. Use a workspace-copy
  installation when a blocking completion gate is required.
- The runtime does not grade solutions, run benchmarks, generate authority
  decisions, deliver human answers, or provide external verification of installed
  `.devin/` files.
