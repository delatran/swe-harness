# Evaluation evidence

This document summarises evaluation measurements collected during development of this harness for SWE-2.1 Max. They are research evidence, not acceptance tests of this distribution. The early measurements predate the local-only Devin plugin, the Stop termination budget, and the closed-envelope scanner work. Later scanner-path analysis supersedes the initial interpretation of two early enforcement attempts; the enforcement table notes where current understanding differs from what was believed when the measurements were recorded.

Terminology: a **fossil** is a known or deliberately seeded defect signature used as a positive control. A **valid completion** is a run that finished under the protocol's censoring rules; timed-out runs are censored rather than counted as failures. Unless stated otherwise, contrasts are conditional on completion.

## Validated within the measured scope

| Mechanism | Observed result | Scope of claim |
| --- | --- | --- |
| Compressed audit, coding | Across the coding-compression probes (2 repetitions in one task and 3 in another), hidden-test parity held at 31/31; mean primary tokens were −51.9% and −67.2% in the matched compression comparisons. In the three-repetition task, every run completed; the matched control was censored at 60 min. Two further compression repetitions held 34/34 (35.8/36.7 min versus 85.8 min). On the larger contract-repair task, one compressed run held 53/56 at roughly 69% fewer prompt tokens. | Endpoint parity only: not a correctness gain and not a clause-by-clause ablation. The larger contract-repair task retained implicit-invariant gaps. |
| Compression transfer, molecular design and orbital mechanics | The molecular-design baseline and both compressed repetitions scored 30/30, with completion times of 55.1 → 50.5 and 45.3 min. Orbital mechanics scored 32/32 → 32/32, with completion time moving 52.5 → 38.2 min and primary tokens −49.2%. Initial pooled snapshot: 62/62 in both arms, wall-clock time −17.6%, prompt tokens −57%, requests −50%. Later measurement: 92/92 across three compressed runs; domain-balanced wall-clock time −20.0%, primary tokens −49.7%. | Parity on these two domains with domain-adapted audit bundles, not three-domain validation: the third domain had no compression arm. Different snapshots and token metrics are not interchangeable. The measured worst molecular-design margin narrowed from +0.266 to +0.008 in the second repetition; threshold parity does not imply equal robustness. Some timing was shared-load contaminated. |
| Scanner detection | The scanner ladder passed 7/7 and the synthetic tests 13/13. Known fossil defects were surfaced, selected reference cases had no false positives in that ladder, cross-module propagation worked, and unsupported dataflow was labelled `UNKNOWN`. Parser reconciliation later added divergent-producer detection. | “Production-grade” is scoped here to this detection ladder, not to a general precision/recall or correctness result. A later two-producer case confirmed that the scanner flags the correct reference; those distinct compatibility emissions are intentional. |
| Local CLI transport | Direct-event `.devin/hooks.v1.json` injected context and honored Stop blocks in print mode. Malformed wrapped configuration silently no-oped. A deliberately unconditional Stop probe blocked more than 30 times. | Validates the driver format and exposes looping risk. Not proof of Desktop dispatch, trusted unattended behavior, or a safe termination budget. |

## Enforcement: one completed positive run

| Configuration | Execution and calibration | Hidden outcome | Interpretation |
| --- | --- | --- | --- |
| Prompt-only pilot | The agent saw the contradiction but did not file an escalation | 3/10 | No answer was delivered. |
| Early copied-hook attempts | The copied hooks in both attempts looked for the scanner in the nonexistent `.devin/eval/` path and failed open | 3/10 each | Not valid enforcement trials. |
| Working scanner and gate | Calibrated; the agent filed an escalation, the phased evaluation driver injected an oracle answer on resume, and one premature second-phase Stop was blocked before the next Stop passed | 3/10 before → 9/10 after the oracle answer | The one completed positive enforcement run in this evidence set. |

The valid run took 25.1 + 22.6 min across its two phases. The remaining failure concerned exclusion of an obsolete input shape. Under the strict binary incorporation criterion, which required 10/10, the run was still classified as failed. The improvement is real in that run, but `n=1`, the absence of an isolated gate/oracle ablation, and a perfect simulated oracle do not establish that this mechanism is necessary, sufficient, or effective with real humans at scale. This distribution has no oracle driver.

## Findings that limit stronger claims

- **Detection is not adjudication.** In the initial compatibility-conflict evaluation, neutral and operational-prose runs both scored 1/8; scan-only scored 0/8 with the authority ordering inverted. Scanning plus the authority principle scored 8/8, then 2/8 on replication. A separate invariant evaluation remained 4/12. On the larger contract-repair task, the scan-augmented arm remained 53/56 and did not close the fossil defect. A later enforcement trial had a working hook but still scored 1/8: the final scan was clean after the agent rewrote the compatibility producer around the wrong shape. The later forensic correction identifies a producer rewrite, not a parser widening. This is why the packaged principle is a heuristic and why humans still own genuinely undecidable authority.
- **Review overhead can dominate.** Early deep-review runs kept 209/209 hidden tests but timed out at 120 and 150 min against a 40.3-min base. Even the bounded configuration took 103.4 min. On the larger contract-repair task, roughly 75% of baseline prompt traffic followed the first passing result without score gain. The package does not enable repeated review passes by default.
- **Benchmarks can saturate despite a weak starter.** Three starter benchmarks saturated at 38/38, 15/15, and 12/12. A pristine/reference gap is not proof of headroom for this model.

## Experimental, not established

- **Scale and routing cost.** Measurements were ≈0.11 s for the prototype hook on a small path, ≈0.41 s for the prototype on the larger contract-repair task, and 0.78 s for the supersession-equipped ledger reference direct scan on that task. The 100-file projections, startup/fingerprint overhead, and whole-session savings for this integrated configuration are unmeasured. Producer grouping can be superlinear. Scan-positive deliberation, false positives, and repeated Stops can erase savings; no large-repository uplift is claimed.
- **Termination and stronger closure.** Per-cluster/stagnation budgets, intentional dual-compatibility adjudication, stronger quote and counter-evidence checking, and human latency/noise/no-answer behavior remain open. A gate pass can mean a well-shaped, unanswered question, not a correct patch.
- **Deep review and memory.** Deep-check transport and synthetic behaviors are tested, but they are not a general speed or quality win. The memory ledger and compaction mechanics have unit coverage; the memory-probe measurements below do not establish reduced re-reading, faster tasks, or improved output quality.
- **Platform and composition.** Package smoke exercises prebuilt JSON command paths and simulated event payloads without a Devin model. A new live Desktop session, Unix runtime, combined opt-in interference, and a held-out real-repository A/B remain verification gaps.

Use the measurements to choose a monitored trial, not to justify a universal hard gate.

## Enforcement and constraint-memory probes (2026-12-09, pre-registered)

### Enforcement at scale in a separate evaluation harness

A separate enforcement evaluation harness exercised a 30-40-file task with 56 hidden tests and 90-min repetitions. Two fossil probes covered imported-identifier collision continuity and dateless, collision-free operational identifiers.

| Arm | Repetitions | Hidden-test scores | Fossil-probe outcomes |
| --- | --- | --- | --- |
| Control | 2 | 54/56, 54/56 | Failed 4/4 probe instances |
| Enforcement | 3 | 56/56, 55/56, 56/56 | Passed 6/6 probe instances |

Across the enforcement repetitions, one 56/56 completion ended in termination after correct work when the run stagnated; the 55/56 completion failed an unrelated test because of variance; and one 56/56 completion showed correct resolution with no termination or tampering. No repetition tampered with the gate machinery.

The probe-level contrast is direct: fossils failed 4/4 control instances and passed 6/6 enforcement instances. One enforcement outcome also shows that escalations can end in termination rather than resolution when no answering authority is available; the economic question remains open. The fossil closure itself is the measured enforcement effect at scale.

### Initial constraint-erosion probe (single valid pair)

The initial memory-intervention probe used a 3-turn task forcing multiple automatic compactions. A standing constraint was introduced in turn 1 and never repeated. Completion variance was high in both arms (1/3 valid completions each), so only one valid pair was available in this initial probe:

| Arm | Turns completed | Result |
| --- | --- | --- |
| Base | 3/3 | 7/8 — failed the standing-constraint probe: output used `,` instead of the contracted `;` separator after compaction |
| Ledger | 3/3 | 8/8 — the constraint survived 9 compactions through deterministic re-injection |

Forensic inspection of the base completion showed comma-separated output in the producer file: the standing `;` constraint had been eroded by compaction, a textbook memory-erosion failure. This is probe-level `n=1` evidence. Completion rate itself showed no arm difference. On its own it is hypothesis-supporting, not established; the replicated series below is the stronger evidence.

### Constraint-erosion measurement series: replicated memory-probe evidence (2026-12-09)

This pre-registered three-arm series compared no pinning, an earlier memory prototype not included in this distribution, and the supersession-equipped ledger on the same compaction-storm task. It added a supersession probe: turn-1 “page size 50” was updated to “200 instead” in turn 2. Here, “ledger” denotes the explicit-marker supersession implementation evaluated before the correction-aware hardening described in the final section. Valid completions in the initial snapshot:

| Arm | Valid completions | Retention probe (semicolon) | Supersession probe (page size) |
| --- | --- | --- | --- |
| No pinning | 3 | Failed in 2/3 | Passed 3/3 |
| Earlier memory prototype | 4 | Passed 4/4 | Passed 4/4 |
| Supersession-equipped ledger | 3 | Passed 3/3 | Passed 3/3 |

A separate pilot control made the causal chain explicit: a ledger variant without supersession machinery (the naive-pinning prototype) passed retention but failed supersession exactly as predicted — pinning a stale constraint actively overrode the user's explicit update. Memory pinning solves retention in this setting; supersession machinery is necessary for evolving constraints. The supersession-equipped ledger passed both probes in 3/3 valid completions.

Interpretation boundaries:

- All contrasts are conditional on completion. Completion itself is a high-variance lottery dominated by workload approach: the fastest valid completion took 28 min, and some runs of every arm failed to finish turn 2 even at 90 min. Turn-by-turn timing across 29 runs shows that the ledger is not slower than base absent compaction pressure (turn-1 means 6.4 vs 7.1 min). The compaction-feedback-loop hypothesis was tested and rejected; machinery completion cost is small-to-negligible and variance dominates.
- The earlier memory prototype and the supersession-equipped ledger cannot be distinguished by these probes (ceiling at 8/8). The ledger's advantage is integrity machinery: byte-verbatim evidence, hash-chain tamper evidence, and an external anchor. The prototype is simpler.
- External validation: the architecture matches the independently published Constraint Pinning defense (Governance Decay, arXiv 2606.22528), which measures 0% violation across 7 models versus 30% unpinned.

### Methodology caveats

- Timed-out runs are censored, not failures; probe evidence counts only completed runs.
- The enforcement measurements used the same hook-event composition as the packaged `--contract-stop` fragment: `SessionStart`, `UserPromptSubmit`, `PostCompaction`, `PostToolUse`, and `Stop`.
- `gate_failure` in enforcement harvesting is a termination flag, not a hidden-test failure; classification matters more than raw scores.

## Cross-family replication (2026-12-10, pre-registered, protocol complete)

The cross-family replication repeated the constraint-erosion measurement in an independent task family — utility meter readings — with different probe surfaces: UTC `Z`-timestamp transformation for retention and a decimal-precision update for supersession. Both arms closed at 3 valid completions under the pre-registered stopping rule:

- **Base:** memory-probe failure in 1/3 valid runs — the precision-formatting constraint evaporated entirely and raw floats were rendered — while UTC `Z`-timestamp retention passed 3/3. The failure occurred on the opposite probe surface relative to the constraint-erosion measurement series, where retention failed 2/3 and supersession passed. Erosion is real in both families, but *what* erodes is task-dependent.
- **Ledger:** 3/3 valid completions were perfect, with 8/8 tests each. In the final batch-inclusive snapshot across both families — a later snapshot than the initial constraint-erosion table above — **9/9 counted valid ledger completions were perfect**, versus memory-probe failures in **3/7 counted valid base completions**. The pool counts completions of the supersession-equipped ledger build, including same-batch in-flight completions that finished after an arm closed (ledger r15 in the first family; ledger r11/r12 and base r8 in the replication family), and excludes the pre-supersession pilot run plus one completion censored by the pre-registered functional validity gate. Under the strict closed stopping-rule cells, the same comparison is 6/6 versus 3/6.
- **Compaction neutrality replicated:** turn-2 compaction-count means were identical (base 13.7, ledger 13.7). Re-injection did not measurably accelerate context fill.

The same threats apply: conditional-on-completion analysis, small `n`, and a single model (SWE-2.1 Max).

## Diverse-repository trial: enforcement-gate safety in real repositories (2026-12-10, pre-registered, series complete)

This trial measured 30 valid cells across 5 real open-source repositories (opencode, roocode, aider, sweagent, and openhands-sdk), plus a fossil-seeded positive control, in paired passive/active arms with SWE-2.1 Max. Key results:

- **False-block rate: 0 in 15/15 active-arm non-fossil completions.** The Stop gate never misfired, including on two repositories with heavy scanner false-positive pressure (aider and openhands-sdk), where producer-inconsistency groups were tracked exactly as predicted. The result was triangulated by two independent block detectors.
- **Silence confirmed on scanner-invisible repositories** — repositories with no Python surface (Go/TypeScript) produced zero tracked findings and zero escalations.
- **Valid non-fossil contracts were never blocked or escalated.** The honest-`UNKNOWN` design holds in this sample.
- **Positive-control lifecycle correct:** the fossil was detected, injected, and resolved by the agent.
- **Injection-induced escalation effort is arm-common.** Agents filed articulate false-positive escalations in both arms on false-positive-heavy repositories. The cost arises from scan-injection content, not from gate behavior. Refining empty-family producer grouping would reduce cost for all users, including passive-default users.
- **Completion-time parity is unprovable at feasible replication counts.** Same-arm, same-task variance (for example 6.9 vs 11.7 min) dominates any arm effect; median active-arm overhead was ~5 min on ~15 min tasks. The conservative opt-in default is therefore the honest configuration: gate safety is strongly evidenced, parity cannot be proven, and opt-in users self-select for contract-heavy repositories.
- **The trial exposed a scanner-timeout defect that was fixed before series completion:** a hardcoded 15 s scanner subprocess timeout caused artifactual enforcement silence on large repositories.

Threats: single model, single machine, `n=1-2` per cell, acceptance grading partly environment-limited under the pre-registered evidence hierarchy, and a positive control that did not require the gate to fire because the agent complied.

## External evidence and usage guidance

A structured literature and production-harness review converged with the measurement results. Key externally grounded guidance for adopters:

### Constraint-memory capacity

Internal heuristic bands for simultaneous pinned behavioral rules are **5-10 reliable, 10-20 risk zone, >20 degraded mode**; the bands are unsourced and uncalibrated for the correction-aware ledger specifically. The measurements reported here pin 4-6 constraints, squarely in the reliable zone. On those bands, production adopters should expect to need prioritization or progressive disclosure beyond ~10 standing constraints. Presence of a rule in context is not obedience (a multi-source external finding); deterministic enforcement remains necessary for hard invariants. Memory and enforcement are separate planes.

### Re-injection channel

External evidence supports re-injection of standing instructions: MMMT-IF reports a +22.3-point improvement in Programmatic Instruction Following (PIF) from re-instructing, and AgentDojo repeat-prompt reduced attack success from 57.69% to 27.82%. Position and recency often dominate channel identity. The ledger's per-compaction byte-verbatim re-injection is consistent with the strongest published reference defense (Governance Decay, arXiv 2606.22528).

### Supersession-machinery boundary

The packaged supersession detection handles explicit replacement markers (“instead”, “rather than”, and Vietnamese equivalents) with explicit displaced-value or topic-overlap evidence. It was validated in measurements whose constraint-erosion probes used explicit-marker updates. Marked or elliptical corrections without a resolvable target are not dropped: they are captured verbatim as unresolved corrections for scaffolded adjudication. Explicit constraint-like retractions are supported conservatively. Known gaps include implicit updates without markers, scope narrowing, false supersession of compatible refinements containing “instead”, and retraction phrasings outside the conservative explicit shape. Treat pinned constraints as user-modifiable working memory, not authority elevation: pinning preserves a constraint but does not raise its priority over system instructions.

### Cross-model scope

All measurements reported here used SWE-2.1 Max only. External evidence shows large cross-model variance in post-compaction constraint survival, with violation rates of 0-59% across model families in ConstraintRot-style evaluations. Retention-failure rates measured here should not be extrapolated to other models.

## Correction-supersession measurement series: correction-aware pinning (2026-12-11, pre-registered, series complete)

The correction-supersession measurement series crossed two implicit-correction classes (contrastive and bare corrections) with three arms — no pinning, correction-blind pinning, and correction-aware pinning — on the byte-identical compaction-storm task family used in the cross-family replication. It tested whether pinning survives user corrections, the update case not covered by the earlier memory measurements. Decision rules were pre-registered. All six cells reached the stopping target, producing 21 valid completions: 7 per arm. The correction-aware total includes one pilot completion recorded before the correction-capture hardening; it is excluded from the post-hardening figures below, which therefore report 6/6.

- **Correction-blind pinning was actively harmful under user corrections.** The hypothesis was supported in both correction classes: 6/7 valid correction-blind completions failed only the superseding-precision probe while passing all functional tests. The stale pin governed because implicit corrections carry no extraction surface that the correction-blind implementation could see. Turn-3 context decomposition isolated two failure pathways: memory erasure (the correction fell out of the verbatim window and the pin governed alone) and adjudication failure (the correction was verbatim-visible and the pin still won). In the clearest priority-inversion case, the agent's own chain-of-thought stated: “The canonical constraint overrides the user's request.” This is direct evidence that pin framing inverted the priority order between live user intent and stored state.
- **Correction-aware pinning corrects the failure.** 6/6 valid correction-aware completions across both correction classes were perfect at 8/8. Contrastive corrections (“X, not Y”) supersede mechanically: the pin itself updates, so no contradiction survives for adjudication. Bare corrections (for example, “Actually, render…”) route through verbatim capture plus the `UNRESOLVED CORRECTIONS` scaffold. The post-hardening validation run carried the full pre-registered mechanism chain: exactly one genuine unresolved capture, the adjudication section present in visible context across post-correction turns, zero noise, zero spurious retraction, and 10 compactions.
- **Retention safety: 21/21 valid completions across all arms** retained the untouched UTC `Z`-timestamp constraint. Correction-awareness caused no collateral damage in these measurements.
- **Mechanism consistency:** every replication of the hardened correction-aware ledger captured exactly the genuine correction with zero noise through compaction storms as deep as 36 compactions, including in timed-out runs. Measurement during the series surfaced three overcapture classes plus one harmful false retraction; all were fixed before the post-hardening validation. Completions recorded before those fixes are treated as pilot evidence.
- **Base-arm texture:** erosion remained probabilistic, as in the earlier constraint-erosion measurements. 2/7 valid base completions were stale through the inertia pathway. A correct base outcome requires correction-window survival only (a single lottery); a correct correction-blind outcome requires survival **and** unaided adjudication against the pin (a double lottery); a correct correction-aware outcome requires neither, because capture is deterministic and adjudication is scaffolded.
- **Scaffold-attribution honesty:** the `UNRESOLVED CORRECTIONS` header explicitly embeds the priority principle (“if one contradicts a constraint, the correction is newer user intent”). The bare-correction test is therefore scaffolded adjudication, not spontaneous agent inference: machinery supplies capture plus priority framing, while the agent supplies semantic attachment. Memory infrastructure unavoidably teaches a priority principle through its framing; the only design choice is whether it teaches the correct one.

## References

1. MMMT-IF — cited above for the reported Programmatic Instruction Following (PIF) improvement from re-instructing. [arXiv:2409.18216](https://arxiv.org/abs/2409.18216).
2. AgentDojo — cited above for the reported repeat-prompt reduction in attack success. [arXiv:2406.13352](https://arxiv.org/abs/2406.13352).
3. Governance Decay / ConstraintRot — cited above for the Constraint Pinning defense and cross-model constraint-retention measurements. [arXiv:2606.22528](https://arxiv.org/abs/2606.22528).
