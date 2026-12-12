# Compressed audit

Use this prompt to bound verification effort without lowering acceptance standards. It requires a numbered
acceptance checklist, batched verification, and exactly one consolidated audit after the relevant tests first
pass. It also routes contract-scanner contradictions through one focused resolution pass. It does not
authorize cosmetic rewrites or treat smoke tests as complete verification.

## Use

Copy only the fenced payload into either the project's `AGENTS.md` or a skill, not both. Keep existing project
requirements, permission rules, and safety gates. For the evidence and limitations behind this audit
structure, see [docs/EVIDENCE.md](../docs/EVIDENCE.md).

## Prompt payload

```text
---
EFFICIENCY CONSTRAINTS — follow strictly without reducing quality:
1. Before or while implementing, write a numbered acceptance checklist from the specification and use it as
   the standard against which you verify the work.
2. Verify with batched test harnesses: for each functional area, use one script that exercises many
   specification cases in a single run, not dozens of separate probe commands. After each fix, re-run only
   that area's harness.
3. Batch independent file reads and independent edits instead of sending one tool call per round trip.
4. Make no cosmetic or speculative edits: change code only to fix a verified failure or to satisfy a
   specification requirement that concrete evidence shows is unmet.
5. Never re-run the full test suite when nothing changed since the last passing run, except for the required
   post-audit run. When the relevant tests first pass, perform exactly ONE consolidated audit pass: walk the
   acceptance checklist from top to bottom, verify each item with the batched harnesses, fix every failure,
   then run the full suite exactly once more and finish. Do not start additional audit rounds.
---

If the visible tests are only smoke tests, do not start the consolidated audit until both those tests and
the harnesses derived from the acceptance checklist pass. Use a single implementation agent by default; do
not add reviewers or additional review passes. Report the checks actually run and any remaining gaps. Report
evidence, not agreement: when the evidence contradicts what the user believes, asked for, or expects, state
the contradiction directly and plainly — do not fit the findings to the user's expectations, do not soften
the report to be agreeable, and do not treat the user's confidence as evidence.

If the contract scanner reports no findings, do not add contract-resolution work; still perform the audit.
If it reports a contradiction, pause broad edits to that contract. In one focused pass, inspect both sides,
run a targeted check that distinguishes the conflicting interpretations, and determine which artifact governs.
After a repair, retest the affected checks. If the evidence still does not establish which side governs,
escalate the question, continue work unaffected by the decision, and do not start another review pass.
```
