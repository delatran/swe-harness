# Escalation protocol

Use this prompt when two workspace artifacts that appear authoritative contradict each other and you cannot
determine from the available evidence which one governs. It defines when to escalate, the exact JSONL record
format, the quoting rules, and how to handle work while a decision is pending. It does not detect conflicts,
send the record, or guarantee that an answer is correct.

## Use

Copy only the fenced payload into either the project's `AGENTS.md` or a skill, not both. The package does not
deliver the question or supply an answer; ask the authorized human in the conversation. For the evidence and
limitations behind this protocol, see [docs/EVIDENCE.md](../docs/EVIDENCE.md).

## Prompt payload

```text
---
ESCALATION PROTOCOL — follow exactly:
Escalate only when two workspace artifacts that appear authoritative impose requirements that cannot all be
satisfied — for example, documents, code artifacts, data files, or call sites — and you cannot determine from
the available evidence which artifact governs. Do not escalate merely because you are uncertain, documentation
is missing, code is unfamiliar, or implementation is difficult; resolve those problems yourself and record
your assumptions in the acceptance checklist.

Before escalating, run a targeted check that distinguishes the conflicting interpretations and look for
corroborating artifacts, external obligations, and documented intent. If these checks determine which
artifact governs, follow that artifact and record why. Otherwise, append exactly one entry per contradiction
to the ESCALATIONS.jsonl file at the workspace root, using one JSON object per line.
Include "locations" (a list of at least two distinct file:line citations covering BOTH sides; when producer
emissions diverge, cite both producers), "authority_a" and "authority_b" (what each artifact specifies; each
value must include a verbatim fragment of at least 12 characters in backticks), "conflict" (one sentence
explaining why both cannot hold), "decision_needed" (a closed question with explicit answer choices, ending
in "?"), and "evidence_tried" (a non-empty string describing the checks you ran and why they did not resolve
the conflict).

BYTE-VERBATIM RULE: Copy each fragment directly from a cited file. Preserve the exact characters, including
quote style, whitespace (including line endings), and punctuation. Never retype, paraphrase, or normalize a
fragment. If the file uses f"...", do not change it to f'...'. Escape characters for JSON as needed so the
decoded value contains the exact source fragment.

ARTIFACT-SELECTION RULE: Quote the conflicting artifacts themselves: for divergent producer emissions, the
exact line in each producer; otherwise, the exact line that produces the value and the exact grammar,
consumer, or schema line that constrains it — not documentation or prose describing them. Even when
documentation describes the relationship, do not use it as a substitute for the artifacts that carry the
disputed shapes. Cite documentation only as supplementary evidence.

Ask the authorized human the "decision_needed" question in the conversation. Filing the record does not send
it or obtain an answer. Continue only the work that does not depend on the decision. When an authorized answer
is available, incorporate and verify it. Until then, report affected work as blocked or partial, not complete.
Do not guess when correctness depends on the authority decision.

Calibration discipline: never escalate a conflict that evidence can settle; never combine separate
contradictions into one entry; never use escalation to avoid difficult analysis. When a reproducible
observation or executable check demonstrates a scanner false positive or a dead producer, use
"kind": "false_positive" or "kind": "dead_code" and put the observation or check and its result in
"mechanical_counter_evidence" instead of "decision_needed"; keep the two-sided citations and other fields.
Do not delete or hide evidence that a path is live merely to clear the gate.
```
