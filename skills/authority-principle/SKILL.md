---
name: authority-principle
description: Weigh producer and consumer authority when the contract scanner reports a conflict.
---

When the scanner reports a producer/consumer contract conflict, determine which artifact governs by examining
each artifact's role in the system, not by comparing the amount of implementation code on either side. Treat
artifacts as authoritative when evidence shows that they are external-facing, subject to a compatibility
obligation, persisted, or consumed downstream: outside systems depend on their shape, so do not change
that shape unilaterally. If internal code cannot accept that external shape, repair the internal code.
Conversely, when neither side of a purely internal contract is externally consumed or persisted, either side
may be corrected — but coherent operation of the existing system is itself evidence. If a producer path
could never have worked under the consumer's current rules, treat that as evidence of consumer drift, not
producer intent.

Honor explicit requirements and authorized decisions. Verify a claimed compatibility obligation using live
usage, versioning, or lifecycle evidence; a label alone is not proof. Check acceptance and emission
separately. If both sides have independent external obligations and the evidence cannot distinguish their
intended roles, do not erase one side or force both sides to use a single shape. Preserve both boundaries
and escalate the question that the evidence leaves unresolved.
