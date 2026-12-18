# Review instructions

A failure here means a hook fails open: the scanner or the Stop gate lets a real producer/consumer contradiction through, or a hook crashes and the agent finishes unchecked. That is always Important. So is anything that changes exact bytes of fixtures or evidence files.

- Back every claim about behavior with a file and line.
- When a bug is one case of a pattern, say so and list the other cases.
- When exit-code handling in any file under `hooks/` or `.claude/hooks/` changes, check that a blocking verdict still exits 2 even when state persistence fails.
- When the scanner's recognition rules change, check that `docs/SCANNER.md` still describes them.
- Skip generated files and anything ruff or pytest already checks.
- Style and naming are Nits. Report at most five.
