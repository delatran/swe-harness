# Configuration fragments

For manual layouts A and B, use `render_hooks.py <hook-dir>` to turn the templates into a direct event map. It prints merge-ready JSON without changing any configuration. `<hook-dir>` contains the Python hook scripts; it is not the project root. Layout C loads the bundle's root [`hooks.json`](../hooks.json) directly; do not render or merge it.

| File | How to use it |
| --- | --- |
| `hooks.v1.json` | Base template: `SessionStart`, `UserPromptSubmit`, `PostCompaction`. Passive, non-blocking feedback only. |
| `contract-stop.fragment.json` | `--contract-stop`: adds progress tracking and corrective feedback on `PostToolUse` and a blocking `Stop` hook with a termination budget. Enable only in supervised sessions. |
| `deep-hooks.fragment.json` | `--deep`: enables the independent Deep Mode verification, syntax, and subagent hooks. |
| `memory-hooks.fragment.json` | `--memory`: enables the independent, non-blocking typed-memory hooks. |
| `ledger-hooks.fragment.json` | `--ledger`: enables experimental hooks for the ledger memory layer. |
| `cli-settings.fragment.json` | Optional user-level CLI default model; `--model swe-2-1-max` is the per-session alternative. |
| `desktop-settings.fragment.json` | Optional local Desktop ACP model preference. Do not put it in CLI config. |

## Typed memory activation

`--memory` installs only the parser and projector. It does not infer decisions from assistant prose; the agent must be instructed to maintain `.devin-state/DECISIONS.md`, or the typed-decision portion of the projection remains empty. Add a block like this to the project's `AGENTS.md` or equivalent agent instructions:

```text
When typed memory is enabled, maintain `.devin-state/DECISIONS.md` for durable decisions. Use the next unused D number and this fixed shape:

## D1 — phase: implementation — status: active
Decision: <the decision and its scope>
Evidence: <the artifact or observation supporting it>
Rejected: <at least one rejected alternative>

Do not duplicate an id. To retire a decision, change its status to `reversed` or `superseded-by-D2` (using the actual successor number); do not delete the entry.
```

The hook parses that file after tool use and renders `.devin-state/HOTSTATE.md` from decisions plus recent edit/check receipts. `DECISIONS.md` is called a ledger in `memory_hooks.py`, but it is not the correction-aware constraint ledger enabled by `--ledger`: typed memory projects typed decisions and receipts, while the constraint ledger stores user constraints byte-verbatim and re-injects them after compaction.

The workspace `.devin/hooks.v1.json` is the **direct event map**. User-level CLI `config.json` puts the same map under `"hooks"`. For an event you already have, append the new matcher objects to its array; keep existing rows and configure each harness script/event pair only once. Do not merge renderer output into both global and workspace settings.

See [INSTALL.md](../docs/INSTALL.md) for all three layouts, trust, and rollback.
