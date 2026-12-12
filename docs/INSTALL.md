# Install SWE Harness

This page covers setup, verification, and rollback. See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the mechanism and trust boundaries before enabling a blocking gate.

## 1. Check prerequisites

Use CPython 3.11 or newer; 3.11 through 3.14 are CI-tested, and the scanner includes a fallback for 3.15+, where the deprecated `sre_parse`/`sre_constants` stdlib aliases were removed. Manual hook commands use `python` on Windows and `python3` on macOS/Linux; put the applicable executable on the `PATH` used by Devin and inherited by hook processes. The plugin bootstrap additionally requires a bare `python` executable on every operating system. You need a local Devin CLI with lifecycle hooks and access to the `swe-2-1-max` model. There is no `pip install`. Git is optional: Deep Mode snapshots the Git working tree when available and otherwise uses tool-reported edits.

Obtain the source as a Git clone or an unpacked archive. Keep the package directory intact at a location you control, and inspect the scripts before registering them: hooks run with the CLI user's permissions. Start in one trusted workspace without a contract Stop gate. Do not overwrite existing `.devin` scripts with the same names without checking them.

**Devin Desktop Restricted Mode:** hooks neither load nor run in an untrusted workspace, even when the plugin is installed. Trust the workspace in Desktop only after reviewing it; CLI trust and a successful `devin plugins list` are not evidence of Desktop execution.

Set a package-path variable once, replacing the example paths. The examples below use the same variable in every layout. Run manual-layout commands from the target project root.

PowerShell:

```powershell
$Harness = (Resolve-Path -LiteralPath 'C:\path with spaces\swe-harness').Path
Set-Location -LiteralPath 'C:\path with spaces\target-project'
```

POSIX shell:

```sh
harness='/absolute/path with spaces/swe-harness'
cd '/absolute/path with spaces/target-project'
```

## 2. Choose one layout

| Layout | Use it for | Contract Stop gate |
| --- | --- | --- |
| A. Workspace copy | Workspace-owned hook and scanner copies | Available with `--contract-stop` |
| B. Intact package reference | Rendered manual hooks without copying the package | Available with `--contract-stop` |
| C. Devin plugin | Passive evidence and skills with the least file setup | Not registered |

### A. Copy the hooks and scanner into the workspace

The scanner must be beside the copied enforcement script. Copying hook scripts without `contract_scan.py` makes contract scanning unavailable.

PowerShell, from the target project root:

```powershell
New-Item -ItemType Directory -Path '.devin' -Force | Out-Null
foreach ($File in @('enforcement_hooks.py', 'deep_hooks.py', 'memory_hooks.py', 'ledger_core.py', 'ledger_hooks.py')) {
    Copy-Item -LiteralPath (Join-Path $Harness "hooks/$File") -Destination '.devin'
}
Copy-Item -LiteralPath (Join-Path $Harness 'scanner/contract_scan.py') -Destination '.devin'
python -B "$Harness/config/render_hooks.py" '.devin'
```

POSIX shell, from the target project root:

```sh
mkdir -p .devin
for file in enforcement_hooks.py deep_hooks.py memory_hooks.py ledger_core.py ledger_hooks.py; do
    cp "$harness/hooks/$file" .devin/
done
cp "$harness/scanner/contract_scan.py" .devin/
python3 -B "$harness/config/render_hooks.py" .devin
```

These commands render the passive base configuration. For a supervised completion gate, render instead with `--contract-stop`:

```powershell
python -B "$Harness/config/render_hooks.py" --contract-stop '.devin'
```

```sh
python3 -B "$harness/config/render_hooks.py" --contract-stop .devin
```

Scanner errors block Stop when known obligations or initial evidence exist, such as a configured pristine baseline. Budget exhaustion allows Stop without resolving the gate. This is not an authorization boundary.

`deep_hooks.py` and `memory_hooks.py` can be omitted when those options are not selected. `ledger_core.py` and `ledger_hooks.py` are required together for `--ledger` and can be omitted together otherwise, because the ledger hook imports its core module. If these `.devin` names are already in use, put the copies side by side in a dedicated `.devin/swe-harness/` folder and pass that folder to the renderer.

### B. Reference the intact directory

Skip the file copies and render against the package's `hooks/` directory:

```powershell
python -B "$Harness/config/render_hooks.py" "$Harness/hooks"
```

```sh
python3 -B "$harness/config/render_hooks.py" "$harness/hooks"
```

The renderer prints absolute, shell-quoted commands, so hook location does not depend on the current directory. The contract hook resolves the scan root from Devin's `DEVIN_PROJECT_DIR` when present, otherwise from the event or process working directory—not from the package location. Put the interpreter on the hook-process `PATH` (`python` on Windows, `python3` elsewhere), or pass `--python` with a bare executable name such as `python3.11`. Spaces and Unicode are supported; on Windows the renderer rejects characters that expand differently across shells (`%`, `!`, `$`, backtick, `"`).

For either manual layout, add `--contract-stop` only for supervised evaluation. `--deep`, `--memory`, and `--ledger` are independent options; enable them one at a time when evaluating behavior. `--deep` renders its own Stop row and can block independently; `--ledger` renders a passive Stop row but never blocks. `--ledger` installs the constraint-memory hooks from `config/ledger-hooks.fragment.json`: directive sentences from user prompts are recorded byte-verbatim in a hash-chained ledger and their projection is re-injected after compaction, with supersession folding and tamper evidence. It never blocks. See [`docs/EVIDENCE.md`](EVIDENCE.md) for measurement results and caveats.

### C. Install the Devin plugin for passive evidence and skills

Use a local Devin build that supports plugin hooks and `PLUGIN_ROOT`. Sign in with `devin auth login` if necessary. Change to the reviewed package directory — PowerShell: `Set-Location -LiteralPath $Harness`; POSIX: `cd "$harness"` — then install and inspect the plugin:

```sh
devin plugins install --local .
devin plugins list
devin plugins info swe-harness
```

Check that `swe-harness` is present and not blocked by policy. `--local` links this folder on this machine, and file changes apply to a new session. For a Git source rather than a local checkout, pass its `owner/repo`, git URL, or `owner/repo#subpath` form; omit `--local` to record it in your personal Devin Cloud manifest, or keep `--local` for a machine-local install. If `read_config_from.cloud` is disabled, personal cloud plugins do not load, so use `--local`. Enterprise policy can still prevent activation. The manifest targets local CLI and Desktop sessions, not cloud sessions.

The root [`hooks.json`](../hooks.json) registers `SessionStart`, `UserPromptSubmit`, and `PostCompaction` only. There is nothing to render or merge. Invoke `/swe-harness:compressed-audit`, `/swe-harness:authority-principle`, or `/swe-harness:escalation-protocol` as needed; the plugin ships no root `AGENTS.md`/`rules` or permission overrides.

**Plugin hooks are best effort and fail open.** A missing or failed plugin hook does not stop the session. Use Layout A or B for a blocking Stop gate, not Layout C. Before switching layouts, remove the old layout's manual rows or plugin registration. Devin runs hooks from multiple layers, so registering the same script/event pair twice can double-count attempts or inject duplicate context.

The plugin bootstrap requires a bare `python` executable on the hook-process `PATH` on every operating system; a shell alias is not sufficient. The static double-quoted Python command reads `PLUGIN_ROOT` with `os.environ`, so neither PowerShell nor a POSIX shell expands the path as command text. The `%`, `!`, `$`, and backtick restriction above belongs to the manual Windows renderer, not this bootstrap. Use Layout A or B if the client does not supply `PLUGIN_ROOT` or a working `python`.

## 3. Merge the rendered JSON (A/B only)

The renderer writes JSON to stdout; it never edits configuration. Open or create `<workspace>/.devin/hooks.v1.json` as UTF-8. If the file does not exist, save the renderer output as its complete contents. Otherwise append each array's matcher objects to the existing event array and add new event keys as needed. Preserve existing hooks and configure each harness script/event pair only once. Do not paste a second event key with the same name. Validate the merged file as JSON before starting a session. This file has **no top-level `hooks` wrapper**:

```json
{
  "UserPromptSubmit": [
    {
      "matcher": "",
      "hooks": [
        {"type": "command", "command": "python -X utf8 -B \"C:/path with spaces/swe-harness/hooks/enforcement_hooks.py\"", "timeout": 60}
      ]
    }
  ]
}
```

**User-level Layout B:** in `%APPDATA%\devin\config.json` on Windows or `~/.config/devin/config.json` elsewhere, merge the event map **inside** the `hooks` key. Keep the rest of the file and existing hooks. Global rows can run in every local project; keep the global contract setup passive. To pilot blocking in one workspace while passive rows are global, merge only the contract `PostToolUse` and `Stop` rows from `--contract-stop` into that workspace. Do not merge the same rows into both user and workspace configuration. See [Devin hook locations and format](https://docs.devin.ai/cli/extensibility/hooks/overview#where-hooks-live).

When changing options or moving the package, re-render and replace only the rows generated by this harness. For a copied layout, replace the hook scripts and scanner together. Start a fresh session after replacement so the gate can capture the pre-edit baseline.

**Model:** use `devin --model swe-2-1-max`, or merge the `agent.model` key from [`cli-settings.fragment.json`](../config/cli-settings.fragment.json) into user CLI settings. Use `agent.subagent_model` instead for `subagent_explore` and custom subagents that do not specify a model; `subagent_general` inherits the main agent model unless overridden. In local Devin Desktop, select SWE-2.1 Max in the model picker; the optional [`desktop-settings.fragment.json`](../config/desktop-settings.fragment.json) shows the ACP preference for selecting that model and is not CLI configuration. Desktop ACP preference keys are client-dependent; verify model selection and hook execution in a Desktop session before relying on them.

**Optional instructions (A/B):** paste only the **Prompt payload** blocks from [`prompts/`](../prompts/) into the project's `AGENTS.md` or a skill, not both. Keep project requirements and permission rules. Remove conflicting instructions from other harnesses, such as always-on multi-pass review requirements; do not remove existing project safety or acceptance gates.

## 4. Verify before enabling a Stop gate

From the package directory, run the stdlib-only wiring smoke test. It creates its own fixture and checks manual and plugin subprocess wiring without invoking a model or changing Devin configuration. A skipped plugin-hook case means the bare `python` executable requirement is unmet.

PowerShell:

```powershell
python -B tests\smoke_test.py -q
```

POSIX:

```sh
python3 -B tests/smoke_test.py -q
```

From a target workspace, inspect the scanner directly:

```powershell
python -X utf8 -B "$Harness/scanner/contract_scan.py" . --json --no-fail
```

```sh
python3 -X utf8 -B "$harness/scanner/contract_scan.py" . --json --no-fail
```

`--no-fail` permits findings with exit 0. Examine `conflict_count`, `producer_inconsistency_count`, `envelope_findings`, `family_envelope_mismatch_count`, `family_observation_gap_count`, `family_observation_gaps`, `coverage`, and `unknowns`. For standalone closed-envelope checks, pass `--authority-baseline` with a reviewed, pristine authority directory. Without authoritative closure evidence, silence or `UNKNOWN_CLOSURE` is not assurance that the input grammar is exact.

Start `devin --model swe-2-1-max` from the project root, review and accept workspace trust only if authorized, then use `/hooks` to confirm the event, matcher, and source for each registration. For Layout C, the source should be labeled with the plugin name. A clean project is normally silent; missing hook rows or a scanner-unavailable message do not constitute a clean scan. To positive-test live surfacing, create these two files together in one directory at the root of a scratch workspace — `read_badge.py`:

```python
import re
BADGE = re.compile(r"([A-Z]{2})\|(0|[1-9][0-9]*)")
def parse_badge(text):
    if not BADGE.fullmatch(text):
        raise ValueError("invalid badge")
    return text
```

and `phát_mã.py`:

```python
from read_badge import parse_badge
def issue(kind, serial):
    return parse_badge(f"{kind}|{serial:04d}")
```

The producer renders `XX|0001`-shaped zero-padded serials while the consumer grammar forbids leading zeros, so the scanner should surface a wire-format contradiction on the next session or prompt. Restart the session after editing configuration rather than relying on hot reload.

### Print mode and recovery

A non-interactive smoke invocation is:

```sh
devin --model swe-2-1-max --process-model in-process -p "Summarize this repository without editing files."
```

Print mode cannot prompt for workspace trust, so trust the workspace in an interactive session first. `--respect-workspace-trust false` skips only workspace trust and is not an installation step. Print mode auto-denies tool calls that still need interactive approval and continues the turn; use narrowly scoped existing entries in the `permissions.allow` array for intended unattended actions, not a broader permission mode. Print mode does not wait for a human answer and does not supply external authority decisions.

A Stop block can cause another model attempt. The contract budget limits its own blocking, not wall-clock time, model calls, or other gates. Use an external wall-clock limit for unattended runs. If `ENFORCEMENT_TERMINATED.json` appears under `.devin/` or at the workspace root, treat it as completion-gate failure even if Stop exited zero. Inspect the diagnostic, resolve the outstanding obligations, and start a fresh session; do not treat the fail-open Stop as success.

To roll back a manual Stop gate, cancel if needed, remove only the contract `Stop` and `PostToolUse` rows whose command runs `enforcement_hooks.py`, then start or resume with the new configuration. Passive rows can remain. Remove the appropriate independent rows to disable Deep Mode, typed memory, or ledger memory. To remove a device-local Layout C install, run `devin plugins remove --local swe-harness` and restart the session.

As per-process kill switches, `SWE_HARNESS=0` disables every harness hook, while `CONTRACT_ENFORCEMENT=0` disables only the contract enforcement hook, `SWE_DEEP_HOOKS=0` disables Deep Mode, `TYPED_MEMORY=0` disables typed memory, and `LEDGER_HOOKS=0` disables ledger memory; set the variable in the environment launching Devin (for example, `$env:SWE_HARNESS='0'` in PowerShell before launch, or `SWE_HARNESS=0 devin ...` for one POSIX invocation). For contract failures, inspect `<temp>/devin-swe-harness-contract/errors.log`. Use `python -c "import tempfile; print(tempfile.gettempdir())"` in the same environment to find `<temp>`. No active finding, a disabled hook, and a failed hook are different states.
