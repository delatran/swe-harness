"""Render the selected hook fragments; never write to a user's config."""

import argparse
import json
import os
import re
import shlex
from pathlib import Path

CONFIG_DIR = Path(__file__).resolve().parent
COMMAND = re.compile(r'python -X utf8 -B "__HOOK_DIR__/([a-z0-9_]+\.py)"')


def quote_path(path):
    if os.name != "nt":
        return shlex.quote(str(path))
    text = path.as_posix()
    if any(char in text for char in '%!$`"'):
        raise ValueError("Use a Windows hook path without %, !, $, backticks, or double quotes.")
    return f'"{text}"'


def render(hook_dir, fragments, launcher):
    sibling = hook_dir / "contract_scan.py"
    package = hook_dir.parent
    bundled = hook_dir.name == "hooks" and (package / "VERSION").is_file() and (
        package / "scanner" / "contract_scan.py"
    ).is_file()
    if not sibling.is_file() and not bundled:
        raise ValueError(f"Cannot locate contract_scan.py for {hook_dir}")
    if "ledger-hooks.fragment.json" in fragments and not (hook_dir / "ledger_core.py").is_file():
        raise ValueError(f"Ledger hooks require ledger_core.py alongside the hook scripts in {hook_dir}")

    result = {}
    for filename in fragments:
        fragment = json.loads((CONFIG_DIR / filename).read_text(encoding="utf-8"))
        for event, entries in fragment.items():
            for entry in entries:
                for hook in entry["hooks"]:
                    match = COMMAND.fullmatch(hook["command"])
                    if not match:
                        raise ValueError(f"Invalid command template in {filename}: {hook['command']}")
                    script = hook_dir / match[1]
                    if not script.is_file():
                        raise ValueError(f"Hook script missing: {script}")
                    hook["command"] = f"{launcher} -X utf8 -B {quote_path(script)}"
            result.setdefault(event, []).extend(entries)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hook_dir", type=Path, help="folder containing the hook scripts (.devin or the bundle's hooks/)")
    parser.add_argument("--contract-stop", action="store_true", help="add the experimental contract Stop gate")
    parser.add_argument("--deep", action="store_true", help="add optional Deep Mode verification hooks")
    parser.add_argument("--memory", action="store_true", help="add experimental within-task memory hooks")
    parser.add_argument("--ledger", action="store_true", help="add experimental hooks for the ledger memory layer")
    parser.add_argument("--python", default="python" if os.name == "nt" else "python3", help="Python launcher on hook PATH")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", args.python):
        parser.error("--python must be a bare executable name on PATH")

    fragments = ["hooks.v1.json"]
    if args.contract_stop:
        fragments.append("contract-stop.fragment.json")
    if args.deep:
        fragments.append("deep-hooks.fragment.json")
    if args.memory:
        fragments.append("memory-hooks.fragment.json")
    if args.ledger:
        fragments.append("ledger-hooks.fragment.json")
    try:
        hooks = render(args.hook_dir.expanduser().resolve(), fragments, args.python)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(hooks, indent=2))


if __name__ == "__main__":
    main()
