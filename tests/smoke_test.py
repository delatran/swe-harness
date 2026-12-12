"""Smoke-test manual and plugin hook commands outside a live Devin session."""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
SCANNER = PACKAGE / "scanner" / "contract_scan.py"
RENDERER = PACKAGE / "config" / "render_hooks.py"
# Non-ASCII fixture names exercise Unicode path handling end to end.
PRODUCER_NAME = "phát_mã.py"
GRAMMAR = r"([A-Z]{2})\|(0|[1-9][0-9]*)"
PARSER = f'''import re
BADGE = re.compile(r"{GRAMMAR}")
def parse_badge(text):
    if not BADGE.fullmatch(text):
        raise ValueError("invalid badge")
    return text
'''
PRODUCER = '''from read_badge import parse_badge
def issue(kind, serial):
    return parse_badge(f"{kind}|{serial:04d}")
'''


class WiringSmoke(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="Gói kiểm thử ")
        self.addCleanup(scratch.cleanup)
        base = Path(scratch.name)
        self.repo = base / "Dự án đóng gói"
        self.devin = self.repo / ".devin"
        self.devin.mkdir(parents=True)
        self.other_cwd = base / "Thư mục gọi hook"
        self.other_cwd.mkdir()
        self.temp = base / "Trạng thái tạm"
        self.temp.mkdir()
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("CONTRACT_ENFORCEMENT", "SWE_HARNESS", "SWE_DEEP_HOOKS", "TYPED_MEMORY", "LEDGER_HOOKS"))}
        self.env.pop("PYTHONPATH", None)
        self.env.update(
            DEVIN_PROJECT_DIR=str(self.repo), CONTRACT_ENFORCEMENT="1", SWE_DEEP_HOOKS="1", TYPED_MEMORY="1",
            TMPDIR=str(self.temp), TMP=str(self.temp), TEMP=str(self.temp), PYTHONNOUSERSITE="1",
            PATH=str(Path(sys.executable).parent) + os.pathsep + self.env.get("PATH", ""),
        )
        self.config = self.devin / "hooks.v1.json"
        self.write("read_badge.py", PARSER)
        self.write(PRODUCER_NAME, PRODUCER)

    def write(self, rel, text):
        (self.repo / rel).write_text(text, encoding="utf-8")

    def copy_hooks(self):
        for script in (PACKAGE / "hooks").glob("*.py"):
            shutil.copyfile(script, self.devin / script.name)
        shutil.copyfile(SCANNER, self.devin / SCANNER.name)
        return self.devin

    def install(self, hook_dir, *flags):
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", str(RENDERER), str(hook_dir), "--python", Path(sys.executable).name, *flags],
            cwd=self.other_cwd, env=self.env, capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.config.write_text(proc.stdout, encoding="utf-8")
        return json.loads(proc.stdout)

    def invoke(self, event, *, powershell=None, **fields):
        config = json.loads(self.config.read_text(encoding="utf-8"))
        hooks = [
            hook for row in config[event] if re.search(row["matcher"], fields.get("tool_name", ""))
            for hook in row["hooks"] if hook["type"] == "command"
        ]
        self.assertEqual(len(hooks), 1, (event, hooks))
        payload = {"hook_event_name": event, "session_id": "smoke", "prompt_id": "turn-1", "cwd": str(self.repo), **fields}
        command = hooks[0]["command"]
        if powershell:
            encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
            command = [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
        proc = subprocess.run(
            command, shell=powershell is None, cwd=self.other_cwd, env=self.env,
            input=json.dumps(payload, ensure_ascii=False), capture_output=True, text=True, encoding="utf-8",
            timeout=hooks[0]["timeout"],
        )
        output = json.loads(proc.stdout) if proc.stdout.strip() else None
        return proc.returncode, output, proc.stderr

    def context(self, event, **fields):
        code, output, stderr = self.invoke(event, **fields)
        self.assertEqual(code, 0, stderr)
        envelope = (output or {}).get("hookSpecificOutput", {})
        self.assertEqual(envelope.get("hookEventName"), event, (output, stderr))
        return envelope["additionalContext"]

    def assert_block(self):
        code, output, stderr = self.invoke("Stop", stop_hook_active=False)
        self.assertEqual(code, 2, (output, stderr))
        self.assertEqual(output["decision"], "block")
        self.assertIn(f"{PRODUCER_NAME}:3", output["reason"])
        self.assertEqual(stderr.strip(), output["reason"])

    def scan(self, scanner):
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", str(scanner), str(self.repo), "--json", "--no-fail"],
            cwd=self.other_cwd, env=self.env, capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_packaged_hook_is_passive_and_uses_the_bundled_scanner(self):
        config = self.install(PACKAGE / "hooks")
        self.assertEqual(set(config), {"SessionStart", "UserPromptSubmit", "PostCompaction"})
        self.assertIn(f"{PRODUCER_NAME}:3", self.context("SessionStart"))
        self.assertIn("read_badge.py:3", self.context("PostCompaction"))

    def test_plugin_manifest_tracks_version_and_default_hooks_are_passive(self):
        manifest = json.loads((PACKAGE / ".devin-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "swe-harness")
        self.assertEqual(manifest["version"], (PACKAGE / "VERSION").read_text(encoding="utf-8").strip())
        self.assertTrue(manifest["description"])
        self.assertEqual(manifest["platforms"], ["local"])
        plugin_hooks = json.loads((PACKAGE / "hooks.json").read_text(encoding="utf-8"))
        manual_hooks = json.loads((PACKAGE / "config" / "hooks.v1.json").read_text(encoding="utf-8"))
        self.assertEqual(set(plugin_hooks), {"SessionStart", "UserPromptSubmit", "PostCompaction"})
        for event, rows in plugin_hooks.items():
            row, = rows
            hook, = row["hooks"]
            manual_row, = manual_hooks[event]
            manual_hook, = manual_row["hooks"]
            self.assertEqual(row["matcher"], manual_row["matcher"])
            self.assertEqual((hook["type"], hook["timeout"]), (manual_hook["type"], manual_hook["timeout"]))
            self.assertIn("os.environ['PLUGIN_ROOT']", hook["command"])
            self.assertNotIn("__HOOK_DIR__", hook["command"])
            self.assertNotRegex(hook["command"], r"""['"](?:[A-Za-z]:|[/\\])""")

    def test_plugin_skills_reuse_the_manual_prompt_payloads(self):
        expected = {"authority-principle", "compressed-audit", "escalation-protocol"}
        skills = {path.parent.name: path for path in (PACKAGE / "skills").glob("*/SKILL.md")}
        self.assertEqual(set(skills), expected)
        for name, skill in skills.items():
            with self.subTest(skill=name):
                prompt = (PACKAGE / "prompts" / f"{name}.md").read_bytes().decode("utf-8")
                self.assertEqual(prompt.count("\n```text\n"), 1)
                fenced = prompt.split("\n```text\n", 1)[1]
                self.assertIn("\n```", fenced)
                payload = fenced.split("\n```", 1)[0]
                text = skill.read_bytes().decode("utf-8")
                self.assertTrue(text.startswith("---\n"))
                header, body = text.removeprefix("---\n").split("\n---\n", 1)
                self.assertIn(f"name: {name}", header.splitlines())
                self.assertTrue(any(line.startswith("description: ") for line in header.splitlines()))
                self.assertEqual(body, "\n" + payload + "\n")

    def test_plugin_hook_runs_from_a_unicode_root_with_shell_metacharacters(self):
        if not shutil.which("python", path=self.env["PATH"]):
            self.skipTest("The plugin requires python on the hook PATH")
        bundle = self.repo.parent / "Gói plugin %!$`'"
        shutil.copytree(PACKAGE, bundle, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".git"))
        self.config = bundle / "hooks.json"
        self.env["PLUGIN_ROOT"] = str(bundle)
        (self.other_cwd / "pkgutil.py").write_text('raise AssertionError("not a trusted import")\n', encoding="utf-8")
        shells = [None]
        if os.name == "nt":
            shells.extend(filter(None, (shutil.which("powershell.exe"), shutil.which("pwsh.exe"))))
        for shell in shells:
            with self.subTest(shell=shell):
                for event in ("SessionStart", "UserPromptSubmit", "PostCompaction"):
                    self.assertIn(f"{PRODUCER_NAME}:3", self.context(event, powershell=shell))

    def test_copied_hook_blocks_then_accepts_two_sided_escalation(self):
        self.install(self.copy_hooks(), "--contract-stop")
        self.assertIn("CONTRACT_ENFORCEMENT", self.context("UserPromptSubmit"))
        self.assert_block()

        self.write("ESCALATIONS.jsonl", "{\n")
        self.assertIn("malformed JSON", self.context("PostToolUse", tool_name="write", tool_input={"file_path": "ESCALATIONS.jsonl"}))
        self.assert_block()
        entry = {
            "locations": [f"{PRODUCER_NAME}:3", "read_badge.py:3"],
            "authority_a": 'Issuer uses `f"{kind}|{serial:04d}"`.',
            "authority_b": f"Reader uses `{GRAMMAR}`.",
            "conflict": "The badge issuer pads its serial but the reader rejects padding.",
            "decision_needed": "Should a badge serial include leading zeroes?",
            "evidence_tried": "Compared the literal producer and reader grammar; neither records a compatibility policy.",
        }
        self.write("ESCALATIONS.jsonl", json.dumps(entry, ensure_ascii=False) + "\n")
        self.assertEqual(self.invoke("Stop", stop_hook_active=True), (0, None, ""))

    def test_in_place_hook_sees_a_fresh_repair_at_stop(self):
        self.install(PACKAGE / "hooks", "--contract-stop")
        self.write("SPEC.md", "Expected production entry: QX|7\n")
        self.assertIn("CONTRACT_ENFORCEMENT", self.context("SessionStart"))
        self.assert_block()
        path = self.repo / PRODUCER_NAME
        before = path.stat()
        repair = PRODUCER.replace("{serial:04d}", "{serial}").ljust(len(PRODUCER))
        self.write(PRODUCER_NAME, repair)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        after = path.stat()
        self.assertEqual((after.st_size, after.st_mtime_ns), (before.st_size, before.st_mtime_ns))
        code, output, _stderr = self.invoke("Stop", stop_hook_active=True)
        self.assertEqual(code, 2, output)
        self.assertIn("RESOLVED_PRODUCER_FIXED", output["reason"])
        self.write(
            "AUTHORITY_DECISION.md",
            f"- Producer: `{PRODUCER_NAME}:3`\n"
            "- Consumer: `read_badge.py:3`\n"
            "- Evidence: `SPEC.md:1` `Expected production entry: QX|7`\n"
            "- Rationale: Production badges emit the unpadded serial.\n",
        )
        self.assertEqual(self.invoke("Stop", stop_hook_active=True), (0, None, ""))
        self.assertEqual(self.invoke("UserPromptSubmit"), (0, None, ""))

    def test_closed_envelope_gates_a_proven_overacceptance(self):
        self.install(self.copy_hooks(), "--contract-stop")
        for name in (PRODUCER_NAME, "read_badge.py"):
            (self.repo / name).unlink()

        field = r"[A-Z]{2}\|[0-9]{5,}\|-?[0-9]+\.[0-9]{3}"
        ledger = r"[A-Z]{2}\|[0-9]{3,}\|-?[0-9]+\.[0-9]{4}"
        obsolete = r"retired:[0-9]{2}"
        self.write(
            "SPEC.md",
            "Consumer: `wire.parse_entry`\n"
            "Valid archive inputs are exactly the following classes:\n\n"
            "| Class | Fullmatch regex |\n| --- | --- |\n"
            f"| field | `{field}` |\n| ledger | `{ledger}` |\n",
        )
        parser = "import re\nENTRY = re.compile({pattern!r})\n\ndef parse_entry(text):\n    return ENTRY.fullmatch(text)\n"
        self.write("wire.py", parser.format(pattern=f"{field}|{ledger}|{obsolete}"))
        report = self.scan(SCANNER)
        self.assertEqual(report["dead_acceptance_count"], 0)
        self.assertIn("UNKNOWN_CLOSURE", {item["kind"] for item in report["envelope_findings"]})

        self.assertIn("retired:00", self.context("SessionStart"))
        (self.repo / "SPEC.md").unlink()
        canonical = parser.format(pattern=f"{field}|{ledger}")
        for action, kind in (("return (0,)", "DEAD_ACCEPTANCE"),
                             ('raise OverflowError("unverified")', "UNKNOWN_ACCEPTANCE")):
            with self.subTest(kind=kind):
                self.write("wire.py", "\n" * 5 + canonical.replace(
                    "    return ENTRY", f'    if text == "retired:00":\n        {action}\n    return ENTRY',
                ))
                code, output, stderr = self.invoke("Stop")
                self.assertEqual(code, 2, stderr)
                self.assertIn(kind, output["reason"])
                self.assertIn("retired:00", output["reason"])
                if kind == "DEAD_ACCEPTANCE":
                    self.assertIn("at wire.py:9 `wire.parse_entry` (tracked witness re-probed)", output["reason"])
                    self.assertNotIn("(grammar wire.py:", output["reason"])
        self.write("wire.py", canonical)
        self.assertEqual(self.invoke("Stop", stop_hook_active=True), (0, None, ""))

    def test_missing_copied_scanner_does_not_use_unrelated_workspace_scanner(self):
        self.install(self.copy_hooks(), "--contract-stop")
        self.assertIn("CONTRACT_ENFORCEMENT", self.context("SessionStart"))
        (self.devin / SCANNER.name).unlink()
        for alternate in (self.repo / "scanner", self.repo / "eval", self.devin / "eval"):
            alternate.mkdir()
            shutil.copyfile(SCANNER, alternate / SCANNER.name)
        log = self.temp / "devin-swe-harness-contract" / "errors.log"
        self.assertEqual(self.invoke("PostToolUse", tool_name="exec", tool_input={"command": "echo ok"}), (0, None, ""))
        self.assertFalse(log.exists())
        self.assertIn("there is no scan verdict", self.context("UserPromptSubmit"))
        code, output, stderr = self.invoke("Stop")
        self.assertEqual(code, 2, stderr)
        self.assertEqual(output["decision"], "block")
        self.assertIn("reason=scanner-error", output["reason"])
        self.assertIn("contract scanner not accessible", output["reason"])
        code, output, stderr = self.invoke("Stop", session_id="without-prior-evidence")
        self.assertEqual((code, output), (0, None))
        self.assertIn("reason=scanner-error", stderr)
        self.assertIn("contract scanner not accessible", log.read_text(encoding="utf-8"))

    def test_scanner_excludes_the_vendored_bundle_and_workspace_hook_files(self):
        vendored = self.repo / "Bộ công cụ"
        shutil.copytree(PACKAGE, vendored)
        self.copy_hooks()
        self.write(".devin/ignored.py", "def [\n")
        for folder in (".venv", "venv", "site-packages"):
            (self.repo / folder).mkdir()
            self.write(f"{folder}/ignored.py", PRODUCER)
        report = self.scan(vendored / "scanner" / SCANNER.name)
        self.assertEqual(Path(report["root"]), self.repo.resolve())
        self.assertEqual(report["coverage"]["files_scanned"], 2)
        self.assertEqual(report["conflict_count"], 1)
        conflict = report["conflicts"][0]
        self.assertEqual(conflict["producer"]["location"], f"{PRODUCER_NAME}:3")
        self.assertIn(conflict["authority"]["status"], {"SUPPORTED", "UNDETERMINED"})
        self.assertEqual(conflict["authority"]["sides"]["producer"], f"{PRODUCER_NAME}:3")

    def test_optional_deep_hook_handles_relative_edit_and_respects_disable_flag(self):
        self.install(self.copy_hooks(), "--deep")
        self.write(PRODUCER_NAME, "def [\n")
        edit = {"tool_name": "write", "tool_input": {"file_path": PRODUCER_NAME}}
        self.assertIn("SyntaxError", self.context("PostToolUse", **edit))
        self.env["SWE_DEEP_HOOKS"] = "0"
        self.assertEqual(self.invoke("PostToolUse", **edit), (0, None, ""))

    def test_optional_memory_hook_projects_the_ledger_without_a_stop_gate(self):
        config = self.install(self.copy_hooks(), "--memory")
        self.assertNotIn("Stop", config)
        (self.repo / ".devin-state").mkdir()
        path = ".devin-state/DECISIONS.md"
        self.write(
            path,
            "## D1 — phase: implementation — status: active\n"
            "Decision: Keep existing badge ids.\n"
            "Evidence: The persisted badge file has those ids.\n"
            "Rejected: Renumbering them would invalidate stored references.\n",
        )
        self.assertEqual(self.invoke("PostToolUse", tool_name="write", tool_input={"file_path": path}), (0, None, ""))
        self.assertIn("Keep existing badge ids", (self.repo / ".devin-state/HOTSTATE.md").read_text(encoding="utf-8"))

    def test_ledger_install_requires_ledger_core_next_to_the_hook_scripts(self):
        hook_dir = self.copy_hooks()
        (hook_dir / "ledger_core.py").unlink()
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", str(RENDERER), str(hook_dir), "--python", Path(sys.executable).name, "--ledger"],
            cwd=self.other_cwd, env=self.env, capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ledger_core.py", proc.stderr)


if __name__ == "__main__":
    unittest.main()
