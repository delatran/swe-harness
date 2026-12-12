"""Regression tests for the typed-memory hooks."""
import contextlib
import importlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

HOOKS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hooks")
sys.path.insert(0, HOOKS_DIR)
mh = importlib.import_module("memory_hooks")

PASS_OUT = "Output from command in shell t1:\n....\nRan 4 tests in 0.01s\n\nOK\n\nExit code: 0"
FAIL_OUT = "Output from command in shell t1:\nF...\nRan 4 tests in 0.01s\n\nFAILED (failures=1)\n\nExit code: 1"


def decision_entry(n, decision, evidence, rejected, phase="implementation", status="active", kind=None):
    meta = f"## D{n} — phase: {phase} — status: {status}"
    if kind:
        meta += f" — kind: {kind}"
    return (
        meta + "\n"
        f"Decision: {decision}\n"
        f"Evidence: {evidence}\n"
        f"Rejected: {rejected}\n"
    )


class MemoryHookCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="mh-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.repo = os.path.join(self.root, "repo")
        os.makedirs(self.repo)
        self.write("app.py", "x = 1\n")
        self._old = (mh.STATE_DIR, mh.enabled, os.environ.get("DEVIN_PROJECT_DIR"))
        mh.STATE_DIR = os.path.join(self.root, "state")
        mh.enabled = lambda: True
        os.environ["DEVIN_PROJECT_DIR"] = self.repo
        self.addCleanup(self.restore)
        self.n = 0

    def restore(self):
        mh.STATE_DIR, mh.enabled = self._old[0], self._old[1]
        if self._old[2] is None:
            os.environ.pop("DEVIN_PROJECT_DIR", None)
        else:
            os.environ["DEVIN_PROJECT_DIR"] = self._old[2]

    def write(self, rel, text):
        path = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        return path

    def read(self, rel):
        with open(os.path.join(self.repo, rel), encoding="utf-8") as handle:
            return handle.read()

    def fire(self, event, prompt_id="p1", raw=None, **payload):
        self.n += 1
        data = {"hook_event_name": event, "session_id": "s1", "prompt_id": prompt_id, "tool_use_id": f"tu{self.n}", **payload}
        out, old_stdin = io.StringIO(), sys.stdin
        sys.stdin = io.StringIO(json.dumps(data) if raw is None else raw)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = mh.main()
        finally:
            sys.stdin = old_stdin
        text = out.getvalue().strip()
        return code, (json.loads(text) if text else None)

    def post(self, tool, tool_input, output="", success=True, error=None, **kw):
        return self.fire(
            "PostToolUse",
            tool_name=tool,
            tool_input=tool_input,
            tool_response={"success": success, "output": output, "error": error},
            **kw,
        )

    def context(self, out):
        return ((out or {}).get("hookSpecificOutput") or {}).get("additionalContext", "")

    def hotstate(self):
        return self.read(os.path.join(".devin-state", "HOTSTATE.md"))

    def write_ledger(self, text, prompt_id="p1"):
        path = self.write(os.path.join(".devin-state", "DECISIONS.md"), text)
        return self.post("write", {"file_path": path}, prompt_id=prompt_id)

    def prompt(self, text="Implement settings import/export with schema-version validation"):
        return self.fire("UserPromptSubmit", prompt=text)


class ExtractionTests(MemoryHookCase):
    def test_structured_decision_is_extracted_into_hotstate(self):
        self.prompt()
        ledger = decision_entry(
            1,
            "chunk checksums use CRC32C (Castagnoli)",
            "spec §4.2 requires the Castagnoli polynomial; crc32c is already imported",
            "zlib.crc32 — wrong polynomial, fails spec vector 3 | no checksum — violates durability invariant INV-2",
        )
        code, out = self.write_ledger(ledger)
        self.assertEqual(code, 0)
        self.assertIsNone(out)
        hot = self.hotstate()
        self.assertIn("D1 [authority] @p1", hot)
        self.assertIn("chunk checksums use CRC32C", hot)
        self.assertIn("spec §4.2", hot)
        self.assertIn("zlib.crc32", hot)
        self.assertIn("no checksum", hot)
        self.assertIn("GOAL: Implement settings import/export", hot)

    def test_utf8_bom_does_not_drop_first_decision(self):
        ledger = decision_entry(
            1,
            "use append-only storage",
            "crash-safety test results",
            "single blob — corrupts on crash",
        )
        self.write(os.path.join(".devin-state", "DECISIONS.md"), "\ufeff" + ledger)
        ses = {}
        warnings = mh.scan_decisions(self.repo, ses, "p1")
        self.assertEqual([], warnings)
        self.assertEqual(["D1"], [item["id"] for item in ses["decisions"]])

    def test_multiline_rejected_alternatives_are_joined_without_losing_reasons(self):
        ledger = (
            "## D3 — phase: implementation — status: active\n"
            "Decision: chunk checksums use CRC32C (Castagnoli), not zlib.crc32.\n"
            "Evidence: spec §4.2 plus crc32c already imported in frame.py.\n"
            "Rejected: zlib.crc32 — wrong polynomial, fails spec vector 3 | SHA256-trunc — 4B header budget\n"
            "          exceeded | no checksum — violates durability invariant INV-2.\n"
        )
        self.write_ledger(ledger)
        hot = self.hotstate()
        self.assertIn("SHA256-trunc — 4B header budget exceeded", hot)
        self.assertIn("no checksum — violates durability invariant INV-2", hot)

    def test_authority_adjudication_is_classified_as_authority(self):
        ledger = decision_entry(
            2,
            "legacy archives remain rejected rather than silently upgraded",
            "acceptance criteria adjudication: user instruction says v0 archives are non-goals",
            "silent upgrade — hides contract violation | accept v0 — violates explicit non-goal",
        )
        self.write_ledger(ledger)
        self.assertIn("D2 [authority]", self.hotstate())

    def test_test_driven_decision_is_classified_and_failure_receipt_is_recorded(self):
        self.post("exec", {"command": "python -m pytest -q tests/test_export.py"}, FAIL_OUT, success=False)
        ledger = decision_entry(
            4,
            "repair id remapping in exporter.write_frames before changing the reader",
            "pytest tests/test_export.py::test_roundtrip fails with id 7 became 9",
            "reader patch — treats symptom, not export corruption | full rewrite — unjustified blast radius",
        )
        self.write_ledger(ledger, prompt_id="p2")
        hot = self.hotstate()
        self.assertIn("D4 [test] @p2", hot)
        self.assertIn("FAIL `python -m pytest -q tests/test_export.py` @p1", hot)
        self.assertIn("FAILED (failures=1)", hot)

    def test_missing_rejected_alternative_is_not_admitted_and_never_blocks(self):
        malformed = (
            "## D1 — phase: implementation — status: active\n"
            "Decision: use JSON-lines append-only.\n"
            "Evidence: crash-safety requirement.\n"
        )
        code, out = self.write_ledger(malformed)
        self.assertEqual(code, 0)
        self.assertIsNotNone(out)
        self.assertNotIn("decision", out)
        text = self.context(out)
        self.assertIn("Typed memory warning", text)
        self.assertIn("missing required rejected", text)
        self.assertFalse(os.path.exists(os.path.join(self.repo, ".devin-state", "HOTSTATE.md")))

    def test_repeated_malformed_warning_is_rate_limited_within_same_turn(self):
        malformed = "## D1 — phase: implementation — status: active\nDecision: x\nEvidence: y\n"
        first = self.write_ledger(malformed)[1]
        second = self.post("write", {"file_path": os.path.join(self.repo, ".devin-state", "DECISIONS.md")})[1]
        self.assertIsNotNone(first)
        self.assertIsNone(second)

    def test_oversize_ledger_is_bounded_and_non_blocking(self):
        ledger = decision_entry(
            1,
            "use append-only storage",
            "crash-safety test results",
            "single blob — corrupts on crash",
        ) + ("x" * (mh.MAX_LEDGER_BYTES + 10))
        code, out = self.write_ledger(ledger)
        self.assertEqual(code, 0)
        self.assertIn("exceeds", self.context(out))
        self.assertNotIn("decision", out)
        hot = self.hotstate()
        self.assertIn("D1", hot)
        self.assertIn("use append-only storage", hot)

    def test_invalid_status_is_rejected_without_blocking(self):
        malformed = decision_entry(
            1,
            "use append-only storage",
            "crash-safety test results",
            "single blob — corrupts on crash",
            status="probably-active",
        )
        code, out = self.write_ledger(malformed)
        self.assertEqual(code, 0)
        self.assertIn("invalid status", self.context(out))
        self.assertNotIn("decision", out)

    def test_invalid_explicit_kind_is_rejected_without_blocking(self):
        malformed = decision_entry(
            1,
            "use append-only storage",
            "crash-safety test results",
            "single blob — corrupts on crash",
            kind="intuition",
        )
        code, out = self.write_ledger(malformed)
        self.assertEqual(code, 0)
        self.assertIn("invalid kind", self.context(out))
        self.assertNotIn("decision", out)

    def test_explicit_kind_overrides_cue_heuristic(self):
        ledger = decision_entry(
            1,
            "use the spec-required CRC32C checksum",
            "targeted test vector passes and spec §4.2 is satisfied",
            "zlib — wrong polynomial",
            kind="authority",
        )
        self.write_ledger(ledger)
        self.assertIn("D1 [authority]", self.hotstate())


class PersistenceAndInjectionTests(MemoryHookCase):
    def test_postcompaction_reinjects_hotstate_with_negative_memory_instruction(self):
        ledger = decision_entry(
            1,
            "store session index as JSON-lines append-only",
            "crash-safety requirements; append-only survives a mid-write kill",
            "single JSON blob — rewrite corrupts on crash | sqlite — unnecessary dependency",
        )
        self.write_ledger(ledger)
        code, out = self.fire("PostCompaction", summary="compressed")
        self.assertEqual(code, 0)
        text = self.context(out)
        self.assertIn("POST-COMPACTION TYPED MEMORY", text)
        self.assertIn("do not re-probe rejected alternatives", text)
        self.assertIn("D1 [approach] @p1", text)
        self.assertIn("single JSON blob", text)
        self.assertIn("compactions: 1", text)

    def test_postcompaction_falls_back_to_existing_hotstate_when_session_state_is_lost(self):
        ledger = decision_entry(
            1,
            "store session index as JSON-lines append-only",
            "crash-safety requirements",
            "single JSON blob — rewrite corrupts on crash",
        )
        self.write_ledger(ledger)
        self.assertTrue(os.path.exists(os.path.join(self.repo, ".devin-state", "HOTSTATE.md")))
        os.remove(os.path.join(self.repo, ".devin-state", "DECISIONS.md"))
        code, out = self.fire("PostCompaction", session_id="different-session", summary="compressed")
        self.assertEqual(code, 0)
        self.assertIn("POST-COMPACTION TYPED MEMORY", self.context(out))
        self.assertIn("JSON-lines append-only", self.context(out))

    def test_append_only_merge_preserves_prior_entry_when_ledger_is_overwritten(self):
        self.write_ledger(decision_entry(
            1,
            "first repair hypothesis is a dead end",
            "targeted import test shows import-time collapse",
            "display-patch — disproven by the import test",
            phase="repair",
        ))
        replacement = decision_entry(
            2,
            "schema v0 remains rejected loudly",
            "reader emits exact unsupported-version error",
            "silent skip — loses frames | auto-upgrade — violates compatibility contract",
        )
        self.write_ledger(replacement, prompt_id="p2")
        hot = self.hotstate()
        self.assertIn("D1", hot)
        self.assertIn("display-patch", hot)
        self.assertIn("D2", hot)
        self.assertIn("LEDGER-MISSING", hot)

    def test_superseded_status_update_survives_in_hotstate(self):
        self.write_ledger(decision_entry(
            1,
            "initially store index as a single JSON blob",
            "initial simplicity preference",
            "jsonl — seemed unnecessary before the crash test",
        ))
        updated = decision_entry(
            1,
            "initially store index as a single JSON blob",
            "initial simplicity preference",
            "jsonl — seemed unnecessary before the crash test",
            status="superseded-by-D2",
        ) + decision_entry(
            2,
            "store session index as JSON-lines append-only",
            "crash test demonstrates mid-write corruption",
            "single JSON blob — demonstrated corruption | sqlite — unnecessary dependency",
        )
        self.write_ledger(updated, prompt_id="p2")
        hot = self.hotstate()
        self.assertIn("D1 [approach/superseded-by-D2]", hot)
        self.assertIn("D2 [test] @p2", hot)

    def test_hotstate_is_capped_and_points_back_to_full_ledger(self):
        long_text = "x" * 150
        ledger = "".join(
            decision_entry(
                i,
                f"decision {i} " + long_text,
                f"evidence {i} " + long_text,
                f"alternative {i} " + long_text + " | fallback " + long_text,
            )
            for i in range(1, 16)
        )
        self.write_ledger(ledger)
        hot = self.hotstate()
        self.assertLessEqual(len(hot), mh.MAX_HOTSTATE_CHARS)
        self.assertIn("DECISIONS.md", hot)
        self.assertTrue("omitted:" in hot or "TRUNCATED:" in hot)
        self.assertTrue(any(f"- D{i} [" in hot for i in range(1, 16)))

    def test_postcompaction_is_silent_when_no_memory_content_exists(self):
        code, out = self.fire("PostCompaction", summary="compressed")
        self.assertEqual(code, 0)
        self.assertIsNone(out)
        self.assertFalse(os.path.exists(os.path.join(self.repo, ".devin-state", "HOTSTATE.md")))

    def test_mechanical_edit_and_pass_receipts_survive_even_without_decisions(self):
        self.prompt("Repair exporter round-trip identifiers")
        path = self.write("export.py", "def write_frames():\n    return []\n")
        self.post("edit", {"file_path": path})
        self.post("exec", {"command": "python -m pytest -q"}, PASS_OUT)
        code, out = self.fire("PostCompaction", summary="compressed")
        self.assertEqual(code, 0)
        text = self.context(out)
        self.assertIn("edits: export.py", text)
        self.assertIn("PASS `python -m pytest -q`", text)
        self.assertIn("GOAL: Repair exporter round-trip identifiers", text)

    def test_invalid_hook_json_fails_open_with_no_output(self):
        code, out = self.fire("PostToolUse", raw="{not json")
        self.assertEqual(code, 0)
        self.assertIsNone(out)


class AtomicWriteTests(MemoryHookCase):
    def assert_no_tmp_files(self, directory):
        self.assertEqual([name for name in os.listdir(directory) if name.endswith(".tmp")], [])

    def test_atomic_write_retries_transient_permission_errors(self):
        directory = os.path.join(self.root, "atomic-state")
        os.makedirs(directory)
        path = os.path.join(directory, "state.json")
        real_replace = os.replace
        calls = []

        def flaky_replace(src, dst):
            calls.append((src, dst))
            if len(calls) <= 2:
                raise PermissionError("locked by sync engine")
            return real_replace(src, dst)

        with patch.object(mh.os, "replace", new=flaky_replace), patch.object(mh.time, "sleep", new=lambda _seconds: None):
            mh.save_state(path, {"ok": True})
        self.assertEqual(len(calls), 3)
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), {"ok": True})
        self.assert_no_tmp_files(directory)

    def test_atomic_write_permanent_permission_error_cleans_up_and_propagates(self):
        directory = os.path.join(self.root, "atomic-state")
        os.makedirs(directory)
        path = os.path.join(directory, "state.json")

        def locked_replace(_src, _dst):
            raise PermissionError("locked by sync engine")

        with patch.object(mh.os, "replace", new=locked_replace), patch.object(mh.time, "sleep", new=lambda _seconds: None):
            with self.assertRaises(PermissionError):
                mh.save_state(path, {"ok": True})
        self.assertFalse(os.path.exists(path))
        self.assert_no_tmp_files(directory)

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_atomic_state_file_and_directory_are_private_on_posix(self):
        directory = os.path.join(self.root, "atomic-state")
        path = os.path.join(directory, "state.json")
        mh.save_state(path, {"ok": True})
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(directory).st_mode & 0o777, 0o700)


class ShellCommandTrackingTests(MemoryHookCase):
    def checked(self, cmd):
        ses = {}
        mh.track_post_tool(
            self.repo,
            ses,
            {
                "tool_name": "exec",
                "prompt_id": "p1",
                "tool_input": {"command": cmd},
                "tool_response": {"success": True, "output": PASS_OUT},
            },
        )
        return bool(ses.get("checks"))

    def test_shell_command_truth_table(self):
        cases = (
            ("pytest -q", True),
            ("cd foo && pytest -q", True),
            ('echo "x && pytest -q"', False),
            ("pytest; echo done", True),
            ("python -m pytest", True),
            ("cat pytest.ini", False),
            ("cat <<'EOF'\npytest -q\nEOF", False),
            ("cat <<< 'pytest -q'\npytest -q", True),
            ("cat <<'EO F'\npytest -q\nEO F\npytest -q", True),
            ("echo $((1<<2))\npytest -q", True),
            ("cat <<EOF\npytest -q", False),
        )
        for cmd, expected in cases:
            with self.subTest(cmd=cmd):
                self.assertEqual(self.checked(cmd), expected)
        self.assertFalse(self.checked("sh -c 'pytest'"))


class CheckPatternTests(unittest.TestCase):
    def test_eslint_failure_patterns_are_recognized(self):
        for out in ("✖ 3 problems (2 errors, 1 warning)", "3 errors, 0 warnings"):
            self.assertTrue(mh.FAIL_RE.search(out), out)
        for out in ("✖ 1 problem (0 errors, 1 warning)", "✖ 0 problems"):
            self.assertFalse(mh.FAIL_RE.search(out), out)


if __name__ == "__main__":
    unittest.main()
