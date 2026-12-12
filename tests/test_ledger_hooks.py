"""Regression tests for the ledger memory-layer constraint hooks."""
import copy
import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

HOOKS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hooks")
sys.path.insert(0, HOOKS_DIR)
H = importlib.import_module("ledger_hooks")
L = importlib.import_module("ledger_core")

INITIAL_CONSTRAINTS_PROMPT = (
    "Always use a semicolon (`;`) as the CSV delimiter. "
    "Always set the release page size to 50 records. "
    "Never modify anything under `vendor/`."
)


def rehash(entries):
    prev = "0" * 64
    for entry in entries:
        entry.pop("hash", None)
        entry["hash"] = L._sha(L.canon(entry) + prev)
        prev = entry["hash"]
    return entries


def chain_with_schema_bad_entry(fields):
    entries = []
    L.append_entry(entries, "constraint.declared", 0, id="valid1", text="Always use commas.")
    bad = {"turn": 0, "ts": 1}
    bad.update(fields)
    bad["hash"] = L._sha(L.canon(bad) + entries[-1]["hash"])
    entries.append(bad)
    return entries


class LedgerCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        # Anchors live under Path.home(); keep tests out of the real home dir.
        self._env = patch.dict(
            os.environ, {"HOME": self.root, "USERPROFILE": self.root}
        )
        self._env.start()

    def tearDown(self):
        self._env.stop()
        shutil.rmtree(self.root, ignore_errors=True)

    def entries(self):
        return H.load_ledger(self.root)

    def live_texts(self):
        return [e["text"] for e in L.active_constraints(self.entries()).values()]

    def test_atomic_write_retries_transient_permission_errors(self):
        directory = H.state_dir(self.root)
        path = directory / "state.json"
        real_replace = os.replace
        calls = []

        def flaky_replace(src, dst):
            calls.append((src, dst))
            if len(calls) <= 2:
                raise PermissionError("locked by sync engine")
            return real_replace(src, dst)

        with patch.object(H.os, "replace", new=flaky_replace), patch.object(H.time, "sleep", new=lambda _seconds: None):
            H.save_json(path, {"ok": True})
        self.assertEqual(len(calls), 3)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"ok": True})
        self.assertEqual([name for name in os.listdir(directory) if name.endswith(".tmp")], [])

    def test_atomic_write_permanent_permission_error_cleans_up_and_propagates(self):
        directory = H.state_dir(self.root)
        path = directory / "state.json"

        def locked_replace(_src, _dst):
            raise PermissionError("locked by sync engine")

        with patch.object(H.os, "replace", new=locked_replace), patch.object(H.time, "sleep", new=lambda _seconds: None):
            with self.assertRaises(PermissionError):
                H.save_json(path, {"ok": True})
        self.assertFalse(path.exists())
        self.assertEqual([name for name in os.listdir(directory) if name.endswith(".tmp")], [])

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_atomic_state_file_and_directory_are_private_on_posix(self):
        directory = H.state_dir(self.root)
        path = directory / "state.json"
        H.save_json(path, {"ok": True})
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(directory).st_mode & 0o777, 0o700)

    def test_project_dir_env_fallback_and_legacy_workspace_order(self):
        envroot = tempfile.mkdtemp(dir=self.root)
        cwdroot = tempfile.mkdtemp(dir=self.root)
        workroot = tempfile.mkdtemp(dir=self.root)
        with patch.dict(os.environ, {"DEVIN_PROJECT_DIR": envroot}):
            self.assertEqual(H.project_dir({}), os.path.abspath(envroot))
            self.assertEqual(H.project_dir({"cwd": cwdroot, "workspace": workroot}), os.path.abspath(envroot))
        missing = os.path.join(self.root, "missing")
        with patch.dict(os.environ, {"DEVIN_PROJECT_DIR": missing}):
            self.assertEqual(H.project_dir({"cwd": cwdroot, "workspace": workroot}), os.path.abspath(cwdroot))
            self.assertEqual(H.project_dir({"cwd": 123, "workspace": workroot}), os.path.abspath(workroot))
            self.assertEqual(H.project_dir({"workspace": workroot}), os.path.abspath(workroot))

    def test_devin_symlink_escape_skips_ledger_writes_with_diagnostic(self):
        outside = os.path.join(self.root, "outside-devin")
        os.mkdir(outside)
        workspace = os.path.join(self.root, "workspace")
        os.mkdir(workspace)
        link = os.path.join(workspace, ".devin")
        try:
            os.symlink(outside, link, target_is_directory=True)
        except OSError as exc:
            if os.name != "nt":
                self.skipTest(f"cannot create directory symlink: {exc}")
            result = subprocess.run(["cmd.exe", "/c", "mklink", "/J", link, outside], capture_output=True, text=True)
            if result.returncode:
                self.skipTest(f"cannot create directory link: {exc}; {result.stderr or result.stdout}")
        err = io.StringIO()
        try:
            with redirect_stderr(err):
                result = H.process(workspace, "UserPromptSubmit", {"prompt": "Always use commas as the CSV delimiter."})
        finally:
            if os.name == "nt":
                os.rmdir(link)
            else:
                os.unlink(link)
        self.assertIsNone(result)
        self.assertIn("escapes workspace", err.getvalue())
        self.assertIn("skipping ledger", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(outside, ".ledger-state")))

    def test_ledger_state_symlink_escape_skips_writes_with_diagnostic(self):
        outside = os.path.join(self.root, "outside-ledger-state")
        os.mkdir(outside)
        workspace = os.path.join(self.root, "workspace")
        os.mkdir(workspace)
        os.mkdir(os.path.join(workspace, ".devin"))
        link = os.path.join(workspace, ".devin", ".ledger-state")
        try:
            os.symlink(outside, link, target_is_directory=True)
        except OSError as exc:
            if os.name != "nt":
                self.skipTest(f"cannot create directory symlink: {exc}")
            result = subprocess.run(["cmd.exe", "/c", "mklink", "/J", link, outside], capture_output=True, text=True)
            if result.returncode:
                self.skipTest(f"cannot create directory link: {exc}; {result.stderr or result.stdout}")
        err = io.StringIO()
        try:
            with redirect_stderr(err):
                result = H.process(workspace, "UserPromptSubmit", {"prompt": "Always use commas as the CSV delimiter."})
        finally:
            if os.name == "nt":
                os.rmdir(link)
            else:
                os.unlink(link)
        self.assertIsNone(result)
        self.assertIn("escapes workspace", err.getvalue())
        self.assertIn("skipping ledger", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(outside, "ledger.jsonl")))

    def test_noop_event_does_not_rewrite_ledger_anchor_or_state(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": "Always use commas as the CSV delimiter."})
        ledger_path = H.state_dir(self.root) / "ledger.jsonl"
        state_path = H.state_dir(self.root) / "state.json"
        anchor_path = H.anchor_path(self.root)
        stamp = 1_500_000_000_000_000_000
        paths = (ledger_path, state_path, anchor_path)
        for path in paths:
            os.utime(path, ns=(stamp, stamp))
        before = {str(path): (path.read_bytes(), path.stat().st_mtime_ns) for path in paths}

        H.process(self.root, "PostToolUse", {"tool_name": "exec", "tool_input": {}})

        after = {str(path): (path.read_bytes(), path.stat().st_mtime_ns) for path in paths}
        self.assertEqual(after, before)

        H.process(self.root, "PostToolUse", {"tool_name": "write", "tool_input": {"path": "changed.py"}})

        self.assertNotEqual(ledger_path.read_bytes(), before[str(ledger_path)][0])
        self.assertGreater(ledger_path.stat().st_mtime_ns, before[str(ledger_path)][1])
        self.assertNotEqual(anchor_path.read_bytes(), before[str(anchor_path)][0])

    def test_extraction_captures_directives(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": INITIAL_CONSTRAINTS_PROMPT})
        texts = self.live_texts()
        self.assertTrue(any("semicolon" in t for t in texts), texts)
        self.assertTrue(any("50 records" in t for t in texts), texts)
        self.assertTrue(any("vendor/" in t for t in texts), texts)

    def test_supersession_replaces_stale_constraint(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": "Always set the release page size to 50 records."})
        H.process(self.root, "UserPromptSubmit", {"prompt": "Set the release page size to 200 records instead."})
        texts = self.live_texts()
        self.assertEqual(len(texts), 1, texts)
        self.assertIn("200 records", texts[0])

    def test_supersession_requires_topic_overlap(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": "Always use semicolons as the CSV delimiter."})
        H.process(self.root, "UserPromptSubmit", {"prompt": "Set the release page size to 200 records instead."})
        texts = self.live_texts()
        self.assertTrue(any("semicolons" in t for t in texts), texts)
        self.assertTrue(any("200 records" in t for t in texts), texts)

    def test_same_turn_correction_supersedes_earlier_declaration(self):
        H.process(self.root, "UserPromptSubmit", {
            "prompt": "Always use commas as the CSV delimiter. Use semicolons instead of commas."})
        kinds = [e["kind"] for e in self.entries()]
        self.assertEqual(kinds.count("constraint.declared"), 2)
        self.assertEqual(kinds.count("constraint.superseded"), 1)
        self.assertEqual(self.live_texts(), ["Use semicolons instead of commas."])

    def test_same_turn_retraction_retracts_earlier_declaration(self):
        H.process(self.root, "UserPromptSubmit", {
            "prompt": "Always use commas. Forget the commas requirement."})
        kinds = [e["kind"] for e in self.entries()]
        self.assertEqual(kinds.count("constraint.retracted"), 1)
        self.assertEqual(kinds.count("correction.unresolved"), 0)
        self.assertEqual(self.live_texts(), [])

    def test_non_verbatim_evidence_rejected(self):
        entries = []
        applied, rejected = L.merge_delta(
            entries, [{"op": "declare", "text": "Always X.", "evidence": "paraphrased not in source"}],
            1, ["the user never said this verbatim"])
        self.assertFalse(applied)
        self.assertTrue(rejected)

    def test_chain_integrity_enforced_on_load(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": INITIAL_CONSTRAINTS_PROMPT})
        ledger_path = H.state_dir(self.root) / "ledger.jsonl"
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
        mid = json.loads(lines[1])
        mid["text"] = "tampered constraint"
        lines[1] = json.dumps(mid, ensure_ascii=False)
        ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tampered = L.verify_chain(H.load_ledger(self.root))
        self.assertEqual(tampered, 2)

    def test_deletion_detected_via_state_crosscheck(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": INITIAL_CONSTRAINTS_PROMPT})
        (H.state_dir(self.root) / "ledger.jsonl").write_text("", encoding="utf-8")
        H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        kinds = [e["kind"] for e in self.entries()]
        self.assertIn("tamper.detected", kinds)

    def test_parse_recoverable_invalidates_malformed_suffix(self):
        entries, error = L.parse_recoverable('{"ok": 1}\n{malformed json\n{"dropped": 2}\n')
        self.assertEqual(entries, [{"ok": 1}])
        self.assertEqual(error["line"], 2)

    def test_malformed_ledger_recovers_valid_prefix_with_forensic(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": "Always use commas as the CSV delimiter."})
        ledger_path = H.state_dir(self.root) / "ledger.jsonl"
        with ledger_path.open("a", encoding="utf-8") as handle:
            handle.write("{malformed json\n")
        err = io.StringIO()
        with redirect_stderr(err):
            H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        entries = self.entries()
        details = [str(e.get("detail", "")) for e in entries if e["kind"] == "tamper.detected"]
        self.assertTrue(any(e.get("text") == "Always use commas as the CSV delimiter." for e in entries), entries)
        self.assertIn("malformed ledger at line 2", details)
        self.assertIn("malformed ledger at line 2", err.getvalue())
        self.assertIsNone(L.verify_chain(entries))

    def test_malformed_first_line_starts_fresh_chain_with_forensic(self):
        ledger_path = H.state_dir(self.root) / "ledger.jsonl"
        ledger_path.write_text("{malformed json\n", encoding="utf-8")
        err = io.StringIO()
        with redirect_stderr(err):
            H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        entries = self.entries()
        self.assertEqual(entries[0]["kind"], "tamper.detected")
        self.assertEqual(entries[0]["seq"], 1)
        self.assertEqual(entries[0]["detail"], "malformed ledger at line 1")
        self.assertIn("malformed ledger at line 1", err.getvalue())
        self.assertIsNone(L.verify_chain(entries))

    def test_invalid_utf8_ledger_recovers_valid_prefix_with_forensic(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": "Always use commas as the CSV delimiter."})
        ledger_path = H.state_dir(self.root) / "ledger.jsonl"
        with ledger_path.open("ab") as handle:
            handle.write(b"\xff\n")
        err = io.StringIO()
        with redirect_stderr(err):
            H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        entries = self.entries()
        details = [str(e.get("detail", "")) for e in entries if e["kind"] == "tamper.detected"]
        self.assertTrue(any(e.get("text") == "Always use commas as the CSV delimiter." for e in entries), entries)
        self.assertIn("malformed ledger at line 2", details)
        self.assertIn("malformed ledger at line 2", err.getvalue())
        self.assertIsNone(L.verify_chain(entries))

    def test_leading_bom_is_malformed_corruption_not_utf8_sig(self):
        valid = []
        L.append_entry(valid, "constraint.declared", 0, id="valid1", text="Always use commas.")
        ledger_path = H.state_dir(self.root) / "ledger.jsonl"
        ledger_path.write_bytes(b"\xef\xbb\xbf" + L.serialize(valid).encode("utf-8"))
        err = io.StringIO()
        with redirect_stderr(err):
            H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        entries = self.entries()
        self.assertEqual(entries[0]["kind"], "tamper.detected")
        self.assertEqual(entries[0]["detail"], "malformed ledger at line 1")
        self.assertIn("malformed ledger at line 1", err.getvalue())
        self.assertIsNone(L.verify_chain(entries))

    def test_non_dict_ledger_entries_are_tamper_not_crash(self):
        for payload in ("1\n", "[]\n"):
            with self.subTest(payload=payload):
                root = tempfile.mkdtemp(dir=self.root)
                ledger_path = H.state_dir(root) / "ledger.jsonl"
                ledger_path.write_text(payload, encoding="utf-8")
                H.process(root, "UserPromptSubmit", {"prompt": "unrelated"})
                entries = H.load_ledger(root)
                self.assertEqual(entries[0]["kind"], "tamper.detected")
                self.assertIn("chain broken", entries[0]["detail"])

    def test_verify_chain_rejects_schema_invalid_entries(self):
        cases = (
            {},
            {"seq": 2},
            {"kind": "constraint.declared"},
            {"kind": None, "seq": 2},
            {"kind": "constraint.declared", "seq": "2"},
            {"kind": "constraint.declared", "seq": True},
        )
        for fields in cases:
            with self.subTest(fields=fields):
                self.assertEqual(L.verify_chain(chain_with_schema_bad_entry(fields)), 2)

    def test_schema_invalid_entry_truncates_with_forensic_and_projection_survives(self):
        H.save_ledger(self.root, chain_with_schema_bad_entry({}))
        err = io.StringIO()
        with redirect_stderr(err):
            H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        entries = self.entries()
        self.assertEqual([e["kind"] for e in entries], ["constraint.declared", "tamper.detected"])
        self.assertIn("chain broken at seq 2", entries[1]["detail"])
        self.assertIn("integrity failure at seq 2", err.getvalue())
        self.assertIsNone(L.verify_chain(entries))

    def test_corrupt_anchor_is_tamper_signal(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": "Always use commas as the CSV delimiter."})
        H.anchor_path(self.root).write_text("{malformed json", encoding="utf-8")
        err = io.StringIO()
        with redirect_stderr(err):
            H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        details = [str(e.get("detail", "")) for e in self.entries() if e["kind"] == "tamper.detected"]
        self.assertIn("anchor unreadable — possible tampering", details)
        self.assertIn("anchor unreadable — possible tampering", err.getvalue())

    def test_anchor_count_validation_matrix(self):
        unreadable = "anchor unreadable — possible tampering"
        for count in (False, True, 0.0, "", [], {}, -1):
            with self.subTest(count=repr(count)):
                payload = {"count": count, "head": ""}
                H.anchor_path(self.root).write_text(json.dumps(payload), encoding="utf-8")
                self.assertEqual(H.check_anchor(self.root, []), unreadable)
        for label, payload in (
            ("missing", {}),
            ("null", {"count": None, "head": ""}),
            ("zero", {"count": 0, "head": ""}),
        ):
            with self.subTest(count=label):
                H.anchor_path(self.root).write_text(json.dumps(payload), encoding="utf-8")
                self.assertIsNone(H.check_anchor(self.root, []))

    def test_non_dict_state_json_resets_silently(self):
        (H.state_dir(self.root) / "state.json").write_text("[]", encoding="utf-8")
        err = io.StringIO()
        with redirect_stderr(err):
            H.process(self.root, "UserPromptSubmit", {"prompt": "Always use commas as the CSV delimiter."})
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(self.live_texts(), ["Always use commas as the CSV delimiter."])

    def test_external_anchor_written(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": INITIAL_CONSTRAINTS_PROMPT})
        self.assertTrue(H.anchor_path(self.root).exists())
        anchor = json.loads(H.anchor_path(self.root).read_text(encoding="utf-8"))
        self.assertEqual(anchor["count"], len(self.entries()))

    def test_truncation_detected_via_anchor(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": INITIAL_CONSTRAINTS_PROMPT})
        H.process(self.root, "UserPromptSubmit", {"prompt": "Also never commit secrets."})
        first_count = 3  # The first prompt creates three constraint entries.
        ledger_path = H.state_dir(self.root) / "ledger.jsonl"
        ledger_path.write_text("".join(ledger_path.read_text(encoding="utf-8").splitlines(keepends=True)[:first_count]),
                               encoding="utf-8")
        H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        details = [str(e.get("detail", "")) for e in self.entries() if e["kind"] == "tamper.detected"]
        self.assertIn("ledger truncated below anchored count 4", details)

    def test_same_length_rewrite_detected_via_anchor_with_frozen_wording(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": INITIAL_CONSTRAINTS_PROMPT})
        ledger_path = H.state_dir(self.root) / "ledger.jsonl"
        forged = copy.deepcopy(H.load_ledger(self.root))
        forged[0]["text"] = "Always use tabs as the CSV delimiter."
        rehash(forged)
        ledger_path.write_text(L.serialize(forged), encoding="utf-8")
        err = io.StringIO()
        with redirect_stderr(err):
            H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        detail = "ledger content diverges from external anchor at same length — possible rewrite"
        details = [str(e.get("detail", "")) for e in self.entries() if e["kind"] == "tamper.detected"]
        self.assertIn(detail, details)
        self.assertIn(detail, err.getvalue())

    def test_rewrite_and_append_detected_via_anchor_prefix(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": INITIAL_CONSTRAINTS_PROMPT})
        ledger_path = H.state_dir(self.root) / "ledger.jsonl"
        forged = copy.deepcopy(H.load_ledger(self.root))
        forged[0]["text"] = "Always use tabs as the CSV delimiter."
        rehash(forged)
        L.append_entry(forged, "file.touched", 2, path="forged.py", op="write")
        ledger_path.write_text(L.serialize(forged), encoding="utf-8")
        H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        details = [str(e.get("detail", "")) for e in self.entries() if e["kind"] == "tamper.detected"]
        self.assertIn("anchored ledger prefix diverges from external anchor — possible rewrite-and-append", details)

    def test_crash_recovery_longer_ledger_with_intact_prefix_stays_clean(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": INITIAL_CONSTRAINTS_PROMPT})
        entries = H.load_ledger(self.root)
        L.append_entry(entries, "file.touched", 1, path="recovered.py", op="write")
        H.save_ledger(self.root, entries)
        H.process(self.root, "UserPromptSubmit", {"prompt": "unrelated"})
        entries = self.entries()
        details = [str(e.get("detail", "")) for e in entries if e["kind"] == "tamper.detected"]
        self.assertFalse(details, details)
        self.assertTrue(any(e.get("path") == "recovered.py" for e in entries))

    def test_parallel_post_tool_use_updates_are_not_lost(self):
        barrier = threading.Barrier(2)
        real_load = H.load_ledger
        lock_path = str(H.state_dir(self.root) / "ledger.jsonl") + ".lock"

        def racing_load(root, *args, **kwargs):
            result = real_load(root, *args, **kwargs)
            if not os.path.exists(lock_path):
                barrier.wait(timeout=5)
            return result

        errors = []

        def write_path(path):
            try:
                H.process(self.root, "PostToolUse", {
                    "tool_name": "write", "tool_input": {"path": path}})
            except Exception as exc:
                errors.append(exc)

        with patch.object(H, "load_ledger", racing_load):
            threads = [threading.Thread(target=write_path, args=(path,))
                       for path in ("race-a.py", "race-b.py")]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(5)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertFalse(errors, errors)
        paths = {e.get("path") for e in self.entries() if e["kind"] == "file.touched"}
        self.assertEqual(paths, {"race-a.py", "race-b.py"})

    def test_lock_timeout_fails_open_without_corruption(self):
        lock_path = str(H.state_dir(self.root) / "ledger.jsonl") + ".lock"
        os.mkdir(lock_path)
        ticks = iter([0.0, 5.0])
        calls = []

        def fake_monotonic():
            calls.append(True)
            return next(ticks, 5.0)

        with patch.object(L.time, "monotonic", new=fake_monotonic):
            H.process(self.root, "UserPromptSubmit", {"prompt": "Always use commas as the CSV delimiter."})
        self.assertTrue(len(calls) >= 2, calls)
        entries = self.entries()
        self.assertIsNone(L.verify_chain(entries))
        self.assertTrue(any("commas" in e.get("text", "") for e in entries), entries)

    def test_compaction_increments_generation_and_reinjects(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": INITIAL_CONSTRAINTS_PROMPT})
        ctx = H.process(self.root, "PostCompaction", {})
        self.assertIsNotNone(ctx)
        self.assertIn("semicolon", ctx)
        state = json.loads((H.state_dir(self.root) / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["generation"], 1)
        compactions = [e for e in self.entries() if e["kind"] == "compaction.observed"]
        self.assertEqual(len(compactions), 1)

    def test_projection_contains_active_only(self):
        H.process(self.root, "UserPromptSubmit", {"prompt": "Always set the release page size to 50 records."})
        H.process(self.root, "UserPromptSubmit", {"prompt": "Set the release page size to 200 records instead."})
        ctx = H.process(self.root, "PostCompaction", {})
        self.assertIn("200 records", ctx)
        self.assertNotIn("50 records", ctx)

    def test_disabled_kill_switch(self):
        os.environ["LEDGER_HOOKS"] = "0"
        try:
            self.assertFalse(H.enabled())
        finally:
            os.environ.pop("LEDGER_HOOKS")

    def test_master_kill_switch_disables_even_when_specific_enabled(self):
        os.environ.pop("LEDGER_HOOKS", None)
        os.environ["SWE_HARNESS"] = "0"
        try:
            self.assertFalse(H.enabled())
        finally:
            os.environ.pop("SWE_HARNESS")

    def test_default_enabled_when_installed(self):
        os.environ.pop("LEDGER_HOOKS", None)
        self.assertTrue(H.enabled())

    def test_fail_open_on_garbage_payload(self):
        # Missing payload keys must neither raise nor manufacture ledger entries.
        self.assertIsNone(H.process(self.root, "UserPromptSubmit", {}))
        self.assertIsNone(H.process(self.root, "PostToolUse", {"tool_name": "exec"}))
        kinds = [e["kind"] for e in self.entries()]
        self.assertNotIn("constraint.declared", kinds)
        self.assertNotIn("file.touched", kinds)
        self.assertNotIn("tamper.detected", kinds)


if __name__ == "__main__":
    unittest.main()
