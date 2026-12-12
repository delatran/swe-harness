"""Regression tests for the Deep Mode enforcement hooks (simulated hook payloads against a temp git repo)."""
import contextlib
import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HOOKS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hooks")
sys.path.insert(0, HOOKS_DIR)
dh = importlib.import_module("deep_hooks")

PASS_OUT = "Output from command in shell ab12:\n....\nRan 4 tests in 0.01s\n\nOK\n\nExit code: 0"
FAIL_OUT = "Output from command in shell ab12:\nF...\nRan 4 tests in 0.01s\n\nFAILED (failures=1)\n\nExit code: 1"
BROKEN_OUT = "Output from command in shell ab12:\npython.exe: No module named pytest\n\nExit code: 1"
BG_OUT = "Background subagent started with agent_id={}. You can wait for this agent to finish using the read_subagent tool"
BIG = "".join(f"line{i} = {i}\n" for i in range(12))
EXTRA = "".join(f"extra{i} = {i}\n" for i in range(12))
LARGE_EDIT = (
    BIG + EXTRA + EXTRA.replace("extra", "more") + EXTRA.replace("extra", "third")
)


class HookCase(unittest.TestCase):
    git = True

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="dh-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.repo = os.path.join(self.root, "repo")
        os.makedirs(self.repo)
        self.write("app.py", "x = 1\n")
        self.write("README.md", "doc\n")
        if self.git:
            if not shutil.which("git"):
                self.skipTest("This regression test requires Git")
            for args in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base"]):
                subprocess.run(["git"] + args, cwd=self.repo, capture_output=True, check=True)
        self._old = (dh.STATE_DIR, dh.enabled, os.environ.get("DEVIN_PROJECT_DIR"))
        dh.STATE_DIR = os.path.join(self.root, "state")
        dh.enabled = lambda: True
        os.environ["DEVIN_PROJECT_DIR"] = self.repo
        self.addCleanup(self.restore)
        self.n = 0
        self.fire("UserPromptSubmit", prompt="do the task")

    def restore(self):
        dh.STATE_DIR, dh.enabled = self._old[0], self._old[1]
        if self._old[2] is None:
            os.environ.pop("DEVIN_PROJECT_DIR", None)
        else:
            os.environ["DEVIN_PROJECT_DIR"] = self._old[2]

    def write(self, rel, text):
        path = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        time.sleep(0.03)
        return path

    def git_run(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                              cwd=self.repo, capture_output=True, check=True)

    def fire(self, event, prompt_id="p1", **payload):
        self.n += 1
        data = {"hook_event_name": event, "session_id": "s1", "prompt_id": prompt_id, "tool_use_id": f"tu{self.n}", **payload}
        out, old_stdin = io.StringIO(), sys.stdin
        sys.stdin = io.StringIO(json.dumps(data))
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = dh.main()
        finally:
            sys.stdin = old_stdin
        time.sleep(0.03)
        text = out.getvalue().strip()
        return code, (json.loads(text) if text else None)

    def post(self, tool, tool_input, output="", success=True, error=None, **kw):
        return self.fire("PostToolUse", tool_name=tool, tool_input=tool_input,
                         tool_response={"success": success, "output": output, "error": error}, **kw)

    def edit(self, rel="app.py", text=BIG):
        return self.post("edit", {"file_path": self.write(rel, text)})

    def run_tests(self, output=PASS_OUT, cmd="python -m unittest discover -s tests", **kw):
        return self.post("exec", {"command": cmd}, output, **kw)

    def assert_receipt(self, cmd, eligible):
        before = len(self.state()["turn"]["runs"])
        self.run_tests(cmd=cmd)
        runs = self.state()["turn"]["runs"]
        if eligible:
            self.assertEqual(len(runs), before + 1, cmd)
            self.assertTrue(runs[-1][1], cmd)
        else:
            self.assertEqual(len(runs), before, cmd)

    def launch(self, profile, background=True, agent_id=None):
        self.n += 1
        tu = f"sub{self.n}"
        pre = self.fire("PreToolUse", tool_name="run_subagent", tool_input={"profile": profile, "is_background": background}, tool_use_id=tu)
        if pre[0] == 2:
            return pre
        if background:
            self.post("run_subagent", {"profile": profile, "is_background": True}, BG_OUT.format(agent_id or tu), tool_use_id=tu)
        return pre + (tu,)

    def review(self, profile="reviewer"):
        self.n += 1
        agent = f"done{self.n}"
        res = self.launch(profile, agent_id=agent)
        if res[0] == 0:
            self.fire("ContextInput", text=f"[Background subagent with agent_id={agent} completed]")
        return res

    def finish_fg(self, tu, profile, output="report"):
        return self.post("run_subagent", {"profile": profile, "is_background": False}, output, tool_use_id=tu)

    def stop(self):
        code, out = self.fire("Stop", stop_hook_active=False)
        return code, (out or {}).get("reason", "")

    def state(self):
        files = [f for f in os.listdir(dh.STATE_DIR) if f.endswith(".json") and not f.endswith(".snap.json")]
        with open(os.path.join(dh.STATE_DIR, files[0]), encoding="utf-8") as f:
            return json.load(f)


class StopGate(HookCase):
    def test_no_changes(self):
        self.assertEqual(self.stop()[0], 0)

    def test_disabled_is_noop(self):
        self.edit()
        dh.enabled = lambda: False
        self.assertEqual(self.stop()[0], 0)

    def test_full_flow(self):
        self.edit()
        code, reason = self.stop()
        self.assertEqual(code, 2)
        self.assertIn("no check has passed", reason)
        self.run_tests()
        # Passing checks are sufficient to finish; no separate review is required.
        self.assertEqual(self.stop(), (0, ""))

    def test_committed_source_change_still_requires_validation(self):
        self.edit()
        self.git_run("commit", "-q", "-am", "source change")
        code, reason = self.stop()
        self.assertEqual(code, 2)
        self.assertIn("no check has passed", reason)
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))

    def test_docs_only_commit_does_not_require_validation(self):
        self.post("write", {"file_path": self.write("README.md", "new docs\n" * 3)})
        self.git_run("commit", "-q", "-am", "docs only")
        self.assertEqual(self.stop(), (0, ""))

    def test_non_source_commit_after_validation_does_not_reopen_but_source_commit_does(self):
        self.edit()
        self.git_run("commit", "-q", "-am", "source change")
        self.assertEqual(self.stop()[0], 2)
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))
        self.write("README.md", "later docs\n")
        self.git_run("commit", "-q", "-am", "later docs")
        self.assertEqual(self.stop(), (0, ""))
        self.write("app.py", BIG + "later = 1\n")
        self.git_run("commit", "-q", "-am", "later source")
        self.assertIn("no check has passed", self.stop()[1])

    def test_committing_already_validated_content_conservatively_requires_revalidation(self):
        self.edit()
        self.run_tests()
        self.git_run("commit", "-q", "-am", "validated content")
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))

    def test_broken_check_does_not_count(self):
        self.edit()
        self.run_tests(BROKEN_OUT, cmd="python -m pytest -q")
        self.assertIn("no check has passed", self.stop()[1])

    def test_failing_check_does_not_count(self):
        self.edit()
        self.run_tests(FAIL_OUT)
        self.assertIn("no check has passed", self.stop()[1])

    def test_latest_failing_check_blocks_once(self):
        self.edit(text="x = 2\n")
        self.run_tests(PASS_OUT)
        self.run_tests("Output:\nFound 3 errors.\n\nExit code: 1", cmd="ruff check .")
        code, reason = self.stop()
        self.assertEqual(code, 2)
        self.assertIn("ruff check", reason)
        self.assertEqual(self.stop()[0], 0)

    def test_rerun_clears_failure(self):
        self.edit(text="x = 2\n")
        self.run_tests(PASS_OUT)
        self.run_tests("Output:\nFound 3 errors.\n\nExit code: 1", cmd="ruff check .")
        self.run_tests("Output:\nAll checks passed!\n\nExit code: 0", cmd="ruff check .")
        self.assertEqual(self.stop()[0], 0)

    def test_trivial_change_needs_checks_but_no_review(self):
        self.edit(text="x = 2\n")
        self.assertEqual(self.stop()[0], 2)
        self.run_tests()
        self.assertEqual(self.stop()[0], 0)

    def test_docs_only(self):
        self.edit("README.md", "new docs\n" * 30)
        self.assertEqual(self.stop()[0], 0)

    def test_harness_artifacts_are_not_code_changes(self):
        self.post("write", {"file_path": self.write("ESCALATIONS.jsonl", '{"conflict": 1}\n')})
        self.post("write", {"file_path": self.write("ENFORCEMENT_TERMINATED.json", '{"terminated": true}\n')})
        self.post("write", {"file_path": self.write(os.path.join(".devin-state", "cache.py"), "cached = 1\n")})
        self.assertEqual(self.stop(), (0, ""))
        self.post("write", {"file_path": self.write(os.path.join("src", ".devin-state", "x.py"), "x = 1\n")})
        self.assertEqual(self.stop()[0], 2)

    def test_nested_harness_artifact_name_is_a_code_change(self):
        self.post("write", {"file_path": self.write(os.path.join("nested", "ESCALATIONS.jsonl"), '{"conflict": 1}\n')})
        self.assertEqual(self.stop()[0], 2)

    def test_no_review_required_after_checks_pass(self):
        self.edit()
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))

    def test_cannot_finish_while_background_subagents_run(self):
        self.launch("reviewer", agent_id="rv1")
        code, reason = self.stop()
        self.assertEqual(code, 2)
        self.assertIn("rv1", reason)
        self.post("read_subagent", {"agent_id": "rv1", "block": True}, "Subagent rv1 completed. Its full report is delivered in the notification.")
        self.assertEqual(self.stop()[0], 0)

    def test_finish_allowed_without_any_review_subagent(self):
        self.edit()
        self.run_tests()
        code, reason = self.stop()
        self.assertEqual(code, 0)
        self.assertEqual(reason, "")

    def test_large_change_needs_no_additional_review(self):
        self.edit()
        self.edit(text=LARGE_EDIT)
        self.run_tests()
        code, reason = self.stop()
        self.assertEqual(code, 0)

    def test_small_change_after_review_needs_no_additional_review(self):
        self.edit()
        self.review("reviewer")
        self.edit(text=BIG + "y = 2\n")
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop()[0], 0)

    def test_review_budget_by_change_size(self):
        self.edit()
        codes = [self.launch(p, agent_id=f"g{i}")[0] for i, p in enumerate(["reviewer", "security"])]
        self.assertEqual(codes, [0, 0])
        self.assertEqual(dh.GATE_BUDGET["S"], 2)
        for agent in ("g0", "g1"):
            self.fire("ContextInput", text=f"[Background subagent with agent_id={agent} completed]")
        code, out = self.launch("reviewer")
        self.assertEqual(code, 2)
        self.assertIn("budget spent", out["reason"])
        self.assertIn("budget spent", self.launch("qa")[1]["reason"])
        self.assertEqual(self.launch("backend", agent_id="be9")[0], 0)

    def test_no_additional_review_required_when_budget_spent(self):
        self.edit()
        for i in range(4):
            self.review("reviewer")
        self.edit(text=BIG + EXTRA)
        self.run_tests()
        self.assertEqual(self.stop()[0], 0)

    def test_max_review_marker_lifts_budget(self):
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="go all out [max-review]")
        self.post("edit", {"file_path": self.write("app.py", BIG)}, prompt_id="p2")
        for i in range(6):
            self.n += 1
            pre = self.fire("PreToolUse", prompt_id="p2", tool_name="run_subagent", tool_input={"profile": "reviewer", "is_background": False}, tool_use_id=f"m{i}")
            self.assertEqual(pre[0], 0)
            self.post("run_subagent", {"profile": "reviewer"}, "report", prompt_id="p2", tool_use_id=f"m{i}")

    def test_reviews_without_agent_changes_are_unbudgeted(self):
        for i in range(8):
            tu = self.launch("reviewer", background=False)[2]
            self.finish_fg(tu, "reviewer")

    def test_tests_only_change_needs_checks_but_no_review(self):
        self.post("write", {"file_path": self.write("test_app.py", BIG + EXTRA)})
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop()[0], 0)

    def test_regression_tests_added_after_review_need_no_additional_review(self):
        self.edit()
        self.review("reviewer")
        self.edit(text=BIG + "fix = 1\n")
        self.post("write", {"file_path": self.write("test_app.py", BIG + EXTRA + EXTRA)})
        self.run_tests()
        self.assertEqual(self.stop()[0], 0)

    def test_test_file_classification(self):
        for path in ("tests/test_a.py", "pkg/tests/unit/x.py", "test_app.py", "src/app_test.go", "web/src/a.test.tsx", "a.spec.ts",
                     "conftest.py", "src/__tests__/a.js", "C:\\r\\tests\\a.py"):
            self.assertTrue(dh.is_test(path), path)
        for path in ("app.py", "src/contest.py", "src/testing.py", "latest/app.py", "src/protest_utils.py", "attest.go"):
            self.assertFalse(dh.is_test(path), path)

    def test_parallel_reviews_count_as_one_round_and_third_round_is_blocked(self):
        self.edit("a.py")
        self.edit("b.py")
        self.edit("c.py")
        self.edit("d.py")
        self.assertEqual(self.review("reviewer")[0], 0)
        self.assertEqual(self.review("reviewer")[0], 0)
        self.assertEqual(self.state()["turn"]["rounds"], 1)
        self.edit("a.py", BIG + "fix1 = 1\n")
        self.assertEqual(self.review("reviewer")[0], 0)
        self.assertEqual(self.state()["turn"]["rounds"], 2)
        self.edit("a.py", BIG + "fix2 = 2\n")
        code, out = self.review("reviewer")
        self.assertEqual(code, 2)
        self.assertIn("rounds exhausted", out["reason"])

    def test_no_forced_additional_review_after_the_second_round(self):
        self.edit("a.py")
        self.edit("b.py")
        self.edit("c.py")
        self.edit("d.py")
        self.review("reviewer")
        self.edit("a.py", BIG + "fix1 = 1\n")
        self.review("reviewer")
        self.edit("a.py", LARGE_EDIT)
        self.run_tests()
        self.assertEqual(self.stop()[0], 0)

    def test_failed_launch_refunds_the_budget(self):
        self.edit()
        tu = self.launch("reviewer", background=False)[2]
        self.post("run_subagent", {"profile": "reviewer"}, "", success=False, error="Subagent x cannot be resumed because it is currently running.", tool_use_id=tu)
        self.assertEqual(self.state()["turn"]["gate_launches"], 0)
        self.assertEqual(self.review("reviewer")[0], 0)
        self.assertEqual(self.review("security")[0], 0)

    def test_silent_background_subagent_does_not_block_forever(self):
        self.launch("reviewer", agent_id="slow1")
        self.assertEqual(self.stop()[0], 2)
        path = os.path.join(dh.STATE_DIR, [f for f in os.listdir(dh.STATE_DIR) if f.endswith(".json") and not f.endswith(".snap.json")][0])
        st = self.state()
        st["session"]["bg"]["slow1"]["t"] -= dh.WAIT_BG_S + 5
        with open(path, "w", encoding="utf-8") as f:
            json.dump(st, f)
        self.assertEqual(self.stop()[0], 0)

    def test_user_edit_without_agent_action(self):
        self.write("app.py", BIG)
        self.post("exec", {"command": "rg -n foo . | head -n 5"}, "Output:\n\nExit code: 1")
        self.assertEqual(self.stop()[0], 0)

    def test_shell_edit_is_detected(self):
        self.post("exec", {"command": "cat > app.py <<'EOF'\nx = 3\nEOF"}, "Output:\n\nExit code: 0")
        self.write("app.py", BIG)
        self.assertEqual(self.stop()[0], 2)

    def test_pytest_filename_mention_is_not_a_check(self):
        self.edit()
        self.run_tests(cmd="cat pytest.ini")
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests(cmd="pytest -q")
        self.assertEqual(self.stop()[0], 0)

    def test_composite_check_and_write_does_not_cover_the_write(self):
        cmd = "pytest -q && python -c \"open('app.py','w').write('x = 3\\n')\""
        self.write("app.py", "x = 3\n")
        self.run_tests(cmd=cmd)
        self.assertIn("no check has passed", self.stop()[1])

    def test_or_chain_can_skip_validation_and_gets_no_receipt(self):
        self.edit()
        self.assert_receipt("echo ok || pytest -q", False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_or_true_after_validation_gets_no_receipt(self):
        self.edit()
        self.assert_receipt("pytest -q >/dev/null 2>&1 || true", False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_semicolon_tail_after_validation_gets_no_receipt(self):
        self.edit()
        self.assert_receipt("pytest -q >/dev/null 2>&1 ; echo done", False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_pipe_after_validation_masks_status_and_gets_no_receipt(self):
        self.edit()
        self.assert_receipt("pytest -q 2>&1 | tail -n 5", False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_backgrounded_validation_gets_no_receipt(self):
        self.edit()
        self.assert_receipt("pytest -q >/dev/null 2>&1 &", False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_and_chain_with_final_validation_is_receipt_eligible(self):
        self.edit()
        self.assert_receipt("cd foo && pytest -q", True)
        self.assertEqual(self.stop(), (0, ""))

    def test_validation_before_and_chain_tail_gets_no_receipt(self):
        self.edit()
        self.assert_receipt("pytest -q && echo done", False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_single_segment_validation_is_receipt_eligible(self):
        self.edit()
        self.assert_receipt("pytest -q", True)
        self.assertEqual(self.stop(), (0, ""))

    def test_single_segment_validation_with_redirects_is_receipt_eligible(self):
        self.edit()
        self.assert_receipt("pytest -q >/dev/null 2>&1", True)
        self.assertEqual(self.stop(), (0, ""))

    def test_substitution_in_composite_is_opaque_and_gets_no_receipt(self):
        self.edit()
        self.assert_receipt('pytest -q && echo $(python3 -c "...")', False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_substitutions_in_single_validation_segment_are_opaque_and_get_no_receipt(self):
        self.edit()
        self.assert_receipt("pytest -q $(echo x)", False)
        self.assert_receipt("pytest -q `echo x`", False)
        self.assert_receipt("pytest -q <(echo x)", False)
        self.assert_receipt("pytest -q >(cat)", False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_sort_write_in_and_chain_gets_no_receipt(self):
        self.edit()
        self.assert_receipt("pytest -q && sort seed -o app.py", False)
        self.assert_receipt("sort seed -o app.py && pytest -q", False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_quote_concatenated_mutation_in_and_chain_gets_no_receipt(self):
        self.edit()
        self.assert_receipt('pytest -q && ruff check --fi"x" .', False)
        self.assert_receipt('ruff check --fi"x" . && pytest -q', False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_backslash_metacharacter_is_fail_closed_and_gets_no_receipt(self):
        self.edit()
        self.assert_receipt(r"pytest -q tests\; Remove-Item app.py", False)
        self.assertIn("no check has passed", self.stop()[1])

    def test_deleted_file_is_not_covered_by_pre_deletion_check(self):
        self.edit()
        self.run_tests(cmd="pytest -q")
        os.unlink(os.path.join(self.repo, "app.py"))
        self.post("exec", {"command": "rm app.py"}, "Output:\n\nExit code: 0")
        self.assertIn("no check has passed", self.stop()[1])

    def test_delete_only_change_is_satisfied_by_post_deletion_validation(self):
        os.unlink(os.path.join(self.repo, "app.py"))
        self.post("exec", {"command": "rm app.py"}, "Output:\n\nExit code: 0")
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))

    def test_deletion_after_validation_blocks_until_revalidated(self):
        self.edit()
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))
        os.unlink(os.path.join(self.repo, "app.py"))
        self.post("exec", {"command": "rm app.py"}, "Output:\n\nExit code: 0")
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))

    def test_reappeared_file_uses_fresh_normal_freshness(self):
        os.unlink(os.path.join(self.repo, "app.py"))
        self.post("exec", {"command": "rm app.py"}, "Output:\n\nExit code: 0")
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))
        self.post("write", {"file_path": self.write("app.py", BIG + "restored = 1\n")})
        self.assertIn("no check has passed", self.stop()[1])

    def test_porcelain_rename_reports_destination_and_missing_source(self):
        subprocess.run(["git", "mv", "app.py", "renamed.py"], cwd=self.repo, capture_output=True, check=True)
        entries = {e[0]: e for e in dh.tree({"cwd": self.repo})}
        self.assertIn("renamed.py", entries)
        self.assertIn("app.py", entries)
        self.assertEqual(entries["app.py"][1], dh.MISSING_MTIME)

    def test_rename_with_backdated_mtime_requires_revalidation(self):
        self.run_tests()
        subprocess.run(["git", "mv", "app.py", "renamed.py"], cwd=self.repo, capture_output=True, check=True)
        old = time.time() - 3600
        os.utime(os.path.join(self.repo, "renamed.py"), (old, old))
        self.post("exec", {"command": "git mv app.py renamed.py"}, "Output:\n\nExit code: 0")
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))

    def test_committed_rename_with_backdated_mtime_requires_validation(self):
        self.run_tests()
        subprocess.run(["git", "mv", "app.py", "renamed.py"], cwd=self.repo, capture_output=True, check=True)
        old = time.time() - 3600
        os.utime(os.path.join(self.repo, "renamed.py"), (old, old))
        self.git_run("commit", "-q", "-m", "rename source")
        self.post("exec", {"command": "git commit -m rename"}, "Output:\n\nExit code: 0")
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))

    def test_replayed_mtime_signature_is_a_fresh_change(self):
        path = self.write("app.py", "x = 2\n")
        self.post("edit", {"file_path": path})
        first = os.stat(path)
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))
        path = self.write("app.py", "x = 3\n")
        self.post("edit", {"file_path": path})
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))
        path = self.write("app.py", "x = 4\n")
        os.utime(path, (first.st_atime, first.st_mtime))
        self.post("edit", {"file_path": path})
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))

    def test_apply_patch_source_edit_flows_through_posttool_into_stop(self):
        patch = "*** Begin Patch\n*** Update File: app.py\n@@\n-x = 1\n+x = 2\n*** End Patch"
        self.write("app.py", "x = 2\n")
        self.post("apply_patch", {"patch": patch})
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop(), (0, ""))

    def test_no_gate_marker(self):
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="quick fix [no-gate]")
        self.post("edit", {"file_path": self.write("app.py", BIG)}, prompt_id="p2")
        self.assertEqual(self.fire("Stop", prompt_id="p2")[0], 0)

    def test_max_blocks(self):
        self.edit()
        codes = [self.stop()[0] for _ in range(dh.MAX_BLOCKS + 2)]
        self.assertEqual(codes, [2] * dh.MAX_BLOCKS + [0, 0])

    def test_new_turn_ignores_earlier_changes(self):
        self.edit()
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="a question")
        self.assertEqual(self.fire("Stop", prompt_id="p2")[0], 0)

    def test_unicode_and_new_files(self):
        self.post("write", {"file_path": self.write("tệp mới.py", BIG)})
        code, reason = self.stop()
        self.assertEqual(code, 2)
        self.assertIn("tệp mới.py", reason)


class NoGit(HookCase):
    git = False

    def test_initial_commit_after_empty_tree_pin_requires_validation(self):
        if not shutil.which("git"):
            self.skipTest("This regression test requires Git")
        subprocess.run(["git", "init", "-q"], cwd=self.repo, capture_output=True, check=True)
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="initial commit")
        self.post("write", {"file_path": self.write("app.py", BIG)}, prompt_id="p2")
        self.git_run("add", "-A")
        self.git_run("commit", "-q", "-m", "initial")
        self.assertIn("no check has passed", self.fire("Stop", prompt_id="p2")[1]["reason"])
        self.run_tests(prompt_id="p2")
        self.assertEqual(self.fire("Stop", prompt_id="p2"), (0, None))

    def test_fallback_to_tool_tracked_edits(self):
        self.assertEqual(self.stop()[0], 0)
        self.edit()
        self.assertIn("no check has passed", self.stop()[1])
        self.run_tests()
        self.assertEqual(self.stop()[0], 0)

    def test_harness_artifact_fallback_write_is_not_code(self):
        self.post("write", {"file_path": self.write("ESCALATIONS.jsonl", '{"conflict": 1}\n')})
        self.assertEqual(self.stop(), (0, ""))
        self.post("write", {"file_path": self.write("data.json", '{"product": true}\n')})
        self.assertEqual(self.stop()[0], 2)

    def test_harness_artifact_case_follows_normcase(self):
        self.post("write", {"file_path": self.write("escalations.jsonl", '{"conflict": 1}\n')})
        same_file = os.path.normcase("escalations.jsonl") == os.path.normcase("ESCALATIONS.jsonl")
        self.assertEqual(dh.is_code("escalations.jsonl"), not same_file)
        self.assertEqual(self.stop()[0], 0 if same_file else 2)

    def test_apply_patch_dropped_header_adds_conservative_sentinel(self):
        long_path = "x" * 501 + ".py"
        patch = ("*** Begin Patch\n"
                 "*** Update File: README.md\n@@\n-doc\n+new doc\n"
                 f"*** Update File: {long_path}\n@@\n-x = 1\n+x = 2\n"
                 "*** End Patch")
        self.post("apply_patch", patch)
        paths = [e[0] for e in self.state()["turn"]["edits"]]
        self.assertEqual(paths, ["README.md", ""])
        self.assertEqual(self.stop()[0], 2)

    def test_apply_patch_payload_paths_are_tracked(self):
        patch = ("*** Begin Patch\n"
                 "*** Add File: added.py\n+new = 1\n"
                 "*** Update File: app.py\n@@\n-x = 1\n+x = 2\n"
                 "*** Delete File: old.py\n"
                 "*** Update File: before.py\n*** Move to: after.py\n@@\n-old = 1\n+new = 1\n"
                 "*** End Patch")
        shapes = [patch, {"patch": patch}, {"command": "apply_patch <<'PATCH'\n" + patch + "\nPATCH"}]
        expected = ["added.py", "app.py", "old.py", "before.py", "after.py"]
        for i, payload in enumerate(shapes):
            prompt_id = f"patch{i}"
            self.fire("UserPromptSubmit", prompt_id=prompt_id, prompt="patch")
            self.post("apply_patch", payload, prompt_id=prompt_id)
            with self.subTest(shape=i):
                self.assertEqual([e[0] for e in self.state()["turn"]["edits"]], expected)

    def test_apply_patch_docs_only_is_not_a_code_change(self):
        patch = "*** Begin Patch\n*** Update File: README.md\n@@\n-doc\n+new doc\n*** End Patch"
        self.post("apply_patch", patch)
        self.assertEqual(self.stop(), (0, ""))


class HugeTree(HookCase):
    def test_enormous_change_set_falls_back_to_tracked_edits(self):
        old = dh.MAX_TREE
        dh.MAX_TREE = 0
        self.addCleanup(setattr, dh, "MAX_TREE", old)
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="go")
        self.assertEqual(self.fire("Stop", prompt_id="p2")[0], 0)
        self.post("edit", {"file_path": self.write("app.py", BIG)}, prompt_id="p2")
        code, out = self.fire("Stop", prompt_id="p2")
        self.assertEqual(code, 2)
        self.assertIn("no check has passed", out["reason"])


class Concurrency(HookCase):
    def test_background_cap_and_completion(self):
        for i in range(4):
            self.assertEqual(self.launch("backend", agent_id=f"a{i}")[0], 0)
        code, out = self.launch("backend")
        self.assertEqual(code, 2)
        self.assertIn("concurrency cap", out["reason"])
        self.post("read_subagent", {"agent_id": "a0", "block": True}, "Subagent a0 is still running. Stopped waiting after 120.0 seconds.")
        self.assertEqual(self.launch("backend")[0], 2)
        self.fire("ContextInput", text="<subagent_completion_notification>\n[Background subagent with agent_id=a1 completed]\n\nreport", source="other")
        self.assertEqual(self.launch("backend", agent_id="a4")[0], 0)
        self.assertEqual(self.launch("backend")[0], 2)
        self.post("read_subagent", {"agent_id": "a2", "block": True}, "## Final report\nall good")
        self.assertEqual(self.launch("backend", agent_id="a5")[0], 0)

    def test_foreground_slots(self):
        tus = [self.launch("reviewer", background=False)[2] for _ in range(4)]
        self.assertEqual(self.launch("reviewer", background=False)[0], 2)
        self.finish_fg(tus[0], "reviewer")
        self.assertEqual(self.launch("reviewer", background=False)[0], 0)

    def test_foreground_slots_reset_on_new_turn(self):
        for _ in range(4):
            self.launch("reviewer", background=False)
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="next")
        self.assertEqual(self.launch("reviewer", background=False)[0], 0)

    def test_rate_limit_halves_cap_and_backs_off(self):
        tu = self.launch("backend", background=False)[2]
        code, out = self.post("run_subagent", {"profile": "backend"}, "", success=False, error="429 rate limit exceeded", tool_use_id=tu)
        self.assertIn("rate-limit", out["hookSpecificOutput"]["additionalContext"])
        ses = self.state()["session"]
        self.assertEqual(ses["cap"], 2)
        code, out = self.launch("backend")
        self.assertEqual(code, 2)
        self.assertIn("backoff", out["reason"])
        path = os.path.join(dh.STATE_DIR, [f for f in os.listdir(dh.STATE_DIR) if f.endswith(".json")][0])
        st = self.state()
        st["session"]["rl_until"] = 0
        with open(path, "w", encoding="utf-8") as f:
            json.dump(st, f)
        self.assertEqual(self.launch("backend", agent_id="b0")[0], 0)
        self.assertEqual(self.launch("backend", agent_id="b1")[0], 0)
        self.assertEqual(self.launch("backend")[0], 2)

    def test_report_mentioning_rate_limits_is_not_an_error(self):
        tu = self.launch("reviewer", background=False)[2]
        self.assertEqual(self.finish_fg(tu, "reviewer", "The rate limit middleware returns 429 correctly."), (0, None))
        self.assertEqual(self.state()["session"]["cap"], dh.CAP)


class Ordering(HookCase):
    def done(self, agent_id):
        self.fire("ContextInput", text=f"<subagent_completion_notification> [Background subagent with agent_id={agent_id} completed] report", source="other")

    def test_implementers_wait_for_architect(self):
        self.launch("architect", agent_id="arch1")
        code, out = self.launch("backend")
        self.assertEqual(code, 2)
        self.assertIn("architect", out["reason"])
        self.assertIn("arch1", out["reason"])
        self.done("arch1")
        self.assertEqual(self.launch("backend", agent_id="be1")[0], 0)

    def test_gates_wait_for_implementers(self):
        self.launch("backend", agent_id="be1")
        self.assertEqual(self.launch("qa", agent_id="qa1")[0], 0)
        for profile in ("reviewer", "security", "verifier"):
            code, out = self.launch(profile)
            self.assertEqual(code, 2, profile)
            self.assertIn("finished code", out["reason"])
        self.done("be1")
        self.done("qa1")
        self.assertEqual(self.launch("reviewer", agent_id="rv1")[0], 0)

    def test_reviewers_may_run_beside_adversarial_qa_but_verifier_waits(self):
        self.assertEqual(self.launch("qa", agent_id="qa1")[0], 0)
        self.assertEqual(self.launch("reviewer", agent_id="rv1")[0], 0)
        self.assertEqual(self.launch("security", agent_id="sec1")[0], 0)
        code, out = self.launch("verifier")
        self.assertEqual(code, 2)
        self.assertIn("qa1", out["reason"])

    def test_ordering_blocks_are_bounded(self):
        self.launch("backend", agent_id="be1")
        codes = [self.launch("verifier")[0] for _ in range(dh.MAX_ORDER_BLOCKS + 1)]
        self.assertEqual(codes, [2] * dh.MAX_ORDER_BLOCKS + [0])

    def test_unrelated_parallel_work_is_allowed(self):
        self.assertEqual(self.launch("subagent_explore", agent_id="e1")[0], 0)
        self.assertEqual(self.launch("backend", agent_id="be1")[0], 0)
        self.assertEqual(self.launch("frontend", agent_id="fe1")[0], 0)


class Misc(HookCase):
    def test_syntax_check(self):
        code, out = self.post("write", {"file_path": self.write("bad.py", "def f(:\n")})
        self.assertEqual(code, 0)
        self.assertIn("SyntaxError", out["hookSpecificOutput"]["additionalContext"])
        self.assertEqual(self.post("write", {"file_path": self.write("ok.json", '{"a": 1}')}), (0, None))
        self.assertIn("invalid JSON", self.post("write", {"file_path": self.write("bad.json", "{a")})[1]["hookSpecificOutput"]["additionalContext"])

    def test_payload_cwd_fallback_enables_syntax_check(self):
        outside = tempfile.mkdtemp(prefix="dh-outside-")
        self.addCleanup(shutil.rmtree, outside, True)
        old_cwd = os.getcwd()
        os.chdir(outside)
        self.addCleanup(os.chdir, old_cwd)
        os.environ.pop("DEVIN_PROJECT_DIR", None)
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="edit", cwd=self.repo)
        out = self.post("write", {"file_path": self.write("bad.py", "def f(:\n")}, prompt_id="p2", cwd=self.repo)[1]
        self.assertIsNotNone(out)
        self.assertIn("SyntaxError", out["hookSpecificOutput"]["additionalContext"])

    def test_syntax_check_ignores_files_that_never_parsed(self):
        self.write("tsconfig.json", '{ // comment\n  "a": 1 }')
        self.write("legacy.py", "print 'py2'\n")
        subprocess.run(["git", "add", "-A"], cwd=self.repo, capture_output=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "jsonc"], cwd=self.repo, capture_output=True)
        self.assertEqual(self.post("edit", {"file_path": self.write("tsconfig.json", '{ // comment\n  "a": 2 }')}), (0, None))
        self.assertEqual(self.post("edit", {"file_path": self.write("legacy.py", "print 'still py2'\n")}), (0, None))
        out = self.post("edit", {"file_path": self.write("app.py", "x = (\n")})[1]
        self.assertIn("SyntaxError", out["hookSpecificOutput"]["additionalContext"])

    def test_staging_a_preexisting_change_is_not_a_new_change(self):
        self.write("app.py", BIG)
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="commit prep")
        self.post("exec", {"command": "git add -A"}, "Output:\n\nExit code: 0", prompt_id="p2")
        subprocess.run(["git", "add", "-A"], cwd=self.repo, capture_output=True)
        self.assertEqual(self.fire("Stop", prompt_id="p2")[0], 0)

    def test_compaction_reminder_once(self):
        out = self.fire("PostCompaction", summary="...")[1]
        self.assertIn("compaction", out["hookSpecificOutput"]["additionalContext"])
        self.assertEqual(self.run_tests(), (0, None))

    def test_compaction_reminder_emitted_when_state_lock_is_held(self):
        lock_path = dh.state_path({"session_id": "s1"}) + ".lock"
        os.mkdir(lock_path)
        self.addCleanup(shutil.rmtree, lock_path, True)
        out = self.fire("PostCompaction", summary="...")[1]
        self.assertIn("compaction", out["hookSpecificOutput"]["additionalContext"])

    def test_compaction_reminder_survives_state_save_failure(self):
        def fail_save(*args):
            raise OSError("read-only state")

        old_save = dh.save_state
        dh.save_state = fail_save
        self.addCleanup(setattr, dh, "save_state", old_save)
        out = self.fire("PostCompaction", summary="...")[1]
        self.assertIn("compaction", out["hookSpecificOutput"]["additionalContext"])

    def test_non_string_payload_cwd_is_not_coerced(self):
        outside = tempfile.mkdtemp(prefix="dh-cwd-type-")
        self.addCleanup(shutil.rmtree, outside, True)
        os.mkdir(os.path.join(outside, "123"))
        old_cwd = os.getcwd()
        os.environ.pop("DEVIN_PROJECT_DIR", None)
        try:
            os.chdir(outside)
            self.assertEqual(os.path.realpath(dh.project_dir({"cwd": 123})), os.path.realpath(outside))
        finally:
            os.chdir(old_cwd)
            os.environ["DEVIN_PROJECT_DIR"] = self.repo

    def test_garbage_stdin_fails_open(self):
        script = os.path.join(HOOKS_DIR, "deep_hooks.py")
        proc = subprocess.run([sys.executable, "-B", script], input="NOT JSON", capture_output=True, text=True)
        self.assertEqual((proc.returncode, proc.stdout), (0, ""))

    def test_command_classification(self):
        readonly = ["rg -n foo src | head -n 5", "git --no-pager diff --stat", "python -m unittest discover -s tests -v 2>&1 | tail -n 60",
                    "PYTHONDONTWRITEBYTECODE=1 python -m pytest -q", "grep -i foo a.py", "python -m pytest -q 2>&1",
                    "tsc --noEmit", "tsc --pretty false --noEmit"]
        mutating = ["cat > a.py <<'EOF'\nx\nEOF", "sed -i 's/a/b/' a.py", "echo hi > out.txt", "python fix.py", "git checkout -- a.py",
                    "rm -rf build", "ruff check --fix .", "npm install", "echo x >> log.txt", "python - <<'PY'\nprint(1)\nPY",
                    "echo hi 1>out", "echo hi 2>out", "echo hi &>out", "echo hi 1>>out", "echo hi 2>>out", "echo hi &>>out",
                    "echo hi >|out", "echo hi <>out", "cat a.py && sed -n '1,20p' b.py", "sed -n '1,20p' b.py",
                    "sort seed", "find . -name app.py", "tsc", "tsc --pretty false", "tsc --outFile \"foo --noEmit\"", "echo hi 2>NUL",
                    "ruff check --fi\"x\" .", "echo $(python3 -c 'print(1)')", "echo `python3 -c 'print(1)'`",
                    "pytest -q <(echo x)", "pytest -q >(cat)", r"pytest -q tests\; Remove-Item app.py"]
        for cmd in readonly:
            self.assertFalse(dh.possibly_mutating(cmd), cmd)
        for cmd in mutating:
            self.assertTrue(dh.possibly_mutating(cmd), cmd)
        dev_null = ["ls -la 2>/dev/null", "echo hi >>/dev/null", "echo hi >/dev/null"]
        for cmd in dev_null:
            self.assertEqual(dh.possibly_mutating(cmd), os.name != "posix", cmd)

    def test_null_redirect_platform_semantics(self):
        for target in ("nul", "NUL", "NuL"):
            self.assertTrue(dh.redirect_write(["echo", "x", ">", target]), target)
        dev_null_write = dh.redirect_write(["pytest", "-q", ">", "/dev/null"])
        if os.name == "posix":
            self.assertFalse(dev_null_write)
        else:
            self.assertTrue(dev_null_write)

    def test_nul_redirect_marks_the_exec_as_mutating_on_every_platform(self):
        self.assertEqual(self.state()["turn"]["acted_t"], 0)
        self.post("exec", {"command": "echo x > nul"}, "Output:\n\nExit code: 0")
        self.assertGreater(self.state()["turn"]["acted_t"], 0)

    def test_backslash_before_each_shell_metacharacter_is_opaque(self):
        for char in ";&|><":
            with self.subTest(char=char):
                self.assertTrue(dh.opaque_shell_syntax("pytest -q \\" + char))

    def test_heredoc_body_operators_are_not_receipt_separators(self):
        cmd = "cat <<'EOF'\npytest -q || echo hidden &\nEOF\ncd foo && pytest -q"
        parts = dh.shell_command_parts(cmd)
        self.assertEqual(parts["separators"], [";", "&&"])
        self.assertEqual(parts["segments"][-1], ["pytest", "-q"])

    def test_heredoc_redirected_validation_remains_receipt_eligible(self):
        cmd = "pytest -q <<'EOF'\npytest -q || echo hidden &\nEOF"
        self.assert_receipt(cmd, True)

    def test_check_patterns(self):
        for cmd in ("python -m unittest discover", "pytest -q", "npm run test:unit", "pnpm lint", "go test ./...", "cargo clippy",
                    "ruff check .", "npx tsc --noEmit", "make test", "node --check a.js", "python -m py_compile a.py"):
            self.assertTrue(dh.TEST_RE.search(cmd), cmd)
        for cmd in ("git status", "rg test src", "cat tests/test_a.py", "cat pytest.ini", "echo pytest", "grep pytest.ini .", "ls"):
            self.assertFalse(dh.TEST_RE.search(cmd), cmd)
        self.assertTrue(dh.validation_command("cat a.py && pytest -q"))
        self.assertFalse(dh.validation_command("cat a.py && echo pytest"))
        self.assertFalse(dh.validation_command('echo "x && pytest"'))
        for out in ("FAILED (failures=2)", "2 failed, 3 passed in 0.12s", "FAILED tests/test_a.py::test_x - AssertionError",
                    "Tests:       1 failed, 4 passed, 5 total", "src/a.ts(3,1): error TS2304: Cannot find name", "--- FAIL: TestX (0.00s)",
                    "test result: FAILED. 1 passed; 1 failed", "Found 3 errors.", "3 errors, 0 warnings"):
            self.assertTrue(dh.FAIL_RE.search(out), out)
        self.assertTrue(dh.FAIL_RE.search(r"FAILED tests\unit\test_a.py::test_x - AssertionError"))
        self.assertFalse(dh.is_code(r"C:\repo\.devin\hooks.v1.json"))
        self.assertFalse(dh.is_code("node_modules/x/index.js"))
        self.assertTrue(dh.is_code(r"C:\repo\src\app.py"))
        for out in ("Ran 4 tests in 0.01s\n\nOK", "5 passed in 0.10s", "All checks passed!", "0 errors, 0 warnings", "Found 0 errors"):
            self.assertFalse(dh.FAIL_RE.search(out), out)

    def test_heredoc_content_is_not_a_check(self):
        self.assertFalse(dh.validation_command("cat <<'EOF'\npytest -q\nEOF"))

    def test_eslint_failure_patterns_follow_the_error_breakdown(self):
        self.assertTrue(dh.FAIL_RE.search("✖ 3 problems (2 errors, 1 warning)"))
        for out in ("✖ 1 problem (0 errors, 1 warning)", "✖ 0 problems"):
            self.assertFalse(dh.FAIL_RE.search(out), out)


if __name__ == "__main__":
    unittest.main()
