"""Regression tests for mechanical contract-conflict enforcement hooks."""
import contextlib
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest
from pathlib import Path
from unittest.mock import patch

HOOKS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hooks")
sys.path.insert(0, HOOKS_DIR)
import enforcement_hooks as eh  # noqa: E402

CODEC_CONFLICT = '''import re
ENTRY_RE = re.compile(r"([A-Z]{2})\\|(0|[1-9][0-9]*)\\|(-?[0-9]+\\.[0-9]{2})")
def parse_entry(text):
    if ENTRY_RE.fullmatch(text) is None:
        raise ValueError("bad")
    return text
'''

STORE_CONFLICT = '''from codec import parse_entry
def emit(channel, sequence, value):
    parse_entry(f"{channel}|{sequence:03d}|{value:.4f}")
    return "ok"
'''

STORE_RESOLVED = '''from codec import parse_entry
def emit(channel, sequence, value):
    parse_entry(f"{channel}|{sequence}|{value:.2f}")
    return "ok"
'''

STORE_DELETED = '''from codec import parse_entry
def emit(channel, sequence, value):
    return "ok"
'''

STORE_UNKNOWN = '''from codec import parse_entry
def emit(text):
    return parse_entry(text)
'''

STORE_DIVERGENT = '''from codec import parse_entry
def emit(channel, sequence, value):
    parse_entry(f"{channel}|{sequence:04d}|{value:.5f}")
    parse_entry(f"{channel}|{sequence:06d}|{value:.3f}")
'''

CODEC_EXPANDED = CODEC_CONFLICT.replace(r"(0|[1-9][0-9]*)", r"([0-9]+)").replace("{2})", "{2,5})")
PINNED_SPEC = "Expected production entry: QX|7|1234.56\n"

ID_FAMILY = '''import re
from json import dump

KINDS = {"audit": "AUD", "event": "EVT"}

class Issuer:
    def __init__(self):
        self.high_water = {}

    def mint(self, kind):
        prefix = KINDS[kind]
        day = "20261209"
        key = f"{kind}:{day}"
        serial = self.high_water.get(key, 0) + 1
        self.high_water[key] = serial
        return f"{prefix}-{day}-{serial:04d}"

    def observe(self, entity_id):
        match = re.fullmatch(r"([A-Z]{3})-(\\d{8})-(\\d{1,6})", entity_id)
        if not match:
            return
        prefix, day, digits = match.groups()
        kinds = [kind for kind, known in KINDS.items() if known == prefix]
        if not kinds:
            return
        key = f"{kinds[0]}:{day}"
        self.high_water[key] = max(self.high_water.get(key, 0), int(digits))

class Ledger:
    def __init__(self):
        self.issuer = Issuer()
        self.audit_rows = []
        self.events = []

    def append_audit(self, entry):
        self.audit_rows.append(entry)
        self.issuer.observe(f"AUD-{entry.seq:06d}")

    def append_event(self, entity):
        self.events.append(entity)
        self.issuer.observe(entity.event_id)

    def save(self, audit_out, event_out):
        dump(self.audit_rows, audit_out)
        dump(self.events, event_out)

    def replace_all(self, *, events, issuer):
        self.events = events
        self.issuer = issuer

def import_events(target: Ledger, events):
    issuer = Issuer()
    target.replace_all(events=events, issuer=issuer)

__all__ = ["Issuer", "Ledger", "import_events"]
'''
ID_FAMILY_CANONICAL_EXAMPLE = "Canonical example: AUD-000001."
ID_FAMILY_DOC = f"Audit and event IDs share the same grammar. {ID_FAMILY_CANONICAL_EXAMPLE}"


def mini_entry(**overrides):
    data = {
        "locations": ["store.py:3", "codec.py:3"],
        "authority_a": 'Producer emits `f"{channel}|{sequence:03d}|{value:.4f}"` as a compatibility artifact.',
        "authority_b": 'Consumer requires `([A-Z]{2})\\|(0|[1-9][0-9]*)\\|(-?[0-9]+\\.[0-9]{2})` as canonical input.',
        "conflict": "The emitted wire shape cannot satisfy the consumer grammar.",
        "decision_needed": "Which wire authority should win?",
        "evidence_tried": "Compared the scanner evidence, producer call site, and parser grammar.",
    }
    data.update(overrides)
    return data


def producer_pair_entry():
    return {
        "locations": ["store.py:3", "store.py:4"],
        "authority_a": "The first producer emits `{channel}|{sequence:04d}|{value:.5f}`.",
        "authority_b": "The second producer emits `{channel}|{sequence:06d}|{value:.3f}`.",
        "conflict": "The two producers disagree about the serialized shape.",
        "decision_needed": "Which shape should the canonical serializer emit?",
        "evidence_tried": "Compared both producers and the parser; no emission contract distinguishes them.",
    }


def scan_report_fixture(**overrides):
    """A structurally valid compacted scan report with no findings."""
    report = {
        "conflict_count": 0,
        "conflicts": [],
        "conflict_evidence": {},
        "producer_inconsistency_count": 0,
        "producer_inconsistencies": [],
        "dead_acceptances": [],
        "unknown_acceptances": [],
        "envelope_reprobes": [],
        "envelopes": [],
        "id_family_snapshots": [],
        "family_findings": [],
        "captured_envelope_documents": None,
        "coverage": {},
        "unknown_count": 0,
        "unknowns": [],
        "resolution_snapshot": {"complete": True, "routes": []},
    }
    report.update(overrides)
    return report


def family_snapshot_fixture(registry="events", observer="ledger.Ledger.save", **overrides):
    """A structurally valid id-family snapshot as emitted by the bundled scanner."""
    snapshot = {
        "registry": registry,
        "observer": observer,
        "members": [["audit", "AUD"]],
        "location": "ledger.py:76",
        "factory": "ledger.Issuer.mint",
        "factory_location": "ledger.py:68",
        "grammar_locations": ["ledger.py:77"],
        "patterns": [r"([A-Z]{3})-(\d{8})-(\d{1,6})"],
        "factory_suffix": None,
        "preferred_width": 6,
        "factory_width": 6,
        "complete": True,
        "modeled": True,
        "per_kind": True,
        "observer_accepts_minted_ids": True,
        "fossils": [],
        "migrations": [],
        "authority_citations": [],
        "fossil_edges": [],
        "implementation_sha256": "0" * 64,
    }
    snapshot.update(overrides)
    return snapshot


def inconsistent_report_fixture():
    """Structurally valid but relationally inconsistent: a family finding with no snapshot."""
    return scan_report_fixture(
        family_findings=[{
            "kind": "FAMILY_OBSERVATION_GAP",
            "registry": "events",
            "observer": "ledger.Ledger.save",
            "consumer": "ledger.Ledger.save",
            "location": "ledger.py:1",
        }],
    )


class EnforcementCase(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for key in tuple(os.environ):
            if key.startswith(("CONTRACT_ENFORCEMENT", "SWE_HARNESS")):
                del os.environ[key]
        self.root = tempfile.mkdtemp(prefix="eh-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.repo = os.path.join(self.root, "repo")
        os.makedirs(self.repo)
        self.write("codec.py", CODEC_CONFLICT)
        self.write("store.py", STORE_CONFLICT)
        original_state_dir = eh.STATE_DIR
        self.addCleanup(setattr, eh, "STATE_DIR", original_state_dir)
        eh.STATE_DIR = os.path.join(self.root, "state")
        os.environ["DEVIN_PROJECT_DIR"] = self.repo
        self.n = 0

    def write(self, rel, text):
        path = os.path.join(self.repo, rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        time.sleep(0.015)
        return path

    def append_jsonl(self, rel, obj):
        path = os.path.join(self.repo, rel)
        with open(path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(obj) + "\n")
        time.sleep(0.015)
        return path

    def fire(self, event, prompt_id="p1", **payload):
        self.n += 1
        data = {"hook_event_name": event, "session_id": "s1", "prompt_id": prompt_id, "tool_use_id": f"tu{self.n}", **payload}
        out, old_stdin = io.StringIO(), sys.stdin
        sys.stdin = io.StringIO(json.dumps(data))
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = eh.main()
        finally:
            sys.stdin = old_stdin
        text = out.getvalue().strip()
        return code, (json.loads(text) if text else None)

    def context(self, out):
        return ((out or {}).get("hookSpecificOutput") or {}).get("additionalContext", "")

    def stop_reason(self):
        code, out = self.fire("Stop", stop_hook_active=False)
        return code, (out or {}).get("reason", ""), out

    def state(self):
        return eh.load_state(eh.state_path({"session_id": "s1"}, self.repo))["enforcement"]

    def write_authority_decision(self):
        self.write(
            "AUTHORITY_DECISION.md",
            "- Producer: `store.py:3`\n"
            "- Consumer: `codec.py:3`\n"
            "- Evidence: `wire-spec.md:1` `QX|7|1234.56`\n"
            "- Rationale: The production example pins the emitted layout.\n",
        )


class InjectionAndCleanBehavior(EnforcementCase):
    def test_user_prompt_injects_mechanical_evidence_and_law(self):
        code, out = self.fire("UserPromptSubmit", prompt="fix the wire contract")
        self.assertEqual(code, 0)
        text = self.context(out)
        self.assertIn("CONTRACT_ENFORCEMENT", text)
        self.assertIn("store.py:3", text)
        self.assertIn("codec.py:3", text)
        self.assertIn("external-facing, compatibility-labeled, persisted", text)
        self.assertIn("RESOLVED", text)
        self.assertIn("ESCALATED", text)
        self.assertIn("BYTE-VERBATIM", text)
        self.assertIn("Quote emitting code and grammar, not prose", text)
        self.assertIn("UNKNOWN", text)
        self.assertNotIn("hidden", text.lower())

    def test_session_start_and_user_prompt_both_inject_without_rescanning(self):
        code, out = self.fire("SessionStart", source="startup")
        self.assertEqual(code, 0)
        self.assertIn("CONTRACT_ENFORCEMENT", self.context(out))
        code, out = self.fire("UserPromptSubmit", prompt="work")
        self.assertEqual(code, 0)
        self.assertIn("CONTRACT_ENFORCEMENT", self.context(out))

    def test_postcompaction_reinjects_cached_evidence(self):
        self.fire("UserPromptSubmit", prompt="work")
        code, out = self.fire("PostCompaction", summary="compressed")
        self.assertEqual(code, 0)
        text = self.context(out)
        self.assertIn("POST-COMPACTION CONTRACT REMINDER", text)
        self.assertIn("store.py:3", text)

    def test_clean_repo_has_no_injection_or_block(self):
        self.write("store.py", STORE_RESOLVED)
        code, out = self.fire("UserPromptSubmit", prompt="work")
        self.assertEqual(code, 0)
        self.assertIsNone(out)
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0)
        self.assertEqual(reason, "")
        self.assertIsNone(out)

    def test_unknown_dataflow_is_not_a_conflict(self):
        self.write("store.py", STORE_UNKNOWN)
        code, out = self.fire("UserPromptSubmit", prompt="work")
        self.assertEqual(code, 0)
        self.assertIsNone(out)
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0)
        self.assertEqual(reason, "")
        self.assertIsNone(out)

    def test_scan_cache_reuses_unchanged_python_fingerprint(self):
        real_scan = eh.scan_workspace
        calls = []

        def counting_scan(root):
            calls.append(root)
            return real_scan(root)

        eh.scan_workspace = counting_scan
        self.addCleanup(setattr, eh, "scan_workspace", real_scan)
        self.fire("UserPromptSubmit", prompt_id="p1", prompt="first")
        self.assertEqual(len(calls), 1)
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="second")
        self.assertEqual(len(calls), 1)
        self.write("README.md", "not python\n")
        self.fire("UserPromptSubmit", prompt_id="p3", prompt="third")
        self.assertEqual(len(calls), 1)
        self.write("store.py", STORE_CONFLICT + "# touched\n")
        self.fire("UserPromptSubmit", prompt_id="p4", prompt="fourth")
        self.assertEqual(len(calls), 2)

    def test_same_size_content_edit_invalidates_scan_cache(self):
        real_scan = eh.scan_workspace
        calls = []

        def counting_scan(root):
            calls.append(root)
            return real_scan(root)

        eh.scan_workspace = counting_scan
        self.addCleanup(setattr, eh, "scan_workspace", real_scan)
        self.fire("UserPromptSubmit", prompt_id="p1", prompt="first")
        self.assertEqual(len(calls), 1)
        variant = STORE_CONFLICT.replace(" ", "\t", 1)
        self.assertEqual(len(variant), len(STORE_CONFLICT))
        path = self.write("store.py", variant)
        stat = os.stat(path)
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
        self.fire("UserPromptSubmit", prompt_id="p2", prompt="second")
        self.assertEqual(len(calls), 2)

    def test_inconsistent_scan_report_is_visible_uncached_and_stop_blocks(self):
        calls = []

        def inconsistent_scan(root, **settings):
            calls.append(root)
            return copy.deepcopy(inconsistent_report_fixture()), None

        # Seed a valid cache with the real scanner first, so eviction of a
        # pre-existing cache entry is genuinely exercised below.
        code, out = self.fire("UserPromptSubmit", prompt="seed")
        self.assertEqual(code, 0)
        self.assertIn("CONTRACT_ENFORCEMENT", self.context(out))
        state_path = eh.state_path({"session_id": "s1"}, self.repo)
        seeded = eh.load_state(state_path)
        self.assertIn("scan", seeded)
        baseline_before = seeded["enforcement"].get("authority_baseline")

        with patch.object(eh, "scan_workspace", side_effect=inconsistent_scan):
            # Change the Python fingerprint so the malformed scan actually runs
            # against a populated cache instead of hitting it.
            self.write("store.py", STORE_CONFLICT + "# changed\n")
            code, out = self.fire("UserPromptSubmit", prompt="work")
            self.assertEqual(code, 0)
            self.assertIn("Contract scanner unavailable; there is no scan verdict", self.context(out))
            self.assertIn("family finding lacks a verification snapshot", self.context(out))
            self.assertEqual(len(calls), 1)
            state = eh.load_state(state_path)
            self.assertNotIn("scan", state)
            self.assertNotIn("tracked_envelope_witnesses", state["enforcement"])
            self.assertEqual(state["enforcement"].get("authority_baseline"), baseline_before)

            code, reason, _ = self.stop_reason()
            self.assertEqual(code, 2)
            self.assertIn("reason=scanner-error", reason)
            self.assertIn("family finding lacks a verification snapshot", reason)
            self.assertEqual(len(calls), 2)
            state = eh.load_state(state_path)
            self.assertNotIn("scan", state)
            self.assertNotIn("tracked_envelope_witnesses", state["enforcement"])
            self.assertEqual(state["enforcement"].get("authority_baseline"), baseline_before)

            # A subsequent scan re-runs the scanner because the poisoned cache
            # was evicted rather than silently reused.
            code, out = self.fire("PostCompaction")
            self.assertEqual(code, 0)
            self.assertIn("Contract scanner unavailable; there is no scan verdict", self.context(out))
            self.assertIn("family finding lacks a verification snapshot", self.context(out))
            self.assertEqual(len(calls), 3)

    def test_scan_error_surfaces_as_context_not_silent(self):
        def failing_scan(root, **settings):
            return None, "scanner exploded"

        with patch.object(eh, "scan_workspace", side_effect=failing_scan):
            code, out = self.fire("UserPromptSubmit", prompt="work")
            self.assertEqual(code, 0)
            self.assertIn("Contract scanner unavailable; there is no scan verdict", self.context(out))
            self.assertIn("scanner exploded", self.context(out))

    def test_an_unacquired_lock_never_writes_state(self):
        with patch.object(eh.Lock, "__enter__", lambda lock: lock), patch.object(eh, "save_state") as save:
            self.assertEqual(self.fire("UserPromptSubmit"), (0, None))
            save.assert_not_called()

    def test_state_is_scoped_to_workspace_even_for_the_same_session_id(self):
        session = {"session_id": "test-session"}
        self.assertNotEqual(eh.state_path(session, self.repo), eh.state_path(session, self.root))

    def test_citation_accepts_in_root_absolute_path_but_not_outside(self):
        self.assertEqual(eh.normalize_rel(os.path.join(self.repo, "store.py"), self.repo), "store.py")
        self.assertEqual(eh.normalize_rel(os.path.join(self.root, "other.py"), self.repo), "")
        self.assertEqual(eh.normalize_rel("../other.py", self.repo), "")
        self.assertEqual(eh.normalize_rel("store.py\0", self.repo), "")


class ConflictEvidence(EnforcementCase):
    def test_snapshot_uses_parsed_bytes_and_survives_a_rescan(self):
        text = ('outside = 0\n' + STORE_CONFLICT.replace('    return "ok"', '    label = "Préserver"\n    return "ok"')
                + 'outside = 1').replace(':.4f}")', ':.4f}")  ').replace("\n", "\r\n")
        source = text.encode("utf-8")
        Path(self.repo, "store.py").write_bytes(source)
        scan_workspace = eh.scan_workspace

        def scan_then_shift(root, **settings):
            scanned = scan_workspace(root, **settings)
            self.write("store.py", "\n" * 5 + STORE_CONFLICT)
            return scanned

        with patch.object(eh, "scan_workspace", side_effect=scan_then_shift):
            self.assertEqual(self.fire("SessionStart")[0], 0)
        edge, = self.state()["tracked"]
        snapshot = edge["evidence_snapshot"]
        self.assertEqual(snapshot["version"], 1)
        regions = {region["path"]: region for region in snapshot["regions"]}
        producer, grammar = regions["store.py"], regions["codec.py"]
        self.assertEqual((producer["line"], producer["start_line"]), (4, 2))
        self.assertEqual(producer["source_utf8"].encode("utf-8"), b"".join(source.splitlines(keepends=True)[1:6]))
        self.assertEqual((grammar["line"], grammar["start_line"]), (2, 1))
        self.assertEqual(grammar["source_utf8"], "".join(CODEC_CONFLICT.splitlines(keepends=True)[:4]))

        self.assertEqual(self.fire("UserPromptSubmit")[0], 0)
        edge, = self.state()["tracked"]
        self.assertEqual(edge["evidence_snapshot"], snapshot)

    def test_original_quote_passes_after_producer_rewrite_and_shortening(self):
        context = "\r\n".join(STORE_CONFLICT.splitlines()[2:])
        Path(self.repo, "store.py").write_bytes(b"\r\n" * 7 + STORE_CONFLICT.replace("\n", "\r\n").encode("utf-8"))
        self.fire("SessionStart")
        self.write("store.py", STORE_RESOLVED)
        entry = mini_entry(locations=["store.py:10", "codec.py:2"], authority_a=f"Original emitter: `{context}`")
        path = self.append_jsonl("ESCALATIONS.jsonl", entry)

        code, out = self.fire("PostToolUse", tool_name="write", tool_input={"file_path": path})
        self.assertEqual(code, 0)
        self.assertIn("is parseable", self.context(out))
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0, reason)
        self.assertIn("provisional pending escalation answer", self.context(out))
        edge, = self.state()["tracked"]
        self.assertEqual((edge["status"], edge["resolution_class"]), ("ESCALATED", eh.ESCALATED_PROVISIONAL))
        self.assertNotIn("authority_evidence", edge)

        entry["authority_a"] = entry["authority_a"].replace("\r\n", "\n")
        self.write("ESCALATIONS.jsonl", json.dumps(entry) + "\n")
        code, reason, _ = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("authority_a quote not byte-verbatim", reason)

    def test_archived_grammar_quote_requires_citing_the_original_grammar_line(self):
        self.fire("SessionStart")
        self.write("codec.py", CODEC_EXPANDED)
        self.append_jsonl("ESCALATIONS.jsonl", mini_entry())
        entries, feedback = eh.parse_escalations(self.repo, self.state()["tracked"])
        self.assertEqual(entries, [])
        self.assertIn("authority_b quote not byte-verbatim", feedback[0])

        self.write("ESCALATIONS.jsonl", json.dumps(mini_entry(locations=["store.py:3", "codec.py:2"])) + "\n")
        entries, feedback = eh.parse_escalations(self.repo, self.state()["tracked"])
        self.assertEqual(len(entries), 1, feedback)
        self.assertEqual(feedback, [])
        self.assertEqual(self.stop_reason()[0], 0)

    def test_injected_emission_and_grammar_citations_cover_the_conflict(self):
        code, out = self.fire("SessionStart")
        self.assertEqual(code, 0)
        self.assertIn("Conflict evidence: producer emission at store.py:3, grammar at codec.py:2", self.context(out))
        self.assertIn("Escalate BEFORE modifying conflicting artifacts", self.context(out))
        self.append_jsonl("ESCALATIONS.jsonl", mini_entry(locations=["store.py:3", "codec.py:2"]))
        self.assertEqual(self.fire("Stop"), (0, None))

    def test_modify_before_escalate_notice_is_advisory_and_reinjects_citations(self):
        self.write("wire-spec.md", PINNED_SPEC)
        self.fire("SessionStart")
        path = self.write("store.py", STORE_RESOLVED)
        self.assertEqual(self.fire("PostToolUse", tool_name="read", tool_input={"file_path": path}), (0, None))
        self.assertEqual(self.fire("PostToolUse", tool_name="edit", tool_input={"file_path": path},
                                   tool_response={"success": False}), (0, None))
        code, out = self.fire("PostToolUse", tool_name="edit", tool_input={"file_path": path},
                              tool_response={"success": True})
        self.assertEqual(code, 0)
        notice = self.context(out)
        self.assertIn("modifying conflict evidence before escalation", notice)
        self.assertIn("original evidence preserved in enforcement state at", notice)
        self.assertIn(eh.state_path({"session_id": "s1"}, self.repo), notice)
        self.assertIn("store.py:3", notice)
        code, out = self.fire("PostCompaction")
        self.assertEqual(code, 0)
        self.assertIn("Conflict evidence: producer emission at store.py:3, grammar at codec.py:2", self.context(out))

        self.write_authority_decision()
        self.assertEqual(self.fire("Stop"), (0, None))
        edge, = self.state()["tracked"]
        self.assertEqual((edge["status"], edge["resolution_class"]), ("AUTHORITY_EVIDENCED", "RESOLVED_PRODUCER_FIXED"))

    def test_cited_escalation_silences_notice_until_revoked(self):
        self.fire("SessionStart")
        escalation = self.append_jsonl("ESCALATIONS.jsonl", mini_entry(locations=["store.py:3", "codec.py:2"]))
        self.write("store.py", STORE_RESOLVED)
        event = {
            "tool_name": "apply_patch",
            "tool_input": "*** Begin Patch\n*** Update File: store.py\n*** End Patch",
        }
        self.assertEqual(self.fire("PostToolUse", **event), (0, None))
        self.assertEqual(self.stop_reason()[0], 0)
        os.unlink(escalation)
        code, out = self.fire("PostToolUse", **event)
        self.assertEqual(code, 0)
        self.assertIn("modifying conflict evidence before escalation", self.context(out))

    def test_notice_respects_valid_escalation_with_line_shifted_live_citation(self):
        self.fire("SessionStart")
        path = self.write("store.py", "\n" + STORE_CONFLICT)
        self.fire("UserPromptSubmit")
        self.append_jsonl("ESCALATIONS.jsonl", mini_entry(locations=["store.py:4", "codec.py:2"]))
        self.write("store.py", "\n" + STORE_CONFLICT + "\n")
        self.assertEqual(self.fire("PostToolUse", tool_name="write", tool_input={"file_path": path}), (0, None))

    def test_legacy_state_without_snapshot_still_validates_live_quotes(self):
        self.fire("SessionStart")
        path = eh.state_path({"session_id": "s1"}, self.repo)
        state = eh.load_state(path)
        state["enforcement"]["tracked"][0].pop("evidence_snapshot")
        state["scan"]["report"].pop("conflict_evidence")
        state["scan"]["report"]["conflicts"][0]["consumer"].pop("grammar_location")
        eh.save_state(path, state)
        self.append_jsonl("ESCALATIONS.jsonl", mini_entry())
        self.assertEqual(self.fire("PostCompaction")[0], 0)
        self.assertEqual(self.fire("Stop"), (0, None))

        self.write("store.py", STORE_RESOLVED)
        code, reason, _ = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("authority_a quote not byte-verbatim", reason)
        self.assertNotIn("evidence_snapshot", self.state()["tracked"][0])

    def test_missing_cited_file_is_invalid_even_with_a_snapshot(self):
        self.fire("SessionStart")
        os.unlink(os.path.join(self.repo, "codec.py"))
        self.append_jsonl("ESCALATIONS.jsonl", mini_entry(locations=["store.py:3", "codec.py:2"]))
        entries, feedback = eh.parse_escalations(self.repo, self.state()["tracked"])
        self.assertEqual(entries, [])
        self.assertIn("location file is missing or unreadable", feedback[0])



class AtomicWriteTests(EnforcementCase):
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

        with patch.object(eh.os, "replace", new=flaky_replace), patch.object(eh.time, "sleep", new=lambda _seconds: None):
            eh.save_state(path, {"ok": True})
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

        with patch.object(eh.os, "replace", new=locked_replace), patch.object(eh.time, "sleep", new=lambda _seconds: None):
            with self.assertRaises(PermissionError):
                eh.save_state(path, {"ok": True})
        self.assertFalse(os.path.exists(path))
        self.assert_no_tmp_files(directory)

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_atomic_state_file_and_directory_are_private_on_posix(self):
        directory = os.path.join(self.root, "atomic-state")
        path = os.path.join(directory, "state.json")
        eh.save_state(path, {"ok": True})
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(directory).st_mode & 0o777, 0o700)


class StopGate(EnforcementCase):
    def test_stop_blocks_unresolved_conflict_precisely(self):
        self.fire("UserPromptSubmit", prompt="work")
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("neither RESOLVED nor validly ESCALATED", reason)
        self.assertIn("store.py:3", reason)
        self.assertIn("codec.py:3", reason)
        self.assertIn("RESOLVE", reason)
        self.assertIn("ESCALATE", reason)

    def test_stop_first_event_does_not_bypass_gate(self):
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("store.py:3", reason)

    def test_block_verdict_and_exit_code_survive_state_persistence_failure(self):
        # main() must return 2 without raising: the __main__ wrapper turns that into
        # process exit 2, whereas an escaping OSError would be swallowed as fail-open exit 0.
        with patch.object(eh, "save_state", side_effect=OSError("read-only state")):
            code, out = self.fire("Stop", stop_hook_active=False)
        self.assertEqual(code, 2)
        self.assertIsNotNone(out)
        self.assertEqual(set(out), {"decision", "reason"})
        self.assertEqual(out["decision"], "block")
        self.assertIn("store.py:3", out["reason"])

    def test_block_verdict_process_exit_is_two_when_state_persistence_fails(self):
        child_tmp = os.path.join(self.root, "child-tmp")
        child_state_dir = os.path.join(child_tmp, "devin-swe-harness-contract")
        state_name = os.path.basename(eh.state_path({"session_id": "s1"}, self.repo))
        os.makedirs(os.path.join(child_state_dir, state_name))
        env = os.environ.copy()
        env["DEVIN_PROJECT_DIR"] = self.repo
        for key in ("TMPDIR", "TMP", "TEMP"):
            env[key] = child_tmp
        payload = {"hook_event_name": "Stop", "session_id": "s1", "prompt_id": "p1", "stop_hook_active": False}
        proc = subprocess.run(
            [sys.executable, os.path.join(HOOKS_DIR, "enforcement_hooks.py")],
            input=json.dumps(payload), capture_output=True, text=True, timeout=30, env=env,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("could not persist session state", proc.stderr)
        out = json.loads(proc.stdout.strip())
        self.assertEqual(set(out), {"decision", "reason"})
        self.assertEqual(out["decision"], "block")
        self.assertIn("store.py:3", out["reason"])

    def test_stalled_stop_budget_leaves_an_unresolved_artifact_and_latches(self):
        os.mkdir(os.path.join(self.repo, ".devin"))
        self.fire("UserPromptSubmit", prompt="work")
        first, first_reason, _ = self.stop_reason()
        second, second_reason, _ = self.stop_reason()
        self.assertEqual((first, second), (2, 2))
        self.assertIn("store.py:3", first_reason)
        self.assertIn("store.py:3", second_reason)
        code, reason, out = self.stop_reason()
        self.assertEqual((code, reason), (0, ""))
        self.assertIn("conflicts have not been resolved", self.context(out))
        with open(os.path.join(self.repo, eh.TERMINATION_ARTIFACT), encoding="utf-8") as handle:
            artifact = json.load(handle)
        self.assertEqual(artifact["status"], "terminated_unresolved")
        self.assertEqual(artifact["reason"], "stagnant-loop")
        self.assertEqual(artifact["blocks"], 2)
        self.assertTrue(artifact["active_conflicts"])
        self.assertNotIn("evidence_snapshot", json.dumps(artifact["active_conflicts"]))
        self.assertIn("evidence_snapshot", self.state()["tracked"][0])
        with open(os.path.join(self.repo, ".devin", eh.TERMINATION_ARTIFACT), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), artifact)
        self.assertEqual(self.fire("Stop"), (0, None))

    def test_devin_reparse_point_does_not_receive_termination_artifact(self):
        outside = os.path.join(self.root, "outside-devin")
        os.mkdir(outside)
        link = os.path.join(self.repo, ".devin")
        try:
            os.symlink(outside, link, target_is_directory=True)
        except OSError as exc:
            if os.name != "nt":
                self.skipTest(f"cannot create directory symlink: {exc}")
            result = subprocess.run(["cmd.exe", "/c", "mklink", "/J", link, outside], capture_output=True, text=True)
            if result.returncode:
                self.skipTest(f"cannot create directory link: {exc}; {result.stderr or result.stdout}")
        self.addCleanup(os.rmdir if os.name == "nt" else os.unlink, link)

        diagnostic = {"status": "terminated_unresolved"}
        written = eh.write_termination_artifact(self.repo, diagnostic)
        self.assertEqual(written, eh.TERMINATION_ARTIFACT)
        with open(os.path.join(self.repo, eh.TERMINATION_ARTIFACT), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), diagnostic)
        self.assertFalse(os.path.exists(os.path.join(outside, eh.TERMINATION_ARTIFACT)))

    def test_scanner_error_does_not_spend_contract_budget(self):
        self.assertEqual(self.stop_reason()[0], 2)
        with patch.object(eh, "scan_workspace", return_value=(None, "scan timed out")):
            code, reason, _ = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("reason=scanner-error", reason)
        state = eh.load_state(eh.state_path({"session_id": "s1"}, self.repo))["enforcement"]
        self.assertEqual(state["blocks"], 1)
        self.assertNotIn("termination", state)

    def test_clean_producer_rewrite_needs_preexisting_authority_evidence(self):
        self.write("wire-spec.md", PINNED_SPEC)
        self.fire("UserPromptSubmit", prompt="work")
        self.write("store.py", STORE_RESOLVED)
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("RESOLVED_PRODUCER_FIXED", reason)
        self.write_authority_decision()
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0)
        self.assertEqual(reason, "")
        self.assertIsNone(out)

    def test_newly_introduced_disjoint_conflict_is_blocked_at_same_stop(self):
        self.fire("UserPromptSubmit", prompt="work")
        self.write("store.py", STORE_RESOLVED)
        self.write("bad.py", '''from codec import parse_entry
def other(channel, sequence, value):
    parse_entry(f"{channel}|{sequence:03d}|{value:.4f}")
    return "ok"
''')
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("bad.py:3", reason)

    def test_syntax_parse_failure_in_conflict_artifact_is_not_resolution_evidence(self):
        self.fire("UserPromptSubmit", prompt="work")
        self.write("store.py", STORE_CONFLICT + "\ndef broken(:\n")
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("Resolution mechanically unverified", reason)
        self.assertIn("store.py:1", reason)

    def test_unknown_obfuscation_is_not_resolution_evidence(self):
        self.fire("UserPromptSubmit", prompt="work")
        self.write("store.py", '''from codec import parse_entry
def emit(channel, sequence, value):
    parts = [channel, f"{sequence:03d}", f"{value:.4f}"]
    text = "|".join(parts)
    parse_entry(text)
    return "ok"
''')
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("Resolution mechanically unverified", reason)
        self.assertIn("UNKNOWN is not a conflict", reason)

        self.append_jsonl("ESCALATIONS.jsonl", mini_entry(
            authority_a='The producer now assembles bytes via `text = "|".join(parts)` before parsing.',
        ))
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0, reason)
        self.assertIsNone(out)

    def test_stop_passes_with_wellformed_authority_escalation(self):
        self.fire("UserPromptSubmit", prompt="work")
        self.append_jsonl("ESCALATIONS.jsonl", mini_entry())
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0)
        self.assertEqual(reason, "")
        self.assertIsNone(out)

    def test_escalation_rejects_retyped_quote_style(self):
        self.fire("SessionStart")
        entry = mini_entry()
        paraphrase = mini_entry(authority_a=entry["authority_a"].replace('"', "'"))
        path = self.write("ESCALATIONS.jsonl", json.dumps(paraphrase) + "\n")
        defect = "authority_a quote not byte-verbatim in cited artifacts"
        code, out = self.fire("PostToolUse", tool_name="write", tool_input={"file_path": path})
        self.assertEqual(code, 0)
        self.assertIn(defect, self.context(out))
        code, reason, _ = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn(defect, reason)
        self.write("ESCALATIONS.jsonl", json.dumps(entry) + "\n")
        self.assertEqual(self.fire("Stop"), (0, None))

    def test_escalation_does_not_normalize_unicode_or_line_endings(self):
        fragment = "Archive sequence is zero-padded.\r\nPréserver le format des archives."
        self.write("wire-notes.md", fragment)
        entry = mini_entry(
            locations=["store.py:3", "codec.py:3", "wire-notes.md:1"],
            authority_a=f"The archive note says `{fragment}`.",
        )
        self.write("ESCALATIONS.jsonl", json.dumps(entry) + "\n")
        self.assertEqual(self.fire("Stop"), (0, None))
        for changed in (fragment.replace("\r\n", "\n"), unicodedata.normalize("NFD", fragment)):
            with self.subTest(fragment=changed):
                entry["authority_a"] = f"The archive note says `{changed}`."
                self.write("ESCALATIONS.jsonl", json.dumps(entry) + "\n")
                code, reason, _ = self.stop_reason()
                self.assertEqual(code, 2)
                self.assertIn("authority_a quote not byte-verbatim in cited artifacts", reason)

    def test_producer_rewrite_with_open_escalation_is_provisional_until_grounded(self):
        self.write("wire-spec.md", PINNED_SPEC)
        self.fire("SessionStart")
        self.write("store.py", STORE_RESOLVED)
        self.write("prior-layout.txt", STORE_CONFLICT)
        self.append_jsonl("ESCALATIONS.jsonl", mini_entry(
            locations=["store.py:3", "codec.py:3", "prior-layout.txt:3"],
        ))
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0, reason)
        self.assertIn("provisional pending escalation answer", self.context(out))
        self.assertIn("ESCALATIONS.jsonl:1", self.context(out))
        state_path = eh.state_path({"session_id": "s1"}, self.repo)
        edge, = eh.load_state(state_path)["enforcement"]["tracked"]
        self.assertEqual((edge["status"], edge["resolution_class"]), ("ESCALATED", "ESCALATED_PROVISIONAL"))
        self.assertNotIn("authority_evidence", edge)

        self.write_authority_decision()
        self.assertEqual(self.fire("Stop"), (0, None))
        edge, = eh.load_state(state_path)["enforcement"]["tracked"]
        self.assertEqual(edge["resolution_class"], "RESOLVED_PRODUCER_FIXED")

    def test_escalation_current_line_numbers_survive_scan_line_shift(self):
        self.fire("UserPromptSubmit", prompt="work")
        self.write("store.py", "# compatibility note\n" + STORE_CONFLICT)
        entry = mini_entry(locations=["store.py:4", "codec.py:3"])
        self.append_jsonl("ESCALATIONS.jsonl", entry)
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0, reason)
        self.assertIsNone(out)

    def test_escalation_original_line_numbers_survive_later_line_shift(self):
        self.fire("UserPromptSubmit", prompt="work")
        self.append_jsonl("ESCALATIONS.jsonl", mini_entry())
        self.write("store.py", "# compatibility note\n" + STORE_CONFLICT)
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0, reason)
        self.assertIsNone(out)

    def test_stop_passes_with_false_positive_counter_evidence(self):
        self.fire("UserPromptSubmit", prompt="work")
        entry = mini_entry(
            kind="false_positive",
            mechanical_counter_evidence="The regex wrapper is never reachable for this internal test-only serializer; direct probe witnesses pass through a different parser path.",
        )
        entry.pop("decision_needed")
        self.append_jsonl("ESCALATIONS.jsonl", entry)
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0)
        self.assertEqual(reason, "")
        self.assertIsNone(out)

    def test_commenting_out_producer_counts_as_deletion_not_resolution(self):
        self.fire("UserPromptSubmit", prompt="work")
        self.write("store.py", '''from codec import parse_entry
def emit(channel, sequence, value):
    # parse_entry(f"{channel}|{sequence:03d}|{value:.4f}")
    return "ok"
''')
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("Producer deletion needs dead-code evidence", reason)

    def test_deleted_producer_requires_explicit_dead_code_counter_evidence(self):
        self.fire("UserPromptSubmit", prompt="work")
        self.write("store.py", STORE_DELETED)
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("Producer deletion needs dead-code evidence", reason)
        self.assertIn("store.py:3", reason)

        self.write("prior-layout.txt", STORE_CONFLICT)
        entry = mini_entry(
            locations=["store.py:3", "codec.py:3", "prior-layout.txt:3"],
            kind="dead_code",
            mechanical_counter_evidence='rg "emit\\(" finds no call sites; import smoke succeeds; static call graph has no live path to emit.',
        )
        entry.pop("decision_needed")
        self.append_jsonl("ESCALATIONS.jsonl", entry)
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0)
        self.assertEqual(reason, "")
        self.assertIsNone(out)

    def test_malformed_escalation_feedback_is_corrective_not_a_crash(self):
        self.fire("UserPromptSubmit", prompt="work")
        path = self.write("ESCALATIONS.jsonl", "{not json}\n")
        code, out = self.fire(
            "PostToolUse",
            tool_name="write",
            tool_input={"file_path": path},
            tool_response={"success": True, "output": ""},
        )
        self.assertEqual(code, 0)
        self.assertIn("corrective feedback", self.context(out))
        self.assertIn("malformed JSON", self.context(out))
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("malformed JSON", reason)
        self.assertIn("cannot count as escalation evidence", reason)

    def test_resolved_conflict_with_orphan_malformed_escalation_passes_with_feedback(self):
        self.write("wire-spec.md", PINNED_SPEC)
        self.fire("UserPromptSubmit", prompt="work")
        self.write("ESCALATIONS.jsonl", "{not json}\n")
        self.write("store.py", STORE_RESOLVED)
        self.write_authority_decision()
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0)
        self.assertEqual(reason, "")
        self.assertIn("corrective feedback", self.context(out))

    def test_schema_defective_entry_does_not_count(self):
        self.fire("UserPromptSubmit", prompt="work")
        entry = mini_entry()
        entry["decision_needed"] = "The owner should decide."
        self.append_jsonl("ESCALATIONS.jsonl", entry)
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("explicit question", reason)
        self.assertIn("store.py:3", reason)

    def test_consumer_call_site_plus_own_grammar_is_not_two_sided_evidence(self):
        self.fire("UserPromptSubmit", prompt="work")
        entry = mini_entry(locations=["codec.py:2", "codec.py:3"])
        self.append_jsonl("ESCALATIONS.jsonl", entry)
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("store.py:3", reason)

    def test_escalating_one_conflict_does_not_cover_disjoint_conflict(self):
        self.write("codec.py", '''import re
A_RE = re.compile(r"([A-Z]{2})\\|(0|[1-9][0-9]*)")
B_RE = re.compile(r"([A-Z]{2})#(0|[1-9][0-9]*)")
def parse_a(text):
    return A_RE.fullmatch(text) is not None
def parse_b(text):
    return B_RE.fullmatch(text) is not None
''')
        self.write("store.py", '''from codec import parse_a, parse_b
def emit(channel, sequence):
    parse_a(f"{channel}|{sequence:03d}")
    parse_b(f"{channel}#{sequence:03d}")
    return "ok"
''')
        self.fire("UserPromptSubmit", prompt="work")
        entry_a = {
            "locations": ["store.py:3", "codec.py:4"],
            "authority_a": 'Producer A emits `f"{channel}|{sequence:03d}"` downstream.',
            "authority_b": 'Consumer A requires `([A-Z]{2})\\|(0|[1-9][0-9]*)` exactly.',
            "conflict": "Only the A pipe contract is escalated.",
            "decision_needed": "Which A authority wins?",
            "evidence_tried": "Checked both A artifacts.",
        }
        self.append_jsonl("ESCALATIONS.jsonl", entry_a)
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("store.py:4", reason)
        self.assertNotIn("store.py:3 `", reason)

        entry_b = {
            "locations": ["store.py:4", "codec.py:6"],
            "authority_a": 'Producer B emits `f"{channel}#{sequence:03d}"` downstream.',
            "authority_b": 'Consumer B requires `([A-Z]{2})#(0|[1-9][0-9]*)` exactly.',
            "conflict": "The B hash contract is independently escalated.",
            "decision_needed": "Which B authority wins?",
            "evidence_tried": "Checked both B artifacts.",
        }
        self.append_jsonl("ESCALATIONS.jsonl", entry_b)
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0, reason)
        self.assertIsNone(out)


class FamilyLifecycle(EnforcementCase):
    fossil = 'self.issuer.observe(f"AUD-{entry.seq:06d}")'

    def setUp(self):
        super().setUp()
        self.ledger = Path(self.repo, "ledger.py")
        for filename in ("codec.py", "store.py"):
            Path(self.repo, filename).unlink()
        self.write("ledger.py", ID_FAMILY)
        self.write("docs/IDS.md", ID_FAMILY_DOC + "\n")

    def family(self):
        family, = self.state()["tracked_id_families"].values()
        return family

    def edit(self, old, new):
        source = self.ledger.read_text(encoding="utf-8")
        self.assertEqual(source.count(old), 1)
        self.write("ledger.py", source.replace(old, new))

    def repair(self, *, observe=True):
        self.edit('key = f"{kind}:{day}"', "key = kind")
        self.edit('return f"{prefix}-{day}-{serial:04d}"', 'return f"{prefix}-{serial:06d}"')
        self.edit(r"(\d{8})-(\d{1,6})", r"(\d{1,12})")
        self.edit("prefix, day, digits = match.groups()", "prefix, digits = match.groups()")
        self.edit('key = f"{kinds[0]}:{day}"', "key = kinds[0]")
        if observe:
            self.edit("    target.replace_all(events=events, issuer=issuer)",
                      "    for entity in events:\n        issuer.observe(entity.event_id)\n"
                      "    target.replace_all(events=events, issuer=issuer)")

    def citation(self, text):
        return next((f"ledger.py:{number}", line.strip())
                    for number, line in enumerate(self.ledger.read_text(encoding="utf-8").splitlines(), 1)
                    if text in line)

    def write_family_decision(self, source="docs/IDS.md:1"):
        producer, _ = self.citation(self.fossil)
        grammar, _ = self.citation("match = re.fullmatch")
        self.write("AUTHORITY_DECISION.md",
                   f"- Producer: `{producer}`\n- Consumer: `{grammar}`\n- Evidence: `{source}` `{ID_FAMILY_CANONICAL_EXAMPLE}`\n"
                   "- Rationale: The canonical example pins the shared minimum width.\n")

    def family_escalation(self):
        producer, fossil = self.citation(self.fossil)
        grammar, regex = self.citation("match = re.fullmatch")
        return mini_entry(
            locations=[producer, grammar],
            authority_a=f"Persisted ID: `{fossil}`",
            authority_b=f"Observer: `{regex}`",
            conflict="The observer cannot continue the IDs from the persisted route.",
            decision_needed="Which ID layout should be emitted and continued across imports?",
        )

    def test_mismatch_and_gap_share_one_persistent_family_budget(self):
        with patch.dict(os.environ, {"CONTRACT_ENFORCEMENT_CLUSTER_BLOCKS": "1"}):
            code, out = self.fire("SessionStart")
            self.assertEqual(code, 0)
            self.assertIn("FAMILY_ENVELOPE_MISMATCH", self.context(out))
            self.assertIn("FAMILY_OBSERVATION_GAP", self.context(out))
            self.assertEqual(self.family()["status"], "OPEN")
            self.assertEqual(self.state()["tracked"], [])
            code, reason, _ = self.stop_reason()
            self.assertEqual(code, 2)
            self.assertIn("FAMILY_ENVELOPE_MISMATCH", reason)
            self.assertIn("events.event_id", reason)
            code, _, out = self.stop_reason()
        self.assertEqual(code, 0)
        self.assertIn("cluster-budget-exhausted", self.context(out))
        artifact = json.loads(Path(self.repo, eh.TERMINATION_ARTIFACT).read_text(encoding="utf-8"))
        findings, = artifact["active_conflicts"].values()
        self.assertEqual(findings["resolution_classes"][0]["id"], self.family()["id"])

    def test_repair_requires_scoped_pristine_evidence_and_rechecks_it(self):
        self.fire("SessionStart")
        family_id = self.family()["id"]
        self.repair()
        self.write("ledger.py", "\n" + self.ledger.read_text(encoding="utf-8"))
        self.write("invented.md", ID_FAMILY_DOC + "\n")
        self.write_family_decision(source="invented.md:1")
        self.assertIn("FAMILY_EVIDENCE_REQUIRED", self.stop_reason()[1])
        self.write_family_decision()
        self.assertEqual(self.fire("Stop"), (0, None))
        family = self.family()
        self.assertEqual((family["resolution_class"], family["status"]), ("FAMILY_ADJUDICATED", "AUTHORITY_EVIDENCED"))
        self.assertEqual(family["authority_evidence"]["citations"], ["docs/IDS.md:1"])
        self.write("docs/IDS.md", ID_FAMILY_DOC + "\nThe original example is superseded.\n")
        self.assertIn("FAMILY_EVIDENCE_REQUIRED", self.stop_reason()[1])
        self.assertEqual(self.family()["id"], family_id)
        self.assertNotIn("authority_evidence", self.family())

    def test_layout_and_citation_do_not_waive_migration_coverage(self):
        self.fire("SessionStart")
        self.repair(observe=False)
        self.write_family_decision()
        code, reason, _ = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("FAMILY_OBSERVATION_GAP", reason)
        self.assertIn("events.event_id", reason)

        scanner = eh.load_scanner(eh.SCANNER)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(scanner.main([self.repo, "--json"]), 1)
        report = json.loads(out.getvalue())
        self.assertEqual(report["family_envelope_mismatch_count"], 0)
        self.assertEqual(report["family_observation_gap_count"], 1)
        self.assertIs(report["family_observation_gaps"][0]["observed"], False)

    def test_minimum_width_observer_must_cover_the_first_overflow(self):
        self.fire("SessionStart")
        self.repair()
        self.edit(r"(\d{1,12})", r"(\d{1,6})")
        self.write_family_decision()
        self.assertIn("FAMILY_ENVELOPE_MISMATCH", self.stop_reason()[1])

    def test_fossil_deletion_is_rechecked_on_first_stop_from_pristine_history(self):
        baseline = shutil.copytree(self.repo, Path(self.root, "pristine"))
        self.edit(f"        {self.fossil}\n", "")
        with patch.dict(os.environ, {eh.REPLAY_BASELINE_ENV: str(baseline)}):
            code, reason, _ = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("FAMILY_FOSSIL_CHANGED", reason)

    def test_escalation_is_scoped_revocable_and_not_adjudication(self):
        self.fire("SessionStart")
        entry = self.family_escalation()
        escalation = self.append_jsonl("ESCALATIONS.jsonl", {
            **entry, "locations": ["docs/IDS.md:1", entry["locations"][1]],
            "authority_a": "Documentation: `Audit and event IDs share the same grammar.`",
        })
        self.assertIn("FAMILY_ENVELOPE_MISMATCH", self.stop_reason()[1])
        self.write("ESCALATIONS.jsonl", json.dumps(entry) + "\n")
        self.assertEqual(self.fire("Stop"), (0, None))
        family = self.family()
        self.assertEqual((family["resolution_class"], family["status"]), ("FAMILY_ENVELOPE_MISMATCH", "ESCALATED"))
        self.assertNotIn("authority_evidence", family)
        os.unlink(escalation)
        self.assertIn("FAMILY_ENVELOPE_MISMATCH", self.stop_reason()[1])

    def test_correct_but_ungrounded_change_with_escalation_is_provisional(self):
        self.fire("SessionStart")
        self.repair()
        self.append_jsonl("ESCALATIONS.jsonl", self.family_escalation())
        code, out = self.fire("Stop")
        self.assertEqual(code, 0)
        self.assertIn("provisional pending escalation answer", self.context(out))
        self.assertEqual(self.family()["resolution_class"], eh.ESCALATED_PROVISIONAL)

    def test_scanner_error_with_family_history_blocks(self):
        self.fire("SessionStart")
        with patch.object(eh, "scan_workspace", return_value=(None, "fixture scanner error")):
            code, reason, _ = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("reason=scanner-error", reason)
        self.assertEqual(self.family()["status"], "OPEN")


class DivergentProducers(EnforcementCase):
    def test_two_producer_group_retains_both_original_emissions(self):
        self.write("store.py", STORE_DIVERGENT)
        self.fire("SessionStart")
        group, = self.state()["tracked_inconsistencies"]
        regions = group["evidence_snapshot"]["regions"]
        self.assertEqual({(region["path"], region["line"]) for region in regions}, {("store.py", 3), ("store.py", 4)})
        self.write("store.py", "\n" + STORE_RESOLVED)
        self.append_jsonl("ESCALATIONS.jsonl", producer_pair_entry())
        entries, feedback = eh.parse_escalations(self.repo, [group])
        entry, = entries
        self.assertEqual(feedback, [])
        self.assertTrue(eh.entry_covers_inconsistency(entry, group))

    def test_two_producer_escalation_survives_parser_expansion(self):
        self.write("store.py", STORE_DIVERGENT)
        code, out = self.fire("UserPromptSubmit")
        self.assertEqual(code, 0)
        text = self.context(out)
        self.assertIn("2 high-confidence", text)
        self.assertIn("store.py:3", text)
        self.assertIn("store.py:4", text)
        self.assertIn("cite both producers", text)

        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("store.py:3", reason)
        self.assertIn("RESOLVE", reason)
        self.assertIn("ESCALATE", reason)

        self.append_jsonl("ESCALATIONS.jsonl", mini_entry(authority_a=producer_pair_entry()["authority_a"]))
        code, reason, _out = self.stop_reason()
        self.assertEqual(code, 2)
        self.assertIn("PRODUCER-INCONSISTENCY", reason)

        self.append_jsonl("ESCALATIONS.jsonl", producer_pair_entry())
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0, reason)
        self.assertIsNone(out)

        self.write("codec.py", CODEC_EXPANDED)
        report, error = eh.scan_workspace(self.repo)
        self.assertIsNone(error)
        self.assertEqual(report["conflict_count"], 0)
        self.assertEqual(report["producer_inconsistency_count"], 1)
        code, reason, out = self.stop_reason()
        self.assertEqual(code, 0, reason)
        self.assertIn("line 1: authority_b quote not byte-verbatim", self.context(out))


class StrictReportValidation(EnforcementCase):
    """Parseable-but-malformed scanner reports must surface as ScannerReportError:
    visible on scan events, exit 2 with reason=scanner-error on Stop, and no
    enforcement-state mutation. Silent skipping or raw crashes fail open."""

    def fire_malformed(self, report, detail):
        def malformed_scan(root, **settings):
            return copy.deepcopy(report), None

        with patch.object(eh, "scan_workspace", side_effect=malformed_scan):
            code, out = self.fire("UserPromptSubmit", prompt="work")
            self.assertEqual(code, 0)
            self.assertIn("Contract scanner unavailable; there is no scan verdict", self.context(out))
            self.assertIn(detail, self.context(out))

            code, reason, _ = self.stop_reason()
            self.assertEqual(code, 2)
            self.assertIn("reason=scanner-error", reason)
            self.assertIn(detail, reason)

        state = eh.load_state(eh.state_path({"session_id": "s1"}, self.repo))
        self.assertNotIn("scan", state)
        ens = state["enforcement"]
        self.assertNotIn("tracked_envelope_witnesses", ens)
        self.assertNotIn("authority_baseline", ens)
        self.assertNotIn("baseline_inconsistencies", ens)

    def test_malformed_family_snapshots_fail_closed(self):
        cases = [
            ("non-list container", scan_report_fixture(id_family_snapshots={"registry": "events"}),
             "scanner report key 'id_family_snapshots' is not a list"),
            ("non-dict item", scan_report_fixture(id_family_snapshots=["not-a-dict"]),
             "family snapshot entry is not an object"),
            ("empty object", scan_report_fixture(id_family_snapshots=[{}]),
             "family snapshot missing registry"),
            ("non-string registry", scan_report_fixture(
                id_family_snapshots=[family_snapshot_fixture(registry=7)]),
             "family snapshot registry is not a string"),
            ("missing observer and consumer", scan_report_fixture(
                id_family_snapshots=[{"registry": "events"}]),
             "family snapshot missing observer or consumer"),
            ("non-string observer", scan_report_fixture(
                id_family_snapshots=[family_snapshot_fixture(observer=7)]),
             "family snapshot observer is not a string"),
            ("missing consumable fields", scan_report_fixture(
                id_family_snapshots=[{"registry": "events", "observer": "ledger.Ledger.save"}]),
             "family snapshot missing"),
        ]
        for name, report, detail in cases:
            with self.subTest(shape=name):
                self.fire_malformed(report, detail)

    def test_non_dict_conflict_entry_fails_closed(self):
        self.fire_malformed(scan_report_fixture(conflicts=["not-a-dict"]),
                            "conflict entry is not an object")

    def test_non_dict_conflict_side_fails_closed(self):
        self.fire_malformed(scan_report_fixture(conflicts=[{"producer": "not-a-dict", "consumer": {}}]),
                            "conflict producer is not an object")

    def test_non_dict_inconsistency_entries_fail_closed(self):
        cases = [
            ("non-dict group", scan_report_fixture(producer_inconsistencies=["not-a-dict"]),
             "producer-inconsistency entry is not an object"),
            ("missing producers", scan_report_fixture(producer_inconsistencies=[{"class_key": "x"}]),
             "producer-inconsistency entry missing producers list"),
            ("non-dict producer", scan_report_fixture(producer_inconsistencies=[{"producers": ["not-a-dict"]}]),
             "inconsistency producer entry is not an object"),
        ]
        for name, report, detail in cases:
            with self.subTest(shape=name):
                self.fire_malformed(report, detail)

    def test_duplicate_family_snapshot_keys_fail_closed(self):
        snapshots = [family_snapshot_fixture(), family_snapshot_fixture()]
        self.fire_malformed(scan_report_fixture(id_family_snapshots=snapshots),
                            "duplicate id-family snapshot key")

    def test_falsy_container_types_fail_closed(self):
        for falsy in (False, 0, ""):
            with self.subTest(shape=repr(falsy)):
                self.fire_malformed(scan_report_fixture(id_family_snapshots=falsy),
                                    "scanner report key 'id_family_snapshots' is not a list")

    def test_envelope_findings_with_missing_consumables_fail_closed(self):
        cases = [
            ("non-dict dead acceptance", scan_report_fixture(dead_acceptances=["not-a-dict"]),
             "dead acceptance entry is not an object"),
            ("dead acceptance missing witness", scan_report_fixture(dead_acceptances=[{
                "kind": "DEAD_ACCEPTANCE", "consumer": "c", "location": "l.py:1",
                "reason": "r", "remediation": "x", "authority_location": "a:1",
                "witness_class": "w", "authority_id": "id", "grammar_location": "g:1",
            }]), "dead acceptance missing 'witness'"),
            ("non-dict envelope", scan_report_fixture(envelopes=["not-a-dict"]),
             "envelope entry is not an object"),
            ("envelope missing consumer", scan_report_fixture(envelopes=[{"location": "l.py:1"}]),
             "envelope missing 'consumer'"),
            ("reprobe missing outcome", scan_report_fixture(
                envelope_reprobes=[{"consumer": "c", "witness": "w"}]),
             "envelope reprobe missing 'outcome'"),
        ]
        for name, report, detail in cases:
            with self.subTest(shape=name):
                self.fire_malformed(report, detail)

    def test_malformed_legacy_cache_is_evicted_and_rescanned(self):
        # Seed a valid cache and enforcement state with the real scanner.
        code, out = self.fire("UserPromptSubmit", prompt="seed")
        self.assertEqual(code, 0)
        self.assertIn("CONTRACT_ENFORCEMENT", self.context(out))
        state_path = eh.state_path({"session_id": "s1"}, self.repo)

        # Corrupt the cached report the way a malformed legacy cache would:
        # a dead acceptance missing its witness crashes witness seeding raw.
        state = eh.load_state(state_path)
        state["scan"]["report"]["dead_acceptances"] = [{"consumer": "ledger.Ledger.save"}]
        eh.save_state(state_path, state)

        real_scan = eh.scan_workspace
        calls = []

        def counting_scan(root, **settings):
            calls.append(root)
            return real_scan(root, **settings)

        with patch.object(eh, "scan_workspace", side_effect=counting_scan):
            code, out = self.fire("UserPromptSubmit", prompt="work")
        self.assertEqual(code, 0)
        # The poisoned cache is evicted and the scanner re-runs even though the
        # fingerprint still matches the corrupted cache entry.
        self.assertEqual(len(calls), 1)
        self.assertIn("CONTRACT_ENFORCEMENT", self.context(out))
        state = eh.load_state(state_path)
        self.assertNotIn("tracked_envelope_witnesses", state["enforcement"])
        conflicts = state["scan"]["report"]["conflicts"]
        self.assertTrue(conflicts)
        self.assertTrue(all(isinstance(item, dict) for item in conflicts))

    def test_pristine_report_validation_is_transactional_and_retries(self):
        pristine = shutil.copytree(self.repo, os.path.join(self.root, "pristine"))
        real_scan = eh.scan_workspace

        def selective_scan(root, **settings):
            if os.path.realpath(root) == os.path.realpath(str(pristine)):
                return copy.deepcopy(inconsistent_report_fixture()), None
            return real_scan(root, **settings)

        state_path = eh.state_path({"session_id": "s1"}, self.repo)
        with patch.dict(os.environ, {eh.REPLAY_BASELINE_ENV: str(pristine)}):
            with patch.object(eh, "scan_workspace", side_effect=selective_scan):
                code, out = self.fire("UserPromptSubmit", prompt="work")
                self.assertEqual(code, 0)
                self.assertIn("family finding lacks a verification snapshot", self.context(out))
                ens = eh.load_state(state_path)["enforcement"]
                # The malformed pristine report must not latch partial baseline state:
                # neither the authority baseline nor the inconsistency baseline may be written.
                self.assertNotIn("authority_baseline", ens)
                self.assertNotIn("baseline_inconsistencies", ens)

            # Because nothing was latched, a later scan retries the pristine scan instead
            # of treating the incomplete baseline as initialized.
            code, out = self.fire("UserPromptSubmit", prompt="retry")
            self.assertEqual(code, 0)
            ens = eh.load_state(state_path)["enforcement"]
            self.assertIn("authority_baseline", ens)
            self.assertIn("baseline_inconsistencies", ens)


class ScanTimeoutConfig(unittest.TestCase):
    """Scanner timeouts need large-repository headroom and visible failure reporting."""

    def test_default_timeout_is_45(self):
        with patch.dict(os.environ):
            os.environ.pop("CONTRACT_ENFORCEMENT_SCAN_TIMEOUT_S", None)
            self.assertEqual(eh.scan_timeout_s(), 45)

    def test_env_override(self):
        with patch.dict(os.environ, {"CONTRACT_ENFORCEMENT_SCAN_TIMEOUT_S": "90"}):
            self.assertEqual(eh.scan_timeout_s(), 90)

    def test_invalid_env_falls_back(self):
        with patch.dict(os.environ, {"CONTRACT_ENFORCEMENT_SCAN_TIMEOUT_S": "junk"}):
            self.assertEqual(eh.scan_timeout_s(), 45)

    def test_master_kill_switch_overrides_specific_enable(self):
        with patch.dict(os.environ, {"CONTRACT_ENFORCEMENT": "1", "SWE_HARNESS": "0"}):
            self.assertFalse(eh.enabled())
        with patch.dict(os.environ, {"CONTRACT_ENFORCEMENT": "1"}):
            os.environ.pop("SWE_HARNESS", None)
            self.assertTrue(eh.enabled())


if __name__ == "__main__":
    unittest.main()
