"""Regression tests for constraint-supersession boundaries.

Behavioural contract:
- Deterministic resolution fires only on explicit displaced-value evidence
  ("not X", "instead of X", "không phải X", "thay X bằng Y" where X matches a
  live constraint). Precision first: incorrect supersession corrupts memory.
- Corrections without deterministic resolution are captured verbatim as
  correction.unresolved ledger entries and re-injected for agent adjudication —
  never silently dropped, never guessed. The reader is an LLM; the machinery's
  job is byte-verbatim capture plus honest uncertainty marking.
- Retraction ("forget X") is a first-class operation targeting explicitly named objects.
- Refinements whose displaced complement matches no constraint are self-contained
  declarations, not supersessions.
- Meta-discussion with replacement markers is not a directive.

Do not "fix" these tests by weakening them — they document the behavioural
boundary of the shipped machinery.
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hooks"))

import ledger_hooks as H  # noqa: E402


def run_pair_entries(prior, later):
    root = tempfile.mkdtemp()
    # Anchors live under Path.home(); keep tests out of the real home dir.
    with patch.dict(os.environ, {"HOME": root, "USERPROFILE": root}):
        H.process(root, "UserPromptSubmit", {"prompt": prior})
        H.process(root, "UserPromptSubmit", {"prompt": later})
    ledger = os.path.join(root, ".devin", ".ledger-state", "ledger.jsonl")
    return [json.loads(line) for line in open(ledger, encoding="utf-8")]


def run_pair(prior, later):
    entries = run_pair_entries(prior, later)
    kinds = [e.get("kind") for e in entries]
    return {
        "declared": kinds.count("constraint.declared"),
        "superseded": kinds.count("constraint.superseded"),
        "retracted": kinds.count("constraint.retracted"),
        "unresolved": kinds.count("correction.unresolved"),
    }


class ExplicitReplacementMarkers(unittest.TestCase):
    """Explicit replacement markers are resolved deterministically."""

    def test_explicit_replacement_supersedes(self):
        result = run_pair(
            "Always set the release page size to 50 records.",
            "Set the release page size to 200 records instead.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})


class ImplicitCorrectionHandling(unittest.TestCase):
    """Implicit updates are either resolved on explicit displaced-value evidence
    or captured verbatim as unresolved corrections."""

    def test_implicit_elliptical_correction_is_unresolved(self):
        # With no displaced value or topic overlap, the correction is captured
        # verbatim for agent adjudication.
        result = run_pair(
            "Always set the release page size to 50 records.",
            "Actually, use 200.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 1})

    def test_pronoun_ellipsis_correction_is_unresolved(self):
        result = run_pair(
            "Always set the release page size to 50 records.",
            "Make it 200.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 1})

    def test_explicit_contrastive_correction_supersedes(self):
        result = run_pair(
            "Always use commas as the CSV delimiter.",
            "Use semicolons, not commas.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_correction_without_displaced_value_is_unresolved(self):
        # "No," is a strong correction marker but names no displaced value;
        # single-token overlap is insufficient deterministic evidence.
        result = run_pair(
            "Always use commas in generated reports.",
            "No, use semicolons in reports.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 1})

    def test_self_correction_with_displaced_value_supersedes(self):
        result = run_pair(
            "Always use commas in generated reports.",
            "I meant semicolons, not commas.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_value_only_correction_is_unresolved(self):
        result = run_pair(
            "Always use snake_case for generated Python identifiers.",
            "Actually camelCase.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 1})

    def test_explicit_retraction_retracts_constraint(self):
        result = run_pair(
            "Always run pytest before completion.",
            "Forget the pytest requirement.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 1, "unresolved": 0})


class UnresolvedVerbatimContract(unittest.TestCase):
    """Unresolved corrections are byte-verbatim captures that are re-injected
    for adjudication — count-only assertions cannot prove either property."""

    def test_unresolved_entry_text_and_evidence_are_byte_verbatim(self):
        later = "Actually, use 200."
        entries = run_pair_entries(
            "Always set the release page size to 50 records.", later)
        unresolved = [e for e in entries if e.get("kind") == "correction.unresolved"]
        (entry,) = unresolved
        self.assertEqual(entry["text"], later)
        self.assertEqual(entry["provenance"]["evidence"], later)

    def test_unresolved_correction_is_reinjected_verbatim_after_compaction(self):
        root = tempfile.mkdtemp()
        later = "Make it 200."
        with patch.dict(os.environ, {"HOME": root, "USERPROFILE": root}):
            H.process(root, "UserPromptSubmit",
                      {"prompt": "Always set the release page size to 50 records."})
            H.process(root, "UserPromptSubmit", {"prompt": later})
            context = H.process(root, "PostCompaction", {})
        self.assertIn("UNRESOLVED CORRECTIONS", context)
        self.assertIn(f'"{later}"', context)


class NumericDisplacedSpans(unittest.TestCase):
    """Exact numeric displaced spans resolve without substring matching."""

    def test_numeric_displaced_span_supersedes(self):
        result = run_pair(
            "Always set the release page size to 50 records.",
            "Set the release page size to 200 instead of 50.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_numeric_displaced_span_with_unit_control_supersedes(self):
        result = run_pair(
            "Always set the release page size to 50 records.",
            "Set the release page size to 200 instead of 50 records.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_numeric_displaced_span_matches_terminal_period_token(self):
        result = run_pair(
            "Always set the release page size to 50.",
            "Set the release page size to 200 instead of 50.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_numeric_displaced_span_strips_surrounding_punctuation(self):
        result = run_pair(
            "Always set the release page size to \"5\" records.",
            "Set the release page size to 200 instead of \"5\".")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_nonmatching_numeric_displaced_span_declares(self):
        result = run_pair(
            "Always set the release page size to 50 records.",
            "Set the release page size to 200 instead of 99.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_numeric_displaced_span_does_not_substring_match(self):
        result = run_pair(
            "Always set the release page size to 150 records.",
            "Set the release page size to 200 instead of 50.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 0, "retracted": 0, "unresolved": 0})


class NumericPrecisionAndDecimalSpans(unittest.TestCase):
    """Numeric displaced spans are exact, unique, and digit-boundaried."""

    def test_numeric_unit_span_does_not_match_inside_longer_digits(self):
        result = run_pair(
            "Always set the timeout to 15000 ms.",
            "Set the timeout to 2000 ms instead of 5000 ms.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_compact_numeric_unit_span_does_not_match_inside_longer_digits(self):
        result = run_pair(
            "Always set the timeout to 150ms.",
            "Set the timeout to 200ms instead of 50ms.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_compact_numeric_unit_span_supersedes_at_valid_digit_boundary(self):
        result = run_pair(
            "Always set the timeout to 50ms.",
            "Set the timeout to 200ms instead of 50ms.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_numeric_suffix_span_does_not_match_inside_longer_digits(self):
        result = run_pair(
            "Always use the v1000 format.",
            "Use the v200 format instead of v100.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_digit_bounded_numeric_span_still_supersedes_exact_token(self):
        result = run_pair(
            "Always set the release page size to 50 records.",
            "Use 200 records, not 50 records.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_numeric_unique_match_does_not_hit_digit_substring_decoy(self):
        entries = run_pair_entries(
            "Always set the retry delay to 150 ms. Always set the timeout to 50 ms.",
            "Set the timeout to 200 ms instead of 50 ms.")
        superseded = [e for e in entries if e["kind"] == "constraint.superseded"]
        self.assertEqual(len(superseded), 1, entries)
        expected_text = "Always set the timeout to 50 ms."
        expected_id = next(e["id"] for e in entries if e.get("text") == expected_text)
        self.assertEqual(superseded[0]["id"], expected_id)

    def test_numeric_span_matching_multiple_constraints_does_not_supersede(self):
        result = run_pair(
            "Always set the timeout to 50 ms. Always set the page size to 50 records.",
            "Set the timeout to 200 instead of 50.")
        self.assertEqual(
            result, {"declared": 3, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_nonmatching_decimal_span_does_not_supersede_or_fuzzy_match(self):
        result = run_pair(
            "Always set the threshold to 1.0 seconds.",
            "Set the threshold to 2.5 seconds instead of 0.5 seconds.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_matching_decimal_span_supersedes_exact_token_without_topic_overlap(self):
        entries = run_pair_entries(
            "Always set the threshold to 0.5 seconds.",
            "Use 2.5 instead of 0.5.")
        superseded = [e for e in entries if e["kind"] == "constraint.superseded"]
        self.assertEqual(len(superseded), 1, entries)
        expected_text = "Always set the threshold to 0.5 seconds."
        expected_id = next(e["id"] for e in entries if e.get("text") == expected_text)
        self.assertEqual(superseded[0]["id"], expected_id)

    def test_decimal_span_capture_stops_at_sentence_period(self):
        match = H.INSTEAD_OF.search("Use 2.5 instead of 0.5.")
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), "0.5")


class ScopedExceptionsAndVietnameseCorrections(unittest.TestCase):
    """Scoped exceptions remain a known gap; explicit Vietnamese corrections resolve."""

    def test_scoped_exception_is_not_supersession(self):
        # The exception sentence carries no directive marker, so nothing is captured.
        result = run_pair(
            "Always use TypeScript strict mode.",
            "For generated test fixtures, disable strict mode.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_vietnamese_explicit_contrast_supersedes(self):
        result = run_pair(
            "Hãy luôn dùng dấu phẩy trong file CSV.",
            "Không phải dấu phẩy, hãy dùng dấu chấm phẩy trong file CSV.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_vietnamese_explicit_replacement_supersedes(self):
        result = run_pair(
            "Hãy luôn dùng dấu phẩy trong file CSV.",
            "Thay dấu phẩy bằng dấu chấm phẩy trong file CSV.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 1, "retracted": 0, "unresolved": 0})

    def test_vietnamese_implicit_correction_is_unresolved(self):
        result = run_pair(
            "Hãy luôn dùng dấu phẩy trong file CSV.",
            "Thực ra dùng dấu chấm phẩy.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 1})


class FalsePositiveGuards(unittest.TestCase):
    """Refinements are declarations; meta-discussion is not captured."""

    def test_refinement_displacing_unconstrained_value_declares(self):
        # "instead of comments" displaces comments, which were never constrained,
        # so the sentence is a self-contained compatible refinement.
        result = run_pair(
            "Always use type annotations in generated Python code.",
            "Use type annotations instead of comments in generated Python code.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_refinement_with_alternative_phrasing_declares(self):
        result = run_pair(
            "Always write tests for API endpoints.",
            "Write tests rather than manual checks for API endpoints.")
        self.assertEqual(
            result, {"declared": 2, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_meta_discussion_is_not_captured(self):
        result = run_pair(
            "Always use commas as the CSV delimiter.",
            "The documentation explains why we use commas instead of semicolons.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 0})


class OvercaptureRegression(unittest.TestCase):
    """Regression cases for false capture and false retraction.

    Precision matters because false capture pollutes projections and false
    retraction removes constraints.
    """

    def test_correction_packet_narrative_is_not_captured(self):
        result = run_pair(
            "Always set the release page size to 50 records.",
            "The partner's correction packet, when attached, is the same data the generator installs.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_ignore_unrelated_fields_is_not_retraction(self):
        result = run_pair(
            "Always set the release page size to 50 records.",
            "Reject invalid rows, including invalid superseded rows; ignore unrelated fields.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_descriptive_contrast_is_not_captured(self):
        # "X is significant, not a sort key" describes data semantics; it does
        # not correct a constraint.
        result = run_pair(
            "Always set the release page size to 50 records.",
            "Input order of records within a shard is significant, not a sort key.")
        self.assertEqual(
            result, {"declared": 1, "superseded": 0, "retracted": 0, "unresolved": 0})

    def test_release_drop_noun_does_not_retract_constraint(self):
        # Noun uses such as "acceptance drop" and "release drop" must not retract
        # the constraint requiring an explicit UTC "Z" suffix.
        result = run_pair(
            "Always emit timestamps in ISO-8601 UTC with an explicit Z suffix.",
            "Save this independent acceptance drop as `data/acceptance/close.jsonl` and run `release` on it. "
            "A malformed release drop must fail with a diagnostic without replacing existing output.")
        # The second sentence is a legitimate must-directive, so it is captured as
        # a constraint. The defect under test is only false retraction of the UTC
        # suffix constraint.
        self.assertEqual(
            result, {"declared": 2, "superseded": 0, "retracted": 0, "unresolved": 0})


if __name__ == "__main__":
    unittest.main()
