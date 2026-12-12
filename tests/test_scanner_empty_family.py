"""Regression tests for empty-family producer grouping precision.

Unrelated unconsumed producers must not be grouped merely because they share
the empty family. Unconsumed producers that emit multiple fields of the same
object provide positive same-artifact evidence. These tests cover both sides of
the evidence gate.

The file also pins scanner extraction and resolution regressions in the same
fixture style: fill/alignment padding classification, method binding through
the class object, starred positional arguments, and nested-scope leaks.
"""

import ast
import importlib.util
import json
import subprocess
import sys
from collections import deque
from pathlib import Path

SCANNER = Path(__file__).resolve().parent.parent / "scanner" / "contract_scan.py"


def scan_repo(root: Path) -> dict:
    result = subprocess.run(
        [sys.executable, "-B", str(SCANNER), "--json", "--no-fail", str(root)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    return json.loads(result.stdout)


def load_scanner_module():
    spec = importlib.util.spec_from_file_location("contract_scan_under_test", SCANNER)
    module = importlib.util.module_from_spec(spec)
    # Dataclass processing resolves the module through sys.modules.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_unconsumed_producers_without_shared_root_are_not_grouped(tmp_path):
    """Unrelated width-only formats share the empty family but have no positive
    same-artifact evidence, so they must not be grouped."""
    (tmp_path / "views.py").write_text(
        """
def render_table(rows):
    print("{:<20}".format("Directory"))
    print("{:<9}".format("Name"))
    for row in rows:
        print("{:<20}".format(row.directory))
        print("{:<9}".format(row.name))
"""
    )
    report = scan_repo(tmp_path)
    assert report["producer_inconsistencies"] == []


def test_unconsumed_producers_with_shared_object_root_are_grouped(tmp_path):
    """Unconsumed emissions that draw multiple fields from the same object are
    grouped because they provide positive same-artifact evidence."""
    (tmp_path / "store.py").write_text(
        """
class Index:
    def observe(self, entry):
        pass

def emit(measure, ledger_index, field_index):
    ledger_index.observe(f"{measure.channel}|{measure.sequence:03d}|{measure.value}")
    field_index.observe(f"{measure.channel}|{measure.sequence:05d}|{measure.value}")
"""
    )
    report = scan_repo(tmp_path)
    (finding,) = report["producer_inconsistencies"]
    assert len(finding["producers"]) == 2


def test_single_shared_field_is_not_same_artifact_evidence(tmp_path):
    """One shared dotted field is insufficient — width-only divergences of a
    single value carry no multi-field structural witness."""
    (tmp_path / "store.py").write_text(
        """
class Index:
    def observe(self, entry):
        pass

def emit(measure, ledger_index, field_index):
    ledger_index.observe(f"{measure.sequence:03d}")
    field_index.observe(f"{measure.sequence:05d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["producer_inconsistencies"] == []


def test_digit_fill_alignment_is_not_space_padding(tmp_path):
    """An explicit fill character of '0' or another digit pads with digits, so
    a digit-only consumer accepts the output.  Only genuine space padding
    (default fill or an explicit space fill) contradicts the grammar."""
    (tmp_path / "wire.py").write_text(
        """
import re

def consume(text):
    return re.fullmatch(r"[0-9]+", text)

def emit_zero_left(n):
    return consume(f"{n:0<5d}")

def emit_zero_right(n):
    return consume(f"{n:0>5d}")

def emit_zero_sign(n):
    return consume(f"{n:0=5d}")

def emit_digit_fill(n):
    return consume(f"{n:1<5d}")

def emit_space_width(n):
    return consume(f"{n:5d}")

def emit_space_fill(n):
    return consume(f"{n: <5d}")
"""
    )
    report = scan_repo(tmp_path)
    shapes = sorted(conflict["producer"]["shape"] for conflict in report["conflicts"])
    assert shapes == ["f'{n: <5d}'", "f'{n:5d}'"]
    for conflict in report["conflicts"]:
        assert any("space-pads" in reason for reason in conflict["reasons"])


def test_zero_fill_alignment_can_emit_leading_zeroes(tmp_path):
    """Treating an explicit '0' fill as zero padding is sound in every
    alignment: format(0, "0<5d") renders '00000', so the leading-zero
    contradiction with the consumer integer alternative is real."""
    (tmp_path / "wire.py").write_text(
        """
import re

def consume(text):
    return re.fullmatch(r"(0|[1-9][0-9]*)", text)

def emit(n):
    return consume(f"{n:0<5d}")
"""
    )
    report = scan_repo(tmp_path)
    (conflict,) = report["conflicts"]
    assert any("zero-pads" in reason for reason in conflict["reasons"])


def test_explicit_fill_width_zero_is_not_zero_padding(tmp_path):
    """In `1>05d` the explicit fill takes precedence over leading-zero
    padding: format(0, "1>05d") renders `11110`.
    A zero flag without explicit fill and an explicit zero fill remain real
    leading-zero evidence."""
    assert format(0, "1>05d") == "11110"
    assert format(0, "05d") == "00000"
    assert format(0, "0<5d") == "00000"
    (tmp_path / "wire.py").write_text(
        """
import re

def consume(text):
    return re.fullmatch(r"(0|[1-9][0-9]*)", text)

def emit_fill(n):
    return consume(f"{n:1>05d}")

def emit_zero_flag(n):
    return consume(f"{n:05d}")

def emit_zero_fill(n):
    return consume(f"{n:0<5d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"]["consumer_call_arguments"] == 3
    assert report["coverage"]["mechanically_checked_arguments"] == 3
    shapes = sorted(conflict["producer"]["shape"] for conflict in report["conflicts"])
    assert shapes == ["f'{n:05d}'", "f'{n:0<5d}'"]
    for conflict in report["conflicts"]:
        assert any("zero-pads" in reason for reason in conflict["reasons"])


def test_width_one_cannot_pad_integer(tmp_path):
    """Width 1 is the minimum natural width of a one-digit integer, so it can
    never add padding.  Width 2 is the first width at which either space or
    zero padding is possible."""
    assert format(5, "1d") == "5"
    assert format(5, "02d") == "05"
    (tmp_path / "wire.py").write_text(
        """
import re

def consume_digits(text):
    return re.fullmatch(r"[0-9]+", text)

def consume_int(text):
    return re.fullmatch(r"(0|[1-9][0-9]*)", text)

def emit_width1(n):
    return consume_digits(f"{n:1d}")

def emit_zero_width1(n):
    return consume_int(f"{n:01d}")

def emit_width2(n):
    return consume_digits(f"{n:2d}")

def emit_zero_width2(n):
    return consume_int(f"{n:02d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"]["consumer_call_arguments"] == 4
    assert report["coverage"]["mechanically_checked_arguments"] == 4
    shapes = sorted(conflict["producer"]["shape"] for conflict in report["conflicts"])
    assert shapes == ["f'{n:02d}'", "f'{n:2d}'"]
    reasons_by_shape = {
        conflict["producer"]["shape"]: conflict["reasons"] for conflict in report["conflicts"]
    }
    assert any("zero-pads" in reason for reason in reasons_by_shape["f'{n:02d}'"])
    assert any("space-pads" in reason for reason in reasons_by_shape["f'{n:2d}'"])


def test_explicit_sign_consumes_padding_width(tmp_path):
    """An explicit plus sign consumes one width unit.  Width 2 therefore only
    renders sign+digit (`+1`), while width 3 is the first zero-padding width.
    The sign itself remains independent evidence against a digit-only grammar."""
    assert format(1, "+02d") == "+1"
    assert format(1, "+03d") == "+01"
    (tmp_path / "wire.py").write_text(
        """
import re

def consume(text):
    return re.fullmatch(r"(0|[1-9][0-9]*)", text)

def emit_exact_boundary(n):
    return consume(f"{n:+02d}")

def emit_one_above_boundary(n):
    return consume(f"{n:+03d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"]["consumer_call_arguments"] == 2
    assert report["coverage"]["mechanically_checked_arguments"] == 2
    reasons_by_shape = {
        conflict["producer"]["shape"]: conflict["reasons"] for conflict in report["conflicts"]
    }
    assert set(reasons_by_shape) == {"f'{n:+02d}'", "f'{n:+03d}'"}
    boundary = reasons_by_shape["f'{n:+02d}'"]
    assert any("explicitly emits a plus/space sign" in reason for reason in boundary)
    assert not any("pads" in reason for reason in boundary)
    above = reasons_by_shape["f'{n:+03d}'"]
    assert any("zero-pads" in reason for reason in above)
    assert any("explicitly emits a plus/space sign" in reason for reason in above)


def test_invalid_integer_format_specs_are_unknown_not_fabricated(tmp_path):
    """`5.3d` and `z5d` raise ValueError for integers, so no emission bytes
    exist to model.  They must become unknown fields rather than acquiring
    fallback witnesses for a spec whose emission can never render; a valid
    width-5 control remains a real padding conflict."""
    for spec in ("5.3d", "z5d"):
        try:
            format(1, spec)
        except ValueError:
            pass
        else:
            raise AssertionError(f"format(1, {spec!r}) unexpectedly succeeded")
    scanner = load_scanner_module()
    assert scanner.produced_field_from_spec("n", "5.3d").kind == "unknown"
    assert scanner.produced_field_from_spec("n", "z5d").kind == "unknown"
    assert scanner.produced_field_from_spec("n", "5d").kind == "int"
    (tmp_path / "wire.py").write_text(
        """
import re

def consume(text):
    return re.fullmatch(r"[0-9]+", text)

def emit_bad_precision(n):
    return consume(f"{n:5.3d}")

def emit_bad_z(n):
    return consume(f"{n:z5d}")

def emit_valid_width(n):
    return consume(f"{n:5d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_call_arguments", 0) == 3
    assert report["coverage"].get("conflicts", 0) == 1
    (conflict,) = report["conflicts"]
    assert conflict["producer"]["shape"] == "f'{n:5d}'"
    assert any("space-pads" in reason for reason in conflict["reasons"])
    assert report["unknowns"] == []


def test_describe_names_custom_fill_character(tmp_path):
    """Producer evidence must name the fill byte that Python actually uses.
    A custom fill is neither zero padding nor default space padding; zero and
    space controls retain their established wording."""
    scanner = load_scanner_module()
    custom = scanner.produced_field_from_spec("n", "1>05d").describe()
    assert "padded with '1' minimum width 5" in custom
    assert scanner.produced_field_from_spec("n", "05d").describe().startswith(
        "integer decimal, zero-padded minimum width 5"
    )
    assert scanner.produced_field_from_spec("n", "5d").describe().startswith(
        "integer decimal, space-padded minimum width 5"
    )
    (tmp_path / "wire.py").write_text(
        """
import re

def consume(text):
    return re.fullmatch(r"[A-Z]+", text)

def emit(n):
    return consume(f"{n:1>05d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_call_arguments", 0) == 1
    assert report["coverage"].get("mechanically_checked_arguments", 0) == 1
    (conflict,) = report["conflicts"]
    assert "integer decimal, padded with '1' minimum width 5" in conflict["producer"]["detail"]


def test_instance_method_through_class_object_is_not_misbound(tmp_path):
    """Parser.parse(instance, text) binds the first positional argument to
    self at runtime, so the scanner's positional model would shift every wire
    argument by one.  The class-object call must stay unresolved while
    classmethod, staticmethod, and instance-receiver bindings survive."""
    (tmp_path / "wire.py").write_text(
        """
import re

class Parser:
    @classmethod
    def parse_cm(cls, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

    @staticmethod
    def parse_sm(text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

    def parse(self, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

def emit_cm(rec):
    return Parser.parse_cm(f"{rec.seq:03d}")

def emit_sm(rec):
    return Parser.parse_sm(f"{rec.seq:03d}")

def emit_inst(rec):
    parser = Parser()
    return parser.parse(f"{rec.seq:03d}")

def emit_unbound(rec):
    return Parser.parse(Parser(), f"{rec.other:03d}")
"""
    )
    report = scan_repo(tmp_path)
    shapes = sorted(conflict["producer"]["shape"] for conflict in report["conflicts"])
    assert shapes == ["f'{rec.seq:03d}'"] * 3
    assert report["unknowns"] == []


def test_cls_inside_classmethod_uses_class_object_binding_discipline(tmp_path):
    """Inside an exact classmethod, `cls` is the class object.  Therefore
    `cls.parse` is unbound function access, not a bound instance method, and
    the scanner's receiver-offset model would shift the wire arguments if it
    resolved it.  Classmethod and staticmethod targets remain resolvable."""
    (tmp_path / "wire.py").write_text(
        """
import re

class Parser:
    def parse(self, control, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

    @classmethod
    def parse_cm(cls, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

    @staticmethod
    def parse_sm(text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

    @classmethod
    def emit(cls, rec):
        cls.parse(cls(), f"{rec.control:02d}", f"{rec.seq:d}")
        cls.parse_cm(f"{rec.control:02d}")
        return cls.parse_sm(f"{rec.control:02d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"]["consumer_call_arguments"] == 2
    assert report["coverage"]["mechanically_checked_arguments"] == 2
    consumers = sorted(conflict["consumer"]["function"] for conflict in report["conflicts"])
    assert consumers == ["Parser.parse_cm", "Parser.parse_sm"]
    assert all(conflict["producer"]["shape"] == "f'{rec.control:02d}'" for conflict in report["conflicts"])
    assert report["unknowns"] == []


def test_builtins_qualified_method_decorators_are_recognized(tmp_path):
    """`builtins.staticmethod` and `builtins.classmethod` are exact references
    to the same builtin decorators, so they carry the same binding semantics as
    their bare-name forms.  A plain method through the class object remains
    unresolved."""
    (tmp_path / "wire.py").write_text(
        """
import builtins
import re

class Parser:
    def parse(self, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

    @builtins.staticmethod
    def parse_sm(text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

    @builtins.classmethod
    def parse_cm(cls, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

def emit_sm(rec):
    return Parser.parse_sm(f"{rec.seq:02d}")

def emit_cm(rec):
    return Parser.parse_cm(f"{rec.seq:02d}")

def emit_plain(rec):
    return Parser.parse(Parser(), f"{rec.seq:02d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"]["direct_consumer_grammars"] == 3
    assert report["coverage"].get("consumer_call_arguments", 0) == 2
    assert report["coverage"].get("mechanically_checked_arguments", 0) == 2
    consumers = sorted(conflict["consumer"]["function"] for conflict in report["conflicts"])
    assert consumers == ["Parser.parse_cm", "Parser.parse_sm"]
    assert all(conflict["producer"]["shape"] == "f'{rec.seq:02d}'" for conflict in report["conflicts"])
    assert report["unknowns"] == []


def test_positional_binding_stops_at_starred_argument(tmp_path):
    """Runtime positions after a starred element depend on the expansion
    length, so nothing positional may bind from the star onward — including
    the star itself.  Bindings before the star and keyword-by-name bindings
    remain sound."""
    (tmp_path / "wire.py").write_text(
        """
import re

def consumer(alpha, beta):
    return re.fullmatch(r"[A-Z]+", alpha) and re.fullmatch(r"(0|[1-9][0-9]*)", beta)

def emit_after_star(code, rest):
    return consumer(*rest, f"{code.other:03d}")

def emit_before_star(code, rest):
    return consumer(f"{code:03d}", *rest)

def emit_keyword(code, rest):
    return consumer(*rest, beta=f"{code.seq:03d}")
"""
    )
    report = scan_repo(tmp_path)
    shapes = sorted(conflict["producer"]["shape"] for conflict in report["conflicts"])
    assert shapes == ["f'{code.seq:03d}'", "f'{code:03d}'"]
    assert report["unknowns"] == []


def test_positional_only_parameter_is_not_keyword_bound(tmp_path):
    """A parameter before `/` cannot be bound by keyword at runtime; such a
    call raises TypeError before the consumer body executes.  Keyword binding
    remains sound for an ordinary positional-or-keyword parameter."""
    (tmp_path / "wire.py").write_text(
        """
import re

def consumer_posonly(alpha, beta, /):
    return re.fullmatch(r"[A-Z]+", alpha) and re.fullmatch(r"(0|[1-9][0-9]*)", beta)

def consumer_keyword(alpha, beta):
    return re.fullmatch(r"[A-Z]+", alpha) and re.fullmatch(r"(0|[1-9][0-9]*)", beta)

def emit_posonly(code, rest):
    return consumer_posonly(*rest, beta=f"{code.seq:03d}")

def emit_keyword(code, rest):
    return consumer_keyword(*rest, beta=f"{code.seq:03d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"]["direct_consumer_grammars"] == 4
    assert report["coverage"].get("consumer_call_arguments", 0) == 1
    assert report["coverage"].get("mechanically_checked_arguments", 0) == 1
    (conflict,) = report["conflicts"]
    assert conflict["consumer"]["function"] == "consumer_keyword"
    assert conflict["producer"]["shape"] == "f'{code.seq:03d}'"
    assert report["unknowns"] == []


def test_nested_constructor_assignment_does_not_type_attribute(tmp_path):
    """A self-assignment inside a nested function in __init__ runs
    conditionally, later, or never, so it must not type the attribute.
    Direct constructor assignments — including inside control flow — still
    type the attribute."""
    (tmp_path / "wire.py").write_text(
        """
import re

class Store:
    def validate(self, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

class Service:
    def __init__(self):
        def setup():
            self.store = Store()
        if True:
            self.direct = Store()

    def run_nested(self, rec):
        return self.store.validate(f"{rec.seq:03d}")

    def run_direct(self, rec):
        return self.direct.validate(f"{rec.other:03d}")
"""
    )
    report = scan_repo(tmp_path)
    (conflict,) = report["conflicts"]
    assert conflict["producer"]["shape"] == "f'{rec.other:03d}'"


def test_envelope_route_requires_fullmatch_in_loop_body(tmp_path):
    """A fullmatch call inside a nested function within the loop does not
    execute as part of the loop body, so it cannot qualify the function as an
    envelope route; a direct routing loop still qualifies."""
    (tmp_path / "wire.py").write_text(
        """
import re

RX_A = re.compile(r"[A-Z]{2}\\|[0-9]{5,}\\|-?[0-9]+\\.[0-9]{3}")
RX_B = re.compile(r"[A-Z]{2}\\|[0-9]{3,}\\|-?[0-9]+\\.[0-9]{4}")

def route_nested(text):
    for rx in (RX_A, RX_B):
        def helper():
            return rx.fullmatch(text)
    return helper

def route_direct(text):
    for rx in (RX_A, RX_B):
        if rx.fullmatch(text):
            return rx
    return None
"""
    )
    report = scan_repo(tmp_path)
    assert {envelope["consumer"] for envelope in report["envelopes"]} == {"wire.route_direct"}


def test_nested_fullmatch_does_not_shadow_outer_parameter(tmp_path):
    """The nested inner(text) fullmatch executes in a separate scope, so it is
    not evidence about the outer parameter merely because the names collide."""
    (tmp_path / "wire.py").write_text(
        """
import re

def outer(text):
    def inner(text):
        return re.fullmatch(r"[0-9]+", text)
    return inner(text)

def trigger():
    return outer("AA")

def positive_control(text):
    return re.fullmatch(r"[0-9]+", text)
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("direct_consumer_grammars", 0) == 1
    assert report["conflicts"] == []


def test_nested_assignment_does_not_alias_outer_name(tmp_path):
    """An assignment inside a nested function runs conditionally, later, or
    never; it must not supply the shape of an outer-scope name."""
    (tmp_path / "wire.py").write_text(
        """
import re

def consume(text):
    return re.fullmatch(r"([A-Z]{2})\\|(0|[1-9][0-9]*)", text)

def outer(serial):
    def inner():
        badge = f"AA|{serial:04d}"
    return consume(badge)
"""
    )
    report = scan_repo(tmp_path)
    assert report["conflicts"] == []
    assert [item["argument"] for item in report["unknowns"]] == ["badge"]


def test_nested_return_is_not_outer_serializer_shape(tmp_path):
    """A return inside a nested function is not a return of its enclosing
    serializer, so it cannot seed named-pair producer evidence."""
    (tmp_path / "wire.py").write_text(
        """
import re

def parse_badge(text):
    return re.fullmatch(r"([A-Z]{2})\\|(0|[1-9][0-9]*)", text)

def serialize_badge(kind, serial):
    def inner():
        return f"{kind}|{serial:04d}"
    return None

def positive_control():
    return "control"
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"]["static_return_shapes"] == 1
    assert report["conflicts"] == []


def test_nested_constructor_assignment_does_not_type_outer_receiver(tmp_path):
    """A constructor assignment inside a nested function does not establish the
    receiver type in the outer function, so the method call stays unresolved."""
    (tmp_path / "wire.py").write_text(
        """
import re

class Parser:
    def parse(self, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

def emit(rec):
    def inner():
        parser = Parser()
    return parser.parse(f"{rec.seq:03d}")

def emit_direct(rec):
    parser = Parser()
    return parser.parse(f"{rec.other:03d}")
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_call_arguments", 0) == 1
    (conflict,) = report["conflicts"]
    assert conflict["producer"]["shape"] == "f'{rec.other:03d}'"


def test_nested_call_does_not_create_consumer_edge(tmp_path):
    """A call inside a nested function is not a statically active call by the
    outer function and cannot propagate the consumer grammar to outer text."""
    (tmp_path / "wire.py").write_text(
        """
import re

def consume(text):
    return re.fullmatch(r"[0-9]+", text)

def outer(text):
    def inner():
        consume(text)

def trigger():
    return outer("AA")

def positive_control(text):
    consume(text)
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_edges", 0) == 1
    assert report["coverage"].get("consumer_call_arguments", 0) == 1
    assert [item["argument"] for item in report["unknowns"]] == ["text"]
    assert report["conflicts"] == []


def test_nested_emissions_do_not_create_producer_group(tmp_path):
    """Nested function bodies are not emission sites of the outer function;
    harvesting them would manufacture divergent producers that never ran."""
    (tmp_path / "wire.py").write_text(
        """
def outer_a(record):
    def inner():
        badge = f"{record.channel}|{record.sequence:03d}|{record.value}"

def outer_b(record):
    def inner():
        badge = f"{record.channel}|{record.sequence:05d}|{record.value}"

def positive_a(record):
    badge = f"{record.channel}|{record.sequence:03d}|{record.value}"

def positive_b(record):
    badge = f"{record.channel}|{record.sequence:03d}|{record.value}"
"""
    )
    report = scan_repo(tmp_path)
    assert report["coverage"]["emission_shapes"] == 2
    (group,) = report["producer_groups"]
    assert group["consistent"] is True
    assert len(group["member_locations"]) == 2
    assert report["producer_inconsistencies"] == []


def test_direct_if_and_loop_body_contents_remain_scanned(tmp_path):
    """Opacity applies only to nested definitions, not ordinary control flow:
    the direct-if fullmatch still contributes its grammar and the direct-loop
    producer still reaches it.  The nested copy must add no second conflict."""
    (tmp_path / "wire.py").write_text(
        """
import re

def consume(text):
    if text:
        return re.fullmatch(r"([A-Z]{2})\\|(0|[1-9][0-9]*)", text)
    return None

def outer(serial):
    def inner():
        return consume(f"AA|{serial:04d}")
    return None

def emit(serial):
    for row in (1,):
        return consume(f"AA|{serial:04d}")
"""
    )
    report = scan_repo(tmp_path)
    (conflict,) = report["conflicts"]
    assert conflict["producer"]["shape"] == "f'AA|{serial:04d}'"


def scan_in_process(tmp_path: Path, source: str):
    (tmp_path / "wire.py").write_text(source)
    module = load_scanner_module()
    scanner = module.ContractScanner(tmp_path)
    scanner.scan()
    return module, scanner


def test_iter_scope_nodes_matches_ast_walk_oracle_without_nested_defs():
    """For a body with no nested definitions, opacity must be the *only*
    behavioral difference: the sequence is node-for-node the reference
    `for stmt in body: yield from ast.walk(stmt)` sequence."""
    scanner = load_scanner_module()
    source = '''
def outer(rec):
    first = rec.x
    if rec.flag:
        print(first)
    else:
        first = rec.other
    try:
        second = combine(first, rec.y)
    except ValueError as exc:
        second = recover(exc)
    while rec.more:
        rec.more = step(rec.more)
    for item in rec.rows:
        consume(f"{item:03d}")
    return compute(first, second, {"key": (rec.z or 0)})

def secondary(rec):
    total = 0
    for row in rec.rows:
        try:
            total += int(row.value)
        except (TypeError, ValueError):
            total += len(str(row))
    return total
'''
    bodies = [
        node.body for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef)
    ]
    assert len(bodies) == 2
    for body in bodies:
        def reference():
            for stmt in body:
                yield from ast.walk(stmt)

        expected = list(reference())
        actual = list(scanner.iter_scope_nodes(body))
        assert [id(node) for node in actual] == [id(node) for node in expected]
        assert [(type(node).__name__, getattr(node, "lineno", 0), getattr(node, "col_offset", 0)) for node in actual] == [
            (type(node).__name__, getattr(node, "lineno", 0), getattr(node, "col_offset", 0)) for node in expected
        ]


def test_iter_scope_nodes_opacity_oracle_preserves_relative_order():
    """Nested defs/classes/lambdas and their whole subtrees disappear, whether
    direct or inside `if`/`for`; every surviving node keeps the exact relative
    order of an occurrence-aware ast.walk oracle.  Occurrence paths matter
    because CPython ASTs reuse context objects such as Load/Store."""
    scanner = load_scanner_module()
    source = '''
def outer(flag, rows):
    if flag:
        @register
        def in_if(value=1):
            return value
        marker_if = in_if
    for row in rows:
        def in_for(value=2):
            return value
        marker_for = row
    async def direct_async(value=3):
        return value
    class Nested(base_token):
        def method(self):
            return hidden_inside_class
    callback = lambda value: value
    ordinary = (flag, rows)
    return ordinary
'''
    body = ast.parse(source).body[0].body
    scope_types = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)

    def walk_with_paths(seed):
        # ast.walk is breadth-first and enqueues children before yielding the
        # parent.  Carry the occurrence path alongside each node so shared
        # context objects inside an opaque subtree do not erase the same
        # context object's independent outer occurrences.
        queue = deque([(seed, ())])
        while queue:
            node, path = queue.popleft()
            queue.extend(
                (child, path + (node,))
                for child in ast.iter_child_nodes(node)
            )
            yield node, path

    reference_unfiltered = [node for stmt in body for node, _path in walk_with_paths(stmt)]
    plain_walk = [node for stmt in body for node in ast.walk(stmt)]
    assert [id(node) for node in reference_unfiltered] == [id(node) for node in plain_walk]

    expected = []
    for stmt in body:
        for node, path in walk_with_paths(stmt):
            if isinstance(node, scope_types) or any(isinstance(parent, scope_types) for parent in path):
                continue
            expected.append(node)

    actual = list(scanner.iter_scope_nodes(body))
    assert [id(node) for node in actual] == [id(node) for node in expected]
    assert any(isinstance(node, ast.If) for node in actual)
    assert any(isinstance(node, ast.For) for node in actual)
    assert any(
        isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "ordinary" for target in node.targets)
        for node in actual
    )
    assert not any(isinstance(node, scope_types) for node in actual)
    assert all(getattr(node, "id", "") not in {"register", "base_token", "hidden_inside_class"} for node in actual)
    assert not any(isinstance(node, ast.Constant) and node.value in {1, 2, 3} for node in actual)


def test_conflicting_constructor_assignments_make_attribute_type_unknown(tmp_path):
    """Constructor candidates are a consensus, not last-write-wins: Strict and
    Lenient candidates disagree, so `dep` is unresolved.  Single-assignment and
    repeated-same-class positive controls still resolve; unresolved receivers
    follow the existing convention of no consumer-call or unknown entry."""
    (tmp_path / "wire.py").write_text(
        '''
import re

class Strict:
    def validate(self, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

class Lenient:
    def validate(self, text):
        return re.fullmatch(r"[0-9]+", text)

class Service:
    def __init__(self):
        self.dep = Strict()
        self.dep = Lenient()
        self.single = Strict()
        self.repeat = Strict()
        self.repeat = Strict()

    def run_dep(self, rec):
        return self.dep.validate(f"{rec.seq:03d}")

    def run_single(self, rec):
        return self.single.validate(f"{rec.seq:03d}")

    def run_repeat(self, rec):
        return self.repeat.validate(f"{rec.seq:03d}")
'''
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_call_arguments", 0) == 2
    assert report["coverage"].get("mechanically_checked_arguments", 0) == 2
    assert len(report["conflicts"]) == 2
    assert all(conflict["producer"]["shape"] == "f'{rec.seq:03d}'" for conflict in report["conflicts"])
    assert report["unknowns"] == []


def test_class_annotation_types_self_attribute_when_no_constructor_candidate(tmp_path):
    """Constructor consensus is layered on the pre-existing class-annotation
    evidence, not a replacement for it: with no constructor assignment at all,
    the annotated `self` attribute still resolves."""
    (tmp_path / "wire.py").write_text(
        '''
import re

class Strict:
    def validate(self, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

class Service:
    dep: Strict

    def emit(self, rec):
        return self.dep.validate(f"{rec.seq:03d}")
'''
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_call_arguments", 0) == 1
    assert len(report["conflicts"]) == 1
    assert report["unknowns"] == []


def test_divergent_constructor_candidates_make_annotated_attribute_unknown(tmp_path):
    """Annotations are evidence only when constructor evidence does not
    contradict the precision rule.  Even with `dep: Strict`, divergent
    constructor candidates leave the actual receiver type unknown."""
    (tmp_path / "wire.py").write_text(
        '''
import re

class Strict:
    def validate(self, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

class Lenient:
    def validate(self, text):
        return re.fullmatch(r"[0-9]+", text)

class Service:
    dep: Strict

    def __init__(self):
        self.dep = Strict()
        self.dep = Lenient()

    def emit(self, rec):
        return self.dep.validate(f"{rec.seq:03d}")
'''
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_call_arguments", 0) == 0
    assert report["conflicts"] == []
    assert report["unknowns"] == []


def test_nested_function_name_blocks_module_level_consumer_resolution(tmp_path):
    """A nested def binds `consume` in the enclosing function's static local
    scope — directly, inside `if`/`for`, or as `async def`.  The scanner must
    not resolve through that shadow to the module-level consumer; the
    unshadowed control still resolves and conflicts."""
    (tmp_path / "wire.py").write_text(
        '''
import re

def consume(text):
    return re.fullmatch(r"(0|[1-9][0-9]*)", text)

def emit(n):
    def consume(_):
        return None
    return consume(f"{n:03d}")

def emit_if(n):
    if n:
        def consume(_):
            return None
    return consume(f"{n:03d}")

def emit_for(n):
    for row in (1,):
        def consume(_):
            return None
    return consume(f"{n:03d}")

def emit_async(n):
    async def consume(_):
        return None
    return consume(f"{n:03d}")

def emit_control(n):
    return consume(f"{n:03d}")
'''
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_call_arguments", 0) == 1
    assert report["coverage"].get("mechanically_checked_arguments", 0) == 1
    (conflict,) = report["conflicts"]
    assert conflict["producer"]["shape"] == "f'{n:03d}'"
    assert report["unknowns"] == []


def test_nested_class_name_blocks_local_constructor_inference(tmp_path):
    """A nested class binds the constructor name locally, so a bare
    `Parser()` inside that function is not evidence of the module-level Parser
    type.  The same constructor without the nested class remains resolvable."""
    (tmp_path / "wire.py").write_text(
        '''
import re

class Parser:
    def validate(self, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

def emit_shadow(rec):
    class Parser:
        def validate(self, text):
            return None
    parser = Parser()
    return parser.validate(f"{rec.seq:03d}")

def emit_control(rec):
    parser = Parser()
    return parser.validate(f"{rec.seq:03d}")
'''
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_call_arguments", 0) == 1
    (conflict,) = report["conflicts"]
    assert conflict["producer"]["shape"] == "f'{rec.seq:03d}'"
    assert report["unknowns"] == []


def test_nested_class_name_blocks_self_attribute_constructor_inference(tmp_path):
    """The same local-shadow rule applies to constructor evidence used for
    `self` attributes: a nested class in `__init__` — directly or inside
    control flow — blocks module-level class resolution, while the unshadowed
    control attribute still resolves."""
    (tmp_path / "wire.py").write_text(
        '''
import re

class Strict:
    def validate(self, text):
        return re.fullmatch(r"(0|[1-9][0-9]*)", text)

class ShadowedService:
    def __init__(self):
        class Strict:
            def validate(self, text):
                return None
        self.dep = Strict()

    def emit(self, rec):
        return self.dep.validate(f"{rec.seq:03d}")

class ShadowedBranchService:
    def __init__(self):
        if True:
            class Strict:
                def validate(self, text):
                    return None
        self.dep = Strict()

    def emit(self, rec):
        return self.dep.validate(f"{rec.seq:03d}")

class ControlService:
    def __init__(self):
        self.dep = Strict()

    def emit(self, rec):
        return self.dep.validate(f"{rec.seq:03d}")
'''
    )
    report = scan_repo(tmp_path)
    assert report["coverage"].get("consumer_call_arguments", 0) == 1
    (conflict,) = report["conflicts"]
    assert conflict["producer"]["shape"] == "f'{rec.seq:03d}'"
    assert report["unknowns"] == []


def test_producer_origin_uses_source_order_among_active_candidates(tmp_path):
    """When several statically active identical constants can represent a
    constant producer, the origin is the earliest in (lineno, col_offset),
    not the first node encountered by whatever traversal order is in use."""
    source = '''
import re

def consume(text):
    return re.fullmatch(r"[A-Z]+", text)

def emit():
    return (((("AA0"))), consume("AA0"))

emit()
'''
    module, scanner = scan_in_process(tmp_path, source)
    assert len(scanner.conflicts) == 1
    emit_node = next(
        node for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name == "emit"
    )
    expected = min(
        (node.lineno, node.col_offset)
        for node in ast.walk(emit_node)
        if isinstance(node, ast.Constant) and node.value == "AA0"
    )
    analysis = module.AuthorityAnalysis(scanner)
    analysis._index_calls()
    shape = scanner._conflict_shapes[scanner.conflicts[0]]
    origin = analysis._producer_origin(shape)
    assert origin is not None
    assert origin[0] == "wire.emit"
    assert (origin[1].lineno, origin[1].col_offset) == expected


def test_producer_origin_prefers_statically_active_constant(tmp_path):
    """Inactive duplicate constants are excluded before source-order choice.
    The two tuple orders pin both failure directions: traversal order alone is
    not a substitute for the static-activity filter."""
    source = '''
import re

def consume(text):
    return re.fullmatch(r"[A-Z]+", text)

def emit_active_first():
    return consume("AA0"), ("AA0" if False else "xx")

def emit_inactive_first():
    return ("AA0" if False else "xx"), consume("AA0")

emit_active_first()
emit_inactive_first()
'''
    module, scanner = scan_in_process(tmp_path, source)
    assert len(scanner.conflicts) == 2
    tree = ast.parse(source)
    expected = {}
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or not fn.name.startswith("emit_"):
            continue
        call = next(
            node for node in ast.walk(fn)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "consume"
        )
        expected[call.args[0].lineno] = (call.args[0].lineno, call.args[0].col_offset)
    analysis = module.AuthorityAnalysis(scanner)
    analysis._index_calls()
    assert len(expected) == 2
    for conflict in scanner.conflicts:
        shape = scanner._conflict_shapes[conflict]
        origin = analysis._producer_origin(shape)
        assert origin is not None
        assert (origin[1].lineno, origin[1].col_offset) == expected[shape.loc.line]
        assert origin[1] in analysis.active[origin[0]]
        side = module._AuthoritySide("probe", shape.loc, shape)
        assert analysis._liveness(side, shape).kind == "static_reachability"


def test_producer_origin_retains_inactive_constant_when_no_active_candidate(tmp_path):
    """Active duplicates win when present, but an entirely inactive constant
    still needs an origin so liveness can report statically excluded code
    instead of degrading it to an unresolved producer."""
    source = '''
import re

def consume(text):
    return re.fullmatch(r"[A-Z]+", text)

def emit():
    if False:
        return consume("AA0")

emit()
'''
    module, scanner = scan_in_process(tmp_path, source)
    assert len(scanner.conflicts) == 1
    analysis = module.AuthorityAnalysis(scanner)
    analysis._index_calls()
    shape = scanner._conflict_shapes[scanner.conflicts[0]]
    origin = analysis._producer_origin(shape)
    assert origin is not None
    assert origin[0] == "wire.emit"
    assert origin[1] not in analysis.active[origin[0]]
    side = module._AuthoritySide("probe", shape.loc, shape)
    assert analysis._liveness(side, shape).kind == "unreachable_code"
