#!/usr/bin/env python3
"""Deterministic producer/consumer string-contract scanner.

Stdlib-only static analysis and bounded concrete witness probes.  The scanner
favors precision over recall: it compares mechanically extractable fullmatch
grammars and string shapes, and reports unmodeled behavior as UNKNOWN.
"""

from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import inspect
import json
import os
import re
import stat
import string
import subprocess
import sys
import types
import warnings
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field, replace
from enum import IntFlag
from functools import lru_cache
from itertools import combinations, islice, zip_longest
from pathlib import Path
from typing import Iterable, Iterator, Optional

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    try:
        import sre_constants
        import sre_parse
    except ImportError:  # Python 3.15 removed the deprecated sre_* aliases
        from re import _constants as sre_constants
        from re import _parser as sre_parse


SEPARATOR_CHARS = "-|/:,;"
MAX_REPORT_UNKNOWN_GROUPS = 8
MAX_REPORT_UNKNOWN_EXAMPLES = 3
SCAN_SKIP_DIRS = {
    ".git", ".devin", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache",
    "hidden", "node_modules", "oracle", "vendor", ".venv", "venv", "site-packages",
}


# ---------------------------------------------------------------------------
# Source locations and regex shape model


@dataclass(frozen=True)
class Loc:
    path: str
    line: int

    def rel(self, root: Path) -> str:
        try:
            value = os.path.relpath(self.path, str(root))
        except ValueError:
            value = self.path
        return value.replace(os.sep, "/") + f":{self.line}"


@dataclass(frozen=True)
class RxField:
    kind: str  # upper, lower, digits, int, float, unknown
    min_len: Optional[int] = None
    max_len: Optional[int] = None
    leading_zero: str = "unknown"  # allow, forbid, unknown
    sign: str = "none"  # none, optional_minus, required_plusminus, unknown
    decimal_min: Optional[int] = None
    decimal_max: Optional[int] = None

    def describe(self) -> str:
        if self.kind == "upper":
            return f"uppercase ASCII length {self.min_len}" if self.min_len == self.max_len else f"uppercase ASCII length {self.min_len}..{self.max_len or 'unbounded'}"
        if self.kind == "lower":
            return f"lowercase ASCII length {self.min_len}" if self.min_len == self.max_len else f"lowercase ASCII length {self.min_len}..{self.max_len or 'unbounded'}"
        if self.kind == "digits":
            return f"digit string length {self.min_len}" if self.min_len == self.max_len else f"digit string length {self.min_len}..{self.max_len or 'unbounded'}"
        if self.kind == "int":
            lz = "leading zeroes forbidden except literal 0" if self.leading_zero == "forbid" else "leading zeroes allowed/unspecified"
            return f"integer digits length {self.min_len}..{self.max_len or 'unbounded'}, {lz}"
        if self.kind == "float":
            if self.decimal_min == self.decimal_max:
                dec = f"exactly {self.decimal_min} fractional digits"
            else:
                dec = f"{self.decimal_min}..{self.decimal_max or 'unbounded'} fractional digits"
            sign = {
                "none": "no sign",
                "optional_minus": "optional minus sign",
                "required_plusminus": "required plus-or-minus sign",
            }.get(self.sign, "unknown sign rule")
            return f"fixed-point decimal, {sign}, {dec}"
        return "unclassified regex field"


@dataclass(frozen=True)
class Grammar:
    pattern: str
    loc: Loc
    fields: tuple[RxField, ...]
    separators: tuple[str, ...]
    # Ordered symbolic layout: ("lit", text) and ("field", field-index).
    # This matters because a producer literal such as "AUD-" can statically
    # satisfy the first uppercase capture plus the following dash; counting
    # only dynamic f-string expressions would incorrectly report that correct
    # shape as a mismatch.
    layout: tuple[tuple[str, object], ...] = ()
    complex: bool = False
    note: str = ""

    @property
    def usable(self) -> bool:
        return bool(self.fields) and not self.complex

    def describe(self, root: Path) -> str:
        return f"{self.loc.rel(root)} regex {self.pattern!r}"


@dataclass
class RxItem:
    kind: str  # literal, class, branch, unknown
    text: str = ""
    charset: str = ""
    min_len: int = 1
    max_len: Optional[int] = 1
    alternatives: tuple[tuple["RxItem", ...], ...] = ()


def _repeat_item(item: RxItem, minimum: int, maximum: Optional[int]) -> RxItem:
    copied = replace(item)
    copied.min_len = minimum
    copied.max_len = maximum
    return copied


def _class_from_in(parts: Iterable[tuple[object, object]]) -> RxItem:
    ranges: list[tuple[int, int]] = []
    literals: set[str] = set()
    digit_category = False
    negated = False
    for op, arg in parts:
        if op is sre_constants.RANGE:
            lo, hi = arg
            ranges.append((lo, hi))
        elif op is sre_constants.LITERAL:
            literals.add(chr(arg))
        elif op is sre_constants.CATEGORY:
            if arg is sre_constants.CATEGORY_DIGIT:
                digit_category = True
            else:
                return RxItem("unknown")
        elif op is sre_constants.NEGATE:
            negated = True
        else:
            return RxItem("unknown")
    if negated:
        return RxItem("unknown")
    if digit_category and not ranges and not literals:
        return RxItem("class", charset="digit")
    if len(ranges) == 1 and not literals and not digit_category:
        lo, hi = ranges[0]
        if (lo, hi) == (ord("0"), ord("9")):
            return RxItem("class", charset="digit")
        if (lo, hi) == (ord("1"), ord("9")):
            return RxItem("class", charset="nonzero_digit")
        if (lo, hi) == (ord("A"), ord("Z")):
            return RxItem("class", charset="upper")
        if (lo, hi) == (ord("a"), ord("z")):
            return RxItem("class", charset="lower")
    if not ranges and literals and literals <= {"+", "-"}:
        return RxItem("class", charset="sign")
    if not ranges and len(literals) == 1:
        return RxItem("literal", text=next(iter(literals)))
    return RxItem("unknown")


def _rx_ops_to_items(ops: Iterable[tuple[object, object]]) -> list[RxItem]:
    items: list[RxItem] = []
    for op, arg in ops:
        if op is sre_constants.LITERAL:
            items.append(RxItem("literal", text=chr(arg)))
        elif op is sre_constants.IN:
            items.append(_class_from_in(arg))
        elif op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT):
            minimum, maximum, subops = arg
            maxv: Optional[int] = None if maximum is sre_constants.MAXREPEAT else int(maximum)
            subitems = _rx_ops_to_items(subops)
            if len(subitems) == 1 and subitems[0].kind in {"literal", "class"}:
                items.append(_repeat_item(subitems[0], int(minimum), maxv))
            else:
                items.append(RxItem("unknown"))
        elif op is sre_constants.SUBPATTERN:
            # Capturing/non-capturing grouping is structural, not lexical.  At
            # field-analysis time we flatten it and inspect the contents.
            items.extend(_rx_ops_to_items(arg[-1]))
        elif op is sre_constants.BRANCH:
            _none, branches = arg
            alternatives = tuple(tuple(_rx_ops_to_items(branch)) for branch in branches)
            items.append(RxItem("branch", alternatives=alternatives))
        elif op is sre_constants.AT:
            # Anchors do not change the lexical shape inventory.  Whether the
            # match is total is decided by the observed fullmatch call.
            continue
        else:
            items.append(RxItem("unknown"))
    return items


def _item_len(item: RxItem) -> tuple[Optional[int], Optional[int]]:
    if item.kind in {"literal", "class"}:
        return item.min_len, item.max_len
    return None, None


def _digit_seq_info(items: tuple[RxItem, ...]) -> Optional[tuple[int, Optional[int], bool]]:
    """Return min/max length and whether the first digit must be nonzero."""
    if not items:
        return None
    min_total = 0
    max_total: Optional[int] = 0
    first_nonzero = False
    for index, item in enumerate(items):
        if item.kind == "literal" and item.text.isdigit():
            lo, hi = item.min_len, item.max_len
            nonzero = False
        elif item.kind == "class" and item.charset in {"digit", "nonzero_digit"}:
            lo, hi = _item_len(item)
            nonzero = item.charset == "nonzero_digit"
        else:
            return None
        if lo is None:
            return None
        if index == 0 and nonzero:
            first_nonzero = True
        min_total += lo
        if max_total is None or hi is None:
            max_total = None
        else:
            max_total += hi
    return min_total, max_total, first_nonzero


def _int_branch_field(item: RxItem) -> Optional[RxField]:
    if item.kind != "branch" or len(item.alternatives) != 2:
        return None
    first, second = (_digit_seq_info(branch) for branch in item.alternatives)
    if first is None or second is None:
        return None
    min_len = min(first[0], second[0])
    if first[1] is None or second[1] is None:
        max_len = None
    else:
        max_len = max(first[1], second[1])
    # The canonical integer alternation is 0|[1-9][0-9]*.  Treat a union as
    # rejecting leading zeros only when every multi-digit alternative requires
    # a nonzero first digit and no alternative is fixed leading-zero padding.
    forbids = all((info[2] or (info[0] == 1 and info[1] == 1)) for info in (first, second))
    return RxField(
        "int",
        min_len=min_len,
        max_len=max_len,
        leading_zero="forbid" if forbids else "allow",
    )


def _is_optional_minus(item: RxItem) -> bool:
    return item.kind == "literal" and item.text == "-" and item.min_len == 0 and item.max_len == 1


def _is_required_sign(item: RxItem) -> bool:
    return item.kind == "class" and item.charset == "sign" and item.min_len == 1 and item.max_len == 1


def _int_component(item: RxItem) -> Optional[tuple[int, Optional[int], str]]:
    if item.kind == "branch":
        field = _int_branch_field(item)
        if field is not None:
            return int(field.min_len or 1), field.max_len, field.leading_zero
        return None
    if item.kind == "class" and item.charset == "digit" and item.min_len >= 1:
        return item.min_len, item.max_len, "allow"
    return None


def _analyze_regex_field_ops(ops: Iterable[tuple[object, object]]) -> RxField:
    items = _rx_ops_to_items(ops)
    if any(item.kind == "unknown" for item in items):
        return RxField("unknown")

    # Whole-field integer alternation: (0|[1-9][0-9]*) and equivalent forms.
    if len(items) == 1 and items[0].kind == "branch":
        branch_field = _int_branch_field(items[0])
        if branch_field is not None:
            return branch_field
        return RxField("unknown")

    # Simple repeated character class: [A-Z]{3}, \d{1,6}, ...
    if len(items) == 1 and items[0].kind == "class":
        item = items[0]
        if item.charset in {"upper", "lower", "digit"}:
            kind = "digits" if item.charset == "digit" else item.charset
            return RxField(kind, min_len=item.min_len, max_len=item.max_len, leading_zero="allow")
        return RxField("unknown")

    # Fixed-point decimal: sign? integer-part '.' fractional-digits.
    idx = 0
    sign = "none"
    if idx < len(items) and _is_optional_minus(items[idx]):
        sign = "optional_minus"
        idx += 1
    elif idx < len(items) and _is_required_sign(items[idx]):
        sign = "required_plusminus"
        idx += 1
    if idx < len(items):
        int_part = _int_component(items[idx])
        if int_part is not None:
            idx += 1
            if (
                idx + 1 < len(items)
                and items[idx].kind == "literal"
                and items[idx].text == "."
                and items[idx].min_len == 1
                and items[idx + 1].kind == "class"
                and items[idx + 1].charset == "digit"
            ):
                frac = items[idx + 1]
                if idx + 2 == len(items):
                    return RxField(
                        "float",
                        min_len=int_part[0],
                        max_len=int_part[1],
                        leading_zero=int_part[2],
                        sign=sign,
                        decimal_min=frac.min_len,
                        decimal_max=frac.max_len,
                    )
    return RxField("unknown")


def extract_grammar(pattern: str, loc: Loc) -> Grammar:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            parsed = sre_parse.parse(pattern)
    except re.error as exc:
        return Grammar(pattern, loc, (), (), complex=True, note=f"regex does not parse: {exc}")

    fields: list[RxField] = []
    literal_chars: list[str] = []
    layout: list[tuple[str, object]] = []
    complex = False
    capture_count = 0

    def add_literal(ch: str) -> None:
        literal_chars.append(ch)
        if layout and layout[-1][0] == "lit":
            layout[-1] = ("lit", str(layout[-1][1]) + ch)
        else:
            layout.append(("lit", ch))

    # Capture-free grammars can still be compared when they are a simple
    # concatenation of literals and repeated character classes (for example
    # `^\d{2}:\d{2}:\d{2}$` or canonical UTC seconds).  Optional structure,
    # branches, unknown classes, and grouped repetition remain unsupported.
    if not any(op is sre_constants.SUBPATTERN for op, _arg in parsed):
        simple_items = _rx_ops_to_items(parsed)
        simple = bool(simple_items)
        for item in simple_items:
            if item.kind == "literal" and item.min_len == item.max_len and item.min_len >= 1:
                for _ in range(item.min_len):
                    add_literal(item.text)
            elif item.kind == "class" and item.charset in {"upper", "lower", "digit"} and item.min_len >= 1:
                kind = "digits" if item.charset == "digit" else item.charset
                fields.append(RxField(kind, min_len=item.min_len, max_len=item.max_len, leading_zero="allow"))
                layout.append(("field", len(fields) - 1))
            elif item.kind == "class" and item.min_len >= 1:
                fields.append(RxField("unknown", min_len=item.min_len, max_len=item.max_len))
                layout.append(("field", len(fields) - 1))
            else:
                simple = False
        if simple and fields:
            literal_text = "".join(literal_chars)
            separators = tuple(ch for ch in literal_text if ch in SEPARATOR_CHARS)
            return Grammar(pattern, loc, tuple(fields), separators, tuple(layout), complex=False, note="capture-free simple field structure")
        # Fall through to the conservative capture-oriented path.  With no
        # capture-group fields, that path marks the grammar complex.
        fields.clear()
        literal_chars.clear()
        layout.clear()

    # Capture groups are the field inventory.  Literals between top-level
    # capture groups are the scaffold/anchors against which separators are
    # compared.  Non-simple top-level regex structure makes the grammar too
    # ambiguous for high-confidence producer comparison.
    for op, arg in parsed:
        if op is sre_constants.SUBPATTERN:
            capture_count += 1
            fields.append(_analyze_regex_field_ops(arg[-1]))
            layout.append(("field", len(fields) - 1))
        elif op is sre_constants.LITERAL:
            add_literal(chr(arg))
        elif op is sre_constants.AT:
            continue
        else:
            # Character classes and other non-simple top-level structures are
            # outside the field-structured extraction model.  Keep the capture
            # inventory, but do not compare producers to it.
            complex = True

    if capture_count == 0:
        complex = True
    literal_text = "".join(literal_chars)
    separators = tuple(ch for ch in literal_text if ch in SEPARATOR_CHARS)
    note = ""
    if capture_count == 0:
        note = "no capture-group field structure"
    elif complex:
        note = "top-level optional/branching structure"
    return Grammar(pattern, loc, tuple(fields), separators, tuple(layout), complex=complex, note=note)


# ---------------------------------------------------------------------------
# Producer shape model


@dataclass(frozen=True)
class ProducedField:
    kind: str  # int, float, string, unknown
    expr: str
    spec: str = ""
    width: Optional[int] = None
    zero_pad: bool = False
    sign: str = "default"  # default, plus, minus, space
    precision: Optional[int] = None
    type_char: str = ""
    fill: Optional[str] = None  # explicit fill character; None means default (space)
    value_node: Optional[ast.expr] = field(default=None, compare=False, repr=False)

    def describe(self) -> str:
        if self.kind == "int":
            if self.width:
                if self.zero_pad:
                    padding = "zero-padded"
                elif self.fill in (None, " "):
                    padding = "space-padded"
                else:
                    padding = f"padded with {self.fill!r}"
                width = f", {padding} minimum width {self.width}"
            else:
                width = ", no minimum width"
            sign = {"plus": ", explicit plus sign", "space": ", explicit space sign"}.get(self.sign, "")
            return f"integer decimal{width}{sign} ({self.expr})"
        if self.kind == "float":
            precision = 6 if self.precision is None and self.type_char in "fF" else self.precision
            if precision is None:
                dec = "default/unknown fractional precision"
            else:
                dec = f"exactly {precision} fractional digits"
            sign = {"plus": ", explicit plus sign", "space": ", explicit space sign"}.get(self.sign, "")
            return f"fixed-point decimal, {dec}{sign} ({self.expr})"
        if self.kind == "string":
            return f"unconstrained string ({self.expr})"
        return f"unknown dynamic value ({self.expr})"


@dataclass(frozen=True)
class ProducedShape:
    loc: Loc
    expression: str
    literals: tuple[str, ...]
    separators: tuple[str, ...]
    fields: tuple[ProducedField, ...]
    # Same ordered "lit"/"field" encoding as Grammar.layout.
    parts: tuple[tuple[str, object], ...] = ()
    source: str = "f-string"
    constant: Optional[str] = None
    unknown_note: str = ""

    def describe(self) -> str:
        if self.constant is not None:
            return f"literal {self.constant!r}"
        pieces = []
        if self.literals:
            pieces.append("literal scaffold " + repr("".join(self.literals)))
        pieces.extend(field.describe() for field in self.fields)
        if not pieces:
            pieces.append(self.unknown_note or "unknown shape")
        return f"{self.expression}  [= {'; '.join(pieces)}]"


_FORMAT_SPEC_RE = re.compile(
    r"^(?:(?P<fill>.)?(?P<align>[<>=^]))?"
    r"(?P<sign>[+\- ])?"
    r"z?"
    r"(?P<alt>\#)?"
    r"(?P<zero>0)?"
    r"(?P<width>\d+)?"
    r"(?P<group>[,_])?"
    r"(?:\.(?P<precision>\d+))?"
    r"(?P<type>[bcdeEfFgGnosxX%])?"
    r"$"
)


def produced_field_from_spec(expr: str, spec: str) -> ProducedField:
    if not spec:
        return ProducedField("unknown", expr, spec)
    match = _FORMAT_SPEC_RE.match(spec)
    if not match:
        return ProducedField("unknown", expr, spec)
    parts = match.groupdict()
    type_char = parts.get("type") or ""
    width = int(parts["width"]) if parts.get("width") else None
    fill = parts.get("fill") or None
    # A leading zero has a zero-padding effect only when the fill position was
    # absent.  In `1>05d`, for example, the explicit fill takes precedence, so
    # the output is padded with ones (`format(0, ...) == "11110"`).  An
    # explicit zero fill still pads with zeros in every alignment.
    explicit_fill = parts.get("fill") is not None
    zero_flag = bool(parts.get("zero")) and not explicit_fill
    zero_pad = zero_flag or fill == "0"
    sign_char = parts.get("sign") or ""
    sign = {"+": "plus", "-": "minus", " ": "space"}.get(sign_char, "default")
    precision = int(parts["precision"]) if parts.get("precision") is not None else None
    if type_char in {"d", "b", "o", "x", "X", "n", "c"}:
        kind = "int" if type_char in {"d", "n"} else "unknown"
    elif type_char in {"f", "F"}:
        kind = "float"
    elif type_char == "s":
        kind = "string"
    else:
        kind = "unknown"
    # The surface grammar is necessary but not sufficient: precision and the
    # negative-zero flag are type-sensitive (`5.3d` and `z5d` raise ValueError
    # for integers).  Probe the modeled builtin type before accepting the
    # field; otherwise witness generation would silently fall back to canonical
    # digits even though the emission can never render.
    probes = {"int": 1, "float": 1.0, "string": "A"}
    if kind in probes:
        try:
            format(probes[kind], spec)
        except ValueError:
            return ProducedField("unknown", expr, spec)
    return ProducedField(
        kind,
        expr,
        spec,
        width=width,
        zero_pad=zero_pad,
        sign=sign,
        precision=precision,
        type_char=type_char,
        fill=fill,
    )


def separators_from_literals(literals: Iterable[str]) -> tuple[str, ...]:
    return tuple(ch for text in literals for ch in text if ch in SEPARATOR_CHARS)


def _append_shape_literal(parts: list[tuple[str, object]], text: str) -> None:
    if not text:
        return
    if parts and parts[-1][0] == "lit":
        parts[-1] = ("lit", str(parts[-1][1]) + text)
    else:
        parts.append(("lit", text))


def shape_from_joinedstr(node: ast.JoinedStr, loc: Loc) -> ProducedShape:
    literals: list[str] = []
    fields: list[ProducedField] = []
    parts: list[tuple[str, object]] = []
    unknown_notes: list[str] = []
    for value in node.values:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            literals.append(value.value)
            _append_shape_literal(parts, value.value)
        elif isinstance(value, ast.FormattedValue):
            expr = ast.unparse(value.value)
            produced: ProducedField
            if value.conversion != -1:
                produced = ProducedField("unknown", expr)
                unknown_notes.append("f-string conversion (!r/!s/!a)")
            elif value.format_spec is None:
                produced = ProducedField("unknown", expr)
            elif isinstance(value.format_spec, ast.JoinedStr):
                spec_parts: list[str] = []
                dynamic_spec = False
                for spec_node in value.format_spec.values:
                    if isinstance(spec_node, ast.Constant) and isinstance(spec_node.value, str):
                        spec_parts.append(spec_node.value)
                    else:
                        dynamic_spec = True
                if dynamic_spec:
                    produced = ProducedField("unknown", expr)
                    unknown_notes.append("dynamic nested format spec")
                else:
                    produced = produced_field_from_spec(expr, "".join(spec_parts))
            else:
                produced = ProducedField("unknown", expr)
            fields.append(replace(produced, value_node=value.value))
            parts.append(("field", len(fields) - 1))
        else:
            unknown_notes.append("non-standard JoinedStr child")
    expression = ast.unparse(node)
    return ProducedShape(
        loc,
        expression,
        tuple(literals),
        separators_from_literals(literals),
        tuple(fields),
        tuple(parts),
        source="f-string",
        unknown_note="; ".join(unknown_notes),
    )


def shape_from_format_call(node: ast.Call, loc: Loc) -> Optional[ProducedShape]:
    if not isinstance(node.func, ast.Attribute) or node.func.attr != "format":
        return None
    receiver = node.func.value
    if not (isinstance(receiver, ast.Constant) and isinstance(receiver.value, str)):
        return None
    template = receiver.value
    literals: list[str] = []
    fields: list[ProducedField] = []
    parts: list[tuple[str, object]] = []
    try:
        parsed = list(string.Formatter().parse(template))
    except ValueError:
        return None
    auto_index = 0
    opaque_format = False
    for literal, field_name, format_spec, conversion in parsed:
        literals.append(literal)
        _append_shape_literal(parts, literal)
        if field_name is None:
            continue
        if conversion is not None or "{" in format_spec or "}" in format_spec:
            produced = ProducedField("unknown", field_name, format_spec)
            opaque_format = True
        else:
            expr = field_name
            if field_name == "":
                expr = f"arg{auto_index}"
                auto_index += 1
            produced = produced_field_from_spec(expr, format_spec)
        fields.append(produced)
        parts.append(("field", len(fields) - 1))
    return ProducedShape(
        loc,
        ast.unparse(node),
        tuple(literals),
        separators_from_literals(literals),
        tuple(fields),
        tuple(parts),
        source="str.format",
        unknown_note="conversion or nested str.format spec" if opaque_format else "",
    )


def combine_shapes(left: ProducedShape, right: ProducedShape, loc: Loc, expression: str) -> ProducedShape:
    combined_fields = left.fields + right.fields
    remapped_right_parts: list[tuple[str, object]] = []
    for kind, value in right.parts:
        if kind == "field":
            remapped_right_parts.append(("field", len(left.fields) + int(value)))
        else:
            remapped_right_parts.append((kind, value))
    combined_parts = list(left.parts)
    for part in remapped_right_parts:
        if part[0] == "lit":
            _append_shape_literal(combined_parts, str(part[1]))
        else:
            combined_parts.append(part)
    return ProducedShape(
        loc,
        expression,
        left.literals + right.literals,
        left.separators + right.separators,
        combined_fields,
        tuple(combined_parts),
        source="concatenation",
    )


# Witness generation is deterministic, but these witnesses are not a proof of
# language inclusion; they are a precision guard.  If the producer's canonical small-value
# rendering already fullmatches the consumer, a coarse structural heuristic (in
# particular field counting) must not override that concrete compatible evidence.
UNKNOWN_TEXT_WITNESSES = (
    "AA",
    "AAA",
    "A",
    "20260308",
    "00000000",
    "12345678",
    "001",
    "0001",
    "000001",
    "1",
    "0",
    "ABC",
    "AUD",
    "1.0",
    "0.00",
    "x",
    "",
)


def _dedupe(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def produced_field_witnesses(field: ProducedField) -> tuple[str, ...]:
    if field.kind == "int":
        values: list[str] = []
        for number in (1, 0, 12):
            try:
                values.append(format(number, field.spec))
            except (ValueError, TypeError):
                pass
        return _dedupe(values) or ("1",)
    if field.kind == "float":
        values = []
        for number in (1.0, 0.0):
            try:
                values.append(format(number, field.spec))
            except (ValueError, TypeError):
                pass
        return _dedupe(values) or ("1.0",)
    if field.kind == "string":
        values = []
        for text in ("AA", "AAA", "A"):
            try:
                values.append(format(text, field.spec))
            except (ValueError, TypeError):
                pass
        return _dedupe(values) or ("AA",)
    return UNKNOWN_TEXT_WITNESSES


def producer_witnesses(shape: ProducedShape, limit: int = 768) -> tuple[str, ...]:
    if shape.constant is not None:
        return (shape.constant,)
    parts = shape.parts
    if not parts:
        # Defensive fallback for shapes constructed outside the normal AST
        # extractors.  Positional fidelity cannot be recovered here, so keep
        # the Cartesian product small and treat the result as heuristic rather
        # than evidence.
        pieces: list[tuple[str, ...]] = []
        literal_text = "".join(shape.literals)
        if literal_text:
            pieces.append((literal_text,))
        pieces.extend(produced_field_witnesses(field) for field in shape.fields)
    else:
        pieces = []
        for kind, value in parts:
            if kind == "lit":
                pieces.append((str(value),))
            else:
                pieces.append(produced_field_witnesses(shape.fields[int(value)]))
    witnesses = [""]
    for alternatives in pieces:
        next_witnesses: list[str] = []
        for prefix in witnesses:
            for alternative in alternatives:
                next_witnesses.append(prefix + alternative)
                if len(next_witnesses) >= limit:
                    break
            if len(next_witnesses) >= limit:
                break
        witnesses = next_witnesses
    return _dedupe(witnesses)


def _shape_tokens(shape: ProducedShape) -> tuple[tuple[str, int | str], ...]:
    tokens: list[tuple[str, int | str]] = []
    if shape.parts:
        for kind, value in shape.parts:
            if kind == "lit":
                tokens.extend(("lit", ch) for ch in str(value))
            else:
                tokens.append(("pfield", int(value)))
    else:
        for text in shape.literals:
            tokens.extend(("lit", ch) for ch in text)
        tokens.extend(("pfield", index) for index in range(len(shape.fields)))
    return tuple(tokens)


def _grammar_tokens(grammar: Grammar) -> tuple[tuple[str, int | str], ...]:
    tokens: list[tuple[str, int | str]] = []
    for kind, value in grammar.layout:
        if kind == "lit":
            tokens.extend(("lit", ch) for ch in str(value))
        else:
            tokens.append(("rfield", int(value)))
    return tuple(tokens)


def _literal_char_compatible(rx: RxField, ch: str) -> bool:
    if rx.kind == "upper":
        return "A" <= ch <= "Z"
    if rx.kind == "lower":
        return "a" <= ch <= "z"
    if rx.kind in {"digits", "int"}:
        return ch.isdigit()
    if rx.kind == "float":
        return ch.isdigit() or ch in "+-."
    return False


def align_shape_to_grammar(
    shape: ProducedShape, grammar: Grammar
) -> tuple[dict[int, int], tuple[int, ...]] | None:
    """Symbolically align ordered producer/consumer layouts.

    Dynamic fields align one-to-one with regex capture fields.  Fixed producer
    literal runs may satisfy character-class captures (the important example is
    literal `AUD` satisfying `([A-Z]{3})` before the dash).  The algorithm is
    deliberately small and conservative; it is not a general regex inclusion
    solver, but it avoids false positives caused by counting only dynamic expressions.
    Returns (dynamic-field mapping, statically satisfied regex-field indexes).
    """
    if not grammar.layout or not shape.parts:
        return None
    producer = _shape_tokens(shape)
    consumer = _grammar_tokens(grammar)
    memo: dict[tuple[int, int], Optional[tuple[tuple[tuple[int, int], ...], tuple[int, ...]]]] = {}

    def rec(pi: int, ci: int) -> Optional[tuple[tuple[tuple[int, int], ...], tuple[int, ...]]]:
        key = (pi, ci)
        if key in memo:
            return memo[key]
        if pi == len(producer) and ci == len(consumer):
            memo[key] = ((), ())
            return memo[key]
        result: Optional[tuple[tuple[tuple[int, int], ...], tuple[int, ...]]] = None
        if pi < len(producer) and ci < len(consumer):
            pkind, pvalue = producer[pi]
            ckind, cvalue = consumer[ci]
            if pkind == "lit" and ckind == "lit" and pvalue == cvalue:
                tail = rec(pi + 1, ci + 1)
                if tail is not None:
                    result = tail
            elif ckind == "rfield":
                rindex = int(cvalue)
                rx = grammar.fields[rindex]
                if pkind == "pfield":
                    tail = rec(pi + 1, ci + 1)
                    if tail is not None:
                        mapping, static = tail
                        result = (((int(pvalue), rindex),) + mapping, static)
                else:
                    # A run of fixed literal characters can satisfy a simple
                    # character-class capture.  Try every length in the accepted
                    # range; runs are short in practical contracts.
                    run = 0
                    while (
                        pi + run < len(producer)
                        and producer[pi + run][0] == "lit"
                        and _literal_char_compatible(rx, str(producer[pi + run][1]))
                    ):
                        run += 1
                    minimum = rx.min_len if rx.min_len is not None else 0
                    maximum = rx.max_len if rx.max_len is not None else run
                    for length in range(min(run, maximum), minimum - 1, -1):
                        if length <= 0:
                            continue
                        tail = rec(pi + length, ci + 1)
                        if tail is not None:
                            mapping, static = tail
                            result = (mapping, tuple(sorted(set(static + (rindex,)))))
                            break
            if result is None and ckind == "rfield":
                rx = grammar.fields[int(cvalue)]
                if (rx.min_len or 0) == 0:
                    result = rec(pi, ci + 1)
        memo[key] = result
        return result

    aligned = rec(0, 0)
    if aligned is None:
        return None
    return dict(aligned[0]), aligned[1]


def partial_align_shape_to_grammar(
    shape: ProducedShape, grammar: Grammar
) -> tuple[dict[int, int], tuple[int, ...], int, int] | None:
    """Best-effort layout alignment used only to explain a failed full match.

    Returns (dynamic mapping, static regex fields, producer tokens consumed,
    consumer tokens consumed).  Unlike `align_shape_to_grammar`, this function
    deliberately keeps the farthest partial frontier so mismatch evidence can
    name the exact width/field that failed instead of stopping at field count.
    """
    if not grammar.layout or not shape.parts:
        return None
    producer = _shape_tokens(shape)
    consumer = _grammar_tokens(grammar)
    memo: dict[tuple[int, int], tuple[tuple[int, int], tuple[tuple[int, int], ...], tuple[int, ...], int, int]] = {}

    def better(
        left: tuple[tuple[int, int], tuple[tuple[int, int], ...], tuple[int, ...], int, int],
        right: tuple[tuple[int, int], tuple[tuple[int, int], ...], tuple[int, ...], int, int],
    ) -> tuple[tuple[int, int], tuple[tuple[int, int], ...], tuple[int, ...], int, int]:
        return left if left[0] >= right[0] else right

    def rec(pi: int, ci: int) -> tuple[tuple[int, int], tuple[tuple[int, int], ...], tuple[int, ...], int, int]:
        key = (pi, ci)
        if key in memo:
            return memo[key]
        # Stopping here is always a valid partial frontier.  Prefer consumer
        # progress, then producer progress.
        best = ((ci, pi), (), (), pi, ci)
        if pi < len(producer) and ci < len(consumer):
            pkind, pvalue = producer[pi]
            ckind, cvalue = consumer[ci]
            transitions: list[tuple[int, int, Optional[tuple[int, int]], Optional[int]]] = []
            if pkind == "lit" and ckind == "lit" and pvalue == cvalue:
                transitions.append((pi + 1, ci + 1, None, None))
            elif ckind == "rfield":
                rindex = int(cvalue)
                rx = grammar.fields[rindex]
                if pkind == "pfield":
                    transitions.append((pi + 1, ci + 1, (int(pvalue), rindex), None))
                else:
                    run = 0
                    while (
                        pi + run < len(producer)
                        and producer[pi + run][0] == "lit"
                        and _literal_char_compatible(rx, str(producer[pi + run][1]))
                    ):
                        run += 1
                    minimum = rx.min_len if rx.min_len is not None else 0
                    maximum = rx.max_len if rx.max_len is not None else run
                    for length in range(min(run, maximum), minimum - 1, -1):
                        if length > 0:
                            transitions.append((pi + length, ci + 1, None, rindex))
            for next_pi, next_ci, mapped, static_field in transitions:
                tail = rec(next_pi, next_ci)
                _score, tail_mapping, tail_static, end_pi, end_ci = tail
                mapping = tail_mapping if mapped is None else (mapped,) + tail_mapping
                static = tuple(sorted(set(tail_static + ((static_field,) if static_field is not None else ()))))
                # Recompute score from the tail endpoint so partial frontiers
                # compare by final progress, not by local transition count.
                final_score = (end_ci, end_pi)
                candidate = (final_score, mapping, static, end_pi, end_ci)
                best = better(best, candidate)
        memo[key] = best
        return best

    _score, mapping_items, static, end_pi, end_ci = rec(0, 0)
    return dict(mapping_items), static, end_pi, end_ci


# ---------------------------------------------------------------------------
# Static model of modules, functions, classes, imports


@dataclass(frozen=True)
class RegexDef:
    key: str
    name: str
    pattern: str
    loc: Loc
    module: str


@dataclass
class FunctionInfo:
    key: str
    module: str
    name: str
    qualname: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    loc: Loc
    parent_class: Optional[str]
    class_key: Optional[str]
    params: list[str]
    bound_offset: int = 0
    is_classmethod: bool = False
    # Appended after the existing positional constructor fields so older
    # positional construction remains unambiguous.
    posonly_count: int = 0


@dataclass
class ClassInfo:
    key: str
    module: str
    name: str
    node: ast.ClassDef
    attr_types: dict[str, str] = field(default_factory=dict)


@dataclass
class ModuleInfo:
    module: str
    path: Path
    tree: ast.Module
    symbol_aliases: dict[str, str] = field(default_factory=dict)
    module_aliases: dict[str, str] = field(default_factory=dict)


def _is_builtin_decorator(node: ast.AST, name: str) -> bool:
    """Return whether a decorator is exactly `name` or `builtins.name`.

    This deliberately is not alias resolution: imported or reassigned decorator
    names may denote arbitrary wrappers and remain outside the binding model.
    """
    return (
        isinstance(node, ast.Name)
        and node.id == name
    ) or (
        isinstance(node, ast.Attribute)
        and node.attr == name
        and isinstance(node.value, ast.Name)
        and node.value.id == "builtins"
    )


class _Trim(IntFlag):
    NONE = 0
    LEFT = 1
    RIGHT = 2


_WHITESPACE_TRIMS = {"strip": _Trim.LEFT | _Trim.RIGHT, "lstrip": _Trim.LEFT, "rstrip": _Trim.RIGHT}
_SIMPLE_DECIMAL = re.compile(r"[+-]?(?:0?[1-9][0-9]*)?d")


def _trim_input(node: ast.AST) -> tuple[ast.AST, _Trim]:
    sides = _Trim.NONE
    while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and not node.keywords:
        trim = _WHITESPACE_TRIMS.get(node.func.attr)
        if not trim or node.args and not (
            len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and node.args[0].value is None
        ):
            break
        sides |= trim
        node = node.func.value
    return node, sides


def _trim_preserves(shape: ProducedShape, trim: _Trim) -> bool:
    def clean_edge(parts: Iterable[tuple[str, object]], left: bool) -> bool:
        for kind, value in parts:
            if kind == "lit":
                text = str(value)
                if text:
                    return not text[0 if left else -1].isspace()
                continue
            field = shape.fields[int(value)]
            return (field.kind == "int" and _SIMPLE_DECIMAL.fullmatch(field.spec) is not None
                    and (not left or field.width is None or field.zero_pad))
        return True

    return ((not trim & _Trim.LEFT or clean_edge(shape.parts, True))
            and (not trim & _Trim.RIGHT or clean_edge(reversed(shape.parts), False)))


@dataclass(frozen=True)
class GrammarUse:
    grammar: Grammar
    use_loc: Loc
    chain: tuple[str, ...] = ()
    trim: _Trim = _Trim.NONE


@dataclass(frozen=True)
class ConsumerEdge:
    caller_key: str
    caller_param: int
    callee_key: str
    callee_param: int
    loc: Loc
    trim: _Trim = _Trim.NONE


@dataclass(frozen=True)
class Conflict:
    producer_loc: Loc
    producer_shape: str
    producer_detail: str
    consumer_loc: Loc
    consumer_name: str
    grammar: Grammar
    reasons: tuple[str, ...]
    chain: tuple[str, ...] = ()
    origin: str = "call-site"


@dataclass(frozen=True)
class UnknownVerdict:
    loc: Loc
    consumer_name: str
    argument: str
    reason: str


@dataclass(frozen=True)
class ProducerInconsistency:
    """A group of same-class producers emitting mechanically different shapes.

    Same-class evidence is positive, not assumed: identical field-expression
    multiset, identical literal scaffold once separator characters are stripped,
    and shared consumer-family reach.  Anything weaker is reported as UNKNOWN,
    never as an inconsistency.
    """

    class_key: str
    expressions: tuple[str, ...]
    literal_scaffold: str
    members: tuple[ProducedShape, ...]
    differences: tuple[str, ...]
    emission_status: str  # undetermined-emission, consumer-selects-one, consumer-rejects-both, unknown
    consumer_family: tuple[str, ...]
    acceptance: tuple[tuple[str, str], ...] = ()  # (member location key, accepted/rejected/unknown)


@dataclass(frozen=True)
class ProducerGroupInfo:
    class_key: str
    expressions: tuple[str, ...]
    literal_scaffold: str
    member_locations: tuple[str, ...]
    consistent: bool


@dataclass(frozen=True)
class InventoryItem:
    kind: str
    loc: Loc
    detail: str
    shape: str = ""


@dataclass(frozen=True)
class AuthorityEvidence:
    kind: str
    side: str
    confidence: str
    citations: tuple[Loc, ...]
    detail: str


@dataclass(frozen=True)
class AuthorityAssessment:
    status: str
    confidence: str
    preferred_side: Optional[str]
    reason: str
    sides: tuple[tuple[str, Loc], ...]
    evidence: tuple[AuthorityEvidence, ...]
    family: Optional[dict[str, object]] = None

    def as_dict(self, root: Path) -> dict[str, object]:
        return {
            "status": self.status,
            "confidence": self.confidence,
            "preferred_side": self.preferred_side,
            "reason": self.reason,
            "sides": {side: loc.rel(root) for side, loc in self.sides},
            "evidence": [
                {
                    "kind": item.kind,
                    "side": item.side,
                    "confidence": item.confidence,
                    "citations": [loc.rel(root) for loc in item.citations],
                    "detail": item.detail,
                }
                for item in self.evidence
            ],
            **({"family": self.family} if self.family is not None else {}),
        }

    def text_lines(self, root: Path) -> list[str]:
        preference = f"; prefers {self.preferred_side}" if self.preferred_side else ""
        lines = [f"    authority: {self.status} ({self.confidence}{preference}; {self.reason})"]
        lines.extend(
            f"      - {item.side} {item.kind} [{item.confidence}] "
            f"{', '.join(loc.rel(root) for loc in item.citations)}: {item.detail}"
            for item in self.evidence
        )
        return lines


@dataclass(frozen=True)
class ShapeCall:
    caller: str
    callee: str
    node: ast.Call
    grammars: tuple[Grammar, ...]


# ---------------------------------------------------------------------------
# Scanner


def is_test_path(path: Path, root: Path) -> bool:
    try:
        rel = path.relative_to(root)
    except ValueError:
        rel = path
    parts = {part.lower() for part in rel.parts}
    name = path.name.lower()
    return "tests" in parts or "test" in parts or name.startswith("test_") or name.endswith("_test.py")


def bundled_directory() -> Path | None:
    scanner_dir = Path(__file__).resolve().parent
    if scanner_dir.name == "scanner" and (scanner_dir.parent / "VERSION").is_file():
        return scanner_dir.parent
    return None


def module_name_for(path: Path, root: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


_SCOPE_NODE_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def iter_scope_nodes(body: Iterable[ast.stmt]) -> Iterator[ast.AST]:
    """Yield nodes in a statement body, treating nested definitions as opaque.

    Nested function/lambda/class definitions are not yielded or descended into
    at all — even when they are direct statements of the body — because their
    contents execute in a separate scope: conditionally, later, or never.
    Otherwise each seed statement is walked breadth-first in source order,
    exactly as `ast.walk` walks that seed.
    """
    for stmt in body:
        if isinstance(stmt, _SCOPE_NODE_TYPES):
            continue
        queue = deque([stmt])
        while queue:
            node = queue.popleft()
            yield node
            for child in ast.iter_child_nodes(node):
                if not isinstance(child, _SCOPE_NODE_TYPES):
                    queue.append(child)


def _nested_definition_names(body: Iterable[ast.stmt]) -> set[str]:
    """Collect names bound by nested `def`/`class` statements in one scope.

    Ordinary control flow and expressions are walked, while each nested
    definition remains opaque: its own name binds in the enclosing function
    scope, but names inside its body do not.  Lambdas are anonymous and have
    no statement surface to inspect.
    """
    names: set[str] = set()
    queue: deque[ast.AST] = deque()
    for stmt in body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(stmt.name)
        elif not isinstance(stmt, ast.Lambda):
            queue.append(stmt)
    while queue:
        node = queue.popleft()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(child.name)
            elif not isinstance(child, ast.Lambda):
                queue.append(child)
    return names


def iter_function_nodes(fn: FunctionInfo) -> Iterator[ast.AST]:
    """Yield nodes in a function while not descending into nested definitions."""
    yield from iter_scope_nodes(fn.node.body)


def constant_string(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _local_binding(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return node.id
    if isinstance(node, ast.alias):
        return node.asname or node.name.split(".")[0]
    if isinstance(node, ast.arg):
        return node.arg
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return node.name
    if isinstance(node, ast.MatchMapping):
        return node.rest
    return None


def annotation_type_names(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


class ContractScanner:
    capture_conflict_evidence = False

    def __init__(
        self, root: Path, include_tests: bool = False, *,
        authority_baseline: Path | None = None, authority_documents: dict[str, str] | None = None,
        oracle_decisions: Path | None = None, tracked_envelope_witnesses: dict[str, list[str]] | None = None,
    ):
        self.root = root.resolve()
        self.include_tests = include_tests
        self.authority_baseline = authority_baseline.resolve() if authority_baseline is not None else None
        self.envelope_documents = (
            read_envelope_documents(self.authority_baseline, include_oracle=True)
            if self.authority_baseline is not None else authority_documents or {}
        )
        self.envelope_oracle = read_envelope_oracle(self.root, oracle_decisions)
        self.tracked_envelope_witnesses = tracked_envelope_witnesses or {}
        self.envelopes: list[dict[str, object]] = []
        self.envelope_findings: list[dict[str, object]] = []
        self.envelope_reprobes: list[dict[str, str]] = []
        self.id_family_snapshots: list[dict[str, object]] = []
        self.family_observation_gaps: list[dict[str, object]] = []
        self.modules: dict[str, ModuleInfo] = {}
        self.functions: dict[str, FunctionInfo] = {}
        self.classes: dict[str, ClassInfo] = {}
        self.regex_defs: dict[str, RegexDef] = {}
        self.direct_grammars: dict[tuple[str, int], list[GrammarUse]] = defaultdict(list)
        self.grammars: dict[tuple[str, int], list[GrammarUse]] = defaultdict(list)
        self._trimmed_grammars: dict[tuple[str, int], list[GrammarUse]] = defaultdict(list)
        self.consumer_edges: list[ConsumerEdge] = []
        self._trim_edges: list[ConsumerEdge] = []
        self.serializer_shapes: dict[str, list[ProducedShape]] = {}
        self.emission_shapes: dict[tuple[str, int, str], ProducedShape] = {}
        # (path, line, expression) -> consumer function keys / grammar uses linked
        # to that emission through mechanically tracked dataflow.  Recorded for
        # every compared argument regardless of conflict outcome.
        self.shape_consumers: dict[tuple[str, int, str], set[str]] = defaultdict(set)
        self.shape_grammar_uses: dict[tuple[str, int, str], list[GrammarUse]] = defaultdict(list)
        self.producer_inconsistencies: list[ProducerInconsistency] = []
        self.producer_groups: list[ProducerGroupInfo] = []
        self.conflicts: list[Conflict] = []
        self.unknowns: list[UnknownVerdict] = []
        self.inventory: list[InventoryItem] = []
        self.coverage = Counter()
        self._method_index: dict[str, list[str]] = defaultdict(list)
        self._local_type_cache: dict[tuple[str, str], Optional[str]] = {}
        self._nested_definition_name_cache: dict[str, set[str]] = {}
        self._shape_calls: dict[ProducedShape, list[ShapeCall]] = defaultdict(list)
        self._shape_nodes: dict[ProducedShape, tuple[str, ast.AST]] = {}
        self._conflict_shapes: dict[Conflict, ProducedShape] = {}
        self._conflict_authority: dict[Conflict, AuthorityAssessment] = {}
        self._group_authority: dict[ProducerInconsistency, AuthorityAssessment] = {}
        self._group_envelope_sanctions: dict[ProducerInconsistency, dict[str, object]] = {}
        self._evidence_regions: dict[str, dict[str, str | int]] = {}

    # ---- discovery -----------------------------------------------------

    def scan(self) -> None:
        def traversal_error(error):
            raise error

        bundled = bundled_directory()
        selected: list[Path] = []
        for folder, dirs, files in os.walk(self.root, onerror=traversal_error):
            dirs[:] = [name for name in dirs if name.lower() not in SCAN_SKIP_DIRS
                       and Path(folder, name) != bundled
                       and _local_scan_path(Path(folder, name), stat.S_ISDIR)]
            for name in files:
                if not name.endswith(".py"):
                    continue
                path = Path(folder, name)
                if not self.include_tests and is_test_path(path, self.root):
                    self.coverage["test_files_excluded"] += 1
                elif _local_scan_path(path, stat.S_ISREG):
                    selected.append(path)
        sources: dict[str, bytes] = {}
        for path in sorted(selected):
            try:
                source = path.read_bytes()
                tree = ast.parse(source.decode("utf-8"), filename=str(path))
            except (OSError, SyntaxError, UnicodeDecodeError) as exc:
                self.unknowns.append(UnknownVerdict(Loc(str(path), 1), "<module>", "<parse>", f"Python source could not be parsed: {exc}"))
                continue
            if self.capture_conflict_evidence:
                sources[str(path)] = source
            module = module_name_for(path, self.root)
            info = ModuleInfo(module, path, tree)
            self.modules[module] = info
            self.coverage["files_scanned"] += 1
        for info in list(self.modules.values()):
            self._collect_imports(info)
            self._collect_definitions(info)
            self._collect_regex_defs(info)
            self._collect_text_contract_inventory(info)
        self._index_methods()
        self._infer_class_attributes()
        self._extract_direct_grammars()
        self._collect_consumer_edges()
        self._propagate_grammars()
        self._extract_serializers()
        self._scan_consumer_call_sites()
        self._scan_named_pairs()
        self._collect_emission_shapes()
        self._analyze_producer_inconsistencies()
        _scan_envelopes(self)
        if self.conflicts or self.producer_inconsistencies or self._method_index.get("observe"):
            AuthorityAnalysis(self).annotate()
        if self.capture_conflict_evidence:
            self._evidence_regions = self._conflict_evidence(sources)

    def _resolve_import_module(self, module: str, level: int, imported: str, *, is_package: bool = False) -> str:
        parts = module.split(".") if module else []
        # For a regular module, relative imports start from its parent package.
        package = parts if is_package else parts[:-1]
        if level:
            keep = max(0, len(package) - (level - 1))
            base = package[:keep]
        else:
            base = []
        if imported:
            base.extend(part for part in imported.split(".") if part)
        return ".".join(base)

    def _collect_imports(self, info: ModuleInfo) -> None:
        for node in info.tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    if alias.asname:
                        info.module_aliases[local] = alias.name
                    else:
                        info.module_aliases[local] = alias.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                base = self._resolve_import_module(
                    info.module, node.level, node.module or "", is_package=info.path.name == "__init__.py",
                )
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name == "*":
                        continue
                    info.symbol_aliases[local] = f"{base}.{alias.name}" if base else alias.name
                    # Retain module-import information needed to resolve `from . import codec`.
                    if not node.module and node.level:
                        info.module_aliases.setdefault(local, f"{base}.{alias.name}" if base else alias.name)

    def _collect_definitions(self, info: ModuleInfo) -> None:
        def visit_body(body: Iterable[ast.stmt], prefix: str, parent_class: Optional[str], class_key: Optional[str]) -> None:
            for node in body:
                if isinstance(node, ast.ClassDef):
                    key = f"{info.module}.{node.name}" if not class_key else f"{class_key}.{node.name}"
                    class_info = ClassInfo(key, info.module, node.name, node)
                    self.classes[key] = class_info
                    visit_body(node.body, f"{prefix}.{node.name}" if prefix else node.name, node.name, key)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if class_key:
                        key = f"{class_key}.{node.name}"
                        qualname = f"{parent_class}.{node.name}"
                    else:
                        key = f"{info.module}.{node.name}"
                        qualname = node.name
                    params = list(node.args.posonlyargs) + list(node.args.args)
                    param_names = [arg.arg for arg in params]
                    is_static = any(_is_builtin_decorator(dec, "staticmethod") for dec in node.decorator_list)
                    is_classmethod = any(_is_builtin_decorator(dec, "classmethod") for dec in node.decorator_list)
                    bound = 1 if class_key and not is_static else 0
                    fn = FunctionInfo(
                        key,
                        info.module,
                        node.name,
                        qualname,
                        node,
                        Loc(str(info.path), node.lineno),
                        parent_class,
                        class_key,
                        param_names,
                        bound,
                        is_classmethod,
                        posonly_count=len(node.args.posonlyargs),
                    )
                    self.functions[key] = fn
                    info.symbol_aliases.setdefault(node.name, key)
                    # Nested functions are intentionally not indexed as public
                    # contract carriers; their enclosing dataflow is opaque.

        visit_body(info.tree.body, "", None, None)

    def _collect_regex_defs(self, info: ModuleInfo) -> None:
        def compile_call_pattern(node: ast.AST) -> Optional[str]:
            if not isinstance(node, ast.Call) or node.keywords or len(node.args) != 1:
                return None
            func = node.func
            if not (isinstance(func, ast.Attribute) and func.attr == "compile"):
                return None
            if not (isinstance(func.value, ast.Name) and func.value.id == "re"):
                return None
            return constant_string(node.args[0])

        for node in info.tree.body:
            if not isinstance(node, ast.Assign):
                continue
            pattern = compile_call_pattern(node.value)
            if pattern is None:
                continue
            for target in node.targets:
                if isinstance(target, ast.Name):
                    key = f"{info.module}.{target.id}"
                    self.regex_defs[key] = RegexDef(
                        key,
                        target.id,
                        pattern,
                        Loc(str(info.path), node.lineno),
                        info.module,
                    )
                    self.coverage["regex_inventory"] += 1

    def _collect_text_contract_inventory(self, info: ModuleInfo) -> None:
        """Inventory split/join/struct/codec-looking contracts.

        These entries are intentionally inventory-only.  They make coverage and
        recall limits visible without implying that delimiter/field-order
        dataflow is solved when it is not mechanically comparable yet.
        """
        for node in ast.walk(info.tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            loc = Loc(str(info.path), node.lineno)
            if isinstance(func, ast.Attribute):
                if func.attr in {"split", "rsplit"}:
                    separator = constant_string(node.args[0]) if node.args else None
                    detail = "whitespace split" if separator is None else f"split separator {separator!r}"
                    if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
                        detail += f", maxsplit {node.args[1].value!r}"
                    self.inventory.append(InventoryItem("split-consumer", loc, detail, repr(separator)))
                    self.coverage["split_inventory"] += 1
                elif func.attr == "splitlines":
                    self.inventory.append(InventoryItem("split-consumer", loc, "line-oriented splitlines contract", "LF/CRLF/line-boundary"))
                    self.coverage["split_inventory"] += 1
                elif func.attr == "join" and isinstance(func.value, ast.Constant) and isinstance(func.value.value, str):
                    separator = func.value.value
                    field_count = "dynamic"
                    if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                        field_count = str(len(node.args[0].elts))
                    detail = f"join separator {separator!r}, field count {field_count}"
                    self.inventory.append(InventoryItem("join-producer", loc, detail, separator))
                    self.coverage["join_inventory"] += 1
                elif func.attr in {"encode", "decode"}:
                    encoding = constant_string(node.args[0]) if node.args else "default"
                    self.inventory.append(InventoryItem(f"{func.attr}-codec", loc, f"{func.attr} encoding {encoding!r}", encoding or ""))
                    self.coverage["encode_decode_inventory"] += 1
                elif func.attr in {"pack", "unpack", "pack_into", "unpack_from"}:
                    is_struct_module = isinstance(func.value, ast.Name) and func.value.id == "struct"
                    if is_struct_module and node.args:
                        fmt = constant_string(node.args[0])
                        if fmt is not None:
                            self.inventory.append(InventoryItem("struct-format", loc, f"{func.attr} format {fmt!r}", fmt))
                            self.coverage["struct_format_inventory"] += 1
            elif isinstance(func, ast.Name) and func.id in {"pack", "unpack", "pack_into", "unpack_from"} and node.args:
                fmt = constant_string(node.args[0])
                if fmt is not None:
                    self.inventory.append(InventoryItem("struct-format", loc, f"{func.id} format {fmt!r} (direct import)", fmt))
                    self.coverage["struct_format_inventory"] += 1

    def _index_methods(self) -> None:
        for key, fn in self.functions.items():
            if fn.parent_class:
                self._method_index[fn.name].append(key)

    def _nested_names_for(self, fn: FunctionInfo) -> set[str]:
        if fn.key not in self._nested_definition_name_cache:
            self._nested_definition_name_cache[fn.key] = _nested_definition_names(fn.node.body)
        return self._nested_definition_name_cache[fn.key]

    def _resolve_class_type(self, module: str, type_name: str) -> Optional[str]:
        info = self.modules.get(module)
        if info is None:
            return None
        target = info.symbol_aliases.get(type_name)
        if target in self.classes:
            return target
        local = f"{module}.{type_name}"
        if local in self.classes:
            return local
        return None

    def _infer_class_attributes(self) -> None:
        for class_info in self.classes.values():
            module = class_info.module
            constructor_candidates: dict[str, set[str]] = defaultdict(set)
            for stmt in class_info.node.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    for type_name in sorted(annotation_type_names(stmt.annotation)):
                        resolved = self._resolve_class_type(module, type_name)
                        if resolved:
                            class_info.attr_types[stmt.target.id] = resolved
                            break
                elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == "__init__":
                    # Constructor assignments inside nested functions or
                    # lambdas run conditionally, later, or never; they do not
                    # type the attribute.  Nested def/class names do bind in
                    # this scope, so they block module-level bare-name evidence.
                    shadowed = _nested_definition_names(stmt.body)
                    for node in iter_scope_nodes(stmt.body):
                        if not isinstance(node, ast.Assign):
                            continue
                        if not (len(node.targets) == 1 and isinstance(node.targets[0], ast.Attribute)):
                            continue
                        target = node.targets[0]
                        if not (isinstance(target.value, ast.Name) and target.value.id == "self"):
                            continue
                        value = node.value
                        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                            if value.func.id in shadowed:
                                continue
                            resolved = self._resolve_class_type(module, value.func.id)
                            if resolved:
                                constructor_candidates[target.attr].add(resolved)
            for attr, candidates in constructor_candidates.items():
                if len(candidates) == 1:
                    class_info.attr_types[attr] = next(iter(candidates))
                else:
                    # Divergent constructor evidence is not a last-write-wins
                    # type proof.  Control-flow order and branches are outside
                    # this model, so the attribute remains unknown.
                    class_info.attr_types.pop(attr, None)

    # ---- symbol resolution ---------------------------------------------

    def _resolve_name_function(self, module: str, name: str) -> Optional[str]:
        info = self.modules.get(module)
        if info is None:
            return None
        target = info.symbol_aliases.get(name)
        if target in self.functions:
            return target
        local = f"{module}.{name}"
        if local in self.functions:
            return local
        return None

    def _local_variable_class(self, caller: FunctionInfo, name: str) -> Optional[str]:
        cache_key = (caller.key, name)
        if cache_key in self._local_type_cache:
            return self._local_type_cache[cache_key]
        candidates: list[str] = []
        all_args = list(caller.node.args.posonlyargs) + list(caller.node.args.args) + list(caller.node.args.kwonlyargs)
        for arg in all_args:
            if arg.arg == name and arg.annotation is not None:
                for type_name in sorted(annotation_type_names(arg.annotation)):
                    resolved = self._resolve_class_type(caller.module, type_name)
                    if resolved:
                        candidates.append(resolved)
        shadowed = self._nested_names_for(caller)
        for node in iter_function_nodes(caller):
            if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
                continue
            if node.targets[0].id != name or not isinstance(node.value, ast.Call):
                continue
            call_func = node.value.func
            resolved: Optional[str] = None
            if isinstance(call_func, ast.Name):
                if call_func.id not in shadowed:
                    resolved = self._resolve_class_type(caller.module, call_func.id)
            elif isinstance(call_func, ast.Attribute) and isinstance(call_func.value, ast.Name):
                # module.ClassName(...) for an imported module.
                module_name = self.modules[caller.module].module_aliases.get(call_func.value.id)
                if module_name:
                    candidate = f"{module_name}.{call_func.attr}"
                    if candidate in self.classes:
                        resolved = candidate
            if resolved:
                candidates.append(resolved)
        unique = sorted(set(candidates))
        result = unique[0] if len(unique) == 1 else None
        self._local_type_cache[cache_key] = result
        return result

    def _resolve_call_function(self, caller: FunctionInfo, func: ast.AST) -> Optional[str]:
        module = caller.module
        info = self.modules[module]
        if isinstance(func, ast.Name):
            if func.id in self._nested_names_for(caller):
                return None
            return self._resolve_name_function(module, func.id)
        if not isinstance(func, ast.Attribute):
            return None

        # self.method(...) inside the same class.
        if isinstance(func.value, ast.Name) and func.value.id in {"self", "cls"} and caller.class_key:
            key = f"{caller.class_key}.{func.attr}"
            if func.value.id == "cls" and caller.is_classmethod:
                # Inside a classmethod, `cls` is the class object itself.  A
                # plain method retrieved from it is unbound, so treating it as
                # receiver-bound would shift every positional wire argument by
                # one.  Only methods that Python binds (or never binds) through
                # the class object use the same positional discipline here.
                method = self.functions.get(key)
                if method is not None and (method.bound_offset == 0 or method.is_classmethod):
                    return key
                return None
            if key in self.functions:
                return key

        # module.function(...) where module was imported.
        if isinstance(func.value, ast.Name):
            base_module = info.module_aliases.get(func.value.id)
            if base_module:
                key = f"{base_module}.{func.attr}"
                if key in self.functions:
                    return key
            # Resolve a static or class method accessed through the class object.
            # A plain instance method is intentionally not resolved here: at
            # runtime the first positional argument would bind to self, so the
            # positional model would shift every wire argument by one.
            class_key = self._resolve_class_type(module, func.value.id)
            if class_key:
                key = f"{class_key}.{func.attr}"
                method = self.functions.get(key)
                if method is not None and (method.bound_offset == 0 or method.is_classmethod):
                    return key
            local_class = self._local_variable_class(caller, func.value.id)
            if local_class:
                key = f"{local_class}.{func.attr}"
                if key in self.functions:
                    return key

        # self.typed_attribute.method(...) using dataclass annotations or
        # simple constructor assignments.
        if (
            isinstance(func.value, ast.Attribute)
            and isinstance(func.value.value, ast.Name)
            and func.value.value.id == "self"
            and caller.class_key in self.classes
        ):
            class_info = self.classes[caller.class_key]
            attr_class = class_info.attr_types.get(func.value.attr)
            if attr_class:
                key = f"{attr_class}.{func.attr}"
                if key in self.functions:
                    return key

        # No global "unique method name" fallback: method names are not types,
        # and guessing the receiver class creates precisely the cross-contract
        # false positives this scanner exists to avoid.
        return None

    # ---- grammar extraction/propagation ---------------------------------

    def _lookup_regex_pattern(self, info: ModuleInfo, name: str, local_defs: dict[str, tuple[str, Loc]]) -> Optional[tuple[str, Loc]]:
        if name in local_defs:
            return local_defs[name]
        local_key = f"{info.module}.{name}"
        if local_key in self.regex_defs:
            regex_def = self.regex_defs[local_key]
            return regex_def.pattern, regex_def.loc
        aliased = info.symbol_aliases.get(name)
        if aliased in self.regex_defs:
            regex_def = self.regex_defs[aliased]
            return regex_def.pattern, regex_def.loc
        return None

    def _extract_direct_grammars(self) -> None:
        for fn in self.functions.values():
            info = self.modules[fn.module]
            local_defs: dict[str, tuple[str, Loc]] = {}
            nodes = list(iter_function_nodes(fn))
            for node in nodes:
                if isinstance(node, ast.Assign):
                    pattern = None
                    value = node.value
                    if isinstance(value, ast.Call) and len(value.args) == 1 and not value.keywords:
                        func = value.func
                        if (
                            isinstance(func, ast.Attribute)
                            and func.attr == "compile"
                            and isinstance(func.value, ast.Name)
                            and func.value.id == "re"
                        ):
                            pattern = constant_string(value.args[0])
                    if pattern is not None:
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                local_defs[target.id] = (pattern, Loc(str(info.path), node.lineno))

            for node in nodes:
                if not isinstance(node, ast.Call):
                    continue
                pattern: Optional[str] = None
                pattern_loc = Loc(str(info.path), node.lineno)
                target_expr: Optional[ast.AST] = None
                method = ""
                if isinstance(node.func, ast.Attribute) and node.func.attr in {"fullmatch", "match", "search"}:
                    method = node.func.attr
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "re":
                        # re.fullmatch(pattern, text); flags alter semantics and
                        # are intentionally outside the high-confidence model.
                        if len(node.args) == 2 and not node.keywords:
                            pattern = constant_string(node.args[0])
                            target_expr = node.args[1]
                            pattern_loc = Loc(str(info.path), node.args[0].lineno)
                    else:
                        # compiled_re.fullmatch(text); pos/endpos arguments alter
                        # totality and therefore are UNKNOWN, not comparable.
                        if len(node.args) == 1 and not node.keywords:
                            target_expr = node.args[0]
                            if isinstance(node.func.value, ast.Name):
                                found = self._lookup_regex_pattern(info, node.func.value.id, local_defs)
                                if found:
                                    pattern, pattern_loc = found
                if method != "fullmatch":
                    if method:
                        self.coverage["non_fullmatch_regex_uses"] += 1
                    continue
                if pattern is None or target_expr is None:
                    continue
                if not isinstance(target_expr, ast.Name) or target_expr.id not in fn.params:
                    self.coverage["regex_targets_not_direct_params"] += 1
                    continue
                param_index = fn.params.index(target_expr.id)
                grammar = extract_grammar(pattern, pattern_loc)
                use = GrammarUse(grammar, Loc(str(info.path), node.lineno))
                key = (fn.key, param_index)
                if all(existing.grammar.pattern != pattern for existing in self.direct_grammars[key]):
                    self.direct_grammars[key].append(use)
                    self.coverage["direct_consumer_grammars"] += 1

    def _call_argument_bindings(self, callee: FunctionInfo, node: ast.Call) -> list[tuple[int, ast.AST]]:
        """Bind positional and simple keyword arguments to callee parameter indexes.

        Keyword-only parameters are not modeled because `params` is positional;
        ordinary positional-or-keyword parameters are supported here.
        """
        bindings: list[tuple[int, ast.AST]] = []
        for argpos, arg in enumerate(node.args):
            if isinstance(arg, ast.Starred):
                # Runtime positions after a starred element depend on the
                # expansion length, so no positional binding is sound from the
                # star onward.  Keyword-by-name bindings below remain valid.
                break
            param_index = argpos + callee.bound_offset
            if param_index < len(callee.params):
                bindings.append((param_index, arg))
        for keyword in node.keywords:
            if keyword.arg is None:
                continue
            if keyword.arg in callee.params:
                param_index = callee.params.index(keyword.arg)
                # A positional-only parameter cannot be keyword-bound at
                # runtime; the call raises TypeError before the callee body
                # executes, so it carries no consumer dataflow.
                if param_index >= callee.posonly_count:
                    bindings.append((param_index, keyword.value))
        return bindings

    def _collect_consumer_edges(self) -> None:
        for fn in self.functions.values():
            info = self.modules[fn.module]
            possible: Optional[set[ast.AST]] = None
            rebound: set[str] = set()
            for node in iter_function_nodes(fn):
                if not isinstance(node, ast.Call):
                    continue
                callee_key = self._resolve_call_function(fn, node.func)
                if callee_key is None or callee_key == fn.key or callee_key not in self.functions:
                    continue
                callee = self.functions[callee_key]
                for callee_param, arg in self._call_argument_bindings(callee, node):
                    operand, trim = _trim_input(arg)
                    if not isinstance(operand, ast.Name) or operand.id not in fn.params:
                        continue
                    if trim:
                        if possible is None:
                            possible = set(_possible_authority_nodes(fn.node.body))
                            rebound = {name for stmt in fn.node.body for item in ast.walk(stmt)
                                       if (name := _local_binding(item)) is not None}
                        if (node not in possible or operand.id in rebound
                                or any(isinstance(arg, ast.Starred) for arg in node.args)
                                or any(kw.arg is None for kw in node.keywords)):
                            continue
                    caller_param = fn.params.index(operand.id)
                    edges = self._trim_edges if trim else self.consumer_edges
                    edges.append(ConsumerEdge(fn.key, caller_param, callee_key, callee_param,
                                              Loc(str(info.path), node.lineno), trim))

    def _propagate_grammars(self) -> None:
        for key, uses in self.direct_grammars.items():
            self.grammars[key].extend(uses)
        edges = (*self.consumer_edges, *self._trim_edges)
        for _ in range(len(self.functions)):
            changed = False
            for edge in edges:
                callee_key = (edge.callee_key, edge.callee_param)
                callee_uses = (*self.grammars.get(callee_key, ()), *self._trimmed_grammars.get(callee_key, ()))
                if not callee_uses:
                    continue
                caller = self.functions[edge.caller_key]
                callee = self.functions[edge.callee_key]
                caller_param_name = caller.params[edge.caller_param] if edge.caller_param < len(caller.params) else f"arg{edge.caller_param}"
                edge_desc = f"{edge.loc.rel(self.root)} {caller.qualname} passes {caller_param_name} to {callee.qualname}"
                target_key = (edge.caller_key, edge.caller_param)
                for use in callee_uses:
                    trim = edge.trim | use.trim
                    existing = (self._trimmed_grammars if trim else self.grammars)[target_key]
                    if any((item.grammar.pattern, item.trim) == (use.grammar.pattern, trim) for item in existing):
                        continue
                    propagated = GrammarUse(
                        use.grammar,
                        edge.loc,
                        (edge_desc,) + use.chain,
                        trim,
                    )
                    existing.append(propagated)
                    self.coverage["propagated_consumer_grammars"] += 1
                    changed = True
            if not changed:
                break
        self.coverage["consumer_edges"] = len(edges)

    # ---- serializer extraction ------------------------------------------

    def _shape_from_join_call(self, node: ast.Call, info: ModuleInfo, loc: Loc) -> Optional[ProducedShape]:
        if (not isinstance(node.func, ast.Attribute) or node.func.attr != "join" or node.keywords
                or len(node.args) != 1 or not isinstance(node.args[0], (ast.Tuple, ast.List))):
            return None
        separator = constant_string(node.func.value)
        if separator is None:
            return None
        parts: list[tuple[str, object]] = []
        fields: list[ProducedField] = []
        for index, element in enumerate(node.args[0].elts):
            fragment = self._shape_from_node(element, info, {}, Loc(loc.path, element.lineno), resolve_serializers=False)
            if (fragment is None or fragment.unknown_note
                    or any(field.kind not in {"int", "float"} for field in fragment.fields)):
                return None
            if index:
                _append_shape_literal(parts, separator)
            for kind, value in fragment.parts:
                if kind == "lit":
                    _append_shape_literal(parts, str(value))
                else:
                    parts.append(("field", len(fields) + int(value)))
            fields.extend(fragment.fields)
        literals = tuple(str(value) for kind, value in parts if kind == "lit")
        return ProducedShape(
            loc, ast.unparse(node), literals, separators_from_literals(literals), tuple(fields), tuple(parts),
            source="str.join", constant=None if fields else "".join(literals),
        )

    def _shape_from_node(
        self,
        node: ast.AST,
        info: ModuleInfo,
        env: dict[str, ProducedShape],
        loc: Loc,
        *,
        resolve_serializers: bool = True,
    ) -> Optional[ProducedShape]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return ProducedShape(
                loc,
                repr(node.value),
                (node.value,),
                separators_from_literals((node.value,)),
                (),
                (("lit", node.value),),
                source="literal",
                constant=node.value,
            )
        if isinstance(node, ast.JoinedStr):
            return shape_from_joinedstr(node, loc)
        if isinstance(node, ast.Name) and node.id in env:
            return env[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._shape_from_node(node.left, info, env, Loc(loc.path, node.left.lineno),
                                         resolve_serializers=resolve_serializers)
            right = self._shape_from_node(node.right, info, env, Loc(loc.path, node.right.lineno),
                                          resolve_serializers=resolve_serializers)
            if left is not None and right is not None:
                return combine_shapes(left, right, loc, ast.unparse(node))
            return None
        if isinstance(node, ast.Call):
            if not resolve_serializers and (any(isinstance(arg, ast.Starred) for arg in node.args)
                                            or any(kw.arg is None for kw in node.keywords)):
                return None
            fmt = shape_from_format_call(node, loc)
            if fmt is not None:
                return fmt
            joined = self._shape_from_join_call(node, info, loc)
            if joined is not None or not resolve_serializers:
                return joined
            # Calls to statically known serializer functions carry their
            # return shape across modules.  The original return location stays
            # attached as production evidence.
            caller = getattr(self, "_current_function", None)
            if caller is not None:
                callee_key = self._resolve_call_function(caller, node.func)
                if callee_key and len(self.serializer_shapes.get(callee_key, [])) == 1:
                    return self.serializer_shapes[callee_key][0]
        return None

    def _function_assignment_env(self, fn: FunctionInfo) -> dict[str, ProducedShape]:
        info = self.modules[fn.module]
        candidates: dict[str, list[ProducedShape]] = defaultdict(list)
        counts = Counter()
        previous = self._current_function if hasattr(self, "_current_function") else None
        self._current_function = fn
        try:
            for node in iter_function_nodes(fn):
                target_name: Optional[str] = None
                value: Optional[ast.AST] = None
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    target_name = node.targets[0].id
                    value = node.value
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                    target_name = node.target.id
                    value = node.value
                if target_name is None or value is None:
                    continue
                counts[target_name] += 1
                shape = self._shape_from_node(value, info, {}, Loc(str(info.path), value.lineno))
                if shape is not None:
                    candidates[target_name].append(shape)
        finally:
            if previous is None:
                delattr(self, "_current_function")
            else:
                self._current_function = previous
        return {name: shapes[0] for name, shapes in candidates.items() if counts[name] == 1 and len(shapes) == 1}

    def _extract_return_shapes_once(self, fn: FunctionInfo) -> list[ProducedShape]:
        info = self.modules[fn.module]
        env = self._function_assignment_env(fn)
        previous = self._current_function if hasattr(self, "_current_function") else None
        self._current_function = fn
        shapes: list[ProducedShape] = []
        try:
            for node in iter_function_nodes(fn):
                if not isinstance(node, ast.Return) or node.value is None:
                    continue
                shape = self._shape_from_node(node.value, info, env, Loc(str(info.path), node.value.lineno))
                if shape is not None and shape not in shapes:
                    shapes.append(shape)
        finally:
            if previous is None:
                delattr(self, "_current_function")
            else:
                self._current_function = previous
        return shapes

    def _extract_serializers(self) -> None:
        # Fixed-point propagation handles serializer helpers calling other
        # serializers.  Shapes are few and immutable, so iteration is cheap.
        for _ in range(min(8, len(self.functions))):
            changed = False
            for fn in self.functions.values():
                shapes = self._extract_return_shapes_once(fn)
                old = self.serializer_shapes.get(fn.key, [])
                if [shape.describe() for shape in shapes] != [shape.describe() for shape in old]:
                    self.serializer_shapes[fn.key] = shapes
                    changed = True
            if not changed:
                break
        self.coverage["functions_with_static_return_shapes"] = sum(1 for shapes in self.serializer_shapes.values() if shapes)
        self.coverage["static_return_shapes"] = sum(len(shapes) for shapes in self.serializer_shapes.values())

    # ---- comparison ------------------------------------------------------

    def _compare_int_to_rx(self, produced: ProducedField, rx: RxField) -> list[str]:
        reasons: list[str] = []
        width = produced.width or 1
        # Width 1 can never pad an integer because the value already occupies
        # one digit; an explicit plus/space sign consumes one more width unit.
        # Below that boundary the padding bytes are impossible even when the
        # spec carries a width or zero token.
        min_unpadded = 1 + (1 if produced.sign in {"plus", "space"} else 0)
        can_pad = produced.width is not None and produced.width > min_unpadded
        # Space padding is certain only when no explicit fill character was
        # given (the default fill is a space) or the fill is a space itself.
        # Digit fills keep the output inside a digit-only grammar, and other
        # fill characters are conservatively treated as unknown rather than
        # reported as space padding.
        if can_pad and not produced.zero_pad and produced.fill in (None, " "):
            reasons.append(
                f"producer space-pads integer to width {produced.width}, but consumer accepts digit characters only"
            )
        if can_pad and produced.zero_pad and rx.leading_zero == "forbid":
            reasons.append(
                f"producer zero-pads integer to minimum width {produced.width}, which can emit leading zeroes; consumer integer alternative accepts only 0 or a nonzero leading digit"
            )
        if rx.min_len is not None and width < rx.min_len:
            reasons.append(
                f"producer's minimum integer width is {width} digit(s), but consumer requires at least {rx.min_len} digits"
            )
        if rx.max_len is not None and width > rx.max_len:
            reasons.append(
                f"producer's minimum integer width is {width} digit(s), but consumer accepts at most {rx.max_len} digits"
            )
        if produced.sign in {"plus", "space"}:
            reasons.append("producer explicitly emits a plus/space sign, but consumer digit grammar has no sign slot")
        return reasons

    def _compare_float_to_rx(self, produced: ProducedField, rx: RxField) -> list[str]:
        reasons: list[str] = []
        produced_precision = produced.precision
        if produced_precision is None and produced.type_char in {"f", "F"}:
            produced_precision = 6
        if rx.decimal_min is not None and rx.decimal_min == rx.decimal_max and produced_precision is not None:
            if produced_precision != rx.decimal_min:
                reasons.append(
                    f"producer emits exactly {produced_precision} fractional digit(s), but consumer requires exactly {rx.decimal_min}"
                )
        if produced.sign in {"plus", "space"} and rx.sign in {"none", "optional_minus"}:
            reasons.append(
                "producer explicitly emits a plus/space sign, but consumer sign grammar accepts at most an optional minus"
            )
        return reasons

    def compare_shape(self, shape: ProducedShape, grammar: Grammar) -> tuple[list[str], Optional[str]]:
        if not grammar.usable:
            return [], grammar.note or "grammar is not a simple capture-field fullmatch contract"
        try:
            compiled = re.compile(grammar.pattern)
        except re.error as exc:
            return [], f"consumer regex cannot compile: {exc}"

        if shape.constant is not None:
            if compiled.fullmatch(shape.constant):
                return [], None
            return [f"literal {shape.constant!r} does not fullmatch the consumer regex"], None

        witnesses = producer_witnesses(shape)
        matching_witnesses = [witness for witness in witnesses if compiled.fullmatch(witness)]

        reasons: list[str] = []

        def compare_pair(produced: ProducedField, rx: RxField, label: int) -> None:
            if produced.kind == "unknown" or rx.kind == "unknown":
                return
            if rx.kind in {"digits", "int"}:
                if produced.kind == "int":
                    reasons.extend(f"field {label}: {reason}" for reason in self._compare_int_to_rx(produced, rx))
                elif produced.kind == "float":
                    reasons.append(f"field {label}: producer emits fixed-point decimal text, but consumer accepts integer/digit text only")
            elif rx.kind == "float":
                if produced.kind == "float":
                    reasons.extend(f"field {label}: {reason}" for reason in self._compare_float_to_rx(produced, rx))
                elif produced.kind == "int":
                    reasons.append(f"field {label}: producer emits integer text without a decimal point, but consumer requires fixed-point decimal syntax")
            elif rx.kind in {"upper", "lower"}:
                if produced.kind in {"int", "float"}:
                    reasons.append(f"field {label}: producer emits numeric text, but consumer requires alphabetic characters")
                # A string rendering carries no case constraint; even `:s` only
                # stringifies the value and cannot prove upper/lowercase membership.

        aligned = align_shape_to_grammar(shape, grammar)
        if aligned is not None:
            mapping, _static_fields = aligned
            for produced_index, regex_index in sorted(mapping.items()):
                compare_pair(shape.fields[produced_index], grammar.fields[regex_index], regex_index + 1)
        else:
            if shape.separators != grammar.separators:
                prod = " then ".join(repr(x) for x in shape.separators) or "<none>"
                cons = " then ".join(repr(x) for x in grammar.separators) or "<none>"
                reasons.append(f"producer literal separator order is {prod}, but consumer grammar scaffold requires {cons}")
            partial = partial_align_shape_to_grammar(shape, grammar)
            if partial is not None:
                partial_mapping, static_fields, _end_pi, _end_ci = partial
                for produced_index, regex_index in sorted(partial_mapping.items()):
                    compare_pair(shape.fields[produced_index], grammar.fields[regex_index], regex_index + 1)
                covered = set(partial_mapping.values()) | set(static_fields)
                missing = len(grammar.fields) - len(covered)
                if missing > 0 and (static_fields or len(shape.fields) != len(grammar.fields)):
                    reasons.append(
                        f"producer layout leaves {missing} consumer capture field(s) unsatisfied after fixed literal text is accounted for"
                    )
                # When no leading capture was consumed by fixed literal text,
                # positional comparison is still a useful secondary signal for
                # same-arity layouts with separator, width, or precision differences.
                if not static_fields and len(shape.fields) == len(grammar.fields):
                    for index, (produced, rx) in enumerate(zip(shape.fields, grammar.fields), 1):
                        compare_pair(produced, rx, index)
            elif len(shape.fields) != len(grammar.fields):
                reasons.append(
                    f"producer emits {len(shape.fields)} dynamic field(s) plus fixed literal text, but consumer grammar captures/requires {len(grammar.fields)} field(s)"
                )
            else:
                for index, (produced, rx) in enumerate(zip(shape.fields, grammar.fields), 1):
                    compare_pair(produced, rx, index)

        if matching_witnesses:
            # A compatible canonical rendering may excuse coarse layout/count
            # heuristics (fixed literal text can satisfy a regex capture).  It
            # must not excuse independent field-level evidence such as width,
            # padding, sign, type, or precision incompatibility; otherwise a
            # witness large enough to render without padding could mask a
            # leading-zero mismatch affecting smaller values.
            hard_reasons = list(dict.fromkeys(reason for reason in reasons if reason.startswith("field ")))
            if hard_reasons:
                return hard_reasons, None
            return [], None

        if reasons:
            if all(field.kind != "unknown" for field in shape.fields):
                reasons.insert(0, f"canonical small-value producer witness {witnesses[0]!r} does not fullmatch the consumer regex")
            return reasons, None
        if all(field.kind != "unknown" for field in shape.fields):
            # With no unknown dynamic fields, the failed witness is concrete
            # shape evidence rather than a guess at how opaque values render.
            return [f"canonical small-value producer witness {witnesses[0]!r} does not fullmatch the consumer regex"], None
        return [], "canonical witnesses did not fullmatch, but the mismatch depends on unknown dynamic values and has no independent structural witness"

    # ---- call-site scan --------------------------------------------------

    def _shape_for_argument(self, arg: ast.AST, info: ModuleInfo, env: dict[str, ProducedShape], fn: FunctionInfo) -> Optional[ProducedShape]:
        previous = self._current_function if hasattr(self, "_current_function") else None
        self._current_function = fn
        try:
            operand, trim = _trim_input(arg)
            shape = self._shape_from_node(operand, info, env, Loc(str(info.path), operand.lineno))
            return shape if shape is not None and _trim_preserves(shape, trim) else None
        finally:
            if previous is None:
                delattr(self, "_current_function")
            else:
                self._current_function = previous

    def _record_conflict(
        self,
        shape: ProducedShape,
        consumer_fn: FunctionInfo,
        use: GrammarUse,
        reasons: list[str],
        origin: str,
    ) -> None:
        detail = shape.describe()
        conflict = Conflict(
            shape.loc,
            shape.expression,
            detail,
            consumer_fn.loc,
            consumer_fn.qualname,
            use.grammar,
            tuple(dict.fromkeys(reasons)),
            use.chain,
            origin,
        )
        key = (
            conflict.producer_loc.path,
            conflict.producer_loc.line,
            conflict.producer_shape,
            conflict.consumer_loc.path,
            conflict.consumer_loc.line,
            conflict.grammar.pattern,
            conflict.reasons,
        )
        existing_keys = {
            (
                item.producer_loc.path,
                item.producer_loc.line,
                item.producer_shape,
                item.consumer_loc.path,
                item.consumer_loc.line,
                item.grammar.pattern,
                item.reasons,
            )
            for item in self.conflicts
        }
        if key not in existing_keys:
            self.conflicts.append(conflict)
            self._conflict_shapes[conflict] = shape
            self.coverage["conflicts"] += 1

    def _scan_consumer_call_sites(self) -> None:
        for fn in self.functions.values():
            info = self.modules[fn.module]
            env = self._function_assignment_env(fn)
            for node in iter_function_nodes(fn):
                if not isinstance(node, ast.Call):
                    continue
                callee_key = self._resolve_call_function(fn, node.func)
                if callee_key is None or callee_key not in self.functions:
                    continue
                callee = self.functions[callee_key]
                for param_index, arg in self._call_argument_bindings(callee, node):
                    slot = (callee_key, param_index)
                    uses = [*self.grammars.get(slot, ()), *self._trimmed_grammars.get(slot, ())]
                    if not uses:
                        continue
                    self.coverage["consumer_call_arguments"] += 1
                    shape = self._shape_for_argument(arg, info, env, fn)
                    if shape is None:
                        self.coverage["unknown_verdicts"] += 1
                        self.unknowns.append(
                            UnknownVerdict(
                                Loc(str(info.path), arg.lineno),
                                callee.qualname,
                                ast.unparse(arg),
                                "dynamic construction or unresolved dataflow",
                            )
                        )
                        continue
                    uses = [use for use in uses if _trim_preserves(shape, use.trim)]
                    if not uses:
                        self.coverage["unknown_verdicts"] += 1
                        self.unknowns.append(UnknownVerdict(
                            Loc(str(info.path), arg.lineno), callee.qualname, ast.unparse(arg),
                            "whitespace normalization may change the produced bytes",
                        ))
                        continue
                    link_key = (shape.loc.path, shape.loc.line, shape.expression)
                    self.shape_consumers[link_key].add(callee_key)
                    self._shape_calls[shape].append(ShapeCall(fn.key, callee_key, node, tuple(use.grammar for use in uses)))
                    for use in uses:
                        if all((item.grammar.pattern, item.trim) != (use.grammar.pattern, use.trim)
                               for item in self.shape_grammar_uses[link_key]):
                            self.shape_grammar_uses[link_key].append(use)
                    compared = False
                    unknown_reported = False
                    for use in uses:
                        reasons, unsupported = self.compare_shape(shape, use.grammar)
                        if unsupported:
                            if not unknown_reported:
                                self.coverage["unknown_verdicts"] += 1
                                self.unknowns.append(
                                    UnknownVerdict(
                                        Loc(str(info.path), arg.lineno),
                                        callee.qualname,
                                        ast.unparse(arg),
                                        f"unsupported consumer grammar: {unsupported}",
                                    )
                                )
                                unknown_reported = True
                            continue
                        compared = True
                        if reasons:
                            self._record_conflict(shape, callee, use, reasons, "call-site")
                    if compared:
                        self.coverage["mechanically_checked_arguments"] += 1

    # ---- parse/format named pairs ----------------------------------------

    def _pair_suffix(self, name: str) -> tuple[Optional[str], Optional[str]]:
        for prefix, role in (
            ("parse_", "consumer"),
            ("decode_", "consumer"),
            ("deserialize_", "consumer"),
            ("format_", "producer"),
            ("encode_", "producer"),
            ("serialize_", "producer"),
        ):
            if name.startswith(prefix) and len(name) > len(prefix):
                return role, name[len(prefix) :]
        return None, None

    def _scan_named_pairs(self) -> None:
        by_pair: dict[tuple[str, Optional[str], str], dict[str, FunctionInfo]] = defaultdict(dict)
        for fn in self.functions.values():
            role, suffix = self._pair_suffix(fn.name)
            if role and suffix:
                by_pair[(fn.module, fn.class_key, suffix)][role] = fn
        for (_module, _class_key, _suffix), pair in sorted(by_pair.items()):
            consumer = pair.get("consumer")
            producer = pair.get("producer")
            if consumer is None or producer is None:
                continue
            shapes = self.serializer_shapes.get(producer.key, [])
            consumer_uses = [use for (fkey, _param), uses in self.grammars.items() if fkey == consumer.key for use in uses]
            if not shapes or not consumer_uses:
                continue
            self.coverage["named_contract_pairs"] += 1
            for shape in shapes:
                link_key = (shape.loc.path, shape.loc.line, shape.expression)
                self.shape_consumers[link_key].add(consumer.key)
                for use in consumer_uses:
                    if all((item.grammar.pattern, item.trim) != (use.grammar.pattern, use.trim)
                           for item in self.shape_grammar_uses[link_key]):
                        self.shape_grammar_uses[link_key].append(use)
                for use in consumer_uses:
                    reasons, unsupported = self.compare_shape(shape, use.grammar)
                    if unsupported:
                        self.coverage["unknown_pair_verdicts"] += 1
                        continue
                    self.coverage["pairwise_checked_contracts"] += 1
                    if reasons:
                        self._record_conflict(shape, consumer, use, reasons, "named-pair")

    # ---- producer-producer inconsistency analysis -------------------------

    def _collect_emission_shapes(self) -> None:
        """Harvest outermost statically analyzable string shapes in function bodies.

        Breadth here affects only recall of unconsumed emitters; precision is
        protected downstream by the same-class pairing requirements (identical
        expression multiset, identical separator-stripped scaffold, shared
        consumer family).  Nested shapes inside an outer shape-bearing
        expression are fragments of that emission and are not harvested
        separately.  Nested definitions are opaque because their contents
        execute in a separate scope: conditionally, later, or never.
        """
        for fn in self.functions.values():
            info = self.modules[fn.module]
            env = self._function_assignment_env(fn)
            previous = self._current_function if hasattr(self, "_current_function") else None
            self._current_function = fn
            try:
                def visit(node: ast.AST) -> None:
                    shape: Optional[ProducedShape] = None
                    if isinstance(node, ast.JoinedStr):
                        shape = shape_from_joinedstr(node, Loc(str(info.path), node.lineno))
                    elif isinstance(node, ast.Call):
                        loc = Loc(str(info.path), node.lineno)
                        shape = shape_from_format_call(node, loc)
                        if shape is None:
                            joined = self._shape_from_join_call(node, info, loc)
                            if joined is not None and (loc.path, loc.line, joined.expression) in self.shape_consumers:
                                shape = joined
                    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                        shape = self._shape_from_node(node, info, env, Loc(str(info.path), node.lineno))
                    if shape is not None and shape.fields:
                        key = (shape.loc.path, shape.loc.line, shape.expression)
                        self.emission_shapes.setdefault(key, shape)
                        self._shape_nodes.setdefault(shape, (fn.key, node))
                        return
                    for child in ast.iter_child_nodes(node):
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                            continue
                        visit(child)

                for stmt in fn.node.body:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                        continue
                    visit(stmt)
            finally:
                if previous is None:
                    delattr(self, "_current_function")
                else:
                    self._current_function = previous
        self.coverage["emission_shapes"] = len(self.emission_shapes)

    @staticmethod
    def _shape_class_key(shape: ProducedShape) -> Optional[tuple[tuple[str, ...], str]]:
        """Order-insensitive same-class key: field-expression multiset plus the
        literal scaffold with separator characters stripped.

        Separator characters are stripped because a separator-only difference is
        itself inconsistency evidence, not a type discriminator.  Any remaining
        non-separator literal difference (version tags, message prefixes) is a
        mechanical discriminator of genuinely different artifact types.
        """
        if shape.constant is not None or not shape.fields or not shape.parts:
            return None
        expressions = tuple(sorted(field.expr.strip() for field in shape.fields))
        literal_text = "".join(str(value) for kind, value in shape.parts if kind == "lit")
        stripped = "".join(ch for ch in literal_text if ch not in SEPARATOR_CHARS)
        return expressions, stripped

    @staticmethod
    def _specs_proven_different(spec_a: str, spec_b: str) -> bool:
        """Witness-level proof that two format specs render differently.

        Identical spec strings are consistency.  Otherwise the same sample
        inputs are rendered through both specs; one differing output byte string
        is positive proof.  Unprovable differences (incomparable types, specs
        that agree on every small sample) stay unproven and therefore unflagged.
        """
        if spec_a == spec_b:
            return False
        samples: tuple[object, ...] = (1, 0, 12, 100, 1.0, 0.0, 2.5, "AA", "A", "x")
        for value in samples:
            try:
                rendered_a = format(value, spec_a)
            except (ValueError, TypeError):
                rendered_a = None
            try:
                rendered_b = format(value, spec_b)
            except (ValueError, TypeError):
                rendered_b = None
            if rendered_a is not None and rendered_b is not None and rendered_a != rendered_b:
                return True
        return False

    def _compare_producer_pair(
        self, first: ProducedShape, second: ProducedShape, *,
        expressions: Optional[tuple[tuple[str, ...], tuple[str, ...]]] = None,
    ) -> tuple[list[str], list[str]]:
        differences: list[str] = []
        unknowns: list[str] = []
        exprs_first, exprs_second = expressions or (
            tuple(field.expr.strip() for field in first.fields), tuple(field.expr.strip() for field in second.fields),
        )
        if exprs_first != exprs_second:
            if len(set(exprs_first)) == len(exprs_first):
                differences.append(
                    "field order differs: producers render the same logical fields in different positions"
                )
            else:
                unknowns.append("repeated field expressions make positional alignment ambiguous")
            return differences, unknowns

        parts_first = list(first.parts)
        parts_second = list(second.parts)
        if len(parts_first) != len(parts_second):
            unknowns.append("literal layout structure differs beyond separator characters")
            return differences, unknowns
        layout_unknown = False
        for index, (part_a, part_b) in enumerate(zip(parts_first, parts_second)):
            if part_a[0] != part_b[0]:
                unknowns.append("literal layout structure differs beyond separator characters")
                layout_unknown = True
                break
            if part_a[0] != "lit" or part_a[1] == part_b[1]:
                continue
            lit_a, lit_b = str(part_a[1]), str(part_b[1])
            strip_a = "".join(ch for ch in lit_a if ch not in SEPARATOR_CHARS)
            strip_b = "".join(ch for ch in lit_b if ch not in SEPARATOR_CHARS)
            if strip_a != strip_b:
                unknowns.append("non-separator literal text is permuted across the layout")
                layout_unknown = True
                break
            differences.append(
                f"literal scaffold separators differ: {lit_a!r} vs {lit_b!r} at layout position {index + 1}"
            )
        if layout_unknown:
            return differences, unknowns

        for index, (field_a, field_b) in enumerate(zip(first.fields, second.fields), 1):
            if field_a.spec == field_b.spec and field_a.kind == field_b.kind:
                continue
            if self._specs_proven_different(field_a.spec, field_b.spec):
                differences.append(
                    f"field {index}: `{exprs_first[index - 1]}` rendered with mechanically different format specs: "
                    f"{field_a.describe()} vs {field_b.describe()}"
                )
            elif field_a.kind != "unknown" and field_b.kind != "unknown" and field_a.kind != field_b.kind:
                differences.append(
                    f"field {index}: `{exprs_first[index - 1]}` rendered as different value kinds: "
                    f"{field_a.describe()} vs {field_b.describe()}"
                )
            else:
                unknowns.append(
                    f"field {index}: format specs {field_a.spec!r} vs {field_b.spec!r} differ textually but no small-value witness proves a rendering difference"
                )
        return differences, unknowns

    def _shape_acceptance(self, shape: ProducedShape, uses: list[GrammarUse]) -> Optional[bool]:
        """Whether the consumer grammar family accepts this shape.

        OR-semantics: acceptance in any one grammar is acceptance, because a
        consumer trying alternation grammars only needs one to match.  Rejection
        requires every grammar to produce mechanical mismatch reasons.  Anything
        unsupported or indeterminate is reported as unknown (None).
        """
        if not uses:
            return None
        saw_rejection = False
        saw_unknown = False
        for use in uses:
            if not _trim_preserves(shape, use.trim):
                saw_unknown = True
                continue
            reasons, unsupported = self.compare_shape(shape, use.grammar)
            if unsupported:
                saw_unknown = True
                continue
            if reasons:
                saw_rejection = True
            else:
                return True
        if saw_rejection and not saw_unknown:
            return False
        return None

    @staticmethod
    def _unconsumed_same_artifact_evidence(left: "ProducedShape", right: "ProducedShape") -> bool:
        """Positive evidence that two unconsumed emissions serialize the same artifact.

        Empty-family grouping has no consumer-side witness, so shared shape
        alone is speculative.  Require at least two shared field expressions
        rooted at a common dotted object path, as in audit/event identifiers
        drawn from one object.
        """
        shared = {field.expr.strip() for field in left.fields} & {field.expr.strip() for field in right.fields}
        rooted: dict[str, int] = {}
        for expr in shared:
            if "." in expr:
                root = expr.rsplit(".", 1)[0]
                rooted[root] = rooted.get(root, 0) + 1
        return any(count >= 2 for count in rooted.values())

    def _analyze_producer_inconsistencies(self) -> None:
        classes: dict[tuple[tuple[str, ...], str], list[ProducedShape]] = defaultdict(list)
        for _key, shape in sorted(self.emission_shapes.items()):
            class_key = self._shape_class_key(shape)
            if class_key is None:
                continue
            classes[class_key].append(shape)

        family_of = {}
        for key in self.emission_shapes:
            family_of[key] = set(self.shape_consumers.get(key, ()))

        cross_family_pairs = 0
        unproven_pairs = 0
        for class_key, members in sorted(classes.items()):
            if len(members) < 2:
                continue
            # Keyed by emission identity for deterministic pair enumeration.
            keyed = sorted(
                members,
                key=lambda shape: (shape.loc.path, shape.loc.line, shape.expression),
            )
            flagged_pairs: list[tuple[ProducedShape, ProducedShape, list[str]]] = []
            for left_index in range(len(keyed)):
                for right_index in range(left_index + 1, len(keyed)):
                    left, right = keyed[left_index], keyed[right_index]
                    key_left = (left.loc.path, left.loc.line, left.expression)
                    key_right = (right.loc.path, right.loc.line, right.expression)
                    family_left = family_of.get(key_left, set())
                    family_right = family_of.get(key_right, set())
                    # Precision guard for separate output channels or contract versions:
                    # compare producers only when they reach the same consumer family,
                    # or when both reach no consumer.  Treat consumed/unconsumed pairs
                    # and disjoint consumer families as UNKNOWN observations
                    # (legitimate cross-channel variation), never as conflicts.
                    shared_family = bool(family_left & family_right)
                    empty_family = not family_left and not family_right
                    same_family = shared_family or empty_family
                    if not same_family:
                        differences, _unknown = self._compare_producer_pair(left, right)
                        if differences:
                            cross_family_pairs += 1
                        continue
                    if empty_family and not self._unconsumed_same_artifact_evidence(left, right):
                        differences, _unknown = self._compare_producer_pair(left, right)
                        if differences:
                            unproven_pairs += 1
                        continue
                    differences, unknown_notes = self._compare_producer_pair(left, right)
                    if differences:
                        flagged_pairs.append((left, right, differences))
                    elif unknown_notes:
                        unproven_pairs += 1
            self._record_producer_group(class_key, keyed, flagged_pairs)
        self._scan_stored_producer_pairs(family_of)
        self.coverage["producer_class_groups"] = len(self.producer_groups)
        self.coverage["producer_inconsistencies"] = len(self.producer_inconsistencies)
        if cross_family_pairs or unproven_pairs:
            self.coverage["producer_pairs_cross_family_unknown"] = cross_family_pairs
            self.coverage["producer_pairs_unproven"] = unproven_pairs

    def _scan_stored_producer_pairs(self, family_of: dict[tuple[str, int, str], set[str]]) -> None:
        reported: set[frozenset[Loc]] = set()
        for storage, members in _StorageWrites(self).collect().items():
            key_fields = {part for part in storage[1] if isinstance(part, tuple)}
            for first, second in combinations(members, 2):
                left, right = first.shape, second.shape
                locations = frozenset((left.loc, right.loc))
                if len(locations) != 2 or locations in reported:
                    continue
                family_left = family_of[(left.loc.path, left.loc.line, left.expression)]
                family_right = family_of[(right.loc.path, right.loc.line, right.expression)]
                if not family_left & family_right:
                    continue
                raw_left, raw_right = self._shape_class_key(left), self._shape_class_key(right)
                if raw_left is None or raw_right is None or raw_left == raw_right or raw_left[1] != raw_right[1]:
                    continue
                names_left, names_right = first.expressions(), second.expressions()
                expressions = tuple(sorted(names_left))
                if expressions == tuple(sorted(names_right)) and set(first.fields) <= key_fields:
                    differences, _ = self._compare_producer_pair(left, right, expressions=(names_left, names_right))
                else:
                    shorter, longer = sorted((first, second), key=lambda site: len(site.fields))
                    extension = _non_key_extension(shorter, longer, key_fields)
                    if extension is None:
                        continue
                    expressions = tuple(sorted(shorter.expressions()))
                    differences = [extension]
                if differences:
                    self._record_producer_group(
                        (expressions, raw_left[1]), (left, right), [(left, right, differences)], storage=storage,
                    )
                    reported.add(locations)

    def _record_producer_group(
        self, class_key: tuple[tuple[str, ...], str], members: Iterable[ProducedShape],
        flagged_pairs: list[tuple[ProducedShape, ProducedShape, list[str]]], *, storage: Optional[_StorageSlot] = None,
    ) -> None:
        involved: list[ProducedShape] = []
        all_differences: list[str] = []
        for left, right, differences in flagged_pairs:
            for shape in (left, right):
                if shape not in involved:
                    involved.append(shape)
            all_differences.extend(differences)
        expressions, stripped = class_key
        key_parts: dict[str, object] = {"expressions": list(expressions), "scaffold": stripped}
        if storage is not None:
            key_parts["storage"] = storage
        key_text = json.dumps(key_parts, sort_keys=True)
        member_locations = tuple(sorted({shape.loc.rel(self.root) for shape in members}))
        self.producer_groups.append(
            ProducerGroupInfo(key_text, expressions, stripped, member_locations, not flagged_pairs)
        )
        if not flagged_pairs:
            return

        family_keys: set[str] = set()
        family_uses: list[GrammarUse] = []
        seen_patterns: set[tuple[str, _Trim]] = set()
        acceptance: list[tuple[str, str]] = []
        accept_true = accept_unknown = 0
        for shape in involved:
            key = (shape.loc.path, shape.loc.line, shape.expression)
            uses = self.shape_grammar_uses.get(key, ())
            family_keys.update(self.shape_consumers.get(key, ()))
            for use in uses:
                pattern = (use.grammar.pattern, use.trim)
                if pattern not in seen_patterns:
                    seen_patterns.add(pattern)
                    family_uses.append(use)
        for shape in involved:
            # Acceptance is a class-level question: would the consuming system
            # parse this shape?  Every member is tested against the union of
            # family grammars, whether or not that member is itself consumed.
            verdict = self._shape_acceptance(shape, family_uses) if family_uses else None
            loc_text = shape.loc.rel(self.root)
            if verdict is True:
                accept_true += 1
                acceptance.append((loc_text, "accepted"))
            elif verdict is False:
                acceptance.append((loc_text, "rejected"))
            else:
                accept_unknown += 1
                acceptance.append((loc_text, "unknown"))
        if not family_uses or accept_true >= 2:
            emission_status = "undetermined-emission"
        elif accept_true == 1 and accept_unknown == 0:
            emission_status = "consumer-selects-one"
        elif accept_true == 0 and accept_unknown == 0:
            emission_status = "consumer-rejects-both"
        else:
            emission_status = "unknown"
        self.producer_inconsistencies.append(
            ProducerInconsistency(
                key_text, expressions, stripped, tuple(involved), tuple(dict.fromkeys(all_differences)),
                emission_status, tuple(sorted(family_keys)), tuple(acceptance),
            )
        )

    # ---- reporting -------------------------------------------------------

    def _conflict_evidence(self, sources: dict[str, bytes]) -> dict[str, dict[str, str | int]]:
        anchors: dict[str, set[int]] = defaultdict(set)
        for conflict in self.conflicts:
            for loc in (conflict.producer_loc, conflict.grammar.loc):
                anchors[loc.path].add(loc.line)
        for group in self.producer_inconsistencies:
            for member in group.members:
                anchors[member.loc.path].add(member.loc.line)
        regions = {}
        for path, numbers in anchors.items():
            lines = sources.get(path, b"").splitlines(keepends=True)
            for line in sorted(numbers):
                if not 1 <= line <= len(lines):
                    continue
                location = Loc(path, line).rel(self.root)
                start = max(1, line - 2)
                regions[location] = {
                    "path": location.rsplit(":", 1)[0],
                    "line": line,
                    "start_line": start,
                    "source_utf8": b"".join(lines[start - 1:line + 2]).decode("utf-8"),
                }
        return regions

    def report_dict(self) -> dict[str, object]:
        return {
            "root": str(self.root),
            "conflict_count": len(self.conflicts),
            "dead_acceptance_count": self.dead_acceptance_count,
            "family_envelope_mismatch_count": self.family_envelope_mismatch_count,
            "family_observation_gap_count": len(self.family_observation_gaps),
            "family_observation_gaps": self.family_observation_gaps,
            "id_family_snapshots": self.id_family_snapshots,
            "envelopes": self.envelopes,
            "envelope_findings": self.envelope_findings,
            "envelope_reprobes": self.envelope_reprobes,
            "producer_inconsistency_count": len(self.producer_inconsistencies),
            "producer_inconsistencies": [
                {
                    "kind": "PRODUCER-INCONSISTENCY",
                    "class_key": item.class_key,
                    "expressions": list(item.expressions),
                    "literal_scaffold": item.literal_scaffold,
                    "emission_status": item.emission_status,
                    "consumer_family": list(item.consumer_family),
                    "producers": [
                        {
                            "location": shape.loc.rel(self.root),
                            "shape": shape.expression,
                            "detail": shape.describe(),
                        }
                        for shape in item.members
                    ],
                    "differences": list(item.differences),
                    "acceptance": [
                        {"location": loc, "verdict": verdict}
                        for loc, verdict in item.acceptance
                    ],
                    "authority": self._group_authority[item].as_dict(self.root),
                    **({"envelope_sanction": sanction}
                       if (sanction := self._group_envelope_sanctions.get(item)) else {}),
                }
                for item in self.producer_inconsistencies
            ],
            "producer_groups": [
                {
                    "class_key": group.class_key,
                    "expressions": list(group.expressions),
                    "literal_scaffold": group.literal_scaffold,
                    "member_locations": list(group.member_locations),
                    "consistent": group.consistent,
                }
                for group in self.producer_groups
            ],
            "conflicts": [
                {
                    "producer": {
                        "location": conflict.producer_loc.rel(self.root),
                        "shape": conflict.producer_shape,
                        "detail": conflict.producer_detail,
                    },
                    "consumer": {
                        "location": conflict.consumer_loc.rel(self.root),
                        "function": conflict.consumer_name,
                        "grammar": conflict.grammar.describe(self.root),
                        "chain": list(conflict.chain),
                        **({"grammar_location": conflict.grammar.loc.rel(self.root)}
                           if self.capture_conflict_evidence else {}),
                    },
                    "reasons": list(conflict.reasons),
                    "origin": conflict.origin,
                    "authority": self._conflict_authority[conflict].as_dict(self.root),
                }
                for conflict in self.conflicts
            ],
            **({"conflict_evidence": self._evidence_regions} if self.capture_conflict_evidence else {}),
            "coverage": dict(self.coverage),
            "inventory": [
                {
                    "kind": item.kind,
                    "location": item.loc.rel(self.root),
                    "detail": item.detail,
                    "shape": item.shape,
                }
                for item in self.inventory
            ],
            "unknowns": [
                {
                    "location": item.loc.rel(self.root),
                    "consumer": item.consumer_name,
                    "argument": item.argument,
                    "reason": item.reason,
                }
                for item in self.unknowns
            ],
        }

    @property
    def dead_acceptance_count(self) -> int:
        return sum(item["kind"] == "DEAD_ACCEPTANCE" for item in self.envelope_findings)

    @property
    def family_envelope_mismatch_count(self) -> int:
        return sum(item["kind"] == "FAMILY_ENVELOPE_MISMATCH" for item in self.envelope_findings)

    def text_report(self) -> str:
        lines: list[str] = []
        lines.append("CONTRACT-CONFLICT REPORT")
        lines.append(f"root: {self.root}")
        status = f"{len(self.conflicts)} conflict(s)" if self.conflicts else "no high-confidence conflicts"
        if self.producer_inconsistencies:
            undetermined = sum(1 for item in self.producer_inconsistencies if item.emission_status == "undetermined-emission")
            status += f"; {len(self.producer_inconsistencies)} PRODUCER-INCONSISTENCY group(s)"
            if undetermined:
                status += f", {undetermined} UNDETERMINED-EMISSION"
        if self.dead_acceptance_count:
            status += f"; {self.dead_acceptance_count} DEAD_ACCEPTANCE finding(s)"
        if self.family_envelope_mismatch_count:
            status += f"; {self.family_envelope_mismatch_count} FAMILY_ENVELOPE_MISMATCH finding(s)"
        if self.family_observation_gaps:
            status += f"; {len(self.family_observation_gaps)} FAMILY_OBSERVATION_GAP finding(s)"
        lines.append(f"status: {status}")
        lines.append("")
        for index, item in enumerate(self.producer_inconsistencies, 1):
            lines.append(f"[P{index}] PRODUCER-INCONSISTENCY ({item.emission_status})")
            lines.append(f"    logical artifact class: fields {list(item.expressions)} scaffold {item.literal_scaffold!r}")
            for shape in item.members:
                lines.append(f"    producer {shape.loc.rel(self.root)}")
                lines.append(f"      shape evidence: {shape.describe()}")
            if item.consumer_family:
                lines.append(f"    consumer family: {', '.join(item.consumer_family)}")
            else:
                lines.append("    consumer family: none (no consumer constraint exists)")
            lines.append("    mechanical shape differences:")
            for difference in item.differences:
                lines.append(f"      - {difference}")
            lines.extend(self._group_authority[item].text_lines(self.root))
            lines.append("")
        for index, conflict in enumerate(self.conflicts, 1):
            lines.append(f"[{index}] producer {conflict.producer_loc.rel(self.root)} ({conflict.origin})")
            lines.append(f"    shape evidence: {conflict.producer_detail}")
            lines.append(f"    consumer {conflict.consumer_loc.rel(self.root)} {conflict.consumer_name}")
            lines.append(f"    grammar evidence: {conflict.grammar.describe(self.root)}")
            for step in conflict.chain:
                lines.append(f"    via: {step}")
            lines.append("    mechanical mismatch:")
            for reason in conflict.reasons:
                lines.append(f"      - {reason}")
            lines.extend(self._conflict_authority[conflict].text_lines(self.root))
            lines.append("")
        for item in sorted(self.envelope_findings, key=lambda finding: not finding["blocking"])[:12]:
            witness = f"; witness {item['witness']!r} ({item['witness_class']})" if "witness" in item else ""
            lines.append(f"{item['kind']} {item['location']} {item['consumer']}{witness}: {item['reason']}")
            if item.get("remediation"):
                lines.append(f"    remediation: {item['remediation']}")
        if len(self.envelope_findings) > 12:
            lines.append("... see --json for more envelope findings")
        for gap in self.family_observation_gaps[:12]:
            lines.append(f"FAMILY_OBSERVATION_GAP {gap['location']}: {gap['collection']}.{gap['field']} "
                         f"does not advance the imported generator in {gap['entrypoint']}.")
        lines.append("COVERAGE")
        coverage_order = [
            "files_scanned",
            "test_files_excluded",
            "regex_inventory",
            "direct_consumer_grammars",
            "propagated_consumer_grammars",
            "consumer_edges",
            "static_return_shapes",
            "functions_with_static_return_shapes",
            "consumer_call_arguments",
            "mechanically_checked_arguments",
            "unknown_verdicts",
            "named_contract_pairs",
            "pairwise_checked_contracts",
            "unknown_pair_verdicts",
            "non_fullmatch_regex_uses",
            "regex_targets_not_direct_params",
            "split_inventory",
            "join_inventory",
            "struct_format_inventory",
            "encode_decode_inventory",
            "emission_shapes",
            "producer_class_groups",
            "producer_inconsistencies",
            "producer_pairs_cross_family_unknown",
            "producer_pairs_unproven",
            "authority_data_files",
            "authority_doc_files",
            "authority_skipped_files",
            "authority_budget_exhausted",
        ]
        for key in coverage_order:
            lines.append(f"  {key}: {self.coverage.get(key, 0)}")
        if any(self.coverage.get(key, 0) for key in ("split_inventory", "join_inventory", "struct_format_inventory", "encode_decode_inventory")):
            lines.append("")
            lines.append("INVENTORY-ONLY (not yet mechanically cross-checked): split/join, struct format, encode/decode entries; see JSON inventory")
        lines.append("")
        lines.append("UNKNOWN verdicts (honest non-comparisons)")
        if not self.unknowns:
            lines.append("  none")
        else:
            grouped: dict[str, list[UnknownVerdict]] = defaultdict(list)
            for item in self.unknowns:
                grouped[item.reason].append(item)
            for group_index, (reason, items) in enumerate(sorted(grouped.items(), key=lambda pair: (-len(pair[1]), pair[0]))):
                if group_index >= MAX_REPORT_UNKNOWN_GROUPS:
                    remaining_groups = len(grouped) - MAX_REPORT_UNKNOWN_GROUPS
                    lines.append(f"  ... {remaining_groups} more UNKNOWN reason group(s); use --json for exhaustive data")
                    break
                lines.append(f"  - {len(items)}x {reason}")
                for item in items[:MAX_REPORT_UNKNOWN_EXAMPLES]:
                    lines.append(f"      example: {item.loc.rel(self.root)} {item.consumer_name}({item.argument})")
        return "\n".join(lines) + "\n"


def _assignment_parts(node: ast.AST) -> Optional[tuple[ast.expr, ast.expr]]:
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        return node.targets[0], node.value
    if isinstance(node, ast.AnnAssign) and node.value is not None:
        return node.target, node.value
    return None


class _WriteFlow:
    def __init__(self, fn: FunctionInfo):
        self.fn = fn
        self.statements = []
        for stmt in fn.node.body:
            if isinstance(stmt, (ast.Return, ast.Raise)):
                break
            self.statements.append(stmt)
        self.nodes = tuple(node for stmt in fn.node.body for node in ast.walk(stmt))
        writes = Counter(name for node in self.nodes if (name := _local_binding(node)) is not None)
        scoped_elsewhere = {name for node in self.nodes if isinstance(node, (ast.Global, ast.Nonlocal))
                            for name in node.names}
        args = fn.node.args
        self.params = {arg.arg: arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
        self.inputs = self.params.keys() - writes.keys() - scoped_elsewhere
        self.receiver = fn.params[0] if fn.bound_offset == 1 and fn.params and fn.params[0] in self.inputs else None
        self.aliases = {
            target.id: value for stmt in self.statements if (assignment := _assignment_parts(stmt))
            for target, value in (assignment,)
            if isinstance(target, ast.Name) and target.id not in self.params and target.id not in scoped_elsewhere
            and writes[target.id] == 1
        }
        self.attribute_writes = tuple(
            path for node in self.nodes if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
            if (path := self.path(node)) is not None
        )

    def value(self, node: ast.expr) -> ast.expr:
        while isinstance(node, ast.Name) and (value := self.aliases.get(node.id)) is not None:
            if (value.lineno, value.col_offset) >= (node.lineno, node.col_offset):
                break
            node = value
        return node

    def path(self, node: ast.expr) -> Optional[tuple[str, tuple[str, ...]]]:
        attributes = []
        while isinstance(value := self.value(node), ast.Attribute):
            attributes.append(value.attr)
            node = value.value
        if isinstance(value, ast.Name) and value.id in self.inputs:
            return value.id, tuple(reversed(attributes))
        return None


_StorageKeyPart = str | int | tuple[str, ...]
_StorageSlot = tuple[str, tuple[_StorageKeyPart, ...], int]


@dataclass(frozen=True)
class _StoredEmission:
    shape: ProducedShape
    fields: tuple[tuple[str, ...], ...]

    def expressions(self) -> tuple[str, ...]:
        return tuple("record." + ".".join(path) for path in self.fields)

    def projected_layout(self) -> tuple[tuple[str, object], ...]:
        return tuple(
            (kind, (self.fields[int(value)], self.shape.fields[int(value)].spec,
                    self.shape.fields[int(value)].kind) if kind == "pfield" else value)
            for kind, value in _shape_tokens(self.shape)
        )


def _non_key_extension(shorter: _StoredEmission, longer: _StoredEmission, key_fields: set[tuple[str, ...]]) -> Optional[str]:
    if (len(longer.fields) != len(shorter.fields) + 1 or len(shorter.fields) != len(key_fields)
            or set(shorter.fields) != key_fields or any(field.kind == "unknown" for field in shorter.shape.fields)):
        return None
    added = [index for index, path in enumerate(longer.fields) if path not in key_fields]
    if len(added) != 1:
        return None
    index, = added
    field = longer.shape.fields[index]
    if field.kind != "int" or _SIMPLE_DECIMAL.fullmatch(field.spec) is None:
        return None
    before, after = shorter.projected_layout(), longer.projected_layout()
    position = _shape_tokens(longer.shape).index(("pfield", index))
    extra_separator_bytes = len(after) - len(before) - 1
    if extra_separator_bytes < 0:
        return None
    for start, stop in ((position - extra_separator_bytes, position + 1),
                        (position, position + 1 + extra_separator_bytes)):
        if not 0 <= start < stop <= len(after):
            continue
        if any(kind != "lit" or value not in SEPARATOR_CHARS
               for kind, value in (*after[start:position], *after[position + 1:stop])):
            continue
        if after[:start] + after[stop:] == before:
            return f"same storage key and payload slot, but one ID inserts non-key field `{longer.expressions()[index]}` ({field.spec})"
    return None


@dataclass(frozen=True)
class _MappingWrite:
    flow: _WriteFlow
    key: tuple[ast.expr, ...]
    payload: tuple[tuple[int, str], ...]


class _StorageWrites:
    def __init__(self, scanner: ContractScanner):
        self.scanner = scanner
        self.flows: dict[str, _WriteFlow] = {}
        self.initializers: dict[str, dict[str, tuple[_WriteFlow, ast.expr]]] = {}
        self.sinks: dict[str, Optional[_MappingWrite]] = {}

    def _flow(self, key: str) -> _WriteFlow:
        if key not in self.flows:
            self.flows[key] = _WriteFlow(self.scanner.functions[key])
        return self.flows[key]

    def _initialized_members(self, key: str) -> dict[str, tuple[_WriteFlow, ast.expr]]:
        if key in self.initializers:
            return self.initializers[key]
        members: dict[str, tuple[_WriteFlow, ast.expr]] = {}
        self.initializers[key] = members
        init = self.scanner.functions.get(f"{key}.__init__")
        if init is None or not isinstance(init.node, ast.FunctionDef) or init.node.decorator_list:
            return members
        flow = self._flow(init.key)
        if flow.receiver is None:
            return members
        writes: Counter[str] = Counter()
        for stmt in self.scanner.classes[key].node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                method = self._flow(f"{key}.{stmt.name}")
                writes.update(path[0] for root, path in method.attribute_writes if root == method.receiver and len(path) == 1)
        for stmt in flow.statements:
            assignment = _assignment_parts(stmt)
            if assignment is None:
                continue
            target, value = assignment
            path = flow.path(target)
            if path is not None and path[0] == flow.receiver and len(path[1]) == 1 and writes[path[1][0]] == 1:
                members[path[1][0]] = (flow, flow.value(value))
        return members

    def _receiver_type(self, flow: _WriteFlow, node: ast.expr) -> Optional[str]:
        path = flow.path(node)
        if path is None:
            return None
        root, attributes = path
        if root == flow.receiver and flow.fn.class_key:
            if not attributes:
                return flow.fn.class_key
            if len(attributes) != 1:
                return None
            initialized = self._initialized_members(flow.fn.class_key).get(attributes[0])
            if initialized is None:
                return None
            flow, value = initialized
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                return self.scanner._resolve_class_type(flow.fn.module, value.func.id)
            if not isinstance(value, ast.Name) or value.id not in flow.inputs:
                return None
            root = value.id
        elif attributes:
            return None
        annotation = flow.params[root].annotation
        if isinstance(annotation, ast.Name):
            return self.scanner._resolve_class_type(flow.fn.module, annotation.id)
        return None

    def _mapping_write(self, key: str) -> Optional[_MappingWrite]:
        fn = self.scanner.functions.get(key)
        if fn is None or fn.class_key is None or not isinstance(fn.node, ast.FunctionDef) or fn.node.decorator_list:
            return None
        flow = self._flow(key)
        assignments = [(target, value) for stmt in flow.statements if (assignment := _assignment_parts(stmt))
                       for target, value in (assignment,) if isinstance(target, ast.Subscript)]
        if len(assignments) != 1 or flow.receiver is None:
            return None
        target, value = assignments[0]
        collection = flow.path(target.value)
        if collection is None or collection[0] != flow.receiver or len(collection[1]) != 1:
            return None
        initialized = self._initialized_members(fn.class_key).get(collection[1][0])
        if initialized is None or not isinstance(initialized[1], ast.Dict):
            return None
        if any(node is not target and isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del))
               and flow.path(node.value) == collection for node in flow.nodes):
            return None
        key_node = flow.value(target.slice)
        payload = flow.value(value)
        slots = tuple(
            (index, item.id) for index, part in enumerate(payload.elts if isinstance(payload, ast.Tuple) else (payload,))
            if isinstance(item := flow.value(part), ast.Name) and item.id in flow.inputs and item.id != flow.receiver
        )
        return _MappingWrite(flow, tuple(key_node.elts) if isinstance(key_node, ast.Tuple) else (key_node,), slots)

    def _arguments(self, fn: FunctionInfo, call: ast.Call) -> Optional[dict[str, ast.expr]]:
        args = fn.node.args
        if (args.kwonlyargs or any(isinstance(arg, ast.Starred) for arg in call.args)
                or any(kw.arg is None or kw.arg in fn.params[:max(1, len(args.posonlyargs))] for kw in call.keywords)):
            return None
        bound = self.scanner._call_argument_bindings(fn, call)
        if len(bound) != len(call.args) + len(call.keywords) or sorted(i for i, _ in bound) != list(range(1, len(fn.params))):
            return None
        return {fn.params[i]: arg for i, arg in bound}

    @staticmethod
    def _key(sink: _MappingWrite, flow: _WriteFlow, bound: dict[str, ast.expr]) -> Optional[
        tuple[str, tuple[_StorageKeyPart, ...]]
    ]:
        parts: list[_StorageKeyPart] = []
        roots: set[str] = set()
        for item in sink.key:
            value = sink.flow.value(item)
            if isinstance(value, ast.Constant) and type(value.value) in (str, int):
                parts.append(value.value)
                continue
            path = sink.flow.path(value)
            if path is None or path[0] not in bound or any(root == path[0] for root, _ in sink.flow.attribute_writes):
                return None
            argument = flow.value(bound[path[0]])
            if not path[1] and isinstance(argument, ast.Constant) and type(argument.value) in (str, int):
                parts.append(argument.value)
                continue
            record = flow.path(argument)
            if (record is None or record[0] == flow.receiver or not (record[1] or path[1])
                    or any(root == record[0] for root, _ in flow.attribute_writes)):
                return None
            roots.add(record[0])
            parts.append(record[1] + path[1])
        if len(roots) == 1:
            return next(iter(roots)), tuple(parts)
        return None

    def collect(self) -> dict[_StorageSlot, list[_StoredEmission]]:
        shapes: dict[str, dict[ast.AST, ProducedShape]] = defaultdict(dict)
        for shape, (owner, node) in self.scanner._shape_nodes.items():
            if (not shape.unknown_note and all(field.value_node is not None for field in shape.fields)
                    and self.scanner.shape_consumers.get((shape.loc.path, shape.loc.line, shape.expression))):
                shapes[owner][node] = shape
        stored: dict[_StorageSlot, list[_StoredEmission]] = defaultdict(list)
        for owner, origins in shapes.items():
            flow = self._flow(owner)
            if flow.fn.node.decorator_list:
                continue
            for stmt in flow.statements:
                if not isinstance(stmt, ast.Expr) or not isinstance(call := stmt.value, ast.Call):
                    continue
                if not isinstance(call.func, ast.Attribute) or not any(
                    flow.value(arg) in origins for arg in (*call.args, *(kw.value for kw in call.keywords))
                ):
                    continue
                receiver = self._receiver_type(flow, call.func.value)
                if receiver is None:
                    continue
                key = f"{receiver}.{call.func.attr}"
                if key not in self.sinks:
                    self.sinks[key] = self._mapping_write(key)
                sink = self.sinks[key]
                if sink is None or (bound := self._arguments(sink.flow.fn, call)) is None:
                    continue
                identity = self._key(sink, flow, bound)
                if identity is None:
                    continue
                record, parts = identity
                for slot, parameter in sink.payload:
                    shape = origins.get(flow.value(bound[parameter]))
                    if shape is None:
                        continue
                    fields = [flow.path(item.value_node) for item in shape.fields if item.value_node is not None]
                    if any(path is None or path[0] != record or not path[1] for path in fields):
                        continue
                    site = _StoredEmission(shape, tuple(path[1] for path in fields if path is not None))
                    members = stored[key, parts, slot]
                    if site not in members:
                        members.append(site)
        return stored


_AUTHORITY_MAX_FILE_BYTES = 256 * 1024
_AUTHORITY_MAX_TOTAL_BYTES = 4 * 1024 * 1024
_AUTHORITY_MAX_FILES = 256
_AUTHORITY_MAX_RECORDS = 16384
_AUTHORITY_MAX_RECORD_LEN = 256
_AUTHORITY_MAX_STATES = 256
_AUTHORITY_MAX_STATE_PAIRS = 8192
_OTHER_CHAR = 1 << 128
_ALL_CHARS = (1 << 129) - 1
_ASCII_DIGITS = sum(1 << ord(ch) for ch in string.digits)


def _char_bit(code: int) -> int:
    return 1 << min(code, 128)


@dataclass(frozen=True, eq=False)
class _ByteLanguage:
    transitions: tuple[tuple[tuple[int, int], ...], ...]
    closures: tuple[frozenset[int], ...]
    end: int

    def matches(self, sample: str) -> bool:
        states = self.closures[0]
        for char in sample:
            bit = _char_bit(ord(char))
            states = frozenset(
                reachable
                for state in states
                for mask, target in self.transitions[state]
                if mask & bit
                for reachable in self.closures[target]
            )
            if not states:
                return False
        return self.end in states

    def disjoint(self, other: _ByteLanguage) -> Optional[bool]:
        todo = deque([(0, 0)])
        seen = {(0, 0)}
        while todo:
            left, right = todo.popleft()
            if (left, right) == (self.end, other.end):
                return False
            a, b = self.transitions[left], other.transitions[right]
            following = (
                [(dest, right) for mask, dest in a if not mask]
                + [(left, dest) for mask, dest in b if not mask]
                + [(i, j) for mask, i in a for other_mask, j in b if mask & other_mask]
            )
            for pair in following:
                if pair not in seen:
                    seen.add(pair)
                    todo.append(pair)
            if len(seen) > _AUTHORITY_MAX_STATE_PAIRS:
                return None
        return True


@lru_cache(maxsize=128)
def _authority_language(pattern: str, *, rendered: bool = False) -> Optional[_ByteLanguage]:
    if len(pattern) > 1024:
        return None
    edges: list[list[tuple[int, int]]] = [[], []]

    def state() -> int:
        if len(edges) >= _AUTHORITY_MAX_STATES:
            raise ValueError("authority automaton size limit")
        edges.append([])
        return len(edges) - 1

    def charset(parts: Iterable[tuple[object, object]]) -> int:
        mask = 0
        for op, value in parts:
            if op is sre_constants.LITERAL:
                mask |= _char_bit(value)
            elif op is sre_constants.RANGE:
                lo, hi = value
                mask |= sum(1 << i for i in range(min(lo, 128), min(hi, 128) + 1))
            elif op is sre_constants.CATEGORY and value is sre_constants.CATEGORY_DIGIT:
                mask |= _ASCII_DIGITS if flags & re.ASCII else _ASCII_DIGITS | _OTHER_CHAR
            else:
                raise ValueError("unsupported authority character class")
        return mask

    def emit(ops: Iterable[tuple[object, object]], start: int, end: int) -> None:
        for op, arg in ops:
            tail = state()
            if op in (sre_constants.LITERAL, sre_constants.IN):
                items = [(op, arg)] if op is sre_constants.LITERAL else arg
                edges[start].append((charset(items), tail))
            elif op is sre_constants.ANY and rendered:
                edges[start].append((_ALL_CHARS, tail))
            elif op is sre_constants.SUBPATTERN and not any(arg[1:3]):
                emit(arg[-1], start, tail)
            elif op is sre_constants.BRANCH:
                for branch in arg[1]:
                    head = state()
                    edges[start].append((0, head))
                    emit(branch, head, tail)
            elif op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT):
                minimum, maximum, body = arg
                for _ in range(minimum):
                    step = state()
                    emit(body, start, step)
                    start = step
                edges[start].append((0, tail))
                if maximum is sre_constants.MAXREPEAT:
                    head = state()
                    edges[start].append((0, head))
                    emit(body, head, start)
                else:
                    for _ in range(maximum - minimum):
                        step = state()
                        emit(body, start, step)
                        start = step
                        edges[start].append((0, tail))
            else:
                raise ValueError("unsupported authority regex opcode")
            start = tail
        edges[start].append((0, end))

    try:
        parsed = sre_parse.parse(pattern)
        flags = parsed.state.flags
        if flags & ~int(re.ASCII | re.UNICODE):
            return None
        ops = list(parsed)
        if ops and ops[0] in (
            (sre_constants.AT, sre_constants.AT_BEGINNING),
            (sre_constants.AT, sre_constants.AT_BEGINNING_STRING),
        ):
            ops.pop(0)
        if ops and ops[-1] in (
            (sre_constants.AT, sre_constants.AT_END),
            (sre_constants.AT, sre_constants.AT_END_STRING),
        ):
            ops.pop()
        emit(ops, 0, 1)
    except (ValueError, OverflowError, RecursionError, re.error):
        return None

    closures = []
    for start in range(len(edges)):
        pending = [start]
        closure = {start}
        while pending:
            for mask, dest in edges[pending.pop()]:
                if not mask and dest not in closure:
                    pending.append(dest)
                    closure.add(dest)
        closures.append(frozenset(closure))
    return _ByteLanguage(tuple(tuple(row) for row in edges), tuple(closures), 1)


_ENVELOPE_DOCS = (
    "MIGRATION.md", "SPEC.md", "WIRE_SPEC.md", "wire-spec.md", "docs/SPEC.md", "README.md",
)
_ENVELOPE_ORACLE = ".devin/oracle-decisions.json"
_ENVELOPE_MAX_DOC_BYTES = 32 * 1024
_ENVELOPE_MAX_CLASSES = 8
_ENVELOPE_MAX_WITNESS = 36
_ENVELOPE_MAX_STATES = 2048
_ENVELOPE_MAX_PROBES = 96
_ENVELOPE_PROBE_TIMEOUT = 2
_ENVELOPE_PROBE_MEMORY = 256 * 1024 * 1024
_ENVELOPE_MAX_SOURCE = 128 * 1024
_ENVELOPE_MODES = {"closed_exact", "open_extensible", "versioned_closed", "unknown"}
_ENVELOPE_SCOPE = re.compile(r"(?m)^ {0,3}(?:-[ \t]*)?Consumer:[ \t]*`([\w.]+)`[ \t]*\r?$")
_ENVELOPE_EXACT = re.compile(
    r"(?im)^ {0,3}(?:the )?(?:valid (?:archive )?inputs (?:are (?:exactly|only)|are limited to the following)\b"
    r"|valid (?:archive )?inputs are(?: the following)?[ \t]*:[ \t]*\r?$"
    r"|only the following (?:archive )?(?:input )?(?:classes|layouts|shapes) (?:are|may be) valid\b"
    r"|complete set of valid (?:archive )?inputs is\b)"
)
_ENVELOPE_OPEN = re.compile(
    r"(?im)^ {0,3}(?:the )?(?:format is (?:open[- ]ended|(?:explicitly )?extensible)\b"
    r"|additional (?:input )?(?:layouts|shapes|extensions) (?:are (?:allowed|supported)|may be accepted)\b"
    r"|unknown extensions are (?:ignored|allowed)\b)"
)
_ENVELOPE_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)")
_ENVELOPE_TRIPLE = re.compile(
    r"([A-Za-z0-9]+)([-|@/:;,])( *)([0-9]+)([-|@/:;,])(-?[0-9]+)\.([0-9]+)"
)


def _read_envelope_file(path: Path) -> str:
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            return ""
        with path.open("rb") as handle:
            raw = handle.read(_ENVELOPE_MAX_DOC_BYTES + 1)
        if len(raw) <= _ENVELOPE_MAX_DOC_BYTES:
            return raw.decode("utf-8-sig")
    except (OSError, UnicodeError):
        pass
    return ""


def read_envelope_documents(root: Path, *, include_oracle: bool = False) -> dict[str, str]:
    documents = {}
    root = root.resolve()
    for name in _ENVELOPE_DOCS + ((_ENVELOPE_ORACLE,) if include_oracle else ()):
        try:
            path = (root / name).resolve()
        except (OSError, RuntimeError):
            continue
        if path != root / name:
            continue
        if text := _read_envelope_file(path):
            documents[name] = text
    return documents


def read_envelope_oracle(root: Path, path: Path | None) -> str:
    if path is None:
        return ""
    try:
        path = path.resolve()
    except (OSError, RuntimeError):
        return ""
    return "" if path.is_relative_to(root) else _read_envelope_file(path)


@dataclass(frozen=True)
class _EnvelopeClause:
    id: str
    pattern: str
    line: int
    fields: tuple[str, ...] = ()
    separators: tuple[str, ...] = ()
    specs: tuple[str, ...] = ()


@dataclass(frozen=True)
class _EnvelopeAuthority:
    consumer: str
    mode: str
    id: str
    source: str
    line: int
    text: str
    clauses: tuple[_EnvelopeClause, ...] = ()
    required_rejection: str = "ValueError"
    effective_version: str = ""
    supporting_sources: tuple[tuple[str, str], ...] = ()

    def describe(self) -> dict[str, object]:
        return {
            "id": self.id,
            "location": f"{self.source}:{self.line}",
            "sha256": hashlib.sha256(self.text.encode("utf-8")).hexdigest(),
            "required_rejection": self.required_rejection,
            "effective_version": self.effective_version or None,
            "supporting_sources": [
                {"location": loc, "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
                for loc, text in self.supporting_sources
            ],
            "classes": [
                {"id": clause.id, "fullmatch": clause.pattern, "location": f"{self.source}:{clause.line}"}
                for clause in self.clauses
            ],
        }


def _envelope_oracle_authorities(text: str) -> Iterator[_EnvelopeAuthority]:
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        return
    decisions = document.get("decisions")
    if not isinstance(decisions, list) or len(decisions) > 32:
        return
    for entry in decisions:
        if not isinstance(entry, dict):
            continue
        consumer, mode, decision_id = (entry.get(key) for key in ("consumer", "closure_mode", "id"))
        if not all(isinstance(value, str) and value for value in (consumer, mode, decision_id)):
            continue
        rejection, version = entry.get("required_rejection", "ValueError"), entry.get("effective_version", "")
        raw = entry.get("classes", [])
        if (mode not in _ENVELOPE_MODES or rejection not in ("ValueError", "TypeError")
                or not isinstance(version, str) or mode == "versioned_closed" and not version
                or not isinstance(raw, list) or len(raw) > _ENVELOPE_MAX_CLASSES):
            continue
        if any(not isinstance(clause, dict) or not isinstance(clause.get("id"), str)
               or not isinstance(clause.get("fullmatch"), str) for clause in raw):
            continue
        if len({clause["id"] for clause in raw}) != len(raw):
            continue
        yield _EnvelopeAuthority(
            consumer, mode, decision_id, "oracle-decisions.json", 1, text,
            tuple(_EnvelopeClause(clause["id"], clause["fullmatch"], 1) for clause in raw),
            rejection, version,
        )


def _envelope_table(text: str, columns: tuple[str, ...], after: re.Match[str]) -> list[tuple[int, list[str]]]:
    lines = text.splitlines()

    def cells(line: str) -> list[str]:
        if line.startswith(("    ", "\t")):
            return []
        line = line.strip()
        if len(line) > 1200 or not line.startswith("|") or not line.endswith("|"):
            return []
        return [part.strip() for part in re.split(r"\|(?=(?:[^`]*`[^`]*`)*[^`]*$)", line[1:-1])]

    anchor = text.count("\n", 0, after.end())
    headers = [index for index, line in enumerate(lines) if tuple(part.lower() for part in cells(line)) == columns]
    if len(headers) != 1 or headers[0] + 1 >= len(lines):
        return []
    header = headers[0]
    if header <= anchor or any(line.lstrip().startswith(("#", "```", "~~~")) for line in lines[anchor + 1:header]):
        return []
    alignment = cells(lines[header + 1])
    if len(alignment) != len(columns) or not all(re.fullmatch(r":?-{3,}:?", cell) for cell in alignment):
        return []
    rows = []
    for index, line in enumerate(lines[header + 2:], header + 3):
        if not line.lstrip().startswith("|"):
            break
        row = cells(line)
        if len(row) != len(columns) or len(rows) >= _ENVELOPE_MAX_CLASSES or not all(row):
            return []
        rows.append((index, row))
    return rows


def _envelope_migration_table(
    source: str, text: str, prose: str, exact: re.Match[str], readme: str,
) -> _EnvelopeAuthority | None:
    layout = re.search(r"whole `(\w+)([@|/:;,])(\w+)([@|/:;,])(\w+)` frame layout", prose)
    if layout is None or not re.search(r"fill is\s+used only to reach the stated width", prose):
        return None
    tag, first, counter, second, decimal = layout.groups()
    domains = _envelope_prose(readme)
    tag_domain = re.search(rf"`{tag}` \(two uppercase ASCII\s+letters followed by one ASCII digit\)", domains)
    if (f"`{tag}{first}{counter}{second}{decimal}`" not in domains or tag_domain is None
            or not re.search(rf"`{counter}` \(unsigned \d+-bit", domains)
            or not re.search(r"whole part uses ordinary decimal notation with an optional minus sign", domains)):
        return None
    names = re.findall(r"`(\w+)` and `format_\w+` read and write single frames", domains)
    modules = re.findall(r"at both `([\w.]+)` and `\1\.codec`", prose)
    if len(names) != 1 or len(modules) != 1:
        return None
    clauses = []
    for line, (label, counter_field, fraction) in _envelope_table(
        prose, ("partner layout", f"{counter} field", f"{decimal} fraction"), exact,
    ):
        fill = re.fullmatch(
            rf"Decimal {counter}, left-filled with ASCII (zeroes|zeros|spaces) to a minimum of ([1-9]) columns",
            counter_field,
        )
        precision = re.fullmatch(r"Exactly ([1-9]) digits?", fraction)
        if not fill or not precision:
            return None
        width = int(fill[2])
        if fill[1] == "spaces":
            prefixes = [rf" {{{width - 1}}}[0-9]"]
            prefixes.extend(rf" {{{width - n}}}[1-9][0-9]{{{n - 1}}}" for n in range(2, width))
            prefixes.append(rf"[1-9][0-9]{{{width - 1},}}")
        else:
            prefixes = [rf"[0-9]{{{width}}}", rf"[1-9][0-9]{{{width},}}"]
        tick = "|".join(prefixes)
        pattern = rf"[A-Z]{{2}}[0-9]{re.escape(first)}(?:{tick}){re.escape(second)}-?(?:0|[1-9][0-9]*)\.[0-9]{{{precision[1]}}}"
        tick_spec = f"0{width}d" if fill[1] != "spaces" else f"{width}d"
        clauses.append(_EnvelopeClause(
            label, pattern, line, (tag, counter, decimal), (first, second), ("", tick_spec, f".{precision[1]}f"),
        ))
    if not clauses:
        return None
    readme_line = readme.count("\n", 0, tag_domain.start()) + 1
    return _EnvelopeAuthority(
        f"{modules[0]}.codec.{names[0]}", "closed_exact", text.splitlines()[0].removeprefix("# ").strip(), source,
        text.count("\n", 0, exact.start()) + 1, text, tuple(clauses),
        supporting_sources=((f"README.md:{readme_line}", readme),),
    )


def _envelope_prose(text: str) -> str:
    prose = []
    marker = ""
    for line in text.splitlines(keepends=True):
        fence = _ENVELOPE_FENCE.match(line)
        if not marker and not fence:
            prose.append(line)
            continue
        if not marker:
            marker = fence[1]
        elif fence and fence[1].startswith(marker) and not fence[2].strip():
            marker = ""
        width = len(line.rstrip("\r\n"))
        prose.append(" " * width + line[width:])
    return "".join(prose)


def _envelope_authorities(scanner: ContractScanner) -> dict[str, list[_EnvelopeAuthority]]:
    documents = scanner.envelope_documents
    by_consumer: dict[str, list[_EnvelopeAuthority]] = defaultdict(list)
    for source in _ENVELOPE_DOCS:
        if not (text := documents.get(source)):
            continue
        prose = _envelope_prose(text)
        scopes = _ENVELOPE_SCOPE.findall(prose)
        exact, extensible = _ENVELOPE_EXACT.search(prose), _ENVELOPE_OPEN.search(prose)
        if len(scopes) == 1 and extensible:
            authority = _EnvelopeAuthority(
                scopes[0], "open_extensible", source, source, text.count("\n", 0, extensible.start()) + 1, text,
            )
        elif len(scopes) == 1 and exact:
            rows = _envelope_table(prose, ("class", "fullmatch regex"), exact)
            if not rows or any(not re.fullmatch(r"`[^`]+`", row[1]) for _, row in rows):
                continue
            clauses = tuple(_EnvelopeClause(row[0], row[1][1:-1], line) for line, row in rows)
            authority = _EnvelopeAuthority(
                scopes[0], "closed_exact", source, source, text.count("\n", 0, exact.start()) + 1, text, clauses,
            )
        elif source == "MIGRATION.md" and not scopes and exact and not extensible:
            authority = _envelope_migration_table(source, text, prose, exact, documents.get("README.md", ""))
        else:
            continue
        if authority:
            by_consumer[authority.consumer].append(authority)
    oracle = scanner.envelope_oracle or documents.get(_ENVELOPE_ORACLE, "")
    decisions: dict[str, list[_EnvelopeAuthority]] = defaultdict(list)
    for authority in _envelope_oracle_authorities(oracle):
        decisions[authority.consumer].append(authority)
    by_consumer.update(decisions)
    return by_consumer


class _UnmodeledEnvelope(BaseException):
    pass


_ENVELOPE_ERRORS = (ValueError, TypeError, OverflowError, IndexError, KeyError)
ENVELOPE_CONFIRMED_REJECTIONS = {"ValueError", "TypeError", "discarded"}
_ENVELOPE_REJECTIONS = {kind.__name__ for kind in _ENVELOPE_ERRORS} | {"discarded"}
_PROBE_IMPORTS = {
    "__future__": {"annotations"}, "dataclasses": {"dataclass"}, "functools": {"cache", "lru_cache"},
    "math": {"isfinite"}, "re": {"compile", "fullmatch", "match", "split"}, "typing": {"Optional", "Union"},
}
_PROBE_ATTRIBUTES = {
    str: {"split", "rsplit", "strip", "lstrip", "rstrip", "partition", "rpartition", "startswith", "endswith"},
    re.Pattern: {"fullmatch", "match", "split"},
    re.Match: {"groups", "group", "groupdict"},
}


class _EnvelopeProbeCode(ast.NodeTransformer):
    """Admit a pure Python subset and mediate attribute reads before compiling."""

    allowed = (
        ast.Module, ast.Import, ast.ImportFrom, ast.alias, ast.FunctionDef, ast.arguments, ast.arg, ast.ClassDef,
        ast.Assign, ast.AnnAssign, ast.Expr, ast.Return, ast.If, ast.IfExp, ast.For, ast.While, ast.Try,
        ast.ExceptHandler, ast.Raise, ast.Break, ast.Continue, ast.Pass, ast.Name, ast.Constant, ast.Tuple,
        ast.List, ast.Dict, ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.Call, ast.keyword, ast.Subscript,
        ast.Slice, ast.JoinedStr, ast.FormattedValue, ast.Load, ast.Store, ast.operator, ast.unaryop, ast.boolop, ast.cmpop,
    )

    def generic_visit(self, node):
        if not isinstance(node, self.allowed):
            raise _UnmodeledEnvelope
        for attr in ("id", "name", "arg", "asname"):
            name = getattr(node, attr, None)
            if isinstance(name, str) and name.startswith("__") and name not in {"__all__", "__future__"}:
                raise _UnmodeledEnvelope
        return super().generic_visit(node)

    def visit_Import(self, node):
        if any(alias.name not in _PROBE_IMPORTS for alias in node.names):
            raise _UnmodeledEnvelope
        return self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.level or not {alias.name for alias in node.names} <= _PROBE_IMPORTS.get(node.module, set()):
            raise _UnmodeledEnvelope
        return self.generic_visit(node)

    def visit_Attribute(self, node):
        if not isinstance(node.ctx, ast.Load) or node.attr.startswith("__"):
            raise _UnmodeledEnvelope
        return ast.copy_location(ast.Call(ast.Name("__probe_attr", ast.Load()),
                                          [self.visit(node.value), ast.Constant(node.attr)], []), node)

    def visit_ClassDef(self, node):
        def field(stmt):
            return (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
                    and not stmt.target.id.startswith("__") and stmt.value is None
                    and isinstance(stmt.annotation, ast.Name) and stmt.annotation.id in {"int", "float", "bool", "str"})

        payload = [stmt for stmt in node.body
                   if not isinstance(stmt, ast.Pass)
                   and not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                            and isinstance(stmt.value.value, str))]
        record = not node.bases and len(node.decorator_list) == 1 and payload and all(map(field, payload))
        exception = (not payload and not node.decorator_list and len(node.bases) == 1
                     and isinstance(node.bases[0], ast.Name) and node.bases[0].id in {"ValueError", "TypeError"})
        if node.keywords or not (record or exception):
            raise _UnmodeledEnvelope
        return self.generic_visit(node)

    def visit_Subscript(self, node):
        if not isinstance(node.ctx, ast.Load):
            raise _UnmodeledEnvelope
        return self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.type is None:
            raise _UnmodeledEnvelope
        return self.generic_visit(node)


def _limit_probe_memory():
    if sys.platform == "darwin":
        # macOS counts the shared dyld cache toward RLIMIT_AS, so the probe worker cannot start under a small cap.
        return
    if os.name != "nt":
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        limit = min(n for n in (_ENVELOPE_PROBE_MEMORY, soft, hard) if n != resource.RLIM_INFINITY)
        resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
        return

    import ctypes
    from ctypes import wintypes

    class BasicLimit(ctypes.Structure):
        _fields_ = [
            ("process_time", ctypes.c_longlong), ("job_time", ctypes.c_longlong), ("flags", wintypes.DWORD),
            ("min_ws", ctypes.c_size_t), ("max_ws", ctypes.c_size_t), ("active_processes", wintypes.DWORD),
            ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD), ("schedule", wintypes.DWORD),
        ]

    class ExtendedLimit(ctypes.Structure):
        _fields_ = [
            ("basic", BasicLimit), ("io_counters", ctypes.c_ulonglong * 6), ("process_memory", ctypes.c_size_t),
            ("job_memory", ctypes.c_size_t), ("peak_process", ctypes.c_size_t), ("peak_job", ctypes.c_size_t),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
    kernel.CreateJobObjectW.restype = kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    kernel.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        limits = ExtendedLimit(process_memory=_ENVELOPE_PROBE_MEMORY)
        limits.basic.flags = 0x100
        if (not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
                or not kernel.AssignProcessToJobObject(job, kernel.GetCurrentProcess())):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.CloseHandle(job)


def _envelope_probe_worker() -> int:
    source, consumer, samples = json.load(sys.stdin)
    _limit_probe_memory()
    modules = {name: __import__(name) for name in _PROBE_IMPORTS}
    denied = False

    def unsupported():
        nonlocal denied
        denied = True
        raise _UnmodeledEnvelope

    def imports(name, _globals=None, _locals=None, fromlist=(), level=0):
        if level or name not in modules or not set(fromlist or ()) <= _PROBE_IMPORTS[name]:
            unsupported()
        return modules[name]

    def checked_type(*args, **kwargs):
        if len(args) != 1 or kwargs:
            unsupported()
        kind = type(args[0])
        if kind in {int, float, bool, str, tuple, list, dict, type(None)}:
            return kind
        unsupported()

    def audit(event, _args):
        if event == "open" or event.startswith(("socket.", "subprocess.", "ctypes.", "os.", "winreg.")):
            unsupported()

    try:
        tree = _EnvelopeProbeCode().visit(ast.parse(source))
        code = compile(ast.fix_missing_locations(tree), "<contract-probe>", "exec", dont_inherit=True)
    except (_UnmodeledEnvelope, SyntaxError, RecursionError, ValueError):
        return 1
    sys.addaudithook(audit)
    cache_wrapper = type(lru_cache(lambda: None))
    builtins = {v.__name__: v for v in (*_ENVELOPE_ERRORS, Exception, int, float, str, bool, len, isinstance)}
    builtins.update(__build_class__=__build_class__, __import__=imports, type=checked_type)
    record_fields: dict[type, set[str]] = {}

    def attribute(*args, **kwargs):
        if len(args) not in (2, 3) or kwargs:
            unsupported()
        value, name = args[:2]
        if type(name) is not str or name.startswith("__"):
            unsupported()
        kind = type(value)
        allowed = (_PROBE_IMPORTS.get(value.__name__, ()) if kind is types.ModuleType
                   else _PROBE_ATTRIBUTES.get(kind, record_fields.get(kind, ())))
        if name not in allowed:
            unsupported()
        return getattr(value, name, *args[2:])

    class ProbeBuiltins(dict):
        def __missing__(self, _name):
            unsupported()

    name = "_contract_probe_subject"

    def probe(sample):
        nonlocal denied
        denied = False
        record_fields.clear()
        subject = types.ModuleType(name)
        sys.modules[name] = subject
        namespace = subject.__dict__
        namespace.update(__builtins__=ProbeBuiltins(builtins, getattr=attribute), __probe_attr=attribute)
        try:
            exec(code, namespace)
            for value in namespace.values():
                if type(value) is type and value.__module__ == name:
                    record_fields[value] = set(getattr(value, "__dataclass_fields__", ()))
            function = namespace[consumer]
            if not (inspect.isfunction(function) or type(function) is cache_wrapper):
                return "unknown"
            inspect.signature(function).bind(sample)
        except (_UnmodeledEnvelope, Exception):
            return "unknown"
        try:
            value = function(sample)
        except _ENVELOPE_ERRORS as exc:
            return "unknown" if denied else next(kind.__name__ for kind in _ENVELOPE_ERRORS if isinstance(exc, kind))
        except (_UnmodeledEnvelope, Exception):
            return "unknown"
        if denied:
            return "unknown"
        if type(value) is re.Match or record_fields.get(type(value)) or (
            type(value) is tuple and value and all(type(item) in (str, int, float) for item in value)
        ):
            return "accepted"
        return "discarded" if value is None else "unknown"

    print(json.dumps([probe(sample) for sample in samples]))
    return 0


def _probe_envelope(scanner: ContractScanner, fn: FunctionInfo | None, samples: Iterable[str]) -> dict[str, str]:
    witnesses = tuple(dict.fromkeys(samples))
    if not witnesses:
        return {}
    unknown = dict.fromkeys(witnesses, "unknown")
    if fn is None or fn.parent_class is not None or not isinstance(fn.node, ast.FunctionDef):
        return unknown
    try:
        source = ast.unparse(scanner.modules[fn.module].tree)
        if len(source.encode("utf-8")) > _ENVELOPE_MAX_SOURCE:
            return unknown
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--envelope-probe-worker"],
            input=json.dumps((source, fn.name, witnesses)), capture_output=True, encoding="utf-8",
            cwd=str(Path(sys.executable).parent), env={"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" else {},
            timeout=_ENVELOPE_PROBE_TIMEOUT, check=True,
        )
        outcomes = json.loads(proc.stdout)
        if (isinstance(outcomes, list) and len(outcomes) == len(witnesses)
                and all(isinstance(item, str) and item in _ENVELOPE_REJECTIONS | {"accepted", "unknown"}
                        for item in outcomes)):
            return dict(zip(witnesses, outcomes))
    except (OSError, KeyError, ValueError, RecursionError, subprocess.SubprocessError):
        pass
    return unknown


@lru_cache(maxsize=2048)
def _envelope_steps(language: _ByteLanguage, states: frozenset[int]) -> dict[str, frozenset[int]]:
    chars: dict[str, set[int]] = defaultdict(set)
    ascii_printable = (1 << 127) - (1 << 32)
    for state in states:
        for mask, target in language.transitions[state]:
            mask &= ascii_printable
            while mask:
                bit = mask & -mask
                chars[chr(bit.bit_length() - 1)].update(language.closures[target])
                mask ^= bit
    return {char: frozenset(targets) for char, targets in chars.items()}


def _envelope_witnesses(
    language: _ByteLanguage, sanctioned: tuple[_ByteLanguage, ...] = (),
) -> Iterator[str]:
    languages = (language, *sanctioned)
    initial = tuple(model.closures[0] for model in languages)
    queue = deque([(initial, "")])
    seen = {initial}
    empty: frozenset[int] = frozenset()
    while queue:
        states, text = queue.popleft()
        if language.end in states[0] and not any(
            model.end in current for model, current in zip(sanctioned, states[1:])
        ):
            yield text
        if len(text) >= _ENVELOPE_MAX_WITNESS:
            continue
        choices = [_envelope_steps(model, state) for model, state in zip(languages, states)]
        for char in sorted(choices[0]):
            target = tuple(step.get(char, empty) for step in choices)
            if target not in seen and len(seen) < _ENVELOPE_MAX_STATES:
                seen.add(target)
                queue.append((target, text + char))


def _envelope_mutations(sample: str) -> Iterator[str]:
    if match := _ENVELOPE_TRIPLE.fullmatch(sample):
        tag, first, _, digits, second, integer, fraction = match.groups()
        tick = str(int(digits))
        for precision in range(1, max(8, len(fraction)) + 1):
            yield f"{tag}{first}{tick}{second}{integer}.{'0' * precision}"
    yield from (sample + "x", sample + "0", " " + sample, sample + " ", sample[:-1])
    if match:
        for precision in range(1, max(8, len(fraction)) + 1):
            decimal = f"{integer}.{'0' * precision}"
            for width in range(1, 11):
                for field in dict.fromkeys(("7".zfill(width), "7".rjust(width), "7" * width)):
                    yield f"{tag}{first}{field}{second}{decimal}"


def _envelope_class(sample: str, pattern: str) -> tuple[tuple[object, ...], str]:
    if match := _ENVELOPE_TRIPLE.fullmatch(sample):
        _, first, spaces, digits, second, _, fraction = match.groups()
        fill = "space-padded" if spaces else "zero-padded" if len(digits) > 1 and digits.startswith("0") else "unpadded"
        return (first, second, fill, len(fraction)), (
            f"{fill} counter, width {len(spaces) + len(digits)}, {len(fraction)} fractional digit(s)"
        )
    return (pattern,), f"fullmatch branch of {pattern!r}"


def _envelope_routes(scanner: ContractScanner) -> dict[tuple[str, int], dict[str, Loc]]:
    routes = {
        key: {use.grammar.pattern: use.grammar.loc for use in uses}
        for key, uses in scanner.grammars.items()
    }
    for fn in scanner.functions.values():
        if fn.parent_class is not None or len(fn.params) != 1:
            continue
        for loop in fn.node.body:
            if (not isinstance(loop, ast.For) or not isinstance(loop.target, ast.Name)
                    or not isinstance(loop.iter, ast.Tuple) or len(loop.iter.elts) > 16):
                continue
            # Calls inside nested functions or lambdas within the loop do not
            # execute as part of the loop body and cannot qualify a route.
            bodies = iter_scope_nodes(loop.body)
            if not any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                       and isinstance(node.func.value, ast.Name) and node.func.value.id == loop.target.id
                       and node.func.attr == "fullmatch" and not node.keywords and len(node.args) == 1
                       and isinstance(node.args[0], ast.Name) and node.args[0].id == fn.params[0]
                       for node in bodies):
                continue
            for member in loop.iter.elts:
                if isinstance(member, ast.Name):
                    definition = scanner._lookup_regex_pattern(scanner.modules[fn.module], member.id, {})
                    if definition is not None:
                        pattern, loc = definition
                        routes.setdefault((fn.key, 0), {}).setdefault(pattern, loc)
    return routes


def _baseline_envelope_patterns(scanner: ContractScanner, fn: FunctionInfo) -> Iterator[str]:
    if scanner.authority_baseline is None:
        return
    path = scanner.authority_baseline / scanner.modules[fn.module].path.relative_to(scanner.root)
    try:
        if path.resolve() != path or not (source := _read_envelope_file(path)):
            return
        tree = ast.parse(source, filename=str(path))
    except (OSError, RuntimeError, SyntaxError, ValueError):
        return
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and node.args and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "re"
                and node.func.attr in {"compile", "match", "fullmatch"}
                and (pattern := constant_string(node.args[0])) is not None):
            yield pattern


def _envelope_suspects(
    scanner: ContractScanner, fn: FunctionInfo, patterns: dict[str, Loc],
    sanctioned: tuple[_ByteLanguage, ...], controls: list[str],
) -> dict[str, tuple[str, Loc]]:
    models = [(model, pattern, loc) for pattern, loc in list(patterns.items())[:16]
              if (model := _authority_language(pattern)) is not None]
    candidates: dict[str, tuple[str, Loc]] = {}

    def add(sample, pattern=None, loc=None):
        if (sample in candidates or len(sample) > _ENVELOPE_MAX_WITNESS
                or any(permit.matches(sample) for permit in sanctioned)):
            return
        if loc is None:
            pattern, loc = next(((regex, site) for model, regex, site in models if model.matches(sample)),
                                ("baseline grammar mutation", fn.loc))
        candidates[sample] = (pattern, loc)

    for model, pattern, loc in models:
        for sample in islice(_envelope_witnesses(model, sanctioned), 8):
            add(sample, pattern, loc)
        if len(candidates) >= _ENVELOPE_MAX_PROBES // 4:
            break
    for pattern in islice(dict.fromkeys(_baseline_envelope_patterns(scanner, fn)), 8):
        if model := _authority_language(pattern):
            for sample in islice(_envelope_witnesses(model, sanctioned), 3):
                add(sample)
    mutations = [_envelope_mutations(sample) for sample in controls]
    for row in zip_longest(*mutations):
        for sample in row:
            if len(candidates) >= _ENVELOPE_MAX_PROBES:
                return candidates
            if sample is not None:
                add(sample)
    return candidates


def _scan_envelope_grammar(
    scanner: ContractScanner, fn: FunctionInfo, parameter: str, patterns: dict[str, Loc],
    authorities: list[_EnvelopeAuthority], tracked: list[str],
) -> dict[str, str]:
    scope = {"consumer": fn.key, "location": fn.loc.rel(scanner.root), "parameter": parameter}
    authority = authorities[0] if len(authorities) == 1 else None
    mode = authority.mode if authority else "unknown"
    languages = [_authority_language(clause.pattern) for clause in authority.clauses] if authority else []
    grammar = {**scope, "closure_mode": mode, "authority": authority.describe() if authority else None, "controls": []}
    scanner.envelopes.append(grammar)
    scope["closure_mode"] = mode
    if authority is None or mode == "unknown":
        scanner.envelope_findings.append({
            **scope, "kind": "UNKNOWN_CLOSURE", "blocking": False,
            "reason": "No unambiguous, supported exhaustive authority for this input grammar.",
            "remediation": "Confirm or escalate closure with the contract owner; production samples alone do not establish it.",
        })
        return _probe_envelope(scanner, fn, tracked)
    if mode != "closed_exact":
        return _probe_envelope(scanner, fn, tracked)
    findings = scanner.envelope_findings
    evidence = {"authority_id": authority.id, "authority_location": f"{authority.source}:{authority.line}",
                "authority_sha256": grammar["authority"]["sha256"]}

    def unverified(reason):
        findings.append({
            **scope, **evidence, "kind": "UNKNOWN_ACCEPTANCE", "blocking": True,
            "grammar_location": fn.loc.rel(scanner.root), "reason": reason,
            "remediation": "Make the consumer probeable or obtain a trusted authority decision; "
                           "an inconclusive probe does not establish rejection.",
        })

    if not languages or any(model is None for model in languages):
        unverified("The closed authority has no supported exhaustive grammar for qualifying probes.")
        return _probe_envelope(scanner, fn, tracked)
    sanctioned = tuple(model for model in languages if model is not None)
    controls = [next(_envelope_witnesses(model), None) for model in sanctioned]
    witnesses = [sample for sample in controls if sample is not None]
    suspects = _envelope_suspects(scanner, fn, patterns, sanctioned, witnesses)
    outcomes = _probe_envelope(scanner, fn, (*tracked, *witnesses, *suspects))
    reverse = grammar["controls"]
    for clause, sample in zip(authority.clauses, controls):
        result = outcomes.get(sample, "unknown")
        reverse.append({"id": clause.id, "witness": sample, "outcome": result})
        if result in _ENVELOPE_REJECTIONS:
            _, label = _envelope_class(sample, clause.pattern)
            findings.append({
                **scope, **evidence, "kind": "REJECTED_SANCTIONED_WITNESS", "blocking": False,
                "witness": sample, "witness_class": label,
                "reason": f"Reverse probe for sanctioned class {clause.id!r} did not produce a parsed value ({result}).",
            })
    reported: set[tuple[object, ...]] = set()
    for sample, (pattern, loc) in suspects.items():
        key, label = _envelope_class(sample, pattern)
        if outcomes[sample] != "accepted" or key in reported:
            continue
        if len(reported) >= 6:
            break
        reported.add(key)
        findings.append({
            **scope, **evidence, "kind": "DEAD_ACCEPTANCE", "blocking": True,
            "witness": sample, "witness_class": label, "grammar_location": loc.rel(scanner.root),
            "reason": "A concrete probe produced a parsed value outside every sanctioned input class.",
            "remediation": f"Narrow the input grammar to the sanctioned union and reject this class with "
                           f"{authority.required_rejection} before producing a value; add a rejection regression test.",
        })
    if (any(control["outcome"] == "unknown" for control in reverse)
            or any(outcomes[sample] not in ENVELOPE_CONFIRMED_REJECTIONS | {"accepted"} for sample in suspects)
            or any(_authority_language(pattern) is None for pattern in patterns)):
        unverified("At least one acceptance path or witness could not be verified by the constrained probe.")
    return outcomes


def _scan_envelopes(scanner: ContractScanner) -> None:
    authorities = _envelope_authorities(scanner)
    routes = _envelope_routes(scanner)
    tracked = scanner.tracked_envelope_witnesses
    targets = set(routes)
    targets.update((key, 0) for key in authorities.keys() | tracked.keys() if key in scanner.functions)
    reprobes = {}
    for key, index in sorted(targets):
        fn = scanner.functions[key]
        outcomes = _scan_envelope_grammar(
            scanner, fn, fn.params[index] if index < len(fn.params) else "", routes.get((key, index), {}),
            authorities.get(key, []) if index == 0 else [], tracked.get(key, []) if index == 0 else [],
        )
        if index == 0:
            reprobes[key] = outcomes
    scanner.envelope_reprobes.extend(
        {"consumer": key, "witness": sample, "outcome": reprobes.get(key, {}).get(sample, "unknown")}
        for key, samples in tracked.items() for sample in dict.fromkeys(samples)
    )
    _scan_envelope_multiplicity(scanner, authorities)


def _envelope_guard(scanner: ContractScanner, fn: FunctionInfo, stmt: ast.stmt, record: str) -> str | None:
    if (isinstance(stmt, ast.Expr) and isinstance(call := stmt.value, ast.Call) and not call.keywords
            and len(call.args) == 1 and isinstance(arg := call.args[0], ast.Name) and arg.id == record):
        return scanner._resolve_call_function(fn, call.func)
    return None


def _envelope_emitter_clause(
    scanner: ContractScanner, shape: ProducedShape, guard: str, clauses: tuple[_EnvelopeClause, ...],
) -> _EnvelopeClause | None:
    if shape.unknown_note or shape not in scanner._shape_nodes:
        return None
    owner, origin = scanner._shape_nodes[shape]
    fn = scanner.functions[owner]
    body = fn.node.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    if (len(fn.params) != 1 or len(body) != 2 or not isinstance(body[1], ast.Return)
            or body[1].value is not origin or _envelope_guard(scanner, fn, body[0], fn.params[0]) != guard):
        return None
    for clause in clauses:
        first, second = clause.separators
        if (shape.parts == (("field", 0), ("lit", first), ("field", 1), ("lit", second), ("field", 2))
                and tuple(field.expr for field in shape.fields) == tuple(f"{fn.params[0]}.{name}" for name in clause.fields)
                and tuple(field.spec for field in shape.fields) == clause.specs):
            return clause
    return None


def _scan_envelope_multiplicity(scanner: ContractScanner, authorities: dict[str, list[_EnvelopeAuthority]]) -> None:
    blocked = {item["consumer"] for item in scanner.envelope_findings if item["blocking"]}
    for envelope in scanner.envelopes:
        key = envelope["consumer"]
        available = authorities.get(key, [])
        if (len(available) != 1 or key in blocked or envelope["closure_mode"] != "closed_exact"
                or not envelope["controls"] or any(control["outcome"] != "accepted" for control in envelope["controls"])):
            continue
        authority, = available
        if not all(clause.fields for clause in authority.clauses):
            continue
        fn = scanner.functions[key]
        body = fn.node.body
        if (len(body) < 2 or not isinstance(body[-1], ast.Return) or not isinstance(body[-1].value, ast.Name)
                or not (guard := _envelope_guard(scanner, fn, body[-2], body[-1].value.id))):
            continue
        for group in scanner.producer_inconsistencies:
            if group.consumer_family and tuple(group.consumer_family) != (key,):
                continue
            support = [_envelope_emitter_clause(scanner, shape, guard, authority.clauses) for shape in group.members]
            if any(clause is None for clause in support):
                continue
            described = authority.describe()
            scanner._group_envelope_sanctions[group] = {
                "consumer": key,
                "sources": [{"location": described["location"], "sha256": described["sha256"]},
                            *described["supporting_sources"]],
                "citations": sorted({f"{authority.source}:{clause.line}" for clause in support}),
            }


def _authority_field_pattern(field: ProducedField, *, narrow_freeform_strings: bool) -> Optional[str]:
    if field.kind in {"string", "unknown"} and field.spec in {"", "s"}:
        return "[A-Za-z0-9_]+" if narrow_freeform_strings else ".*"
    signs = {"plus": ("+", "-"), "space": (" ", "-")}.get(field.sign, ("", "-"))
    terms = []
    if re.fullmatch(r"[+\- ]?(?:0[1-9][0-9]?)?d", field.spec):
        for sign in signs:
            width = max(1, (field.width or 1) - len(sign))
            body = [rf"[1-9][0-9]{{{width - 1},}}"]
            if sign == "-":
                body.extend(
                    rf"0{{{pad}}}[1-9][0-9]{{{width - pad - 1}}}" for pad in range(1, width)
                )
            else:
                body.append(rf"0[0-9]{{{width - 1}}}")
            terms.append(re.escape(sign) + "(?:" + "|".join(body) + ")")
    elif re.fullmatch(r"[+\- ]?(?:\.[0-9]{1,2})?[fF]", field.spec):
        precision = 6 if field.precision is None else field.precision
        fraction = rf"\.[0-9]{{{precision}}}" if precision else ""
        special = "INF|NAN" if field.type_char == "F" else "inf|nan"
        terms = [re.escape(sign) + rf"(?:(?:0|[1-9][0-9]*){fraction}|{special})" for sign in signs]
    return "(?:" + "|".join(terms) + ")" if terms else None


@lru_cache(maxsize=128)
def _authority_producer_language(shape: ProducedShape, *, narrow_freeform_strings: bool = False) -> Optional[_ByteLanguage]:
    if shape.constant is not None:
        return _authority_language(re.escape(shape.constant), rendered=True)
    if not shape.parts or shape.unknown_note:
        return None
    parts = []
    for kind, value in shape.parts:
        pattern = re.escape(str(value)) if kind == "lit" else _authority_field_pattern(shape.fields[int(value)], narrow_freeform_strings=narrow_freeform_strings)
        if pattern is None:
            return None
        parts.append(pattern)
    return _authority_language("".join(parts), rendered=True)


_AUTHORITY_DATA_SUFFIXES = {".json", ".jsonl", ".ndjson", ".csv", ".tsv", ".txt", ".wire", ".dat"}
_AUTHORITY_PIN_WORDS = {"expected", "golden", "pinned", "snapshot"}
_AUTHORITY_NEGATIVE_WORDS = {"bad", "error", "invalid", "malformed", "mock", "negative", "reject", "rejected"}
_AUTHORITY_LABELS = {"archive", "compat", "compatibility", "external", "legacy", "wire"}
_AUTHORITY_EXCLUDED_DIRS = {"__pycache__", "hidden", "node_modules", "oracle", "vendor", "venv", "site-packages"}
_JSON_LEXEMES = re.compile(r'"(?:[^"\\\x00-\x1f]|\\.)*"|[{}\[\],]')
_JSON_KEY_END = re.compile(r"\s*:")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NAME_WORD = re.compile(r"[a-z0-9]+")


def _authority_words(text: str) -> set[str]:
    aliases = {"entries": "entry", "ids": "id", "prefixes": "prefix"}
    return {
        aliases.get(word, word.removesuffix("s") if len(word) > 3 and not word.endswith("ss") else word)
        for word in _NAME_WORD.findall(_CAMEL_BOUNDARY.sub(" ", text).lower())
    }


@dataclass(frozen=True)
class _AuthorityRecord:
    loc: Loc
    value: str
    labels: frozenset[str]


@dataclass(frozen=True)
class _AuthorityDoc:
    loc: Loc
    scope: Path
    text: str


def _json_authority_records(text: str, line: int) -> Iterator[tuple[int, str, str]]:
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return
    scopes: list[str] = []
    key = ""
    offset = 0
    for token in _JSON_LEXEMES.finditer(text):
        line += text.count("\n", offset, token.start())
        offset = token.end()
        piece = token[0]
        if piece in ("{", "["):
            scopes.append(key)
            key = ""
        elif piece in ("}", "]"):
            scopes.pop()
            key = ""
        elif piece == ",":
            key = ""
        elif _JSON_KEY_END.match(text, offset):
            key = json.loads(piece)
        elif "\\" not in piece:
            yield line, piece[1:-1], " ".join([*scopes, key])


def _authority_records(text: str, suffix: str) -> Iterator[tuple[int, str, str]]:
    if suffix == ".json":
        yield from _json_authority_records(text, 1)
        return
    delimiter = {".csv": ",", ".tsv": "\t"}.get(suffix)
    headers: list[str] = []
    for line, raw in enumerate(text.split("\n"), 1):
        raw = raw.removesuffix("\r")
        if suffix in {".jsonl", ".ndjson"}:
            yield from _json_authority_records(raw, line)
        elif delimiter is None:
            yield line, raw, ""
        else:
            try:
                row = next(csv.reader([raw], delimiter=delimiter, strict=True))
            except csv.Error:
                continue
            if line == 1 and row and all(re.fullmatch(r"\w+", name, re.ASCII) for name in row):
                headers = row
                continue
            if len(row) > 1:
                yield line, raw, ""
            for index, value in enumerate(row):
                if value in raw and '"' not in value:
                    yield line, value, headers[index] if index < len(headers) else ""


def _local_scan_path(path: Path, expected_type) -> Optional[os.stat_result]:
    try:
        info = path.lstat()
    except OSError:
        return None
    attr = getattr(info, "st_file_attributes", 0)
    if attr & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
        return None
    return info if expected_type(info.st_mode) else None


def _authority_walk(root: Path, *, family: bool = False) -> Iterator[tuple[Path, bool, os.stat_result]]:
    for parent, dirs, files in os.walk(root):
        folder = Path(parent)
        dirs[:] = [
            name for name in sorted(dirs)
            if not name.startswith(".") and name.lower() not in _AUTHORITY_EXCLUDED_DIRS
            and (family or not is_test_path(folder / name, root))
            and (not family or name.lower() != "reference") and _local_scan_path(folder / name, stat.S_ISDIR) is not None
        ]
        for name in sorted(files):
            if name.startswith("."):
                continue
            path = folder / name
            test = is_test_path(path, root)
            if test and not family:
                continue
            suffix = path.suffix.lower()
            parents = path.relative_to(root).parts[:-1]
            is_doc = suffix in {".md", ".rst"} and (
                name.lower().startswith("readme") or any(part.lower() in {"doc", "docs"} for part in parents)
                or family and not parents and path.stem.upper() in {"CONTRACT", "FEATURE", "IDS", "LEGACY", "SPEC", "TIME-RULES"}
            )
            if is_doc or suffix in _AUTHORITY_DATA_SUFFIXES or family and test and suffix == ".py":
                info = _local_scan_path(path, stat.S_ISREG)
                if info is not None:
                    yield path, is_doc, info


def _read_authority_files(
    root: Path, coverage: Counter[str], *, family: bool = False,
) -> Iterator[tuple[Path, bool, frozenset[str], str]]:
    total = 0
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for index, (path, is_doc, observed) in enumerate(_authority_walk(root, family=family), 1):
        if index > _AUTHORITY_MAX_FILES or total >= _AUTHORITY_MAX_TOTAL_BYTES:
            coverage["authority_budget_exhausted"] += 1
            break
        labels = frozenset(_authority_words(path.relative_to(root).as_posix()))
        if labels & _AUTHORITY_NEGATIVE_WORDS:
            continue
        try:
            with os.fdopen(os.open(path, flags), "rb") as file:
                opened = os.fstat(file.fileno())
                if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(observed, opened):
                    coverage["authority_skipped_files"] += 1
                    continue
                raw = file.read(min(_AUTHORITY_MAX_FILE_BYTES, _AUTHORITY_MAX_TOTAL_BYTES - total) + 1)
            if len(raw) > _AUTHORITY_MAX_FILE_BYTES or total + len(raw) > _AUTHORITY_MAX_TOTAL_BYTES:
                coverage["authority_skipped_files"] += 1
                continue
            total += len(raw)
            yield path, is_doc, labels, raw.decode("utf-8-sig")
        except (OSError, UnicodeDecodeError):
            coverage["authority_skipped_files"] += 1


def _possible_authority_nodes(nodes: Iterable[ast.AST]) -> Iterator[ast.AST]:
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        yield node
        if isinstance(node, (ast.If, ast.While, ast.IfExp)) and isinstance(node.test, ast.Constant):
            chosen = node.body if node.test.value else node.orelse
            yield from _possible_authority_nodes((chosen,) if isinstance(chosen, ast.expr) else chosen)
        else:
            for _, value in ast.iter_fields(node):
                if isinstance(value, ast.AST):
                    yield from _possible_authority_nodes((value,))
                elif isinstance(value, list):
                    yield from _possible_authority_nodes(item for item in value if isinstance(item, ast.AST))
        if isinstance(node, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            break


@dataclass(frozen=True)
class _AuthoritySide:
    key: str
    loc: Loc
    shape: Optional[ProducedShape] = None
    grammar: Optional[Grammar] = None

    def language(self, *, narrow_freeform_strings: bool = False) -> Optional[_ByteLanguage]:
        if self.shape is not None:
            return _authority_producer_language(self.shape, narrow_freeform_strings=narrow_freeform_strings)
        if self.grammar is not None:
            return _authority_language(self.grammar.pattern)
        return None


_ROUTE_NAME = re.compile(r"([a-z][a-z0-9]*)_(?:index|sink|writer|reader|adapter|feed|path|store)")
_ARCHIVE_USAGE = re.compile(
    r"\bproduction archive traffic (?:may exercise|exercises|uses|includes|depends on)"
    r"[^.;]{0,100}\bcompatibility (?:paths?|routes?)\b", re.IGNORECASE,
)
_EXTERNAL_CONSTRAINT = re.compile(
    r"\b(?:externally constrained|maintained for [\w -]{1,80}\barchives?)\b", re.IGNORECASE,
)
_COMPAT_EMISSION = re.compile(r"\b(?:produced|emitted) by compatibility (?:paths?|routes?)\b", re.IGNORECASE)
_BOTH_CONSTRAINED = re.compile(r"\bboth (?:paths|routes) are externally constrained\b", re.IGNORECASE)
_DOC_NEGATED = re.compile(r"\b(?:not|never|deprecated|obsolete|unused|unrelated|mock)\b", re.IGNORECASE)
_BYTE_COHERENCE = re.compile(r"\b(?:byte-exact|byte-for-byte)\b", re.IGNORECASE)
_SHARED_GRAMMAR = re.compile(r"\b(?:same grammar|one coherent wire contract|shared wire grammar)\b", re.IGNORECASE)
_PREFIX_START = re.compile(r"([A-Za-z][A-Za-z0-9_]{1,31})(?=[" + re.escape(SEPARATOR_CHARS) + r"])")
_GENERIC_NAMES = {
    "archive", "canonical", "compat", "compatibility", "decode", "encode", "format", "grammar",
    "index", "internal", "observe", "parse", "pattern", "re", "read", "regex", "store",
    "text", "validate", "write",
}


def _literal_bindings(tree: ast.Module) -> Iterator[tuple[str, ast.AST]]:
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    yield target.id, node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            yield node.target.id, node.value


def _authority_shape_signature(shape: ProducedShape) -> tuple[object, ...]:
    return shape.constant, shape.parts, tuple((field.kind, field.spec) for field in shape.fields)


def _documents_byte_coherence(text: str) -> bool:
    return any(
        _BYTE_COHERENCE.search(sentence) and _SHARED_GRAMMAR.search(sentence) and not _DOC_NEGATED.search(sentence)
        for sentence in re.split(r"(?<=[.!?])\s+", text)
    )


class AuthorityAnalysis:
    def __init__(self, scanner: ContractScanner):
        self.scanner = scanner
        self.records: list[_AuthorityRecord] = []
        self.docs: list[_AuthorityDoc] = []
        self.active: dict[str, set[ast.AST]] = {}
        self.reachable: dict[str, tuple[Optional[str], Loc]] = {}
        self.grammar_owners: dict[Grammar, set[str]] = defaultdict(set)
        self.table_rows: dict[str, dict[str, tuple[str, Loc]]] = {}
        self.family_rows: dict[str, dict[str, tuple[str, Loc]]] = {}
        self.match_record = lru_cache(maxsize=8192)(_ByteLanguage.matches)
        self.origins = dict(scanner._shape_nodes)
        for (owner, _), uses in scanner.direct_grammars.items():
            for use in uses:
                self.grammar_owners[use.grammar].add(owner)

    def _read_artifacts(self) -> None:
        root = self.scanner.root
        coverage = self.scanner.coverage
        for path, is_doc, labels, text in _read_authority_files(root, coverage):
            if is_doc:
                coverage["authority_doc_files"] += 1
                doc_parent = path.parent
                for parent in path.parents:
                    if parent == root:
                        break
                    if parent.name.lower() in {"doc", "docs"}:
                        doc_parent = parent.parent
                        break
                self.docs.extend(
                    _AuthorityDoc(Loc(str(path), line), doc_parent, value.strip())
                    for line, value in enumerate(text.split("\n"), 1)
                    if 0 < len(value) <= 4096 and (
                        _authority_words(value) & _AUTHORITY_LABELS or _BYTE_COHERENCE.search(value)
                        or _EXTERNAL_CONSTRAINT.search(value)
                    )
                )
                continue
            if len(self.records) >= _AUTHORITY_MAX_RECORDS:
                coverage["authority_skipped_files"] += 1
                continue
            coverage["authority_data_files"] += 1
            seen: set[tuple[str, frozenset[str]]] = set()
            for line, value, context in _authority_records(text, path.suffix.lower()):
                if not 0 < len(value) <= _AUTHORITY_MAX_RECORD_LEN or not value.isascii():
                    continue
                role = frozenset(labels | _authority_words(context))
                if role & _AUTHORITY_NEGATIVE_WORDS or (value, role) in seen:
                    continue
                if len(self.records) >= _AUTHORITY_MAX_RECORDS:
                    coverage["authority_budget_exhausted"] += 1
                    break
                seen.add((value, role))
                self.records.append(_AuthorityRecord(Loc(str(path), line), value, role))

    def _index_calls(self) -> None:
        scanner = self.scanner
        edges: dict[str, list[tuple[str, Loc]]] = defaultdict(list)
        methods: dict[str, list[str]] = defaultdict(list)
        for key, fn in scanner.functions.items():
            if fn.class_key and not fn.name.startswith("_"):
                methods[fn.class_key].append(key)
            possible = tuple(_possible_authority_nodes(fn.node.body))
            self.active[key] = set(possible)
            for node in possible:
                if isinstance(node, ast.Call):
                    target = scanner._resolve_call_function(fn, node.func)
                    if target is not None:
                        edges[key].append((target, Loc(fn.loc.path, node.lineno)))
        for info in scanner.modules.values():
            exports = dict(_literal_bindings(info.tree)).get("__all__")
            if isinstance(exports, (ast.List, ast.Tuple)):
                for item in exports.elts:
                    name = constant_string(item)
                    if name is None:
                        continue
                    loc = Loc(str(info.path), item.lineno)
                    target = scanner._resolve_name_function(info.module, name)
                    if target is not None:
                        self.reachable.setdefault(target, (None, loc))
                    class_key = scanner._resolve_class_type(info.module, name)
                    if class_key is not None:
                        for method in methods[class_key]:
                            self.reachable.setdefault(method, (None, loc))
            for node in _possible_authority_nodes(info.tree.body):
                if not isinstance(node, ast.Call):
                    continue
                target = None
                if isinstance(node.func, ast.Name):
                    target = scanner._resolve_name_function(info.module, node.func.id)
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    symbol = node.func.value.id
                    for prefix in (info.module_aliases.get(symbol), scanner._resolve_class_type(info.module, symbol)):
                        candidate = f"{prefix}.{node.func.attr}"
                        if prefix and candidate in scanner.functions:
                            target = candidate
                            break
                if target is not None:
                    self.reachable.setdefault(target, (None, Loc(str(info.path), node.lineno)))
        todo = deque(self.reachable)
        while todo:
            caller = todo.popleft()
            for callee, loc in edges[caller]:
                if callee not in self.reachable:
                    self.reachable[callee] = (caller, loc)
                    todo.append(callee)

    def _index_tables(self) -> None:
        for info in self.scanner.modules.values():
            bindings = list(_literal_bindings(info.tree))
            counts = Counter(name for name, _ in bindings)
            for name, value in bindings:
                if counts[name] != 1 or not isinstance(value, ast.Dict) or (
                    len(value.keys) > 64 and "prefix" not in _authority_words(name)
                ):
                    continue
                rows = {}
                keys = set()
                for key, entry in zip(value.keys, value.values):
                    kind = constant_string(key) if key is not None else None
                    prefix = constant_string(entry)
                    if not kind or not prefix or prefix in rows or kind in keys:
                        break
                    rows[prefix] = (kind, Loc(str(info.path), entry.lineno))
                    keys.add(kind)
                else:
                    table = f"{info.module}.{name}"
                    if rows and "prefix" in _authority_words(name):
                        self.table_rows[table] = rows
                    if 2 <= len(rows) <= 64 and all(_ID_PREFIX.fullmatch(prefix) for prefix in rows):
                        self.family_rows[table] = rows

    def _table_links(self, shape: ProducedShape) -> list[tuple[str, Loc, str]]:
        match = _PREFIX_START.match(str(shape.parts[0][1])) if shape.parts and shape.parts[0][0] == "lit" else None
        if match is None:
            return []
        prefix = match[1]
        scanner = self.scanner
        key = (shape.loc.path, shape.loc.line, shape.expression)
        owners = {
            owner for use in scanner.shape_grammar_uses.get(key, ()) for owner in self.grammar_owners[use.grammar]
        }
        owners.update(call.callee for call in scanner._shape_calls.get(shape, ()))
        result = []
        for owner in sorted(owners):
            fn = scanner.functions[owner]
            info = scanner.modules[fn.module]
            args = fn.node.args
            assigned = {arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs} | {
                node.id for node in iter_function_nodes(fn) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
            }
            assigned.update(arg.arg for arg in (args.vararg, args.kwarg) if arg)
            for node in sorted(self.active[owner], key=lambda node: (getattr(node, "lineno", 0), getattr(node, "col_offset", 0))):
                table = None
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id not in assigned:
                    table = info.symbol_aliases.get(node.id, f"{info.module}.{node.id}")
                elif (
                    isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load)
                    and isinstance(node.value, ast.Name) and node.value.id not in assigned
                ):
                    module = info.module_aliases.get(node.value.id)
                    if module is not None:
                        table = f"{module}.{node.attr}"
                if table is not None and prefix in self.table_rows.get(table, {}):
                    result.append((table, Loc(fn.loc.path, node.lineno), prefix))
        return list(dict.fromkeys(result))

    def _producer_origin(self, shape: ProducedShape) -> Optional[tuple[str, ast.AST]]:
        if shape in self.origins:
            return self.origins[shape]
        if shape.constant is not None:
            candidates: list[tuple[int, int, str, ast.AST]] = []
            active_candidates: list[tuple[int, int, str, ast.AST]] = []
            for fn in self.scanner.functions.values():
                if fn.loc.path != shape.loc.path or not fn.loc.line <= shape.loc.line <= (fn.node.end_lineno or fn.loc.line):
                    continue
                active = self.active.get(fn.key)
                if active is None:
                    # Programmatic callers may query an AuthorityAnalysis before
                    # indexing calls.  The local static-activity computation is
                    # deterministic and does not depend on the call graph.
                    active = set(_possible_authority_nodes(fn.node.body))
                for node in iter_function_nodes(fn):
                    if isinstance(node, ast.Constant) and node.lineno == shape.loc.line and node.value == shape.constant:
                        candidate = (node.lineno, node.col_offset, fn.key, node)
                        candidates.append(candidate)
                        if node in active:
                            active_candidates.append(candidate)
            # Active duplicates are the meaningful origins.  If every duplicate
            # is inactive, keep the earliest inactive one so callers can still
            # distinguish statically excluded code from an unresolved origin.
            surviving = active_candidates or candidates
            if surviving:
                _line, _col, key, node = min(surviving, key=lambda item: item[:3])
                return self.origins.setdefault(shape, (key, node))
        return None

    def _liveness(self, side: _AuthoritySide, shape: ProducedShape) -> AuthorityEvidence:
        origin = self._producer_origin(shape)
        if origin is None:
            return AuthorityEvidence("no_static_path", side.key, "low", (shape.loc,), "Producer origin is unresolved.")
        key, node = origin
        fn = self.scanner.functions[key]
        if node not in self.active[key]:
            return AuthorityEvidence(
                "unreachable_code", side.key, "high", (shape.loc, fn.loc),
                f"The expression is in a statically excluded branch or follows an unconditional transfer in {fn.qualname}.",
            )
        if key not in self.reachable:
            return AuthorityEvidence(
                "no_static_path", side.key, "low", (shape.loc, fn.loc),
                f"No resolved path from a module call or explicit export to {fn.qualname}; runtime callers are unknown.",
            )
        trace = []
        step: Optional[str] = key
        while step is not None:
            step, loc = self.reachable[step]
            trace.append(loc)
        citations = tuple(dict.fromkeys((*reversed(trace), fn.loc, shape.loc)))
        return AuthorityEvidence(
            "static_reachability", side.key, "medium", citations,
            f"A module call or explicit export reaches {fn.qualname} in the static graph; execution is not implied.",
        )

    def _external(
        self, side: _AuthoritySide, functions: Iterable[str], calls: Iterable[ShapeCall],
    ) -> tuple[list[AuthorityEvidence], bool]:
        scanner = self.scanner
        names = set()
        routes = set()
        signals: list[AuthorityEvidence] = []
        for key in sorted(functions):
            fn = scanner.functions[key]
            if fn.name not in _GENERIC_NAMES:
                names.add(fn.name)
            if fn.qualname != fn.name:
                names.add(fn.qualname)
            if fn.class_key:
                names.add(scanner.classes[fn.class_key].name)
            info = scanner.modules[fn.module]
            for node, signal_loc, name in (
                (info.tree, Loc(str(info.path), info.tree.body[0].lineno), info.module),
                (fn.node, fn.loc, fn.qualname),
            ):
                doc = ast.get_docstring(node) or ""
                labels = (_authority_words(name) | _authority_words(doc)) & _AUTHORITY_LABELS
                if labels:
                    if doc and _authority_words(doc) & _AUTHORITY_LABELS:
                        signal_loc = Loc(signal_loc.path, node.body[0].lineno)
                    signals.append(AuthorityEvidence(
                        "external_naming", side.key, "low", (signal_loc,),
                        f"`{name}` has label(s): {', '.join(sorted(labels))}.",
                    ))
        for call in calls:
            fn = scanner.functions[call.callee]
            names.add(fn.qualname)
            if fn.parent_class:
                names.add(fn.parent_class)
            if not isinstance(call.node.func, ast.Attribute):
                continue
            receiver = call.node.func.value
            if not isinstance(receiver, (ast.Attribute, ast.Name)):
                continue
            name = receiver.attr if isinstance(receiver, ast.Attribute) else receiver.id
            names.add(name)
            route = _ROUTE_NAME.fullmatch(name)
            if route:
                routes.add(route[1])
            labels = _authority_words(name) & _AUTHORITY_LABELS
            if labels:
                loc = Loc(scanner.functions[call.caller].loc.path, call.node.lineno)
                signals.append(AuthorityEvidence(
                    "external_naming", side.key, "low", (loc,), f"Receiver `{name}` has label(s): {', '.join(sorted(labels))}.",
                ))
        if not names:
            return signals, False
        exact = re.compile(r"(?<!\w)(?:" + "|".join(re.escape(name) for name in sorted(names)) + r")(?!\w)")
        route_re = re.compile(
            r"\b(?:" + "|".join(sorted(routes)) + r")[-_ ][\w-]+\s+compatibility\s+(?:path|route)\b",
            re.IGNORECASE | re.ASCII,
        ) if routes else None
        pages: dict[str, list[_AuthorityDoc]] = defaultdict(list)
        for doc in self.docs:
            if Path(side.loc.path).is_relative_to(doc.scope):
                pages[doc.loc.path].append(doc)
        coherent = False
        for docs in pages.values():
            for doc in docs:
                matched = (route_re.search(doc.text) if route_re else None) or exact.search(doc.text)
                if not matched or _DOC_NEGATED.search(doc.text):
                    continue
                labels = _authority_words(doc.text) & _AUTHORITY_LABELS
                if not labels and not _EXTERNAL_CONSTRAINT.search(doc.text):
                    continue
                signals.append(AuthorityEvidence(
                    "external_naming", side.key, "low", (doc.loc,),
                    f"Documentation associates `{matched[0]}` with {', '.join(sorted(labels)) or 'an external constraint'}.",
                ))
                constraints = []
                if _EXTERNAL_CONSTRAINT.search(doc.text):
                    constraints.append(doc.loc)
                if _COMPAT_EMISSION.search(doc.text) or (route_re and route_re.search(doc.text)):
                    constraints.extend(
                        line.loc for line in docs if _ARCHIVE_USAGE.search(line.text)
                    )
                    if route_re and route_re.search(doc.text):
                        constraints.extend(
                            line.loc for line in docs
                            if 0 < line.loc.line - doc.loc.line <= 8 and _BOTH_CONSTRAINED.search(line.text)
                        )
                if not constraints:
                    continue
                coherence = next(
                    (line.loc for line in docs if _documents_byte_coherence(line.text)),
                    None,
                )
                coherent |= coherence is not None
                citations = tuple(dict.fromkeys((side.loc, doc.loc, *constraints, *((coherence,) if coherence else ()))))
                signals.append(AuthorityEvidence(
                    "external_constraint", side.key, "medium", citations,
                    f"`{matched[0]}` links this side to documented archive/external use"
                    + (" and a shared byte contract." if coherence else "; canonical bytes are not specified."),
                ))
        return signals, coherent

    def _record_evidence(
        self, sides: tuple[_AuthoritySide, ...], evidence: list[AuthorityEvidence],
        linked_tables: dict[str, list[tuple[str, Loc, str]]],
    ) -> None:
        scanner = self.scanner
        broad_languages = [side.language() for side in sides]
        narrowed_languages = [side.language(narrow_freeform_strings=True) for side in sides]
        names: set[str] = set()
        grammars = set()
        for side in sides:
            if side.grammar is not None:
                grammars.add(side.grammar)
            elif side.shape is not None:
                shape = side.shape
                key = (shape.loc.path, shape.loc.line, shape.expression)
                grammars.update(use.grammar for use in scanner.shape_grammar_uses.get(key, ()))
                origin = self._producer_origin(side.shape)
                if origin is not None:
                    fn = scanner.functions[origin[0]]
                    names.update(_authority_words(fn.module + "." + fn.qualname))
        for grammar in grammars:
            for owner in self.grammar_owners[grammar]:
                fn = scanner.functions[owner]
                names.update(_authority_words(fn.module + "." + fn.qualname))
        locations = {grammar.loc for grammar in grammars}
        for regex in scanner.regex_defs.values():
            if regex.loc in locations:
                names.update(_authority_words(regex.name))
        names -= _GENERIC_NAMES
        complete = all(lang is not None for lang in broad_languages)
        totals: Counter[tuple[str, str]] = Counter()

        def save(kind: str, side: _AuthoritySide, confidence: str, locs: tuple[Loc, ...], detail: str) -> None:
            key = (side.key, kind)
            if totals[key] < 3:
                evidence.append(AuthorityEvidence(kind, side.key, confidence, locs, detail))
                totals[key] += 1

        for record in self.records:
            value = record.value
            if not any(char in value for char in SEPARATOR_CHARS) and not (names & record.labels):
                continue
            matched = [lang is not None and self.match_record(lang, value) for lang in broad_languages]
            count = sum(matched)
            for side, hit, lang in zip(sides, matched, narrowed_languages):
                if hit and lang is not None and self.match_record(lang, value):
                    shape = side.shape
                    literal = str(shape.parts[0][1]) if shape and shape.parts and shape.parts[0][0] == "lit" else ""
                    anchor = _PREFIX_START.match(literal)
                    specific = shape is None or shape.constant is not None or any(field.spec for field in shape.fields)
                    attributed = bool(names & record.labels) or bool(anchor and value.startswith(literal))
                    pinned = complete and count == 1 and specific and attributed and bool(record.labels & _AUTHORITY_PIN_WORDS)
                    kind = "pinned_example" if pinned else "data_match"
                    detail = f"{value!r} matches this byte shape"
                    if pinned:
                        detail += " and excludes the other modeled sides."
                    elif count > 1:
                        detail += " and also fits another side."
                    else:
                        detail += "; no exclusive attributed pin."
                    save(kind, side, "high" if pinned else "low", (record.loc, side.loc), detail)
                elif not count and lang is not None and (prefix_match := _PREFIX_START.match(value)):
                    for table, use_loc, prefix in linked_tables.get(side.key, ()):
                        peer = self.table_rows[table].get(prefix_match[1])
                        if peer and self.match_record(lang, prefix + value[prefix_match.end():]):
                            save(
                                "prefix_peer_example", side, "medium", (record.loc, peer[1], use_loc, side.loc),
                                f"{value!r} fits the numeric layout after a linked prefix substitution; not an exact producer match.",
                            )

    def _assess(self, sides: tuple[_AuthoritySide, ...]) -> AuthorityAssessment:
        scanner = self.scanner
        evidence: list[AuthorityEvidence] = []
        external = set()
        coherent = set()
        tables = {}
        for side in sides:
            if side.shape is None:
                owners = self.grammar_owners[side.grammar] if side.grammar is not None else ()
                signals, shared = self._external(side, owners, ())
                if any(key in self.reachable for key in owners) and shared:
                    coherent.add(side.key)
            else:
                shape = side.shape
                liveness = self._liveness(side, shape)
                evidence.append(liveness)
                calls = [
                    call for call in scanner._shape_calls.get(shape, ())
                    if call.node in self.active[call.caller]
                ]
                for call in calls:
                    lang = side.language()
                    guards = [(_authority_language(grammar.pattern), grammar.loc) for grammar in call.grammars]
                    if lang is not None and guards and all(
                        other is not None and lang.disjoint(other) is True for other, _ in guards
                    ):
                        call_loc = Loc(scanner.functions[call.caller].loc.path, call.node.lineno)
                        citations = tuple(dict.fromkeys((shape.loc, call_loc, *(loc for _, loc in guards))))
                        evidence.append(AuthorityEvidence(
                            "never_fullmatches", side.key, "high", citations,
                            "Modeled producer bytes are disjoint from every observed fullmatch grammar at this call; reachability is separate.",
                        ))
                specs = [f":{field.spec} ({field.describe()})" for field in shape.fields if field.spec and field.kind in {"int", "float"}]
                if specs:
                    evidence.append(AuthorityEvidence("format_spec", side.key, "high", (shape.loc,), "; ".join(specs)))
                tables[side.key] = self._table_links(shape)
                for table, use_loc, prefix in tables[side.key]:
                    kind, loc = self.table_rows[table][prefix]
                    evidence.append(AuthorityEvidence(
                        "cross_reference", side.key, "high", (loc, use_loc, shape.loc),
                        f"`{table.rsplit('.', 1)[-1]}` maps {kind!r} to {prefix!r}; the linked lookup constrains the prefix, not width.",
                    ))
                origin = self._producer_origin(shape)
                signals, shared = self._external(side, (origin[0],) if origin else (), calls)
                if shared and liveness.kind == "static_reachability" and (
                    not calls or any(call.caller in self.reachable for call in calls)
                ):
                    coherent.add(side.key)
            evidence.extend(signals)
            if any(item.kind == "external_constraint" for item in signals):
                external.add(side.key)
        self._record_evidence(sides, evidence, tables)
        pinned = {item.side for item in evidence if item.kind == "pinned_example"}
        competitors = pinned | external
        winner = None
        confidence = "none"
        if len(competitors) > 1:
            reason = "competing_constraints"
        elif scanner.coverage["authority_skipped_files"] or scanner.coverage["authority_budget_exhausted"]:
            reason = "incomplete_artifact_scan"
        elif pinned:
            winner, = pinned
            confidence, reason = "high", "unique_pinned_bytes"
        elif external & coherent:
            winner, = external & coherent
            confidence, reason = "medium", "asymmetric_external_constraint"
        else:
            reason = "insufficient_directional_evidence"
        evidence_counts: Counter[tuple[str, str]] = Counter()
        bounded = []
        for item in dict.fromkeys(evidence):
            k = (item.side, item.kind)
            if evidence_counts[k] < 3:
                bounded.append(item)
                evidence_counts[k] += 1
        return AuthorityAssessment(
            "SUPPORTED" if winner else "UNDETERMINED", confidence, winner, reason,
            tuple((side.key, side.loc) for side in sides), tuple(bounded),
        )

    def annotate(self) -> None:
        scanner = self.scanner
        if scanner.conflicts or scanner.producer_inconsistencies:
            self._read_artifacts()
        self._index_calls()
        self._index_tables()
        alternatives: dict[ProducedShape, list[ProducedShape]] = defaultdict(list)
        by_grammar: dict[tuple[Grammar, tuple[object, ...]], list[ProducedShape]] = defaultdict(list)
        for group in scanner.producer_inconsistencies:
            sides = tuple(
                _AuthoritySide(f"producer_{i}", shape.loc, shape) for i, shape in enumerate(group.members, 1)
            )
            scanner._group_authority[group] = self._assess(sides)
            for shape in group.members:
                alternatives[shape].extend(group.members)
                key = (shape.loc.path, shape.loc.line, shape.expression)
                for use in scanner.shape_grammar_uses[key]:
                    by_grammar[(use.grammar, _authority_shape_signature(shape))].extend(group.members)
        for conflict in scanner.conflicts:
            shape = scanner._conflict_shapes[conflict]
            related = alternatives.get(shape) or by_grammar.get((conflict.grammar, _authority_shape_signature(shape)), [])
            sides = (
                _AuthoritySide("producer", shape.loc, shape),
                _AuthoritySide("consumer", conflict.grammar.loc, grammar=conflict.grammar),
                *(
                    _AuthoritySide(f"alternative_{i}", alternative.loc, alternative)
                    for i, alternative in enumerate(dict.fromkeys(member for member in related if member != shape), 1)
                ),
            )
            scanner._conflict_authority[conflict] = self._assess(sides)
        _scan_id_families(self)


_ID_PREFIX = re.compile(r"[A-Z][A-Z0-9]{1,15}")
_ID_BYTES = re.compile(r"(?<![\w-])([A-Z][A-Z0-9]{1,15})-([0-9]{1,18}(?:-[0-9]{1,18}){0,2})(?![\w-])")
_ID_DECIMAL = re.compile(r"(?:0[1-9][0-9]?)?d")


def _id_call(node: ast.AST, name: str, arity: int) -> Optional[ast.Call]:
    if not isinstance(node, ast.Call) or node.keywords or len(node.args) != arity:
        return None
    func = node.func
    if isinstance(func, ast.Name) and func.id == name or isinstance(func, ast.Attribute) and func.attr == name:
        return node
    return None


def _id_self_attr(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
        return node.attr
    return None


def _id_same(left: ast.AST, right: ast.AST) -> bool:
    return ast.unparse(left) == ast.unparse(right)


class _IdFlow:
    def __init__(self, body: list[ast.stmt], params: Iterable[str] = ()):
        self.nodes = tuple(_possible_authority_nodes(body))
        self.locals = Counter(params)
        loop_targets = {node for loop in self.nodes if isinstance(loop, ast.comprehension) for node in ast.walk(loop.target)}
        self.locals.update(
            node.id for node in self.nodes
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node not in loop_targets
        )
        self.assignments: list[tuple[ast.expr, ast.expr]] = []
        for node in self.nodes:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                self.assignments.append((node.targets[0], node.value))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                self.assignments.append((node.target, node.value))
        self.bindings = {
            target.id: value for target, value in self.assignments
            if isinstance(target, ast.Name) and self.locals[target.id] == 1
        }

    def value(self, node: ast.expr) -> ast.expr:
        while isinstance(node, ast.Name) and (value := self.bindings.get(node.id)) is not None:
            if (value.lineno, value.col_offset) >= (node.lineno, node.col_offset):
                break
            node = value
        return node

    def key_parts(self, node: ast.expr) -> tuple[ast.expr, ...]:
        node = self.value(node)
        if isinstance(node, ast.JoinedStr):
            return tuple(self.value(part.value) for part in node.values if isinstance(part, ast.FormattedValue))
        return (node,)


def _id_registry(info: ModuleInfo, flow: _IdFlow, node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name) and not flow.locals[node.id]:
        return info.symbol_aliases.get(node.id, f"{info.module}.{node.id}")
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and not flow.locals[node.value.id]:
        if module := info.module_aliases.get(node.value.id):
            return f"{module}.{node.attr}"
    return None


def _id_counter_read(slot: ast.Subscript, node: ast.expr) -> bool:
    get = _id_call(node, "get", 2)
    return (
        get is not None and isinstance(get.func, ast.Attribute)
        and _id_same(slot.value, get.func.value) and _id_same(slot.slice, get.args[0])
        and isinstance(get.args[1], ast.Constant) and type(get.args[1].value) is int and get.args[1].value == 0
    )


def _id_reverse_lookup(
    info: ModuleInfo, flow: _IdFlow, key: ast.expr, prefix: str,
) -> Iterator[tuple[str, Loc, ast.ListComp, bool]]:
    for part in flow.key_parts(key):
        if not (isinstance(part, ast.Subscript) and isinstance(part.slice, ast.Constant) and part.slice.value == 0):
            continue
        lookup = flow.value(part.value)
        if not isinstance(lookup, ast.ListComp) or len(lookup.generators) != 1:
            continue
        loop, = lookup.generators
        items = _id_call(loop.iter, "items", 0)
        if not (
            items and isinstance(items.func, ast.Attribute) and not loop.is_async
            and isinstance(loop.target, ast.Tuple) and len(loop.target.elts) == 2 and len(loop.ifs) == 1
        ):
            continue
        kind, known = loop.target.elts
        test, = loop.ifs
        if not (
            isinstance(kind, ast.Name) and isinstance(known, ast.Name) and prefix not in (kind.id, known.id)
            and isinstance(lookup.elt, ast.Name) and lookup.elt.id == kind.id
            and isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
            and isinstance(test.left, ast.Name) and isinstance(test.comparators[0], ast.Name)
            and {test.left.id, test.comparators[0].id} == {known.id, prefix}
        ):
            continue
        if table := _id_registry(info, flow, items.func.value):
            yield table, Loc(str(info.path), items.lineno), lookup, part is flow.value(key)


@dataclass(frozen=True)
class _IdContinuation:
    table: str
    counter: str
    lookup: Loc
    update: Loc
    grammar: Optional[Grammar]
    rejects_unmatched: bool
    per_kind: bool
    direct_update: bool


def _id_guard_operand(stmt: ast.stmt) -> Optional[ast.expr]:
    if (
        isinstance(stmt, ast.If) and isinstance(stmt.test, ast.UnaryOp) and isinstance(stmt.test.op, ast.Not)
        and not stmt.orelse and len(stmt.body) == 1 and isinstance(stmt.body[0], ast.Return)
        and stmt.body[0].value is None
    ):
        return stmt.test.operand
    return None


def _id_type_guard(test: Optional[ast.expr], parameter: str, flow: _IdFlow) -> bool:
    check = _id_call(test, "isinstance", 2) if test is not None else None
    return bool(
        check and isinstance(check.func, ast.Name) and not (flow.locals["isinstance"] or flow.locals["str"])
        and isinstance(check.args[0], ast.Name) and check.args[0].id == parameter
        and isinstance(check.args[1], ast.Name) and check.args[1].id == "str"
    )


def _id_returns_on_failed_match(fn: FunctionInfo, flow: _IdFlow, match: ast.Call, parameter: str) -> bool:
    for stmt, following in zip(fn.node.body, fn.node.body[1:]):
        if (
            isinstance(stmt, ast.Assign) and stmt.value is match and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name) and isinstance((guard := _id_guard_operand(following)), ast.Name)
            and guard.id == stmt.targets[0].id
        ):
            return True
        if isinstance(stmt, ast.Expr) and constant_string(stmt.value) is not None:
            continue
        if not _id_type_guard(_id_guard_operand(stmt), parameter, flow):
            return False
    return False


def _id_direct_observer(
    fn: FunctionInfo, flow: _IdFlow, match: ast.Call, parameter: str, lookup: ast.ListComp,
    groups: ast.Tuple, slot: ast.Subscript,
) -> bool:
    targets = set()
    for stmt in fn.node.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, = stmt.targets
            if target is slot or isinstance(target, (ast.Name, ast.Tuple)):
                targets.add(target)
                continue
        guard = _id_guard_operand(stmt)
        if guard is not None and (flow.value(guard) in (match, lookup) or _id_type_guard(guard, parameter, flow)):
            continue
        if isinstance(stmt, ast.Expr) and constant_string(stmt.value) is not None:
            continue
        if isinstance(stmt, ast.Return) and stmt.value is None and stmt is fn.node.body[-1]:
            continue
        return False
    return groups in targets and slot in targets


def _id_continuations(scanner: ContractScanner, fn: FunctionInfo, flow: _IdFlow) -> Iterator[_IdContinuation]:
    info = scanner.modules[fn.module]
    for target, value in flow.assignments:
        groups = _id_call(value, "groups", 0)
        if not (
            isinstance(target, ast.Tuple) and len(target.elts) >= 2 and groups and isinstance(groups.func, ast.Attribute)
            and isinstance((prefix := target.elts[0]), ast.Name) and isinstance((digits := target.elts[-1]), ast.Name)
            and flow.locals[prefix.id] == flow.locals[digits.id] == 1
        ):
            continue
        match = flow.value(groups.func.value)
        if not (
            isinstance(match, ast.Call) and isinstance(match.func, ast.Attribute) and match.func.attr == "fullmatch"
            and not match.keywords and len(match.args) in (1, 2) and isinstance((arg := match.args[-1]), ast.Name)
            and arg.id in fn.params[fn.bound_offset:] and flow.locals[arg.id] == 1
        ):
            continue
        uses = scanner.direct_grammars.get((fn.key, fn.params.index(arg.id)), ())
        grammar = next((use.grammar for use in uses if use.use_loc.line == match.lineno), None)
        for slot, update in flow.assignments:
            if not (
                isinstance(slot, ast.Subscript) and (counter := _id_self_attr(slot.value))
                and slot.lineno > target.lineno and (maximum := _id_call(update, "max", 2))
                and isinstance(maximum.func, ast.Name) and not flow.locals["max"]
            ):
                continue
            for previous, observed in (maximum.args, maximum.args[::-1]):
                numeric = _id_call(flow.value(observed), "int", 1)
                if not (
                    _id_counter_read(slot, flow.value(previous)) and numeric and isinstance(numeric.func, ast.Name)
                    and not flow.locals["int"] and isinstance(numeric.args[0], ast.Name)
                    and numeric.args[0].id == digits.id and numeric.lineno > target.lineno
                ):
                    continue
                for table, lookup, reverse, per_kind in _id_reverse_lookup(info, flow, slot.slice, prefix.id):
                    yield _IdContinuation(
                        table, counter, lookup, Loc(fn.loc.path, slot.lineno), grammar,
                        _id_returns_on_failed_match(fn, flow, match, arg.id), per_kind,
                        _id_direct_observer(fn, flow, match, arg.id, reverse, target, slot),
                    )


@dataclass(frozen=True)
class _IdFactory:
    fn: FunctionInfo
    kind_param: int
    shape: ProducedShape
    lookup: Loc
    counter_update: Loc
    per_kind: bool
    direct_update: bool

    @property
    def minimum_width(self) -> Optional[int]:
        field = self.shape.fields[-1]
        if self.shape.parts[1:] == (("lit", "-"), ("field", len(self.shape.fields) - 1)):
            if _ID_DECIMAL.fullmatch(field.spec):
                return field.width or 1
        return None

    @property
    def suffix(self) -> str:
        return "".join(
            str(value) if token == "lit" else "{" + self.shape.fields[int(value)].expr
            + (":" + self.shape.fields[int(value)].spec if self.shape.fields[int(value)].spec else "") + "}"
            for token, value in self.shape.parts[1:]
        )

    def conforms(self, width: int) -> Optional[bool]:
        tail = self.shape.parts[1:]
        field = self.shape.fields[-1]
        if tail == (("lit", "-"), ("field", len(self.shape.fields) - 1)):
            return (field.width or 1) == width if _ID_DECIMAL.fullmatch(field.spec) else None
        literal = "".join(str(value) for token, value in tail if token == "lit")
        if literal.count("-") > 1 or any(c not in "-0123456789" for c in literal):
            return False
        if tail and tail[0][0] == "lit" and not str(tail[0][1]).startswith("-"):
            return False
        return None


def _id_prefix_lookup(
    scanner: ContractScanner, fn: FunctionInfo, flow: _IdFlow, prefix: ast.expr, table: str,
) -> Optional[tuple[int, Loc]]:
    owner, scope, lookup = fn, flow, flow.value(prefix)
    arg: Optional[ast.expr] = None
    if isinstance(lookup, ast.Call):
        helper = scanner._resolve_call_function(fn, lookup.func)
        if helper is None or helper == fn.key or lookup.keywords or len(lookup.args) != 1:
            return None
        owner = scanner.functions[helper]
        if len(owner.params) != owner.bound_offset + 1:
            return None
        arg = flow.value(lookup.args[0])
        scope = _IdFlow(owner.node.body, owner.params)
        returns = [node for node in scope.nodes if isinstance(node, ast.Return)]
        if len(returns) != 1 or returns[0].value is None:
            return None
        lookup = scope.value(returns[0].value)
    if not isinstance(lookup, ast.Subscript) or _id_registry(scanner.modules[owner.module], scope, lookup.value) != table:
        return None
    key = scope.value(lookup.slice)
    if not isinstance(key, ast.Name) or scope.locals[key.id] != 1:
        return None
    if arg is not None and key.id != owner.params[-1]:
        return None
    param = arg if arg is not None else key
    if isinstance(param, ast.Name) and param.id in fn.params[fn.bound_offset:] and flow.locals[param.id] == 1:
        return fn.params.index(param.id), Loc(owner.loc.path, lookup.lineno)
    return None


def _id_factory(
    scanner: ContractScanner, fn: FunctionInfo, continuation: _IdContinuation,
) -> Optional[_IdFactory]:
    flow = _IdFlow(fn.node.body, fn.params)
    returns = [node for node in flow.nodes if isinstance(node, ast.Return)]
    if len(returns) != 1 or returns[0].value is None:
        return None
    emission = flow.value(returns[0].value)
    if not (
        isinstance(emission, ast.JoinedStr) and len(emission.values) >= 3
        and isinstance((prefix := emission.values[0]), ast.FormattedValue)
        and isinstance((sequence := emission.values[-1]), ast.FormattedValue)
        and prefix.format_spec is None
        and (lookup := _id_prefix_lookup(scanner, fn, flow, prefix.value, continuation.table))
    ):
        return None
    param, loc = lookup
    shape = shape_from_joinedstr(emission, Loc(fn.loc.path, emission.lineno))
    if shape.unknown_note:
        return None
    for slot, update in flow.assignments:
        if not (
            isinstance(slot, ast.Subscript) and _id_self_attr(slot.value) == continuation.counter
            and slot.lineno < returns[0].lineno and flow.value(update) is flow.value(sequence.value)
            and any(isinstance(part, ast.Name) and part.id == fn.params[param] for part in flow.key_parts(slot.slice))
        ):
            continue
        increment = flow.value(update)
        if isinstance(increment, ast.BinOp) and isinstance(increment.op, ast.Add):
            if (
                _id_counter_read(slot, flow.value(increment.left)) and isinstance(increment.right, ast.Constant)
                and type(increment.right.value) is int and increment.right.value == 1
            ):
                key = flow.value(slot.slice)
                direct = returns[0] in fn.node.body and any(
                    isinstance(stmt, ast.Assign) and stmt.targets == [slot] for stmt in fn.node.body
                ) and all(
                    isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return))
                    or isinstance(stmt, ast.Expr) and constant_string(stmt.value) is not None
                    for stmt in fn.node.body
                )
                return _IdFactory(fn, param, shape, loc, Loc(fn.loc.path, slot.lineno),
                                  isinstance(key, ast.Name) and key.id == fn.params[param], direct)
    return None


@dataclass(frozen=True)
class _IdSite:
    observer: str
    receiver: str
    owner: str
    loc: Loc
    kind: Optional[str]
    shape: Optional[ProducedShape]
    width: Optional[int]
    field: Optional[str]
    effects: tuple[Loc, ...]
    collection: Optional[str]


def _id_items(node: ast.expr) -> Optional[ast.expr]:
    call = _id_call(node, "items", 0)
    return call.func.value if call and isinstance(call.func, ast.Attribute) else None


def _id_staged_collections(flow: _IdFlow, loop: ast.For) -> Iterator[str]:
    source = _id_items(loop.iter)
    if source is None or not isinstance(loop.target, ast.Tuple) or len(loop.target.elts) != 2:
        return
    key, data = loop.target.elts
    if not isinstance(key, ast.Name) or not isinstance(data, ast.Name) or not any(
        isinstance(stmt, ast.Expr) and isinstance((call := stmt.value), ast.Call) and len(call.args) == 2
        and (_authority_words(ast.unparse(call.func)) & {"write", "dump", "save"})
        and isinstance(call.args[0], ast.BinOp) and isinstance(call.args[0].op, ast.Div)
        and _id_same(call.args[0].right, key) and _id_same(call.args[1], data)
        for stmt in loop.body
    ):
        return
    payload = flow.value(source)
    if isinstance(payload, ast.DictComp) and len(payload.generators) == 1:
        projection, = payload.generators
        origin = _id_items(projection.iter)
        if not (
            origin is not None and not projection.ifs and not projection.is_async
            and isinstance(projection.target, ast.Tuple) and len(projection.target.elts) == 2
            and all(isinstance(name, ast.Name) for name in projection.target.elts)
            and _id_same(projection.target.elts[0], payload.key)
            and any(_id_same(node, projection.target.elts[1]) for node in ast.walk(payload.value)
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load))
        ):
            return
        payload = flow.value(origin)
    if not isinstance(payload, ast.Dict):
        return
    for key, rows in zip(payload.keys, payload.values):
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
            continue
        if isinstance(rows, ast.Call) and len(rows.args) == 1 and not rows.keywords:
            rows = rows.args[0]
        if isinstance(rows, (ast.GeneratorExp, ast.ListComp)) and len(rows.generators) == 1:
            loop = rows.generators[0]
            if not loop.ifs and not loop.is_async and (collection := _id_self_attr(loop.iter)):
                if (record := _id_call(rows.elt, "to_record", 0)) and isinstance(record.func, ast.Attribute):
                    if _id_same(record.func.value, loop.target):
                        yield collection


def _id_saved_collections(analysis: AuthorityAnalysis, class_key: str) -> dict[str, Loc]:
    collections = {}
    for method in ("save", "persist"):
        key = f"{class_key}.{method}"
        if key not in analysis.reachable:
            continue
        fn = analysis.scanner.functions[key]
        flow = _IdFlow(fn.node.body, fn.params)
        for node in sorted(analysis.active[key], key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0))):
            if isinstance(node, ast.For):
                for collection in _id_staged_collections(flow, node):
                    collections.setdefault(collection, Loc(fn.loc.path, node.lineno))
            if not isinstance(node, ast.Call) or not (_authority_words(ast.unparse(node.func)) & {"write", "dump", "save"}):
                continue
            for arg in node.args + [kw.value for kw in node.keywords]:
                source = arg
                if isinstance(arg, (ast.GeneratorExp, ast.ListComp)) and len(arg.generators) == 1:
                    source = arg.generators[0].iter
                if collection := _id_self_attr(source):
                    collections.setdefault(collection, Loc(fn.loc.path, node.lineno))
    return collections


def _id_append_effect(
    fn: FunctionInfo, call: ast.Call, field: ast.Attribute, saved: dict[str, Loc],
) -> Optional[tuple[str, tuple[Loc, ...]]]:
    if not isinstance(field.value, ast.Name) or field.value.id not in fn.params[fn.bound_offset:]:
        return None
    for previous, current in zip(fn.node.body, fn.node.body[1:]):
        if not (isinstance(current, ast.Expr) and current.value is call and isinstance(previous, ast.Expr)):
            continue
        append = _id_call(previous.value, "append", 1)
        if append and isinstance(append.func, ast.Attribute) and _id_same(append.args[0], field.value):
            if (collection := _id_self_attr(append.func.value)) in saved:
                return collection, (Loc(fn.loc.path, previous.lineno), saved[collection])
    return None


def _id_sites(analysis: AuthorityAnalysis, rows: dict[str, tuple[str, Loc]], observer: FunctionInfo) -> list[_IdSite]:
    scanner = analysis.scanner
    kinds = {kind for kind, _ in rows.values()}
    sites = []
    saved: dict[str, dict[str, Loc]] = {}
    for fn in scanner.functions.values():
        nodes = analysis.active[fn.key]
        calls = [node for node in nodes if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and node.func.attr == observer.name]
        if not calls or fn.key == observer.key:
            continue
        flow = _IdFlow(fn.node.body, fn.params)
        for call in sorted(calls, key=lambda node: (node.lineno, node.col_offset)):
            if not isinstance(call.func, ast.Attribute) or scanner._resolve_call_function(fn, call.func) != observer.key:
                continue
            if (attr := _id_self_attr(call.func.value)) and fn.class_key:
                receiver = f"{fn.class_key}.{attr}"
            elif isinstance(call.func.value, ast.Name) and flow.locals[call.func.value.id] == 1:
                receiver = f"{fn.key}:{call.func.value.id}"
            else:
                continue
            args = scanner._call_argument_bindings(observer, call)
            if len(args) != 1 or args[0][0] != observer.bound_offset:
                continue
            arg = flow.value(args[0][1])
            loc = Loc(fn.loc.path, call.lineno)
            shape = shape_from_joinedstr(arg, Loc(fn.loc.path, arg.lineno)) if isinstance(arg, ast.JoinedStr) else None
            kind, width, field = None, None, None
            if shape and shape.parts and shape.parts[0][0] == "lit":
                match = _PREFIX_START.match(str(shape.parts[0][1]))
                if match and match[1] in rows:
                    kind = rows[match[1]][0]
                    if (
                        shape.parts == (("lit", match[1] + "-"), ("field", 0)) and not shape.unknown_note
                        and _ID_DECIMAL.fullmatch(shape.fields[0].spec)
                    ):
                        width = shape.fields[0].width
                        last = arg.values[-1] if isinstance(arg, ast.JoinedStr) else None
                        if isinstance(last, ast.FormattedValue):
                            value = flow.value(last.value)
                            field = value if isinstance(value, ast.Attribute) else None
            elif (match := _ID_BYTES.fullmatch(constant_string(arg) or "")) and match[1] in rows:
                kind = rows[match[1]][0]
                shape = ProducedShape(loc, ast.unparse(arg), (), (), (), constant=match[0])
            elif isinstance(arg, ast.Attribute):
                field = arg
                names = _authority_words(arg.attr)
                if names & {"id", "sequence", "seq"}:
                    named = [kind for kind in sorted(kinds) if _authority_words(kind) <= names]
                    if not named and arg.attr in {"id", "seq", "sequence", "sequence_number"}:
                        named = [kind for kind in sorted(kinds) if _authority_words(kind) <= _authority_words(fn.name)]
                    if len(named) == 1:
                        kind = named[0]
            effects: tuple[Loc, ...] = ()
            collection = None
            if field is not None and fn.class_key and kind and _authority_words(kind) <= _authority_words(fn.name):
                if fn.class_key not in saved:
                    saved[fn.class_key] = _id_saved_collections(analysis, fn.class_key)
                if effect := _id_append_effect(fn, call, field, saved[fn.class_key]):
                    collection, effects = effect
            sites.append(_IdSite(observer.key, receiver, fn.key, loc, kind, shape, width,
                                 field.attr if field else None, effects, collection))
    return sites


def _id_expression_class(scanner: ContractScanner, fn: FunctionInfo, node: ast.expr) -> Optional[str]:
    if isinstance(node, ast.Name):
        return scanner._local_variable_class(fn, node.id)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name):
            return scanner._resolve_class_type(fn.module, node.func.id)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "from_record":
            target = scanner._resolve_call_function(fn, node.func)
            return scanner.functions[target].class_key if target else None
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        classes = {_id_expression_class(scanner, fn, value) for value in node.values}
        if len(classes) == 1:
            return classes.pop()
    return None


def _id_empty_collection(node: ast.expr) -> bool:
    return isinstance(node, (ast.List, ast.Tuple, ast.Set)) and not node.elts


def _id_verified_observe_many(scanner: ContractScanner, observer: FunctionInfo) -> bool:
    fn = scanner.functions.get(f"{observer.class_key}.observe_many")
    if not fn or fn.bound_offset != 1 or len(fn.params) != 2:
        return False
    body = [stmt for stmt in fn.node.body if not isinstance(stmt, ast.Expr) or constant_string(stmt.value) is None]
    if not (len(body) == 1 and isinstance((loop := body[0]), ast.For)
            and isinstance(loop.target, ast.Name) and not loop.orelse and len(loop.body) == 1):
        return False
    source = loop.iter
    if isinstance(source, ast.BoolOp) and isinstance(source.op, ast.Or) and len(source.values) == 2:
        if _id_empty_collection(source.values[1]):
            source = source.values[0]
    stmt, = loop.body
    call = _id_call(stmt.value, observer.name, 1) if isinstance(stmt, ast.Expr) else None
    return bool(isinstance(source, ast.Name) and source.id == fn.params[-1] and call
                and scanner._resolve_call_function(fn, call.func) == observer.key and _id_same(call.args[0], loop.target))


def _id_batch_observations(
    scanner: ContractScanner, fn: FunctionInfo, flow: _IdFlow, generator: ast.expr, installation: ast.expr,
) -> Iterator[tuple[ast.expr, str]]:
    for stmt in fn.node.body:
        if not (
            isinstance(stmt, ast.Expr) and isinstance((call := stmt.value), ast.Call)
            and generator.lineno < stmt.lineno < installation.lineno
            and not call.keywords and (key := scanner._resolve_call_function(fn, call.func))
        ):
            continue
        helper = scanner.functions[key]
        if helper.bound_offset or len(helper.params) != len(call.args) or any(isinstance(arg, ast.Starred) for arg in call.args):
            continue
        bindings = dict(zip(helper.params, map(flow.value, call.args)))
        covered = []
        for operation in helper.node.body:
            if isinstance(operation, ast.Expr) and constant_string(operation.value) is not None:
                continue
            batch = _id_call(operation.value, "observe_many", 1) if isinstance(operation, ast.Expr) else None
            if not (
                batch and isinstance(batch.func, ast.Attribute) and isinstance((owner := batch.func.value), ast.Name)
                and bindings.get(owner.id) is generator
                and isinstance((items := batch.args[0]), (ast.GeneratorExp, ast.ListComp)) and len(items.generators) == 1
                and not (loop := items.generators[0]).ifs and not loop.is_async
                and isinstance(loop.target, ast.Name) and isinstance(loop.iter, ast.Name)
                and (source := bindings.get(loop.iter.id)) is not None
                and isinstance(items.elt, ast.Attribute) and _id_same(items.elt.value, loop.target)
            ):
                break
            covered.append((source, items.elt.attr))
        else:
            yield from covered


def _id_import_installation(
    scanner: ContractScanner, observer: FunctionInfo, store: str, attr: str,
) -> tuple[bool, set[tuple[str, str]]]:
    fn = scanner.functions.get(f"{store}.replace_all")
    if not fn:
        return False, set()
    params = [*fn.params, *(arg.arg for arg in fn.node.args.kwonlyargs)]
    if attr not in params:
        return False, set()
    flow = _IdFlow(fn.node.body, params)
    writes = [stmt for stmt in fn.node.body if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
              and _id_self_attr(stmt.targets[0]) == attr]
    if len(writes) != 1 or flow.locals[attr] != 1:
        return False, set()
    value = flow.value(writes[0].value)
    installed_rows = {}
    installation = value
    if isinstance(value, ast.Attribute) and value.attr == attr:
        replacement = flow.value(value.value)
        if not isinstance(replacement, ast.Call) or _id_expression_class(scanner, fn, replacement) != store:
            return False, set()
        installed_rows = {kw.arg: flow.value(kw.value) for kw in replacement.keywords if kw.arg is not None}
        value = installed_rows.pop(attr, value)
        installation = replacement
    if isinstance(value, ast.BoolOp) and isinstance(value.op, ast.Or):
        value = flow.value(value.values[0])
    if isinstance(value, ast.Name) and value.id == attr:
        return True, set()
    if not (_id_expression_class(scanner, fn, value) == observer.class_key and _id_verified_observe_many(scanner, observer)):
        return False, set()
    observed = set()
    for rows, field_name in _id_batch_observations(scanner, fn, flow, value, installation):
        if (materialized := _id_call(rows, "list", 1)) and isinstance(materialized.func, ast.Name) and not flow.locals["list"]:
            source = flow.value(materialized.args[0])
        else:
            source = rows
        if (
            isinstance(source, ast.Name) and source.id in params and flow.locals[source.id] == 1
            and source.id in installed_rows and _id_same(installed_rows[source.id], rows)
        ):
            observed.add((source.id, field_name))
    return False, observed


def _id_migration_loops(
    fn: FunctionInfo, flow: _IdFlow, origin: ast.expr, replace: ast.Call, receiver: ast.expr,
) -> tuple[set[tuple[str, str]], bool]:
    observed = set()
    used = {receiver}

    def observe(loop: ast.For, bound: dict[str, ast.expr]) -> None:
        if not isinstance(loop.target, ast.Name) or loop.orelse or len(loop.body) != 1:
            return
        stmt, = loop.body
        call = _id_call(stmt.value, "observe", 1) if isinstance(stmt, ast.Expr) else None
        if not (call and isinstance(call.func, ast.Attribute) and flow.value(call.func.value) is origin):
            return
        arg, = call.args
        if isinstance(arg, ast.Attribute) and _id_same(arg.value, loop.target):
            field = arg.attr
        elif (access := _id_call(arg, "getattr", 2)) and isinstance(access.func, ast.Name) and not flow.locals["getattr"]:
            obj, name = access.args
            if not _id_same(obj, loop.target):
                return
            field = constant_string(bound.get(name.id, name) if isinstance(name, ast.Name) else name)
        else:
            return
        if field:
            collection = bound.get(loop.iter.id, loop.iter) if isinstance(loop.iter, ast.Name) else loop.iter
            observed.add((ast.unparse(flow.value(collection)), field))
            used.add(call.func.value)

    for stmt in fn.node.body:
        if not isinstance(stmt, ast.For) or not origin.lineno < stmt.lineno < replace.lineno:
            continue
        observe(stmt, {})
        if (
            isinstance(stmt.target, ast.Tuple) and len(stmt.target.elts) == 2
            and all(isinstance(name, ast.Name) for name in stmt.target.elts)
            and isinstance(stmt.iter, (ast.Tuple, ast.List)) and not stmt.orelse
            and len(stmt.body) == 1 and isinstance(stmt.body[0], ast.For)
        ):
            pairs = stmt.iter.elts
            if all(isinstance(pair, (ast.Tuple, ast.List)) and len(pair.elts) == 2 for pair in pairs):
                for pair in pairs:
                    observe(stmt.body[0], dict(zip((name.id for name in stmt.target.elts), pair.elts)))
    opaque = any(
        isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node not in used
        and flow.value(node) is origin for node in flow.nodes
    )
    return observed, opaque


def _id_migration_entries(analysis: AuthorityAnalysis, fn: FunctionInfo) -> Iterator[tuple[str, set[str]]]:
    entry_words = {"import", "migrate", "migration", "upgrade"}
    if not fn.name.startswith("_"):
        if _authority_words(fn.name) & entry_words:
            yield fn.key, set()
        return
    scanner = analysis.scanner
    for key in analysis.reachable:
        caller = scanner.functions[key]
        if caller.name.startswith("_") or not (_authority_words(caller.name) & entry_words):
            continue
        for stmt in caller.node.body:
            if not (isinstance(stmt, ast.Expr) and isinstance((call := stmt.value), ast.Call)
                    and scanner._resolve_call_function(caller, call.func) == fn.key):
                continue
            yield key, {kw.arg for kw in call.keywords if kw.arg is not None and _id_empty_collection(kw.value)}


def _id_migrations(
    analysis: AuthorityAnalysis, observer: FunctionInfo, sites: list[_IdSite],
) -> list[dict[str, object]]:
    scanner = analysis.scanner
    stores: dict[str, dict[str, tuple[str, str]]] = defaultdict(dict)
    for site in sites:
        if not (site.owner in analysis.reachable and site.collection and site.field and site.shape is None):
            continue
        store = scanner.functions[site.owner].class_key
        if store and site.receiver.startswith(store + "."):
            stores[store][site.collection] = (site.field, site.receiver.rsplit(".", 1)[1])
    if not stores:
        return []
    installs = {
        (store, attr): _id_import_installation(scanner, observer, store, attr)
        for store, collections in stores.items() for attr in {attr for _, attr in collections.values()}
    }
    imports = []
    for key in analysis.reachable:
        fn = scanner.functions[key]
        for stmt in fn.node.body:
            candidates = stmt.body if isinstance(stmt, ast.Try) else (stmt,)
            for candidate in candidates:
                if not (
                    isinstance(candidate, ast.Expr) and isinstance((call := candidate.value), ast.Call)
                    and isinstance(call.func, ast.Attribute) and call.func.attr == "replace_all"
                ):
                    continue
                flow = _IdFlow(fn.node.body, fn.params)
                store = _id_expression_class(scanner, fn, flow.value(call.func.value))
                if store not in stores:
                    continue
                kwargs = {kw.arg: kw.value for kw in call.keywords}
                for receiver in {name for _, name in stores[store].values()}:
                    generator = kwargs.get(receiver)
                    inherited, batch = installs[store, receiver]
                    observed, opaque = set(), True
                    if (generator is not None and isinstance((origin := flow.value(generator)), ast.Call)
                            and _id_expression_class(scanner, fn, origin) == observer.class_key):
                        observed, opaque = _id_migration_loops(fn, flow, origin, call, generator)
                    for entrypoint, empty in _id_migration_entries(analysis, fn):
                        for collection, (field_name, attr) in stores[store].items():
                            if attr != receiver or collection not in kwargs or collection in empty:
                                continue
                            value = flow.value(kwargs[collection])
                            if _id_empty_collection(value):
                                continue
                            seen = (collection, field_name) in batch or inherited and (ast.unparse(value), field_name) in observed
                            imports.append({
                                "entrypoint": entrypoint, "collection": collection, "field": field_name,
                                "location": Loc(fn.loc.path, call.lineno).rel(scanner.root),
                                "observed": True if seen else None if opaque or not inherited else False,
                            })
    return sorted(imports, key=lambda row: (str(row["entrypoint"]), str(row["collection"]), str(row["location"])))


_ID_SHARED = re.compile(
    r"\b(?:same|shared|single|common|uniform|one)\b[^.!?]{0,40}\b(?:grammar|format|layout|width|padding|numeric suffix)\b",
    re.I,
)
_ID_SEPARATE = re.compile(r"\b(?:different|separate|distinct|independent)\s+(?:ID\s+)?(?:grammars?|formats?|layouts?|widths?|padding)\b", re.I)
_ID_PRESERVE = re.compile(r"\b(?:preserv\w*|stabl\w*|surviv\w*)\b", re.I)
_ID_UNIQUE = re.compile(r"\b(?:unique|collision[- ]free|(?:never|not)\s+collide|no collisions?)\b", re.I)
_ID_UNSAFE_CLAIM = re.compile(
    r"\b(?:not required|not guaranteed|need not|needn't|do not preserve|not all|no shared|not (?:a )?(?:valid|canonical))\b",
    re.I,
)
_ID_TERMS = {"id", "identifier", "identity"}


def _id_doc_paragraphs(path: Path, scope: Path, text: str) -> Iterator[_AuthorityDoc]:
    start = 1
    parts: list[str] = []
    for line, raw in enumerate([*_envelope_prose(text).splitlines(), ""], 1):
        value = raw.strip()
        if not value or value.startswith(("- ", "* ", "#")):
            if parts:
                paragraph = "\n".join(parts)
                if len(paragraph) <= 4096:
                    yield _AuthorityDoc(Loc(str(path), start), scope, paragraph)
                parts.clear()
        if value:
            if not parts:
                start = line
            parts.append(value)


def _id_identity_rule(doc: _AuthorityDoc, site: _IdSite) -> bool:
    words = _authority_words(doc.text)
    if not site.kind or not site.field or not _authority_words(site.kind) <= words or _ID_UNSAFE_CLAIM.search(doc.text):
        return False
    field = _authority_words(site.field)
    if field & {"seq", "sequence"}:
        field = {"sequence"}
    return field <= words and (
        "authoritative" in words or bool(words & _ID_TERMS and _ID_PRESERVE.search(doc.text))
    )


@dataclass(frozen=True)
class _IdWitness:
    loc: Loc
    value: str
    source: str
    canonical: bool

    @property
    def width(self) -> Optional[int]:
        digits = self.value.partition("-")[2]
        return len(digits) if digits.startswith("0") and len(digits) > 1 and "-" not in digits else None

    def conforms(self, width: int) -> bool:
        digits = self.value.partition("-")[2]
        return "-" not in digits and len(digits) >= width and (len(digits) == width or not digits.startswith("0"))


class _IdArtifacts:
    def __init__(self, scanner: ContractScanner):
        self.root = scanner.authority_baseline or scanner.root
        self.docs: list[_AuthorityDoc] = []
        self.fixtures: list[_IdWitness] = []
        self.tests: list[ModuleInfo] = []
        coverage: Counter[str] = Counter()
        for path, is_doc, labels, text in _read_authority_files(self.root, coverage, family=True):
            if is_doc:
                scope = next(
                    (parent.parent for parent in path.parents if parent != self.root
                     and parent.is_relative_to(self.root) and parent.name.lower() in {"doc", "docs"}),
                    path.parent,
                )
                self.docs.extend(_id_doc_paragraphs(path, scope, text))
            elif path.suffix.lower() == ".py":
                try:
                    tree = ast.parse(text, filename=str(path))
                except (SyntaxError, RecursionError):
                    coverage["authority_skipped_files"] += 1
                    continue
                info = ModuleInfo(module_name_for(path, self.root), path, tree)
                scanner._collect_imports(info)
                self.tests.append(info)
            else:
                for line, value, context in _authority_records(text, path.suffix.lower()):
                    if not _ID_BYTES.fullmatch(value) or _authority_words(context) & _AUTHORITY_NEGATIVE_WORDS:
                        continue
                    role = labels | _authority_words(context)
                    if not (role & _ID_TERMS or role & {"fixture", "golden"}):
                        continue
                    if len(self.fixtures) >= _AUTHORITY_MAX_RECORDS:
                        coverage["authority_budget_exhausted"] += 1
                        break
                    canonical = bool(role & _ID_TERMS and role & (_AUTHORITY_PIN_WORDS | {"canonical"})) and not (
                        role & {"legacy", "import", "transport", "archive"}
                    )
                    self.fixtures.append(_IdWitness(Loc(str(path), line), value, "fixture", canonical))
        self.complete = self.root.is_dir() and not (
            coverage["authority_skipped_files"] or coverage["authority_budget_exhausted"]
        )

    def test_witnesses(
        self, scanner: ContractScanner, factory: _IdFactory, rows: dict[str, tuple[str, Loc]],
    ) -> Iterator[_IdWitness]:
        for info in self.tests:
            for fn in ast.walk(info.tree):
                if not (isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name.startswith("test")
                        and not _authority_words(fn.name) & _AUTHORITY_NEGATIVE_WORDS):
                    continue
                params = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
                flow = _IdFlow(fn.body, (arg.arg for arg in params))
                for node in flow.nodes:
                    if isinstance(node, ast.Assert) and isinstance(node.test, ast.Compare) and (
                        len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.Eq)
                    ):
                        pair = [node.test.left, *node.test.comparators]
                    elif isinstance(node, ast.Expr) and (equal := _id_call(node.value, "assertEqual", 2)):
                        pair = equal.args
                    else:
                        continue
                    for expected, actual in (pair, pair[::-1]):
                        value = constant_string(flow.value(expected))
                        if not value or not (match := _ID_BYTES.fullmatch(value)) or match[1] not in rows:
                            continue
                        call = flow.value(actual)
                        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                                and call.func.attr == factory.fn.name):
                            continue
                        obj = flow.value(call.func.value)
                        if not isinstance(obj, ast.Call) or _id_registry(info, flow, obj.func) != factory.fn.class_key:
                            continue
                        args = dict(scanner._call_argument_bindings(factory.fn, call))
                        kind = args.get(factory.kind_param)
                        if kind is not None and constant_string(flow.value(kind)) == rows[match[1]][0]:
                            yield _IdWitness(Loc(str(info.path), expected.lineno), value, "test_assertion", True)


_ID_MISSING = {
    "incomplete_family_evidence_scan": "Some source or authority artifacts could not be scanned.",
    "missing_observer_registry_link": "No unique finite kind-to-prefix registry is linked to the observer.",
    "missing_shared_observation_receiver": "No statically live receiver observes identities from two registered kinds.",
    "missing_observer_counter_link": "The observer's parsed digits are not linked to a registry-keyed high-water update.",
    "missing_registry_backed_factory": "No unique factory ties its emitted prefix and sequence to that registry and counter.",
    "missing_shared_layout_contract": "No scoped common ID layout or imported-identity preservation and collision invariant.",
    "missing_witness_receiver_link": "The documented stored identity is observed on a different receiver from the multi-kind sites.",
    "missing_persisted_sequence_witness": "No live width witness is tied to a serialized identity with a documented field invariant.",
    "missing_zero_padded_family_witness": "The shared layout lacks a positive left-zero-padded numeric witness.",
    "unmodeled_factory_layout": "The factory's suffix cannot be compared to the inferred layout.",
    "unmodeled_observer_acceptance": "The observer's high-water acceptance cannot be checked from the modeled grammars.",
    "competing_family_layouts": "Evidence supports incompatible layouts or explicitly separates the kinds' ID formats.",
}


def _id_doc_scope(doc: _AuthorityDoc, rows: dict[str, tuple[str, Loc]]) -> tuple[set[str], bool]:
    words = _authority_words(doc.text)
    prefixes = set(re.findall(r"\b[A-Z][A-Z0-9]{1,15}\b", doc.text))
    kinds = {kind for prefix, (kind, _) in rows.items() if prefix in prefixes or _authority_words(kind) <= words}
    return kinds, bool(words & {"entity", "operational", "family"} and words & _ID_TERMS)


def _id_doc_witnesses(doc: _AuthorityDoc, rows: dict[str, tuple[str, Loc]], shared: bool) -> Iterator[_IdWitness]:
    words = _authority_words(doc.text)
    if words & _AUTHORITY_NEGATIVE_WORDS or _ID_UNSAFE_CLAIM.search(doc.text):
        return
    canonical = shared or bool(words & _ID_TERMS and words & {"canonical", "minted", "generated", "newly"})
    if words & {"legacy", "transport", "archive"} or ("imported" in words and not shared):
        canonical = False
    for match in _ID_BYTES.finditer(doc.text):
        if match[1] in rows:
            yield _IdWitness(Loc(doc.loc.path, doc.loc.line + doc.text.count("\n", 0, match.start())), match[0], "document", canonical)


def _id_family_conflicts(analysis: AuthorityAnalysis, sites: list[_IdSite]) -> dict[Conflict, _IdSite]:
    scanner = analysis.scanner
    by_call = {(site.owner, site.observer, site.loc.line): site for site in sites}
    result = {}
    for conflict, shape in scanner._conflict_shapes.items():
        for call in scanner._shape_calls.get(shape, ()):
            site = by_call.get((call.caller, call.callee, call.node.lineno))
            if site and conflict.grammar in call.grammars and site.shape and site.shape.expression == shape.expression:
                result[conflict] = site
                break
    return result


def _id_family_evidence(
    analysis: AuthorityAnalysis, artifacts: _IdArtifacts, rows: dict[str, tuple[str, Loc]], observer: FunctionInfo,
    continuation: Optional[_IdContinuation], factory: Optional[_IdFactory], sites: list[_IdSite],
    conflicts: dict[Conflict, _IdSite],
) -> tuple[Optional[int], str, list[str], list[AuthorityEvidence]]:
    scanner = analysis.scanner
    observer_path = artifacts.root / Path(observer.loc.path).relative_to(scanner.root)
    docs = [doc for doc in artifacts.docs if observer_path.is_relative_to(doc.scope)]
    shared_docs, stability, separate_docs = [], [], []
    witnesses = [w for w in artifacts.fixtures if w.value.partition("-")[0] in rows]
    for doc in docs:
        kinds, generic = _id_doc_scope(doc, rows)
        words = _authority_words(doc.text)
        scoped = len(kinds) >= 2 or generic
        id_context = bool(words & _ID_TERMS or len(kinds) >= 2 and _ID_BYTES.search(doc.text))
        shared = bool(scoped and id_context and _ID_SHARED.search(doc.text))
        if scoped and words & _ID_TERMS and (_ID_SEPARATE.search(doc.text) or shared and _ID_UNSAFE_CLAIM.search(doc.text)):
            separate_docs.append(doc.loc)
        elif shared and not _DOC_NEGATED.search(doc.text):
            shared_docs.append(doc.loc)
        else:
            shared = False
        if (
            scoped and words & _ID_TERMS and words & {"import", "imported"} and (preserve := _ID_PRESERVE.search(doc.text))
            and _ID_UNIQUE.search(doc.text) and not _ID_UNSAFE_CLAIM.search(doc.text)
        ):
            stability.append(Loc(doc.loc.path, doc.loc.line + doc.text.count("\n", 0, preserve.start())))
        witnesses.extend(islice(_id_doc_witnesses(doc, rows, shared), max(0, _AUTHORITY_MAX_RECORDS + 1 - len(witnesses))))
    if factory:
        witnesses.extend(islice(
            artifacts.test_witnesses(scanner, factory, rows), max(0, _AUTHORITY_MAX_RECORDS + 1 - len(witnesses)),
        ))

    groups: dict[str, list[_IdSite]] = defaultdict(list)
    for site in sites:
        if site.owner in analysis.reachable and site.kind:
            groups[site.receiver].append(site)
    shared_sites = [site for group in groups.values() if len({s.kind for s in group}) >= 2 for site in group]
    evidence = []
    if continuation and factory:
        grammar_locs = (continuation.grammar.loc,) if continuation.grammar else ()
        evidence.append(AuthorityEvidence(
            "registry_counter_continuation", "family", "medium",
            (*grammar_locs, continuation.lookup, continuation.update, factory.lookup, factory.counter_update, factory.shape.loc),
            "The observer advances a registry-keyed high-water counter used by the registry-backed ID factory.",
        ))
    if shared_sites:
        evidence.append(AuthorityEvidence(
            "shared_id_observer", "family", "medium", tuple(dict.fromkeys(site.loc for site in shared_sites))[:16],
            "The same typed receiver observes identities of more than one registered kind.",
        ))
    if stability or shared_docs:
        evidence.append(AuthorityEvidence(
            "family_identity_contract", "family", "medium", tuple(dict.fromkeys((*shared_docs, *stability)))[:8],
            "Scoped documentation connects the kinds by a shared format or by preservation of imported IDs and collision freedom.",
        ))
    supported_widths = {width for w in witnesses if shared_docs and w.canonical and (width := w.width) is not None}
    grounded_elsewhere = False
    shared_receivers = {site.receiver for site in shared_sites}
    for site in sites:
        if not (site.width and site.width > 1 and site.effects and site.shape and site.owner in analysis.reachable):
            continue
        identity = [doc.loc for doc in docs if _id_identity_rule(doc, site)]
        if not (identity and stability or shared_docs):
            continue
        if site.receiver not in shared_receivers:
            grounded_elsewhere = True
            continue
        supported_widths.add(site.width)
        evidence.append(AuthorityEvidence(
            "persisted_identity_layout", "producer", "medium", (site.shape.loc, *site.effects, *identity[:4]),
            f"The live observation of {site.kind!r} renders its stored identity with zero-padding to minimum width {site.width}.",
        ))
    width = next(iter(supported_widths)) if len(supported_widths) == 1 else None
    opposed_examples = dict.fromkeys(w for w in witnesses if w.canonical and width is not None and not w.conforms(width))
    other_examples = (w for w in dict.fromkeys(witnesses) if w not in opposed_examples)
    for witness in (*islice(opposed_examples, 4), *islice(other_examples, 8)):
        evidence.append(AuthorityEvidence(
            "family_width_witness", "family", "medium" if witness.canonical else "low", (witness.loc,),
            f"{witness.source}: {witness.value!r}"
            + (f" has {witness.width} digits with leading zeros." if witness.width else " is a layout example, not a padding proof."),
        ))
    external_opposition = list(dict.fromkeys(
        item for conflict in conflicts for item in scanner._conflict_authority[conflict].evidence
        if scanner.authority_baseline is None and item.side != "producer" and item.kind == "external_constraint"
    ))
    if separate_docs or len(supported_widths) > 1 or opposed_examples or external_opposition:
        evidence.extend(external_opposition[:4])
        if separate_docs:
            evidence.append(AuthorityEvidence(
                "separate_id_layouts", "family", "medium", tuple(separate_docs[:4]),
                "Scoped documentation separates or declines to unify the kinds' layouts.",
            ))
        return width, "competing_family_layouts", ["competing_family_layouts"], evidence

    missing = []
    if (
        not artifacts.complete or len(witnesses) > _AUTHORITY_MAX_RECORDS
        or any(unknown.argument == "<parse>" for unknown in scanner.unknowns)
    ):
        missing.append("incomplete_family_evidence_scan")
    if not shared_sites:
        missing.append("missing_shared_observation_receiver")
    if not continuation:
        missing.append("missing_observer_counter_link")
    if not factory:
        missing.append("missing_registry_backed_factory")
    if not (stability or shared_docs):
        missing.append("missing_shared_layout_contract")
    elif width is None:
        missing.append(
            "missing_witness_receiver_link" if grounded_elsewhere
            else "missing_zero_padded_family_witness" if shared_docs
            else "missing_persisted_sequence_witness"
        )
    reason = missing[0] if missing else "documented_family_grammar" if shared_docs else "family_sequence_continuation"
    return width, reason, missing, evidence


def _id_accepts_minted_ids(continuation: _IdContinuation, prefixes: Iterable[str], width: int) -> bool:
    grammar = continuation.grammar
    if not (grammar and grammar.usable and len(grammar.fields) == 2
            and grammar.layout == (("field", 0), ("lit", "-"), ("field", 1))):
        return False
    _, digits = grammar.fields
    language = _authority_language(grammar.pattern)
    return bool(language and digits.kind == "digits" and (digits.min_len or 0) <= width
                and (digits.max_len is None or digits.max_len >= width + 1)
                and all(language.matches(f"{prefix}-{1:0{width}d}") for prefix in prefixes))


def _id_snapshot(
    analysis: AuthorityAnalysis, table: str, observer: FunctionInfo, continuations: list[_IdContinuation],
    factory: Optional[_IdFactory], sites: list[_IdSite], width: Optional[int], evidence: list[AuthorityEvidence],
    conflicts: dict[Conflict, _IdSite],
) -> None:
    scanner = analysis.scanner
    root = scanner.root
    rows = analysis.family_rows[table]
    continuation = continuations[0] if len(continuations) == 1 else None
    persisted_width_sites = [
        {"owner": site.owner, "receiver": site.receiver, "kind": site.kind, "field": site.field,
         "collection": site.collection, "width": site.width, "location": site.shape.loc.rel(root)}
        for site in sites if site.width and site.shape and site.effects and site.owner in analysis.reachable
    ]
    persisted_width_locations = {site["location"] for site in persisted_width_sites}
    migrations = _id_migrations(analysis, observer, sites)
    complete = not any(unknown.argument == "<parse>" for unknown in scanner.unknowns)
    family = {"registry": table, "observer": observer.key}
    if complete:
        scanner.family_observation_gaps.extend(
            {**family, **row, "kind": "FAMILY_OBSERVATION_GAP"}
            for row in migrations if row["observed"] is False
        )
    digest = hashlib.sha256()
    for module, info in sorted(scanner.modules.items()):
        digest.update(f"{module}\0{ast.dump(info.tree)}\0".encode("utf-8"))
    factory_width = factory.minimum_width if factory else None
    factory_known = bool(factory and factory.direct_update and factory.fn.key in analysis.reachable)
    observer_known = bool(continuation and continuation.grammar and continuation.direct_update
                          and continuation.rejects_unmatched)
    scanner.id_family_snapshots.append({
        **family, "members": sorted((kind, prefix) for prefix, (kind, _) in rows.items()),
        "location": observer.loc.rel(root),
        "factory": factory.fn.key if factory else None,
        "factory_location": factory.shape.loc.rel(root) if factory else None,
        "grammar_locations": sorted({c.grammar.loc.rel(root) for c in continuations if c.grammar}),
        "patterns": sorted({c.grammar.pattern for c in continuations if c.grammar}),
        "factory_suffix": factory.suffix if factory else None,
        "preferred_width": width,
        "factory_width": factory_width,
        "complete": complete,
        "modeled": factory_known and observer_known,
        "per_kind": bool(continuation and factory and continuation.per_kind and factory.per_kind),
        "observer_accepts_minted_ids": bool(
            observer_known and continuation and factory_width and _id_accepts_minted_ids(continuation, rows, factory_width)
        ),
        "fossils": persisted_width_sites,
        "migrations": migrations,
        "authority_citations": sorted({
            loc.rel(root if Path(loc.path).is_relative_to(root) else scanner.authority_baseline or root)
            for item in evidence
            if item.kind in {"family_identity_contract", "persisted_identity_layout", "family_width_witness"}
            and item.confidence == "medium"
            for loc in item.citations if Path(loc.path).suffix.lower() != ".py"
        }),
        "fossil_edges": sorted(
            (conflict.producer_loc.rel(root), conflict.consumer_loc.rel(root), conflict.grammar.loc.rel(root))
            for conflict in conflicts if conflict.producer_loc.rel(root) in persisted_width_locations
        ),
        "implementation_sha256": digest.hexdigest(),
    })


def _id_report_family(
    analysis: AuthorityAnalysis, artifacts: _IdArtifacts, table: str, observer: FunctionInfo,
    continuations: list[_IdContinuation], factory: Optional[_IdFactory], sites: list[_IdSite],
) -> None:
    scanner = analysis.scanner
    root = scanner.root
    rows = analysis.family_rows[table]
    conflicts = _id_family_conflicts(analysis, sites)
    continuation = continuations[0] if continuations else None
    width, reason, missing, evidence = _id_family_evidence(
        analysis, artifacts, rows, observer, continuation, factory, sites, conflicts,
    )
    expected = {prefix: f"{prefix}-{1:0{width}d}" for prefix in rows} if width is not None else {}
    factory_matches = factory.conforms(width) if factory and width is not None else None
    observed_patterns = {
        c.grammar.pattern for c in continuations if c.grammar
    }
    uses = scanner.grammars.get((observer.key, observer.bound_offset), ())
    languages = [_authority_language(pattern) for pattern in sorted(observed_patterns)]
    acceptance_known = (
        bool(languages) and all(language is not None for language in languages)
        and all(c.grammar is not None for c in continuations)
        and observed_patterns == {use.grammar.pattern for use in uses}
    )
    rejected = [
        sample for sample in expected.values() if not any(language and language.matches(sample) for language in languages)
    ] if acceptance_known else []
    proven_rejection = bool(rejected) and len(continuations) == 1 and continuations[0].rejects_unmatched
    if not missing and factory_matches is None:
        missing.append("unmodeled_factory_layout")
    if not missing and factory_matches is not False and (not acceptance_known or rejected and not proven_rejection):
        missing.append("unmodeled_observer_acceptance")
    if missing:
        reason = missing[0]
    _id_snapshot(analysis, table, observer, continuations, factory, sites, width if not missing else None,
                 evidence, conflicts)
    mismatch = factory_matches is False or proven_rejection
    risk = width is not None and (factory_matches is None or not acceptance_known or bool(rejected)) or any(
        site.width and factory and factory.conforms(site.width) is False for site in sites
    )
    if not (conflicts or mismatch or missing and risk or factory and reason == "missing_zero_padded_family_witness"):
        return

    supported = not missing and width is not None
    confidence = "medium" if supported else "none"
    status = "SUPPORTED" if supported else "UNDETERMINED"
    layout = (
        {"template": "{prefix}-{sequence:0" + str(width) + "d}", "minimum_width": width, "zero_pad": True}
        if supported else None
    )
    suffix = factory.suffix if factory else None
    family = {
        "registry": table,
        "observer": observer.key,
        "factory": {"function": factory.fn.key, "location": factory.shape.loc.rel(root)} if factory else None,
        "status": status,
        "confidence": confidence,
        "reason": reason,
        "missing_links": missing,
        "assessment": "producer-weighted" if supported else None,
        "sufficient_for_autonomous_adjudication": supported,
        "preferred_layout": layout,
        "required_resolution": {
            "canonical_emission": layout["template"], "sequence_continuation": "per_kind",
            "import_acceptance": "may_be_broader_than_canonical_emission",
        } if layout else None,
        "members": [
            {
                "kind": kind,
                "prefix": prefix,
                "registry_location": loc.rel(root),
                "observations": sorted({site.loc.rel(root) for site in sites if site.kind == kind}),
                "factory_emission": prefix + suffix if suffix is not None else None,
                "canonical_witness": expected[prefix] if supported else None,
            }
            for prefix, (kind, loc) in sorted(rows.items())
        ],
    }
    for conflict, site in conflicts.items():
        old = scanner._conflict_authority[conflict]
        new = replace(old, family=family, evidence=(*old.evidence, *evidence))
        constant = site.shape.constant if site.shape else None
        site_matches = width is not None and (
            site.width == width or constant is not None and _IdWitness(site.loc, constant, "source", False).conforms(width)
        )
        if supported and site_matches:
            if old.reason != "unique_pinned_bytes" or old.preferred_side != "producer" or scanner.authority_baseline is not None:
                new = replace(new, status=status, preferred_side="producer", confidence=confidence, reason=reason)
        elif not supported and (old.status == "UNDETERMINED" or reason == "competing_family_layouts"):
            new = replace(new, status=status, preferred_side=None, confidence=confidence, reason=reason)
        scanner._conflict_authority[conflict] = new

    scope = {
        "consumer": observer.key,
        "parameter": observer.params[observer.bound_offset],
        "location": factory.shape.loc.rel(root) if factory else observer.loc.rel(root),
        "scope": "family_emission",
        "closure_mode": "closed_exact" if supported else "unknown",
    }
    authority = AuthorityAssessment(status, confidence, None, reason, (), tuple(evidence), family)
    scanner.envelopes.append({
        **scope, "authority": authority.as_dict(root), "controls": [], "registry": table,
        "emission_conforms": factory_matches if supported else None,
        "observer_witness_check": {
            "status": "checked" if acceptance_known else "unknown",
            "rejected": rejected if supported else [],
        },
    })
    if supported and mismatch:
        detail = []
        if factory_matches is False:
            detail.append("The registry-backed factory emits a different layout from the authoritative family.")
        if rejected:
            detail.append(f"Linked observer fullmatch grammars exclude {len(rejected)} of {len(expected)} canonical small-value witnesses.")
        sample = next((expected[prefix] for prefix, (kind, _) in rows.items()
                       if any(site.kind == kind and site.width == width and site.effects for site in sites)), next(iter(expected.values())))
        scanner.envelope_findings.append({
            **scope, "kind": "FAMILY_ENVELOPE_MISMATCH", "blocking": True, "registry": table,
            "witness": sample, "witness_class": "canonical small-value family ID", "reason": " ".join(detail),
            "remediation": f"Mint {layout['template']} for every registered kind and continue its observed sequence; "
                           "import acceptance may remain broader than canonical emission.",
        })
    elif missing:
        scanner.envelope_findings.append({
            **scope, "kind": "UNKNOWN_FAMILY_AUTHORITY", "blocking": False, "registry": table,
            "reason": _ID_MISSING[reason], "missing_links": missing,
        })


def _scan_id_families(analysis: AuthorityAnalysis) -> None:
    scanner = analysis.scanner
    artifacts = None
    for key in scanner._method_index.get("observe", ()):
        observer = scanner.functions[key]
        if observer.bound_offset != 1 or len(observer.params) != 2:
            continue
        flow = _IdFlow(observer.node.body, observer.params)
        tables = {_id_registry(scanner.modules[observer.module], flow, node) for node in flow.nodes}
        linked = sorted(table for table in tables if table is not None and table in analysis.family_rows)
        for conflict, shape in scanner._conflict_shapes.items():
            old = scanner._conflict_authority[conflict]
            if old.reason != "insufficient_directional_evidence" or not (
                shape.parts and shape.parts[0][0] == "lit" and _PREFIX_START.match(str(shape.parts[0][1]))
                and len(shape.fields) == 1 and _ID_DECIMAL.fullmatch(shape.fields[0].spec)
            ):
                continue
            calls = [call for call in scanner._shape_calls.get(shape, ()) if call.callee == key and conflict.grammar in call.grammars]
            if calls and not any(call.node in analysis.active[call.caller] and call.caller in analysis.reachable for call in calls):
                scanner._conflict_authority[conflict] = replace(old, reason="missing_live_family_witness")
            elif calls and len(linked) != 1:
                scanner._conflict_authority[conflict] = replace(old, reason="missing_observer_registry_link")
        if len(linked) != 1:
            continue
        table, = linked
        sites = _id_sites(analysis, analysis.family_rows[table], observer)
        if not any(site.kind for site in sites):
            continue
        continuations = list(dict.fromkeys(
            cont for cont in _id_continuations(scanner, observer, flow) if cont.table == table
        ))
        if len({c.counter for c in continuations}) > 1:
            continuations = []
        factories = []
        if continuations:
            factories = [
                factory for fn in scanner.functions.values() if fn.class_key == observer.class_key and fn.key != key
                if (factory := _id_factory(scanner, fn, continuations[0]))
            ]
        if artifacts is None:
            artifacts = _IdArtifacts(scanner)
        _id_report_family(analysis, artifacts, table, observer, continuations, factories[0] if len(factories) == 1 else None, sites)


def main(argv: Optional[list[str]] = None) -> int:
    if (sys.argv[1:] if argv is None else argv) == ["--envelope-probe-worker"] and sys.flags.isolated:
        return _envelope_probe_worker()
    parser = argparse.ArgumentParser(description="Deterministic producer/consumer contract scanner")
    parser.add_argument("root", help="repository/package root to scan")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--include-tests", action="store_true", help="include test files (default excludes them as intentional negative-contract producers)")
    parser.add_argument("--authority-baseline", type=Path, help="trusted pristine directory for envelope and ID-family authority")
    parser.add_argument("--oracle-decisions", type=Path, help="trusted oracle-decisions.json outside the workspace")
    parser.add_argument("--no-fail", action="store_true", help="exit zero even when conflicts or blocking envelope findings are found")
    args = parser.parse_args(argv)

    root = Path(args.root)
    if not root.exists() or not root.is_dir():
        print(f"contract_scan: root is not a directory: {root}", file=sys.stderr)
        return 2
    scanner = ContractScanner(
        root, include_tests=args.include_tests, authority_baseline=args.authority_baseline,
        oracle_decisions=args.oracle_decisions,
    )
    scanner.scan()
    if args.json:
        print(json.dumps(scanner.report_dict(), indent=2, sort_keys=True))
    else:
        print(scanner.text_report(), end="")
    if (scanner.conflicts or scanner.family_observation_gaps
            or any(item["blocking"] for item in scanner.envelope_findings)) and not args.no_fail:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
