"""Mechanical contract-conflict enforcement hooks.

This module complements deep_hooks.py rather than replacing it. It scans the workspace
with the bundled contract scanner, injects high-confidence producer/consumer
contradictions, and retains each obligation until a fresh scan verifies an
authority-backed resolution, a valid escalation covers it, or the budget ends.

A producer shape that the scanner cannot model is not, by itself, a conflict. An
inconclusive probe of a closed input contract is not evidence of resolution, and a
scanner failure in the presence of known obligations cannot certify a clean Stop event.
"""
import ast
import hashlib
import importlib.util
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

STATE_DIR = os.path.join(tempfile.gettempdir(), "devin-swe-harness-contract")


def _resolve_scanner():
    """Prefer the scanner copied alongside the hook; otherwise use the bundle."""
    hook_dir = Path(__file__).resolve().parent
    sibling = hook_dir / "contract_scan.py"
    if sibling.is_file() or hook_dir.name != "hooks" or not (hook_dir.parent / "VERSION").is_file():
        return str(sibling)
    return str(hook_dir.parent / "scanner" / "contract_scan.py")


SCANNER = _resolve_scanner()
def scan_timeout_s():
    try:
        value = int(os.environ.get("CONTRACT_ENFORCEMENT_SCAN_TIMEOUT_S", 45))
    except ValueError:
        value = 45
    return value if value > 0 else 45
MAX_FILES_FINGERPRINT = 20000
MAX_INJECT_CONFLICTS = 3
MAX_CONTEXT_CHARS = 2200
MAX_BLOCK_CHARS = 5200
EVIDENCE_SNAPSHOT_VERSION = 1
TERMINATION_ARTIFACT = "ENFORCEMENT_TERMINATED.json"
BUDGET_DEFAULTS = {"cluster_blocks": 6, "session_blocks": 12, "stall_points": 4}
MAX_HEARTBEATS = 200
MAX_STALL_HISTORY = 16
MAX_BUDGET_FILE_BYTES = 256 * 1024
MAX_FALLBACK_FILES = 256
FINGERPRINT_SKIP_DIRS = {".git", ".devin", ".devin-state", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache"}
MUTATION_TOOLS = {"exec", "edit", "write", "apply_patch"}
VALIDATION_RE = re.compile(r"\b(?:pytest|unittest|contract_scan|py_compile|compileall|npm\s+test)\b")
PATCH_PATH_RE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): ([^\r\n]+)", re.MULTILINE)
HUMAN_ACTION = "Review the unresolved evidence with the contract owner and decide which authority should govern."
LOC_RE = re.compile(r"^(.+):([0-9]+)$")
QUOTE_RE = re.compile(
    r"`(?P<code>[^`]*)`"
    r"|(?<!\w)(?P<prefix>br|rb|fr|rf|[bfru])?"
    r"(?:\"(?P<double>(?:\\[^\r\n]|[^\"\\\r\n])*)\"|'(?P<single>(?:\\[^\r\n]|[^'\\\r\n])*)'(?!\w))",
    re.IGNORECASE,
)
REQUIRED_COMMON = ("locations", "authority_a", "authority_b", "conflict", "evidence_tried")
FALSE_KINDS = {"false_positive", "false-positive", "scanner_false_positive", "scanner-false-positive"}
DEAD_KINDS = {"dead_code", "dead-code", "dead_code_removal", "dead-code-removal"}
ESCALATED_PROVISIONAL = "ESCALATED_PROVISIONAL"
PROVISIONAL_NOTICE = (
    "provisional resolution direction contradicts the open escalation frame; "
    "this resolution is provisional pending escalation answer"
)
AUTHORITY_BASELINE_ENV = "CONTRACT_ENFORCEMENT_BASELINE_DIR"
REPLAY_BASELINE_ENV = "CONTRACT_ENFORCEMENT_REPLAY_BASELINE_DIR"
ENVELOPE_ORACLE_ENV = "CONTRACT_ENFORCEMENT_ORACLE_DECISIONS"
ENVELOPE_CONFIRMED_REJECTIONS = {"ValueError", "TypeError", "discarded"}
AUTHORITY_ARTIFACTS = ("AUTHORITY_DECISION.md", "ACCEPTANCE_CHECKLIST.md")
AUTHORITY_PROTOCOL = (
    "In AUTHORITY_DECISION.md use four consecutive bullet lines: "
    "'- Producer: `file:line`', '- Consumer: `file:line`', "
    "'- Evidence: `file:line` `verbatim external example`', and '- Rationale: why it determines the emitted shape'. "
    "Cite unchanged baseline documentation or fixtures, not newly authored claims."
)
FAMILY_PROTOCOL = (
    "Preserve the live fossil, mint the pinned layout with a per-kind high-water counter, "
    "and observe imported identity fields before installing the generator. Broader import acceptance is allowed. "
    "Use the authority record below: Producer = live fossil (or factory if no fossil), "
    "Consumer = linked observer, grammar or competing factory; Evidence = verbatim quote from a cited pristine artifact."
)
AUTHORITY_SUFFIXES = {".md", ".rst", ".txt", ".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".wire", ".dat"}
AUTHORITY_SKIP = FINGERPRINT_SKIP_DIRS | {"hidden", "node_modules", "oracle", "vendor", ".venv", "venv", "site-packages"}
MAX_AUTHORITY_FILES = 256
MAX_AUTHORITY_LINES = 16384
MAX_RESOLUTION_ROUTES = 2048
MAX_RESOLUTION_SITES = 8192
AUTHORITY_RECORD_RE = re.compile(
    r"^- Producer: `([^`\n]+)`[ \t]*\n"
    r"- Consumer: `([^`\n]+)`[ \t]*\n"
    r"- Evidence: `([^`\n]+)`[ \t]+([^\n]+)\n"
    r"- Rationale: (\S[^\n]*)", re.MULTILINE,
)
DOCUMENTED_MULTIPLICITY_RE = re.compile(
    r"\bexternally constrained\b[^;\n]{0,180}\b(?:byte shapes|wire shapes|wire formats)\s+differ\b",
    re.IGNORECASE,
)
EVIDENCE_POSITIVE_RE = re.compile(r"\b(?:expected|golden|pinned|authoritative|canonical|production|external)\b", re.I)
EVIDENCE_NEGATIVE_RE = re.compile(r"\b(?:invalid|malformed|reject(?:ed|ions?)?|negative|mock|never)\b", re.I)


def enabled():
    if os.environ.get("SWE_HARNESS", "1").strip().lower() in {"0", "false", "no", "off"}:
        return False
    return os.environ.get("CONTRACT_ENFORCEMENT", "1").strip().lower() not in {"0", "false", "no", "off"}


def project_dir(data=None):
    data = data or {}
    for value in (os.environ.get("DEVIN_PROJECT_DIR"), data.get("cwd"), os.getcwd()):
        if isinstance(value, str) and value and os.path.isdir(value):
            return os.path.abspath(value)
    return os.getcwd()


def norm_root(path):
    return os.path.normcase(os.path.realpath(path))


def state_path(data, root):
    key = f"{norm_root(root)}\0{data.get('session_id') or ''}"
    return os.path.join(STATE_DIR, hashlib.sha1(key.encode("utf-8")).hexdigest()[:16] + ".json")


def ensure_private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)


def harden_private_file(path):
    if os.name == "posix":
        os.chmod(path, 0o600)


def atomic_write_text(path, text, newline=None, skip_unchanged=False):
    target = os.fspath(path)
    newline = os.linesep if newline is None else newline
    if newline in ("", "\n"):
        data = text.encode("utf-8")
    else:
        data = text.replace("\n", newline).encode("utf-8")
    unchanged = False
    if skip_unchanged:
        try:
            with open(target, "rb") as handle:
                unchanged = handle.read() == data
        except OSError:
            pass
    if unchanged and not os.path.islink(target):
        harden_private_file(target)
        return
    directory = os.path.dirname(os.path.abspath(target))
    fd, tmp = tempfile.mkstemp(prefix=".atomic-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
        harden_private_file(tmp)
        # One initial os.replace attempt plus up to three retries for transient file locks.
        for attempt in range(4):
            try:
                os.replace(tmp, target)
                break
            except PermissionError:
                if attempt == 3:
                    raise
                time.sleep(0.05)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Lock:
    """Small cross-process lock that mirrors deep_hooks.py without sharing its state."""

    def __init__(self, path):
        self.path, self.owned = path + ".lock", False

    def __enter__(self):
        os.makedirs(STATE_DIR, exist_ok=True)
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            try:
                os.mkdir(self.path)
                self.owned = True
                break
            except FileExistsError:
                try:
                    if time.time() - os.path.getmtime(self.path) > 120:
                        os.rmdir(self.path)
                        continue
                except OSError:
                    pass
                time.sleep(0.03)
            except OSError:
                break
        return self

    def __exit__(self, *exc):
        if self.owned:
            try:
                os.rmdir(self.path)
            except OSError:
                pass


def load_state(path):
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    directory = os.path.dirname(path)
    if directory:
        ensure_private_dir(directory)
    atomic_write_text(path, json.dumps(state))


def split_location(value):
    match = LOC_RE.match(str(value or "").strip())
    if not match:
        return "", 0
    path, line = match.groups()
    try:
        return path.replace("\\", "/"), int(line)
    except ValueError:
        return path.replace("\\", "/"), 0


def normalize_rel(value, root):
    text = str(value or "").strip().strip("`").replace("\\", "/")
    if "\0" in text:
        return ""
    path = Path(text)
    if not path.is_absolute() and (path.anchor or re.match(r"^[A-Za-z]:", text)):
        return ""
    base = Path(os.path.abspath(root))
    try:
        candidate = Path(os.path.abspath(base / path))
        rel = candidate.relative_to(base)
        if rel.parts and candidate.resolve().is_relative_to(base.resolve()):
            return rel.as_posix()
    except (OSError, ValueError, RuntimeError):
        return ""
    return ""


def read_lines(root, rel):
    try:
        rel = normalize_rel(rel, root)
        if not rel:
            return []
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace", newline=None) as handle:
            return handle.read().splitlines()
    except OSError:
        return []


def nearest_nonblank(lines, index, step):
    pos = index + step
    while 0 <= pos < len(lines):
        if lines[pos].strip():
            return lines[pos].strip()[:300]
        pos += step
    return ""


def source_snapshot(root, rel, line):
    lines = read_lines(root, rel)
    if not (1 <= line <= len(lines)):
        return {"line_count": len(lines), "line_text": "", "prev": "", "next": ""}
    index = line - 1
    return {
        "line_count": len(lines),
        "line_text": lines[index].strip()[:300],
        "prev": nearest_nonblank(lines, index, -1),
        "next": nearest_nonblank(lines, index, 1),
    }


def grammar_parts(text, location=None):
    raw = str(text or "")
    if location:
        path, line = split_location(location)
        return path, line, raw.removeprefix(f"{location} regex ")
    if " regex " not in raw:
        return "", 0, ""
    loc, pattern = raw.split(" regex ", 1)
    path, line = split_location(loc)
    return path, line, pattern


class ScannerLoadError(RuntimeError):
    pass


class ScannerReportError(RuntimeError):
    pass


@lru_cache(maxsize=2)
def load_scanner(path):
    try:
        spec = importlib.util.spec_from_file_location("_enforcement_contract_scan", path)
        if spec is None or spec.loader is None:
            raise ImportError("contract scanner cannot be loaded")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ScannerLoadError(f"{type(exc).__name__}: {exc}") from exc
    return module


def static_string(node, bindings):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if not isinstance(node, ast.JoinedStr):
        return None
    parts = []
    for part in node.values:
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            parts.append(part.value)
        elif (isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None
              and isinstance(part.value, ast.Name) and part.value.id in bindings):
            parts.append(bindings[part.value.id])
        else:
            return None
    return "".join(parts)


def folded_regex_arguments(tree):
    if any(isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names) for node in tree.body):
        return
    writes = defaultdict(int)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            writes[node.id] += 1
        elif isinstance(node, ast.alias):
            writes[node.asname or node.name.split(".")[0]] += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            writes[node.name] += 1
    if writes["re"] != 1:
        return
    bindings = {}
    re_imported = False
    for node in tree.body:
        if isinstance(node, ast.Import) and any(alias.name == "re" and alias.asname is None for alias in node.names):
            re_imported = True
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target, value = node.targets[0], node.value
        if isinstance(target, ast.Name) and writes[target.id] == 1:
            if isinstance(value, ast.Constant) and isinstance(value.value, str) and len(value.value) <= 1024:
                bindings[target.id] = value.value
        if (re_imported and isinstance(value, ast.Call) and len(value.args) == 1 and not value.keywords
                and isinstance(value.args[0], ast.JoinedStr) and ast.unparse(value.func) == "re.compile"):
            pattern = static_string(value.args[0], bindings)
            if pattern is not None and len(pattern) <= 1024:
                yield value, ast.copy_location(ast.Constant(pattern), value.args[0])


def grammar_alternatives(scanner, consumer, grammars, forwards):
    if len(grammars) == 1:
        return True
    wanted = set(grammars)
    matched = [key for key, uses in scanner.grammars.items()
               if key[0] == consumer and {use.grammar for use in uses} == wanted]
    if len(matched) != 1:
        return False
    key, = matched
    visited = set()
    while key not in visited:
        visited.add(key)
        direct = scanner.direct_grammars.get(key, [])
        next_keys = forwards.get(key, set())
        if direct:
            if next_keys or {use.grammar for use in direct} != wanted:
                return False
            break
        if len(next_keys) != 1:
            return False
        key, = next_keys
    else:
        return False
    body = scanner.functions[key[0]].node.body
    fullmatches = {
        node for statement in body for node in ast.walk(statement)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "fullmatch"
    }
    if len(fullmatches) != len(wanted):
        return False
    for assignment, guard in zip(body, body[1:]):
        if not (isinstance(assignment, ast.Assign) and len(assignment.targets) == 1
                and isinstance(assignment.targets[0], ast.Name) and isinstance(assignment.value, ast.BoolOp)
                and isinstance(assignment.value.op, ast.Or) and set(assignment.value.values) == fullmatches
                and {node.lineno for node in fullmatches} == {use.use_loc.line for use in direct}
                and isinstance(guard, ast.If)):
            continue
        name = assignment.targets[0].id
        if (ast.unparse(guard.test) == f"{name} is None"
                and guard.body and isinstance(guard.body[0], ast.Raise)):
            return True
    return False


def wire_layout(shape):
    if shape.constant is not None:
        return [["lit", shape.constant]]
    return [[kind, value if kind == "lit" else shape.fields[value].spec] for kind, value in shape.parts]


def wire_pattern(scanner_module, shape, grammar, rendered=False):
    if shape.constant is not None:
        return re.escape(shape.constant)
    aligned = scanner_module.align_shape_to_grammar(shape, grammar)
    if not shape.parts or shape.unknown_note:
        return ""
    if aligned is not None:
        mapping, _static = aligned
    elif len(shape.fields) == len(grammar.fields):
        mapping = {index: index for index in range(len(shape.fields))}
    else:
        return ""
    parts = []
    for kind, value in shape.parts:
        if kind == "lit":
            parts.append(re.escape(value))
            continue
        if value not in mapping:
            return ""
        field = shape.fields[value]
        rx = grammar.fields[mapping[value]]
        if re.fullmatch(r"0[1-9][0-9]?d", field.spec):
            width = field.width
            parts.append(rf"(?:[0-9]{{{width}}}|[1-9][0-9]{{{width},}})" if rendered else rf"[0-9]{{{width},}}")
        elif field.spec in {"", "d"} and rx.kind in {"int", "digits"}:
            parts.append(r"(?:0|[1-9][0-9]*)")
        elif re.fullmatch(r"\+?\.[0-9]{1,2}f", field.spec):
            sign = "[+-]" if field.spec.startswith("+") else "-?"
            whole = r"(?:0|[1-9][0-9]*)" if rendered else "[0-9]+"
            parts.append(rf"{sign}{whole}\.[0-9]{{{field.precision}}}")
        elif field.spec in {"", "s"} and rx.kind in {"upper", "lower"} and rx.min_len is not None:
            letters = "[A-Z]" if rx.kind == "upper" else "[a-z]"
            parts.append(letters + f"{{{rx.min_len},{'' if rx.max_len is None else rx.max_len}}}")
        else:
            return ""
    return "".join(parts)


def scanner_routes(module, scanner):
    analysis = module.AuthorityAnalysis(scanner)
    analysis._index_calls()
    routes, present, inactive = [], set(), set()
    alternatives = {}
    comparisons = {}
    forwards = defaultdict(set)
    for edge in scanner.consumer_edges:
        callee = (edge.callee_key, edge.callee_param)
        if callee in scanner.grammars:
            forwards[(edge.caller_key, edge.caller_param)].add(callee)

    def route_key(caller, target, consumer):
        return json_sig((caller, target, consumer))

    def record(shape, caller, target, consumer, grammars, site, live, argument):
        key = route_key(caller, target, consumer) if argument is None else json_sig((caller, target, consumer, argument))
        if not live:
            inactive.add(key)
            return
        present.add(key)
        if len(routes) >= MAX_RESOLUTION_ROUTES:
            return
        grammars = tuple(dict.fromkeys(grammars))
        policy = (consumer, grammars)
        if policy not in alternatives:
            alternatives[policy] = grammar_alternatives(scanner, consumer, grammars, forwards)
        accepted = []
        models, rendered = set(), set()
        for grammar in grammars:
            pair = (shape, grammar)
            if pair not in comparisons:
                reasons, unsupported = scanner.compare_shape(shape, grammar)
                model = wire_pattern(module, shape, grammar)
                comparisons[pair] = (not reasons and not unsupported, model,
                                     wire_pattern(module, shape, grammar, rendered=True) if model else "")
            compatible, model, actual = comparisons[pair]
            if compatible:
                accepted.append(grammar.pattern)
            if model:
                models.add(model)
                rendered.add(actual)
        routes.append({
            "key": key, "producer_location": shape.loc.rel(scanner.root), "shape": shape.expression,
            "site": site, "consumer_location": scanner.functions[consumer].loc.rel(scanner.root),
            "layout": wire_layout(shape), "patterns": sorted({grammar.pattern for grammar in grammars}),
            "grammars": sorted({grammar.loc.rel(scanner.root) for grammar in grammars}),
            "accepted": sorted(set(accepted)) if alternatives[policy] else [],
            "model": next(iter(models)) if len(models) == 1 else "",
            "rendered": next(iter(rendered)) if len(rendered) == 1 else "",
            "reachable": caller in analysis.reachable, "named": target == "<serializer>",
        })

    for shape, calls in scanner._shape_calls.items():
        origin = analysis._producer_origin(shape)
        for call in calls:
            fn = scanner.functions[call.caller]
            live = call.node in analysis.active[call.caller] and (not origin or origin[1] in analysis.active[origin[0]])
            site = module.Loc(fn.loc.path, call.node.lineno).rel(scanner.root)
            slots = [
                index for index, _ in scanner._call_argument_bindings(scanner.functions[call.callee], call.node)
                if {use.grammar for use in scanner.grammars.get((call.callee, index), ())} == set(call.grammars)
            ]
            record(shape, call.caller, ast.unparse(call.node.func), call.callee, call.grammars, site, live,
                   slots[0] if len(slots) == 1 else None)
    for owner, shapes in scanner.serializer_shapes.items():
        role, suffix = scanner._pair_suffix(scanner.functions[owner].name)
        if role != "producer":
            continue
        fn = scanner.functions[owner]
        for shape in shapes:
            origin = analysis._producer_origin(shape)
            for consumer in scanner.shape_consumers.get((shape.loc.path, shape.loc.line, shape.expression), ()):
                peer = scanner.functions[consumer]
                if (fn.module, fn.class_key, ("consumer", suffix)) != (
                        peer.module, peer.class_key, scanner._pair_suffix(peer.name)):
                    continue
                uses = [use for (key, _), values in scanner.grammars.items() if key == consumer for use in values]
                record(shape, owner, "<serializer>", consumer, (use.grammar for use in uses),
                       shape.loc.rel(scanner.root), not origin or origin[1] in analysis.active[origin[0]], None)
    for fn in scanner.functions.values():
        for node in analysis.active[fn.key]:
            if isinstance(node, ast.Call):
                callee = scanner._resolve_call_function(fn, node.func)
                if callee not in scanner.functions:
                    continue
                target = ast.unparse(node.func)
                if len(present) < MAX_RESOLUTION_SITES:
                    present.add(route_key(fn.key, target, callee))
                for index, _ in scanner._call_argument_bindings(scanner.functions[callee], node):
                    if len(present) < MAX_RESOLUTION_SITES:
                        present.add(json_sig((fn.key, target, callee, index)))
    return {"routes": routes, "present": sorted(present), "inactive": sorted(inactive),
            "complete": len(routes) < MAX_RESOLUTION_ROUTES and len(present) < MAX_RESOLUTION_SITES}


def scan_contract_snapshot(scanner_path, root, settings=None):
    module = load_scanner(scanner_path)
    settings = settings or {}

    class SnapshotScanner(module.ContractScanner):
        capture_conflict_evidence = True

        def _collect_regex_defs(self, info):
            replacements = list(folded_regex_arguments(info.tree))
            originals = [(call, call.args[0]) for call, _ in replacements]
            for call, replacement in replacements:
                call.args[0] = replacement
            try:
                super()._collect_regex_defs(info)
            finally:
                for call, original in originals:
                    call.args[0] = original

    envelope_kwargs = {}
    captured = None
    if hasattr(module, "read_envelope_documents"):
        baseline = settings.get("baseline")
        oracle = settings.get("oracle")
        if settings.get("capture") and not baseline:
            captured = module.read_envelope_documents(Path(root))
        envelope_kwargs = {
            "authority_baseline": Path(baseline) if baseline else None,
            "oracle_decisions": Path(oracle) if oracle else None,
            "authority_documents": captured if captured is not None else settings.get("documents"),
            "tracked_envelope_witnesses": settings.get("tracked_envelope_witnesses"),
        }
    scanner = SnapshotScanner(Path(root), **envelope_kwargs)
    scanner.scan()
    report = scanner.report_dict()
    if captured is not None:
        report["captured_envelope_documents"] = captured
    report["resolution_snapshot"] = scanner_routes(module, scanner)
    print(json.dumps(report))
    return 0


def report_entries(report, key, label):
    items = report[key]
    for item in items:
        if not isinstance(item, dict):
            raise ScannerReportError(f"{label} entry is not an object")
    return items


def require_report_string(item, key, label):
    if key not in item:
        raise ScannerReportError(f"{label} missing '{key}'")
    if not isinstance(item[key], str):
        raise ScannerReportError(f"{label} '{key}' is not a string")


def validate_family_item(item, label):
    """Validate the identity fields id_family_key dereferences on snapshots and findings."""
    if "registry" not in item:
        raise ScannerReportError(f"{label} missing registry")
    if not isinstance(item["registry"], str):
        raise ScannerReportError(f"{label} registry is not a string")
    observer = item.get("observer")
    if observer:
        if not isinstance(observer, str):
            raise ScannerReportError(f"{label} observer is not a string")
    elif not isinstance(item.get("consumer"), str):
        raise ScannerReportError(f"{label} missing observer or consumer")


def validate_family_finding(item):
    validate_family_item(item, "family finding")
    require_report_string(item, "kind", "family finding")


def validate_family_snapshot(item):
    """Validate the snapshot fields the enforcement layer dereferences while tracking
    and adjudicating a family: presence for every hard-indexed scalar, container types
    for the nested collections, and the keys fossil/migration rows are indexed by."""
    validate_family_item(item, "family snapshot")
    for key in ("location", "factory", "factory_location", "factory_suffix", "preferred_width", "factory_width",
                "complete", "modeled", "per_kind", "observer_accepts_minted_ids", "implementation_sha256"):
        if key not in item:
            raise ScannerReportError(f"family snapshot missing '{key}'")
    for key in ("fossils", "migrations", "members", "grammar_locations", "patterns",
                "authority_citations", "fossil_edges"):
        if key not in item:
            raise ScannerReportError(f"family snapshot missing '{key}'")
        if not isinstance(item[key], list):
            raise ScannerReportError(f"family snapshot '{key}' is not a list")
    for fossil in item["fossils"]:
        if not isinstance(fossil, dict):
            raise ScannerReportError("family snapshot fossil entry is not an object")
        for key in ("owner", "receiver", "kind", "field", "collection", "width", "location"):
            if key not in fossil:
                raise ScannerReportError(f"family snapshot fossil missing '{key}'")
    for row in item["migrations"]:
        if not isinstance(row, dict):
            raise ScannerReportError("family snapshot migration entry is not an object")
        for key in ("entrypoint", "collection", "field", "observed"):
            if key not in row:
                raise ScannerReportError(f"family snapshot migration missing '{key}'")
    for member in item["members"]:
        if not isinstance(member, list):
            raise ScannerReportError("family snapshot member entry is not a list")
    for edge in item["fossil_edges"]:
        if not isinstance(edge, list):
            raise ScannerReportError("family snapshot fossil edge is not a list")
    for citation in item["authority_citations"]:
        if not isinstance(citation, str):
            raise ScannerReportError("family snapshot authority citation is not a string")


BLOCKING_ENVELOPE_KINDS = {"DEAD_ACCEPTANCE", "UNKNOWN_ACCEPTANCE", "FAMILY_ENVELOPE_MISMATCH"}


def validate_envelope_finding(item):
    """Validate a blocking envelope finding. Non-blocking findings are not consumed by
    the enforcement layer, but blocking ones feed witness tracking, eviction decisions
    and the injected verdict text; compaction routes them purely by kind, so an
    unrecognized blocking kind would be dropped silently."""
    if item.get("blocking") is not True:
        return
    require_report_string(item, "kind", "blocking envelope finding")
    kind = item["kind"]
    if kind not in BLOCKING_ENVELOPE_KINDS:
        raise ScannerReportError("blocking envelope finding kind is not recognized")
    require_report_string(item, "consumer", "blocking envelope finding")
    require_report_string(item, "location", "blocking envelope finding")
    if kind == "FAMILY_ENVELOPE_MISMATCH":
        validate_family_finding(item)
        return
    require_report_string(item, "reason", "blocking envelope finding")
    require_report_string(item, "remediation", "blocking envelope finding")
    require_report_string(item, "authority_location", "blocking envelope finding")
    if kind == "DEAD_ACCEPTANCE":
        for key in ("witness", "witness_class", "authority_id", "grammar_location"):
            require_report_string(item, key, "blocking envelope finding")


def validate_report_structure(report, compacted=False):
    """Raise ScannerReportError for a parseable-but-malformed scanner report.

    This must run before compaction or consumption normalizes the report: a wrong
    container type or non-object entry that compaction drops or remaps is a clean
    verdict the scan did not earn, and a raw KeyError/TypeError escaping the scan
    path fails open at the outermost catch. Only fields the enforcement layer
    actually dereferences are validated. Raw scanner output carries envelope_findings
    and family_observation_gaps; compacted reports carry the routed dead_acceptances,
    unknown_acceptances and family_findings lists instead.
    """
    if not isinstance(report, dict):
        raise ScannerReportError("scanner report is not an object")
    list_keys = ["conflicts", "producer_inconsistencies", "unknowns", "envelope_reprobes",
                 "envelopes", "id_family_snapshots"]
    list_keys += ["dead_acceptances", "unknown_acceptances", "family_findings"] if compacted \
        else ["envelope_findings", "family_observation_gaps"]
    for key in list_keys:
        if key not in report:
            raise ScannerReportError(f"scanner report missing '{key}'")
        if not isinstance(report[key], list):
            raise ScannerReportError(f"scanner report key '{key}' is not a list")
    for key in ("coverage", "resolution_snapshot"):
        if key not in report:
            raise ScannerReportError(f"scanner report missing '{key}'")
        if not isinstance(report[key], dict):
            raise ScannerReportError(f"scanner report key '{key}' is not an object")
    if "conflict_evidence" in report and not isinstance(report["conflict_evidence"], dict):
        raise ScannerReportError("scanner report key 'conflict_evidence' is not an object")
    routes = report["resolution_snapshot"].get("routes")
    if routes is not None and not isinstance(routes, list):
        raise ScannerReportError("scanner report key 'resolution_snapshot.routes' is not a list")

    for item in report_entries(report, "conflicts", "conflict"):
        for side in ("producer", "consumer"):
            if item.get(side) and not isinstance(item[side], dict):
                raise ScannerReportError(f"conflict {side} is not an object")
    for item in report_entries(report, "producer_inconsistencies", "producer-inconsistency"):
        if "producers" not in item:
            raise ScannerReportError("producer-inconsistency entry missing producers list")
        if not isinstance(item["producers"], list):
            raise ScannerReportError("producer-inconsistency producers is not a list")
        for producer in item["producers"]:
            if not isinstance(producer, dict):
                raise ScannerReportError("inconsistency producer entry is not an object")
    report_entries(report, "unknowns", "unknown")
    for item in report_entries(report, "id_family_snapshots", "family snapshot"):
        validate_family_snapshot(item)
    for item in report_entries(report, "envelope_reprobes", "envelope reprobe"):
        for key in ("consumer", "witness", "outcome"):
            require_report_string(item, key, "envelope reprobe")
    for item in report_entries(report, "envelopes", "envelope"):
        for key in ("consumer", "location"):
            require_report_string(item, key, "envelope")
    if compacted:
        for item in report_entries(report, "dead_acceptances", "dead acceptance"):
            for key in ("kind", "consumer", "location", "witness", "reason", "remediation",
                        "authority_location", "witness_class", "authority_id", "grammar_location"):
                require_report_string(item, key, "dead acceptance")
        for item in report_entries(report, "unknown_acceptances", "unknown acceptance"):
            for key in ("kind", "consumer", "location", "reason", "remediation", "authority_location"):
                require_report_string(item, key, "unknown acceptance")
        for item in report_entries(report, "family_findings", "family finding"):
            validate_family_finding(item)
    else:
        for item in report_entries(report, "envelope_findings", "envelope finding"):
            validate_envelope_finding(item)
        for item in report_entries(report, "family_observation_gaps", "family finding"):
            validate_family_finding(item)


def compact_report(report):
    conflicts = report.get("conflicts") if isinstance(report, dict) else []
    coverage = report.get("coverage") if isinstance(report, dict) else {}
    unknowns = report.get("unknowns") if isinstance(report, dict) else []
    inconsistencies = report.get("producer_inconsistencies") if isinstance(report, dict) else []
    envelope = [item for item in report.get("envelope_findings", []) if item.get("blocking") is True]
    return {
        "conflict_count": int(report.get("conflict_count") or len(conflicts or [])),
        "conflicts": conflicts if isinstance(conflicts, list) else [],
        "conflict_evidence": report.get("conflict_evidence") or {},
        "producer_inconsistency_count": int(report.get("producer_inconsistency_count") or len(inconsistencies or [])),
        "producer_inconsistencies": (inconsistencies[:100] if isinstance(inconsistencies, list) else []),
        "dead_acceptances": [item for item in envelope if item["kind"] == "DEAD_ACCEPTANCE"],
        "unknown_acceptances": [item for item in envelope if item["kind"] == "UNKNOWN_ACCEPTANCE"],
        "envelope_reprobes": report.get("envelope_reprobes") or [],
        "envelopes": report.get("envelopes") or [],
        "id_family_snapshots": report.get("id_family_snapshots") or [],
        "family_findings": ([item for item in envelope if item["kind"] == "FAMILY_ENVELOPE_MISMATCH"]
                            + (report.get("family_observation_gaps") or [])),
        "captured_envelope_documents": report.get("captured_envelope_documents"),
        "coverage": coverage if isinstance(coverage, dict) else {},
        "unknown_count": len(unknowns) if isinstance(unknowns, list) else 0,
        # UNKNOWN entries are enforcement evidence only; entries beyond this cap are deliberately not injected.
        "unknowns": (unknowns[:200] if isinstance(unknowns, list) else []),
        "resolution_snapshot": report.get("resolution_snapshot") or {},
    }


def scan_workspace(root, **envelope_settings):
    """Run the production scanner in a subprocess and return (report, error).

    Subprocess-level failures (missing scanner, timeout, non-zero exit, unparseable
    output) return an error string. A parseable-but-malformed report instead raises
    ScannerReportError before compaction can normalize the malformedness away: the
    caller gate treats it as scanner corruption, not as an inconclusive scan.
    """
    if not os.path.exists(SCANNER):
        return None, f"contract scanner missing: {SCANNER}"
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-B", __file__, "--scan-contract-snapshot", SCANNER, root],
            input=json.dumps(envelope_settings),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=scan_timeout_s(),
        )
    except subprocess.TimeoutExpired:
        return None, f"contract scanner timed out after {scan_timeout_s()}s"
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"contract scanner failed to start: {exc}"
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout or f"scanner exit {proc.returncode}")[:500]
    try:
        report = json.loads(proc.stdout)
    except ValueError as exc:
        return None, f"contract scanner emitted an invalid report: {exc}"
    validate_report_structure(report)
    try:
        return compact_report(report), None
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ScannerReportError(f"scanner report normalization failed: {one_line(exc, 200)}") from exc


def py_fingerprint(root):
    """Return a fingerprint of Python file paths and size/mtime metadata used for cache invalidation."""
    digest = hashlib.sha1()
    count = 0
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(name for name in dirnames if name.lower() not in AUTHORITY_SKIP)
            for filename in sorted(filenames):
                if not filename.endswith(".py"):
                    continue
                count += 1
                if count > MAX_FILES_FINGERPRINT:
                    digest.update(b"TRUNCATED")
                    break
                full = os.path.join(dirpath, filename)
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                try:
                    stat = os.stat(full)
                    token = f"{rel}\0{stat.st_size}\0{stat.st_mtime_ns}\n"
                except OSError:
                    token = f"{rel}\0missing\n"
                digest.update(token.encode("utf-8", "replace"))
            if count > MAX_FILES_FINGERPRINT:
                break
    except OSError:
        digest.update(b"unreadable-root")
    return digest.hexdigest()


def scan_cached(root, state, force=False, capture_authority=False):
    try:
        scanner_stat = os.stat(SCANNER)
    except OSError as exc:
        return None, None, False, f"contract scanner not accessible: {exc}"
    scanner_key = [SCANNER, scanner_stat.st_size, scanner_stat.st_mtime_ns]
    ens = enforcement_state(state)
    baseline = baseline_source(root, REPLAY_BASELINE_ENV) or baseline_source(root, AUTHORITY_BASELINE_ENV)
    oracle = os.environ.get(ENVELOPE_ORACLE_ENV)
    oracle = oracle if oracle and os.path.isabs(oracle) else None
    oracle_stamp = None
    if oracle:
        try:
            info = os.stat(oracle)
            oracle_stamp = (info.st_size, info.st_mtime_ns)
        except OSError:
            pass
    fingerprint = json_sig((py_fingerprint(root), baseline, oracle, oracle_stamp))
    cached = state.get("scan") if isinstance(state.get("scan"), dict) else {}
    if isinstance(cached.get("report"), dict):
        # A malformed legacy cache must never seed witnesses or satisfy a hit: validate
        # the consumable shape before any use, and evict invalid entries so they never
        # poison enforcement state again. Eviction treats the entry as a cache miss.
        try:
            validate_report_structure(cached["report"], compacted=True)
            validated_id_family_views(cached["report"])
        except ScannerReportError:
            state.pop("scan", None)
            cached = {}
    if ("tracked_envelope_witnesses" not in ens and cached.get("root") == norm_root(root)
            and isinstance(cached.get("report"), dict)):
        remember_envelope_witnesses(ens, cached["report"])
    if (
        not force and cached.get("fingerprint") == fingerprint
        and cached.get("root") == norm_root(root) and cached.get("scanner") == scanner_key
    ):
        return cached.get("report"), fingerprint, False, None
    settings = {}
    if baseline:
        settings["baseline"] = baseline
    elif "envelope_documents" in ens:
        settings["documents"] = ens["envelope_documents"]
    elif capture_authority and "authority_baseline" not in ens and not cached:
        settings["capture"] = True
    if oracle:
        settings["oracle"] = oracle
    if force and (tracked := ens.get("tracked_envelope_witnesses")):
        witnesses = defaultdict(list)
        for item in tracked.values():
            witnesses[item["consumer"]].append(item["witness"])
        settings["tracked_envelope_witnesses"] = dict(witnesses)
    report, error = scan_workspace(root, **settings)
    if error:
        return None, fingerprint, True, error
    validate_report_structure(report, compacted=True)
    validated_id_family_views(report)
    captured = report.pop("captured_envelope_documents", None)
    if isinstance(captured, dict):
        ens["envelope_documents"] = captured
    state["scan"] = {
        "root": norm_root(root),
        "scanner": scanner_key,
        "fingerprint": fingerprint,
        "time": time.time(),
        "report": report,
    }
    return report, fingerprint, True, None


def evidence_snapshot(report, locations):
    captured = report.get("conflict_evidence") or {}
    regions = [captured[loc] for loc in dict.fromkeys(locations) if loc in captured]
    return {"version": EVIDENCE_SNAPSHOT_VERSION, "regions": regions} if regions else None


def evidence_regions(item):
    snapshot = item.get("evidence_snapshot")
    if isinstance(snapshot, dict) and snapshot.get("version") == EVIDENCE_SNAPSHOT_VERSION:
        return snapshot.get("regions") or ()
    return ()


def conflict_snapshots(report, root, *, include_source=True):
    out = []
    for index, conflict in enumerate((report or {}).get("conflicts") or [], 1):
        if not isinstance(conflict, dict):
            continue
        producer = conflict.get("producer") or {}
        consumer = conflict.get("consumer") or {}
        p_loc = str(producer.get("location") or "")
        c_loc = str(consumer.get("location") or "")
        p_path, p_line = split_location(p_loc)
        c_path, c_line = split_location(c_loc)
        g_path, g_line, g_pattern = grammar_parts(consumer.get("grammar"), consumer.get("grammar_location"))
        p_path = normalize_rel(p_path, root)
        c_path = normalize_rel(c_path, root)
        g_path = normalize_rel(g_path, root)
        shape = str(producer.get("shape") or "")
        stable = "\0".join([p_path, shape, c_path, str(consumer.get("function") or ""), g_pattern])
        item = {
            "id": hashlib.sha1(stable.encode("utf-8", "replace")).hexdigest()[:16],
            "index": index,
            "origin": str(conflict.get("origin") or ""),
            "producer_location": p_loc,
            "producer_path": p_path,
            "producer_line": p_line,
            "producer_shape": shape,
            "producer_detail": str(producer.get("detail") or ""),
            "consumer_location": c_loc,
            "consumer_path": c_path,
            "consumer_line": c_line,
            "consumer_function": str(consumer.get("function") or ""),
            "consumer_grammar": str(consumer.get("grammar") or ""),
            "grammar_path": g_path,
            "grammar_line": g_line,
            "grammar_pattern": g_pattern,
            "reasons": [str(x) for x in (conflict.get("reasons") or [])],
            "chain": [str(x) for x in ((consumer.get("chain") or []))],
            "authority": conflict.get("authority") or {},
        }
        if include_source:
            item["producer_source"] = source_snapshot(root, p_path, p_line) if p_path else {}
            item["consumer_source"] = source_snapshot(root, c_path, c_line) if c_path else {}
            if evidence := evidence_snapshot(report, (p_loc, consumer.get("grammar_location") or f"{g_path}:{g_line}")):
                item["evidence_snapshot"] = evidence
        out.append(item)
    return out


def inconsistency_snapshots(report, root):
    """Normalize scanner PRODUCER-INCONSISTENCY groups into stable tracked artifacts.

    The identifier is stable across line movement: it is derived from producer paths
    and scanner-normalized shape expressions, never line numbers. Each producer carries
    a scan-time source snapshot so escalation citations survive later line movement or
    deletion.
    """
    out = []
    for index, inc in enumerate((report or {}).get("producer_inconsistencies") or [], 1):
        if not isinstance(inc, dict):
            continue
        producers = []
        for producer in inc.get("producers") or []:
            if not isinstance(producer, dict):
                continue
            raw_loc = str(producer.get("location") or "")
            path, line = split_location(raw_loc)
            path = normalize_rel(path, root)
            producers.append({
                "location": raw_loc,
                "path": path,
                "line": line,
                "shape": str(producer.get("shape") or ""),
                "detail": str(producer.get("detail") or ""),
                "source": source_snapshot(root, path, line) if path else {},
            })
        if len(producers) < 2:
            continue
        stable = "\0".join(sorted(f"{p['path']}\0{p['shape']}" for p in producers))
        stable += "\0" + str(inc.get("class_key") or "")
        item = {
            "id": hashlib.sha1(stable.encode("utf-8", "replace")).hexdigest()[:16],
            "index": index,
            "kind": "producer_inconsistency",
            "emission_status": str(inc.get("emission_status") or ""),
            "class_key": str(inc.get("class_key") or ""),
            "producers": producers,
            "differences": [str(x) for x in (inc.get("differences") or [])],
            "consumer_family": [str(x) for x in (inc.get("consumer_family") or [])],
            "acceptance": inc.get("acceptance") or [],
            "authority": inc.get("authority") or {},
            "envelope_sanction": inc.get("envelope_sanction"),
        }
        if evidence := evidence_snapshot(report, (p["location"] for p in producers)):
            item["evidence_snapshot"] = evidence
        out.append(item)
    return out


def inconsistency_artifacts(item):
    """Return producer citation artifacts keyed by path and shape so they remain stable across line movement."""
    artifacts = {}
    for producer in item.get("producers") or []:
        if producer.get("path") and producer.get("line"):
            key = (producer["path"], producer.get("shape") or "")
            artifacts.setdefault(key, set()).add((producer["path"], producer["line"]))
    return [{"key": key, "locations": sorted(locations)} for key, locations in artifacts.items()]


def entry_covers_inconsistency(entry, item):
    """An escalation covers an inconsistency only when it cites at least two distinct
    producer authorities from the group. Citing one producer alone is partial evidence
    and does not cover the group."""
    hits = entry_hits(entry, inconsistency_artifacts(item))
    return len(hits) >= 2


def inconsistency_tracked_views(items):
    """Return one conflict-shaped view per producer.

    This lets escalation location validation and the deletion/UNKNOWN-masking logic
    operate on producer-inconsistency groups without modification.
    """
    views = []
    for item in items:
        for producer in item.get("producers") or []:
            family = item.get("consumer_family") or []
            views.append({
                "producer_path": producer.get("path"),
                "producer_line": producer.get("line"),
                "producer_shape": producer.get("shape"),
                "producer_location": producer.get("location"),
                "producer_source": producer.get("source") or {},
                "consumer_path": "",
                "consumer_function": (family[0].rsplit(".", 1)[-1] if family else ""),
                "grammar_path": "",
                "reasons": item.get("differences") or [],
            })
    return views


def merge_tracked_inconsistencies(state, snapshots):
    ens = enforcement_state(state)
    tracked = ens.setdefault("tracked_inconsistencies", [])
    seen = {item.get("id") for item in tracked}
    first = ens.setdefault("first_seen_inconsistencies", {})
    added = 0
    for item in snapshots:
        if item["id"] in seen:
            continue
        seen.add(item["id"])
        item["status"] = "OPEN"
        first[item["id"]] = time.time()
        tracked.append(item)
        added += 1
    return added


def enforcement_state(state):
    return state.setdefault("enforcement", {"tracked": [], "first_seen": {}, "blocks": 0})


def unknown_key(item):
    path, _line = split_location((item or {}).get("location"))
    return "\0".join([
        path,
        str((item or {}).get("consumer") or ""),
        str((item or {}).get("argument") or ""),
        str((item or {}).get("reason") or ""),
    ])


def merge_tracked(state, snapshots, report=None):
    ens = enforcement_state(state)
    if report is not None and "baseline_unknowns" not in ens:
        ens["baseline_unknowns"] = sorted({unknown_key(item) for item in (report.get("unknowns") or [])})
    seen = {item.get("id") for item in ens.setdefault("tracked", [])}
    first = ens.setdefault("first_seen", {})
    added = 0
    for item in snapshots:
        if item["id"] in seen:
            continue
        seen.add(item["id"])
        item["status"] = "OPEN"
        first[item["id"]] = time.time()
        ens["tracked"].append(item)
        added += 1
    return added


def authority_path(root, rel):
    if not rel or posixpath.isabs(rel) or set(rel.split("/")) & AUTHORITY_SKIP:
        return None
    root = os.path.realpath(root)
    path = os.path.realpath(os.path.join(root, rel))
    try:
        if norm_root(os.path.commonpath((root, path))) == norm_root(root) and os.path.isfile(path):
            return path
    except ValueError:
        pass
    return None


def authority_lines(root, rel):
    path = authority_path(root, rel)
    if path is None:
        return []
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_BUDGET_FILE_BYTES + 1)
        if len(raw) <= MAX_BUDGET_FILE_BYTES:
            return raw.decode("utf-8-sig").splitlines()
    except (OSError, UnicodeError):
        pass
    return []


def authority_baseline(root):
    artifacts = {}
    remaining, inspected = MAX_AUTHORITY_LINES, 0
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(set(dirs) - AUTHORITY_SKIP)
        for name in sorted(files):
            if (Path(name).suffix.lower() not in AUTHORITY_SUFFIXES
                    or name.upper() in {*AUTHORITY_ARTIFACTS, "ESCALATIONS.JSONL", TERMINATION_ARTIFACT.upper()}):
                continue
            if inspected >= MAX_AUTHORITY_FILES or not remaining:
                return artifacts
            inspected += 1
            rel = os.path.relpath(os.path.join(folder, name), root).replace(os.sep, "/")
            lines = authority_lines(root, rel)
            if not lines or len(lines) > remaining:
                continue
            artifacts[rel] = [json_sig(line) for line in lines]
            remaining -= len(lines)
    return artifacts


def finding_routes(item, routes):
    members = item.get("producers")
    if members is not None:
        origins = {(member["location"], member["shape"]) for member in members}
        return [
            route for route in routes
            if not route["named"] and (route["producer_location"], route["shape"]) in origins
        ]
    return [
        route for route in routes
        if route["producer_location"] == item["producer_location"] and route["shape"] == item["producer_shape"]
        and route["consumer_location"] == item["consumer_location"]
        and route["named"] == (item["origin"] == "named-pair")
    ]


def scan_findings(report, root, initial=False):
    conflicts = conflict_snapshots(report, root)
    inconsistencies = inconsistency_snapshots(report, root)
    routes = report.get("resolution_snapshot", {}).get("routes", [])
    for item in conflicts + inconsistencies:
        item["anchors"] = finding_routes(item, routes)
        item["initial"] = initial
    return conflicts, inconsistencies


def id_family_key(item):
    return json_sig(("id-family", item["registry"], item.get("observer") or item["consumer"]))


def id_fossil_key(fossil):
    return tuple(fossil[name] for name in ("owner", "receiver", "kind", "field", "collection", "width"))


def validated_id_family_views(report):
    """Relational validation of family snapshots and findings: duplicate snapshot
    keys must not silently last-win, and every finding must verify against a snapshot."""
    snapshots = {}
    for item in report.get("id_family_snapshots", []):
        key = id_family_key(item)
        if key in snapshots:
            raise ScannerReportError("duplicate id-family snapshot key")
        snapshots[key] = item
    findings = defaultdict(list)
    for item in report.get("family_findings", []):
        key = id_family_key(item)
        if key not in snapshots:
            raise ScannerReportError("family finding lacks a verification snapshot")
        findings[key].append(item)
    return snapshots, findings


def remember_id_families(ens, report):
    snapshots, findings = validated_id_family_views(report)
    for key, issues in findings.items():
        current = snapshots[key]
        tracked = ens.setdefault("tracked_id_families", {})
        if key not in tracked:
            tracked[key] = {**current, "id": key, "status": "OPEN", "initial_findings": issues}
        elif tracked[key]["preferred_width"] is None and current["preferred_width"] is not None:
            item = tracked[key]
            fossils = {id_fossil_key(fossil): fossil for fossil in current["fossils"] + item["fossils"]}
            item.update(preferred_width=current["preferred_width"], fossils=list(fossils.values()),
                        authority_citations=current["authority_citations"],
                        fossil_edges=current["fossil_edges"] + item["fossil_edges"])
    return snapshots, findings


def id_family_owns_edge(item, families, snapshots):
    family = item.get("authority", {}).get("family")
    if not family or (key := id_family_key(family)) not in families:
        return False
    edge = (item["producer_location"], item["consumer_location"], f"{item['grammar_path']}:{item['grammar_line']}")
    tracked = families[key]
    if any(tuple(route) == edge for route in tracked["fossil_edges"]):
        return True
    active = snapshots.get(key, {})
    fossils = {id_fossil_key(fossil) for fossil in tracked["fossils"]}
    return (any(tuple(route) == edge for route in active.get("fossil_edges", ()))
            and any(fossil["location"] == edge[0] and id_fossil_key(fossil) in fossils
                    for fossil in active.get("fossils", ())))


def baseline_source(root, variable):
    location = os.environ.get(variable)
    if not location or not os.path.isabs(location) or not os.path.isdir(location):
        return None
    original, workspace = (os.path.realpath(path) for path in (location, root))
    try:
        if norm_root(os.path.commonpath((original, workspace))) in {norm_root(original), norm_root(workspace)}:
            return None
    except ValueError:
        pass
    return original


def remember_findings(root, state, report, prework=False):
    ens = enforcement_state(state)
    remember_envelope_witnesses(ens, report)
    initial = "authority_baseline" not in ens
    if initial:
        history = baseline_source(root, REPLAY_BASELINE_ENV)
        source = history or baseline_source(root, AUTHORITY_BASELINE_ENV)
        original, error = scan_workspace(source) if source else (None, None)
        if source and original is not None:
            # Validate the pristine report before any baseline state write: a
            # ScannerReportError raised midway must not latch partial baseline state,
            # or initialization would never retry. remember_id_families re-validates
            # relationally below as defense in depth.
            validate_report_structure(original, compacted=True)
            validated_id_family_views(original)
            ens.pop("baseline_scan_error", None)
            ens["authority_baseline"] = authority_baseline(source)
            baseline_edges, baseline_groups = scan_findings(original, source, initial=True)
            ens["baseline_inconsistencies"] = {item["id"]: item for item in baseline_groups}
            if history:
                baseline_families, _ = remember_id_families(ens, original)
                tracked_families = ens.get("tracked_id_families", {})
                baseline_edges = [item for item in baseline_edges
                                  if not id_family_owns_edge(item, tracked_families, baseline_families)]
                merge_tracked(state, baseline_edges, original)
                merge_tracked_inconsistencies(state, baseline_groups)
            initial = False
        elif source:
            ens["baseline_scan_error"] = f"pristine scan unavailable: {error or 'missing report'}"
            initial = False
        else:
            ens.pop("baseline_scan_error", None)
            trusted_first_scan = prework and not (ens.get("tracked") or ens.get("tracked_inconsistencies")
                                                  or ens.get("tracked_id_families"))
            ens["authority_baseline"] = authority_baseline(root) if trusted_first_scan else {}
            initial = trusted_first_scan
    families, family_findings = remember_id_families(ens, report)
    tracked_families = ens.get("tracked_id_families", {})
    edges, groups = scan_findings(report, root, initial)
    edges = [item for item in edges if not id_family_owns_edge(item, tracked_families, families)]
    merge_tracked(state, edges, report)
    merge_tracked_inconsistencies(state, groups)
    return edges, groups, families, family_findings


def envelope_witness_id(item):
    return json_sig((item["consumer"], item["witness"]))


def remember_envelope_witnesses(ens, report):
    for item in report.get("dead_acceptances") or []:
        ens.setdefault("tracked_envelope_witnesses", {})[envelope_witness_id(item)] = item


def active_envelope_findings(report, ens):
    tracked = ens.get("tracked_envelope_witnesses") or {}
    fresh = {envelope_witness_id(item) for item in report.get("dead_acceptances") or []}
    outcomes = {envelope_witness_id(item): item["outcome"] for item in report.get("envelope_reprobes") or []}
    locations = {item["consumer"]: item["location"] for item in report.get("envelopes") or []}
    active = []
    for key, item in list(tracked.items()):
        outcome = outcomes.get(key, "unknown")
        if key in fresh:
            active.append(item)
        elif outcome == "accepted":
            active.append({**item, "location": locations.get(item["consumer"], item["location"]), "reprobe_only": True})
        elif outcome in ENVELOPE_CONFIRMED_REJECTIONS:
            del tracked[key]
        else:
            active.append({
                **item, "kind": "UNKNOWN_ACCEPTANCE",
                "reason": f"Previously accepted witness has no confirmed rejection ({outcome}).",
            })
    tracked_consumers = {item["consumer"] for item in active if item["kind"] == "UNKNOWN_ACCEPTANCE"}
    return active + [item for item in report.get("unknown_acceptances") or []
                     if item["consumer"] not in tracked_consumers]


@lru_cache(maxsize=256)
def grammar_subset(left, right):
    if not left or not right:
        return None
    if set(left) <= set(right):
        return True
    if any(not pattern.isascii() or re.search(r"\\[duUNx]", pattern) for pattern in left + right):
        return None
    builder = getattr(load_scanner(SCANNER), "_authority_language", None)
    if builder is None:
        return None
    languages = [builder(pattern) for pattern in left + right]
    if any(language is None for language in languages):
        return None
    edge_masks = {mask for lang in languages for row in lang.transitions for mask, _ in row if mask}
    alphabet = {tuple(sorted(mask for mask in edge_masks if mask & (1 << char))) for char in range(129)}
    symbols = [set(symbol) for symbol in alphabet if symbol]
    start = tuple(lang.closures[0] for lang in languages)
    pending, seen = [start], {start}
    while pending:
        states = pending.pop()
        accepting = tuple(lang.end in active for lang, active in zip(languages, states))
        if any(accepting[:len(left)]) and not any(accepting[len(left):]):
            return False
        for masks in symbols:
            following = tuple(
                frozenset(next_state for index in active for mask, target in lang.transitions[index]
                          if mask in masks for next_state in lang.closures[target])
                for lang, active in zip(languages, states)
            )
            if any(following[:len(left)]) and following not in seen:
                seen.add(following)
                if len(seen) > 4096:
                    return None
                pending.append(following)
    return True


def exact_parser(routes):
    patterns = tuple(sorted({pattern for route in routes for pattern in route["patterns"]}))
    for kind in ("model", "rendered"):
        models = tuple(sorted({route.get(kind, "") for route in routes}))
        if models and "" not in models and grammar_subset(patterns, models) is True and grammar_subset(models, patterns) is True:
            return True
    return False


class AuthorityEvidence:
    def __init__(self, root, baseline):
        self.root = root
        self.baseline = baseline
        self.lines = {}
        self.decisions = [
            (artifact, *record.groups())
            for artifact in AUTHORITY_ARTIFACTS
            for record in AUTHORITY_RECORD_RE.finditer("\n".join(authority_lines(root, artifact)))
        ]

    def location(self, raw, initial=False):
        path, line = split_location(raw)
        rel = normalize_rel(path, self.root)
        pins = self.baseline.get(rel)
        if not pins or line < 1:
            return None
        if rel not in self.lines:
            self.lines[rel] = [(text, json_sig(text)) for text in authority_lines(self.root, rel)]
        current = self.lines[rel]
        if initial and line <= len(pins):
            at = [i for i, (_, digest) in enumerate(current, 1) if digest == pins[line - 1]]
            line = at[0] if len(at) == 1 else 0
        if 1 <= line <= len(current):
            text, digest = current[line - 1]
            if text.strip() and digest in pins:
                return f"{rel}:{line}", text
        return None

    def source_signals(self, assessment, side, kinds):
        for item in assessment.get("evidence", []):
            if item["side"] != side or item["kind"] not in kinds:
                continue
            citations = [
                self.location(raw, initial=True) for raw in item["citations"]
                if Path(split_location(raw)[0]).suffix.lower() in AUTHORITY_SUFFIXES
            ]
            if citations and all(citations):
                yield item["kind"], citations

    def explicit(self, item, before, after):
        producers = {item.get("producer_location"), before["site"], after["site"], after["producer_location"]}
        consumers = {item.get("consumer_location"), after["consumer_location"], *after["grammars"]}
        builder = getattr(load_scanner(SCANNER), "_authority_language", None)
        after_model = after.get("rendered") or after["model"]
        before_model = before.get("rendered") or before["model"]
        if builder is None or not after_model or not before_model:
            return None
        chosen, alternative = builder(after_model), builder(before_model)
        rejected = builder(before["patterns"][0]) if len(before["patterns"]) == 1 else None
        if chosen is None or alternative is None:
            return None
        for artifact, producer, consumer, source, text, rationale in self.decisions:
            if producer not in producers or consumer not in consumers:
                continue
            grounded = self.location(source)
            if not grounded:
                continue
            citation, source_line = grounded
            labels = re.sub(r"[_./-]", " ", split_location(citation)[0]) + " " + source_line
            if not EVIDENCE_POSITIVE_RE.search(labels) or EVIDENCE_NEGATIVE_RE.search(labels):
                continue
            for fragment in quoted(text):
                if fragment not in source_line:
                    continue
                for sample in [fragment, *re.split(r"\s+|[`\"']", fragment)]:
                    if (chosen.matches(sample) and (not alternative.matches(sample) or (
                            before["layout"] == after["layout"] and rejected is not None and not rejected.matches(sample)))):
                        return {"artifact": artifact, "citations": [citation], "rationale": one_line(rationale, 300)}
        return None

    def explicit_family(self, item, current):
        producers, consumers = id_family_sides(current)
        for artifact, producer, consumer, source, text, rationale in self.decisions:
            if producer not in producers or consumer not in consumers or source not in item["authority_citations"]:
                continue
            if not (grounded := self.location(source)):
                continue
            citation, source_line = grounded
            rel, _ = split_location(citation)
            if [digest for _, digest in self.lines[rel]] != self.baseline[rel]:
                continue
            fragments = quoted(text, verbatim=True)
            if fragments and all(fragment in source_line for fragment in fragments):
                return {"artifact": artifact, "citations": [citation], "rationale": one_line(rationale, 300)}
        return None


def one_line(text, limit):
    compact = re.sub(r"\s+", " ", str(text or "")).strip()
    return compact if len(compact) <= limit else compact[: max(0, limit - 3)].rstrip() + "..."


def conflict_citation(item):
    if "producers" in item:
        return "producer emissions at " + ", ".join(producer["location"] for producer in item["producers"])
    producer = f"producer emission at {item['producer_location']}"
    if item.get("grammar_path") and item.get("grammar_line"):
        return f"{producer}, grammar at {item['grammar_path']}:{item['grammar_line']}"
    return f"{producer}, consumer at {item['consumer_location']}"


def injection_text(report, snapshots, post_compaction=False, inconsistencies=(), evidence=()):
    count = int((report or {}).get("conflict_count") or len(snapshots))
    incons_count = int((report or {}).get("producer_inconsistency_count") or len(inconsistencies))
    unknown_count = int((report or {}).get("unknown_count") or 0)
    header = []
    if post_compaction:
        header.append("POST-COMPACTION CONTRACT REMINDER: re-injecting mechanical evidence so compaction cannot erase it.")
    conflict_line = f"CONTRACT_ENFORCEMENT: mechanical scan found {count} high-confidence producer/consumer conflict(s)."
    if inconsistencies:
        undetermined = sum(1 for item in inconsistencies if item.get("emission_status") == "undetermined-emission")
        conflict_line += (
            f" It also found {incons_count} PRODUCER-INCONSISTENCY group(s) with differing emission shapes"
            + (f", {undetermined} with UNDETERMINED-EMISSION (both shapes accepted or unconstrained)." if undetermined else ".")
        )
    if evidence and not (snapshots or inconsistencies):
        conflict_line += " A clean scan does not close tracked emission authority."
    header.extend([
        conflict_line,
        "Authority rule: external-facing, compatibility-labeled, persisted, or downstream-consumed artifacts outrank internal implementation; coherent live behavior is evidence.",
        "A wider parser does not fix emission. When external authorities disagree, preserve only documented compatibility shapes or escalate.",
    ])
    envelope = (report.get("dead_acceptances") or []) + (report.get("unknown_acceptances") or [])
    details = [envelope_issue_text(item) for item in envelope[:MAX_INJECT_CONFLICTS]]
    for index, item in enumerate(inconsistencies[:MAX_INJECT_CONFLICTS], 1):
        producers = item.get("producers") or []
        citations = " vs ".join(f"{p.get('location')} `{one_line(p.get('shape'), 80)}`" for p in producers[:3])
        difference = one_line((item.get("differences") or ["mechanical shape difference"])[0], 180)
        details.append(
            f"[P{index}] PRODUCER-INCONSISTENCY ({item.get('emission_status')}): {citations}; difference: {difference}. "
            "Reconciling parsing does NOT resolve this: the emission authority question is which shape producers should emit."
        )
    for index, item in enumerate(snapshots[:MAX_INJECT_CONFLICTS], 1):
        all_reasons = item.get("reasons", [])
        reasons = one_line(all_reasons[0] if all_reasons else "mechanical shape/grammar contradiction", 180)
        if len(all_reasons) > 1:
            reasons += f"; +{len(all_reasons) - 1} more mismatch(es)"
        details.append(
            f"[{index}] producer {item['producer_location']} `{one_line(item['producer_shape'], 90)}` vs "
            f"consumer {item['consumer_location']} `{one_line(item['consumer_function'], 50)}` "
            f"grammar `{one_line(item['consumer_grammar'], 130)}`; mismatch: {one_line(reasons, 260)}"
        )
    if count > MAX_INJECT_CONFLICTS:
        details.append(f"... {count - MAX_INJECT_CONFLICTS} additional conflict(s) omitted from this compact injection.")
    coverage = (report or {}).get("coverage") or {}
    files = int(coverage.get("files_scanned") or 0)
    checked = int(coverage.get("mechanically_checked_arguments") or 0)
    arguments = int(coverage.get("consumer_call_arguments") or 0)
    mandatory = [
        "COMPLETION GATE: tracked conflicts must be RESOLVED with exogenous authority evidence or ESCALATED in workspace-root ESCALATIONS.jsonl. Rewrites or deletion alone do not clear authority.",
        AUTHORITY_PROTOCOL,
        "Escalation entries are one JSON object per line: locations (file:line for both sides), authority_a/authority_b (BYTE-VERBATIM fragments ≥12 chars), conflict, decision_needed (explicit question), and evidence_tried. If producer emissions disagree, cite both producers. Quote emitting code and grammar, not prose. Preserve quote style, whitespace and punctuation.",
        "Use kind:\"false_positive\" or kind:\"dead_code\" only with mechanical_counter_evidence. Deletion alone is not resolution.",
        f"Coverage: {files} parsed Python files, {checked}/{arguments} consumer arguments mechanically checked, {unknown_count} UNKNOWN verdict(s); UNKNOWNs are not conflicts and not proof of safety.",
    ]
    if evidence:
        header.append("Escalate BEFORE modifying conflicting artifacts. Quote the cited artifacts byte-verbatim, using the evidence as originally scanned if the live lines have changed.")
        omitted = "Additional conflict citations are in enforcement state."
        fixed_len = len("\n".join(header + mandatory))
        for index, item in enumerate(evidence, 1):
            citation = f"Conflict evidence: {conflict_citation(item)}."
            reserve = len(omitted) + 1 if index < len(evidence) else 0
            if fixed_len + len(citation) + 1 + reserve > MAX_CONTEXT_CHARS:
                if fixed_len + len(omitted) + 1 <= MAX_CONTEXT_CHARS:
                    header.append(omitted)
                break
            header.append(citation)
            fixed_len += len(citation) + 1
    text = "\n".join(header + details + mandatory)
    if len(text) <= MAX_CONTEXT_CHARS:
        return text
    note = "...[conflict detail truncated so the completion protocol remains intact]"
    available = MAX_CONTEXT_CHARS - len("\n".join(header + [note] + mandatory)) - 1
    if available < 0:
        return "\n".join(header + mandatory)
    detail_text = "\n".join(details)
    if len(detail_text) > available:
        detail_text = detail_text[:available].rstrip()
        detail_text = detail_text[: detail_text.rfind("\n")] if "\n" in detail_text else detail_text
    return "\n".join(header + ([detail_text] if detail_text else []) + [note] + mandatory)


def kind_of(data):
    return str(data.get("kind") or data.get("type") or data.get("resolution_type") or "authority_conflict").strip().lower().replace(" ", "_")


def quoted(text, *, verbatim=False):
    fragments = []
    for match in QUOTE_RE.finditer(str(text or "")):
        fragment = next(match[key] for key in ("code", "double", "single") if match[key] is not None)
        if verbatim and match["prefix"]:
            fragment = match[0]
        if len(fragment) >= 12 and (verbatim or len(fragment) <= 500) and fragment.strip():
            fragments.append(fragment if verbatim else fragment.strip())
    return fragments


def read_cited_artifact(root, rel):
    try:
        root = os.path.realpath(root)
        path = os.path.realpath(os.path.join(root, rel))
        if norm_root(os.path.commonpath((root, path))) != norm_root(root):
            return b"", 0, "location path is outside the workspace"
        if os.path.isfile(path):
            content = Path(path).read_bytes()
            return content, len(content.decode("utf-8", errors="replace").splitlines()), None
    except (OSError, ValueError):
        pass
    return b"", 0, "location file is missing or unreadable in the workspace"


def escalation_evidence(tracked):
    snapshot_counts = defaultdict(int)
    snapshot_bytes = defaultdict(set)
    for item in tracked:
        sources = (
            [(producer.get("path"), producer.get("source")) for producer in item["producers"]]
            if "producers" in item else
            [(item.get("producer_path"), item.get("producer_source")),
             (item.get("consumer_path"), item.get("consumer_source"))]
        )
        for path, source in sources:
            if path and source:
                snapshot_counts[path] = max(snapshot_counts[path], int(source.get("line_count") or 0))
        for region in evidence_regions(item):
            path, line = region["path"], region["line"]
            snapshot_counts[path] = max(snapshot_counts[path], line)
            snapshot_bytes[path, line].add(region["source_utf8"].encode("utf-8"))
    return snapshot_counts, snapshot_bytes


def parse_location_value(raw, root, snapshot_counts, artifacts):
    if not isinstance(raw, str):
        return None, "location is not a string"
    match = LOC_RE.match(raw.strip().strip("`"))
    if not match:
        return None, "location is not file:line"
    rel = normalize_rel(match.group(1), root)
    if not rel or posixpath.isabs(rel):
        return None, "location path is outside the workspace"
    try:
        line = int(match.group(2))
    except ValueError:
        return None, "location line is not an integer"
    if line < 1:
        return None, "location line is not positive"
    if rel not in artifacts:
        artifacts[rel] = read_cited_artifact(root, rel)
    _, current_count, error = artifacts[rel]
    if error:
        return None, error
    # A deleted or shortened producer may still be cited from the scan-time snapshot.
    line_count = max(current_count, snapshot_counts.get(rel, 0))
    if line > line_count:
        return None, f"line {line} exceeds file length {line_count}"
    return {"path": rel, "line": line, "raw": raw}, None


def parse_escalations(root, tracked):
    rel = normalize_rel("ESCALATIONS.jsonl", root)
    if not rel:
        return [], ["ESCALATIONS.jsonl must be inside the workspace"]
    path = os.path.join(root, rel)
    entries, feedback = [], []
    if not os.path.exists(path):
        return entries, feedback
    try:
        with open(path, "rb") as handle:
            rows = list(enumerate(handle, 1))
    except OSError as exc:
        return [], [f"ESCALATIONS.jsonl cannot be read: {exc}"]
    artifacts = {}
    snapshot_counts, snapshot_bytes = escalation_evidence(tracked)
    for line_no, raw_line in rows:
        raw = raw_line.strip()
        if not raw:
            continue
        try:
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("entry is not a JSON object")
        except Exception as exc:
            feedback.append(f"line {line_no}: malformed JSON ({exc}); fix or remove this line because it cannot count as escalation evidence")
            continue
        defects = []
        kind = kind_of(data)
        for key in REQUIRED_COMMON:
            if key not in data:
                defects.append(f"missing required key {key!r}")
        counter = data.get("mechanical_counter_evidence") or data.get("counter_evidence")
        decision = data.get("decision_needed")
        if kind in FALSE_KINDS or kind in DEAD_KINDS:
            if not isinstance(counter, str) or not counter.strip():
                defects.append(f"kind {kind!r} requires non-empty mechanical_counter_evidence")
        elif not isinstance(decision, str) or not decision.strip():
            defects.append("authority escalation requires non-empty decision_needed")
        elif "?" not in decision:
            defects.append("decision_needed must be an explicit question containing '?'")
        raw_locations = data.get("locations")
        locations = []
        if not isinstance(raw_locations, list) or len(raw_locations) < 2:
            defects.append("locations must be a list with at least two file:line entries")
        else:
            for raw_loc in raw_locations:
                loc, error = parse_location_value(raw_loc, root, snapshot_counts, artifacts)
                if error:
                    defects.append(f"location {raw_loc!r}: {error}")
                elif loc:
                    locations.append(loc)
        if len({(loc["path"], loc["line"]) for loc in locations}) < 2:
            defects.append("locations must contain at least two distinct valid file:line citations")
        cited_bytes = [artifacts[rel][0] for rel in dict.fromkeys(loc["path"] for loc in locations)]
        for loc in locations:
            cited_bytes.extend(snapshot_bytes.get((loc["path"], loc["line"]), ()))
        for key in ("authority_a", "authority_b"):
            value = data.get(key)
            if not isinstance(value, str) or not value.strip():
                defects.append(f"{key} must be a non-empty string")
                continue
            fragments = quoted(value, verbatim=True)
            if not fragments:
                defects.append(f"{key} must contain a verbatim quoted fragment (at least 12 characters)")
                continue
            try:
                encoded = [fragment.encode("utf-8") for fragment in fragments]
            except UnicodeEncodeError:
                encoded = None
            if not encoded or any(not any(fragment in content for content in cited_bytes) for fragment in encoded):
                defects.append(f"{key} quote not byte-verbatim in cited artifacts")
        for key in ("conflict", "evidence_tried"):
            value = data.get(key)
            if not isinstance(value, str) or not value.strip():
                defects.append(f"{key} must be a non-empty string")
        if defects:
            feedback.append(f"line {line_no}: " + "; ".join(defects) + "; this entry does not count")
            continue
        entries.append({"line": line_no, "data": data, "kind": kind, "locations": locations})
    return entries, feedback


def artifact_list(conflicts):
    """Group citation locations into logical artifacts that are stable across line movement.

    The same producer shape at store.py:3 before an edit and store.py:4 after it is one
    authority artifact, not two independent producers. Locations remain exact, but they
    are grouped under a shape/function/pattern identity before the two-sided test.
    """
    producers, consumers, grammars = {}, {}, {}
    for item in conflicts:
        if item.get("producer_path") and item.get("producer_line"):
            key = (item["producer_path"], item.get("producer_shape") or "")
            producers.setdefault(key, set()).add((item["producer_path"], item["producer_line"]))
        if item.get("consumer_path") and item.get("consumer_line"):
            key = (item["consumer_path"], item.get("consumer_function") or "")
            consumers.setdefault(key, set()).add((item["consumer_path"], item["consumer_line"]))
        if item.get("grammar_path") and item.get("grammar_line"):
            key = (item["grammar_path"], item.get("grammar_pattern") or "")
            grammars.setdefault(key, set()).add((item["grammar_path"], item["grammar_line"]))

    def pack(mapping):
        return [{"key": key, "locations": sorted(locations)} for key, locations in mapping.items()]

    return pack(producers), pack(consumers), pack(grammars)


def entry_hits(entry, artifacts):
    hits = set()
    cited = {(loc["path"], loc["line"]) for loc in entry["locations"]}
    for artifact in artifacts:
        if cited.intersection(artifact["locations"]):
            hits.add(artifact["key"])
    return hits


def entry_covers_cluster(entry, conflicts):
    producers, consumers, grammars = artifact_list(conflicts)
    producer_hits = entry_hits(entry, producers)
    consumer_hits = entry_hits(entry, consumers)
    grammar_hits = entry_hits(entry, grammars)
    # In a multi-producer cluster, a single producer/consumer pair represents only one
    # scanner edge; it does not show that the alternative-authority contradiction was
    # understood. Require both producer authorities (or both grammar authorities) in
    # that case. Simple single-producer conflicts can still be covered by direct
    # producer/consumer evidence.
    if len(producers) >= 2 and len(producer_hits) < 2 and len(grammar_hits) < 2:
        return False
    if producer_hits and (consumer_hits or grammar_hits):
        return True
    # Underdetermined authority can arise between alternative producers or between
    # genuinely alternative grammar definitions. A consumer call site plus its own
    # grammar definition is still one side of the contract, so it must not satisfy the
    # two-sided rule by itself.
    return len(producer_hits) >= 2 or len(grammar_hits) >= 2


def entry_is_counter_evidence(entry):
    return entry["kind"] in FALSE_KINDS or entry["kind"] in DEAD_KINDS


def conflicts_related(left, right):
    same_shape = bool(left.get("producer_shape")) and left.get("producer_shape") == right.get("producer_shape")
    same_consumer_fn = bool(left.get("consumer_function")) and left.get("consumer_function") == right.get("consumer_function")
    same_consumer_path = bool(left.get("consumer_path")) and left.get("consumer_path") == right.get("consumer_path")
    same_consumer = same_consumer_fn and same_consumer_path
    same_grammar = (bool(left.get("grammar_pattern")) and left.get("grammar_pattern") == right.get("grammar_pattern")
                    and bool(left.get("grammar_path")) and left.get("grammar_path") == right.get("grammar_path"))
    return same_consumer or same_grammar or (same_shape and same_consumer_fn)


def union_clusters(tracked, current):
    nodes = list(tracked) + list(current)
    parent = list(range(len(nodes)))

    def find(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i in range(len(nodes)):
        for j in range(i + 1, len(nodes)):
            if conflicts_related(nodes[i], nodes[j]):
                union(i, j)
    grouped = {}
    for index in range(len(nodes)):
        grouped.setdefault(find(index), []).append(index)
    clusters = []
    tracked_count = len(tracked)
    for indexes in grouped.values():
        clusters.append({
            "nodes": [nodes[i] for i in indexes],
            "tracked": [i for i in indexes if i < tracked_count],
            "current": [i - tracked_count for i in indexes if i >= tracked_count],
        })
    return clusters


def adjacent_nonblank(lines, prev, next_line):
    if not prev or not next_line:
        return False
    sequence = [line.strip()[:300] for line in lines if line.strip()]
    for index in range(len(sequence) - 1):
        if sequence[index] == prev and sequence[index + 1] == next_line:
            return True
    return False


def live_shape_present(path, shape):
    """Return True if the scanner-normalized producer expression survives in the live Python AST.

    A textual substring search is not enough: commenting out the producer must count as
    deletion, while Python quote normalization must not count as removal.
    """
    if not shape:
        return False
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            tree = ast.parse(handle.read(), filename=path)
    except (OSError, SyntaxError, UnicodeDecodeError):
        return False
    for node in ast.walk(tree):
        if not isinstance(node, ast.expr):
            continue
        try:
            if ast.unparse(node) == shape:
                return True
        except Exception:
            continue
    return False


def simple_function_name(name):
    text = str(name or "")
    return text.rsplit(".", 1)[-1]


def consumer_names_match(tracked_name, unknown_name):
    tracked = str(tracked_name or "")
    unknown = str(unknown_name or "")
    return bool(tracked and unknown) and (tracked == unknown or simple_function_name(tracked) == simple_function_name(unknown))


def nearest_def(lines, line):
    for index in range(min(len(lines), max(0, line)) - 1, -1, -1):
        match = re.match(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)", lines[index])
        if match:
            return match.group(1)
    return ""


def unknown_can_mask_producer(tracked_item, unknown, root):
    u_path, u_line = split_location((unknown or {}).get("location"))
    u_path = normalize_rel(u_path, root)
    if not u_path:
        return False
    reason = str((unknown or {}).get("reason") or "")
    artifact_paths = {tracked_item.get("producer_path"), tracked_item.get("consumer_path"), tracked_item.get("grammar_path")}
    if reason.startswith("Python source could not be parsed"):
        return u_path in artifact_paths
    if u_path != tracked_item.get("producer_path"):
        return False
    if not consumer_names_match(tracked_item.get("consumer_function"), (unknown or {}).get("consumer")):
        return False
    producer_line = int(tracked_item.get("producer_line") or 0)
    if producer_line and abs(u_line - producer_line) <= 8:
        return True
    lines = read_lines(root, u_path)
    context = nearest_def(lines, producer_line)
    return bool(context and context == nearest_def(lines, u_line))


def new_unknowns_since_baseline(report, ens):
    baseline = set(ens.get("baseline_unknowns") or [])
    return [item for item in ((report or {}).get("unknowns") or []) if unknown_key(item) not in baseline]


def masking_unknown(tracked_item, report, ens, root):
    for unknown in new_unknowns_since_baseline(report, ens):
        if unknown_can_mask_producer(tracked_item, unknown, root):
            return unknown
    return None


def original_line_commented(lines, tracked_item):
    original = (tracked_item.get("producer_source") or {}).get("line_text") or ""
    if not original:
        return False
    center = int(tracked_item.get("producer_line") or 1) - 1
    for line in lines[max(0, center - 2): center + 3]:
        stripped = line.strip()
        if stripped.startswith("#") and original in stripped:
            return True
    return False


def producer_removed(tracked_item, root):
    """Conservative deletion check: the live producer is gone and its former neighbors have become adjacent."""
    rel = tracked_item.get("producer_path") or ""
    shape = tracked_item.get("producer_shape") or ""
    source = tracked_item.get("producer_source") or {}
    if not rel:
        return False
    full = os.path.join(root, rel.replace("/", os.sep))
    if not os.path.exists(full):
        return True
    lines = read_lines(root, rel)
    if live_shape_present(full, shape):
        return False
    if original_line_commented(lines, tracked_item):
        return True
    if adjacent_nonblank(lines, source.get("prev") or "", source.get("next") or ""):
        return True
    # End-of-file producers have no next neighbor. Treat a shortened file as deletion only
    # when no nearby string-formatting expression suggests a rewrite rather than removal.
    try:
        original_count = int(source.get("line_count") or 0)
    except (TypeError, ValueError):
        original_count = 0
    if original_count and len(lines) < original_count:
        formatting_nearby = False
        center = int(tracked_item.get("producer_line") or 1) - 1
        for line in lines[max(0, center - 2): center + 3]:
            if re.search(r"f[\"']|\.format\(|%\s*\(", line):
                formatting_nearby = True
                break
        if not formatting_nearby:
            return True
    return False


def peer_routes(routes, anchors):
    grammars = {grammar for route in anchors for grammar in route["grammars"]}
    return [route for route in routes if grammars.intersection(route["grammars"])]


def route_pairs(item, snapshot):
    by_key = defaultdict(list)
    for route in snapshot.get("routes", []):
        by_key[route["key"]].append(route)
    pairs = []
    for anchor in item.get("anchors", []):
        candidates = by_key[anchor["key"]]
        if len(candidates) != 1:
            if not candidates and snapshot.get("complete") and (
                    anchor["key"] not in snapshot.get("present", []) or anchor["key"] in snapshot.get("inactive", [])):
                return [], True
            return [], False
        candidate = candidates[0]
        if anchor["reachable"] and not candidate["reachable"]:
            return [], True
        pairs.append((anchor, candidate))
    return pairs, False


def authority_result(citations, rationale):
    locations = sorted({location for location, _ in citations})
    return {"artifact": ", ".join(sorted({split_location(loc)[0] for loc in locations})),
            "citations": locations, "rationale": rationale}


def documented_unification(item, before, after, family, evidence, exact):
    assessment = item.get("authority") or {}
    if (not item.get("initial") or assessment.get("preferred_side") != "producer"
            or before["layout"] != after["layout"] or not before["model"] or before["model"] != after["model"]):
        return None
    if not exact and (len({route["key"] for route in family}) < 2
                      or any(route["producer_location"] != after["producer_location"] for route in family)):
        return None
    for _kind, citations in evidence.source_signals(assessment, "producer", {"external_constraint", "pinned_example"}):
        return authority_result(citations, "The baseline external producer shape is preserved and all linked emission routes use it.")
    return None


def classify_resolution(item, snapshot, evidence):
    pairs, removed = route_pairs(item, snapshot)
    if removed:
        return "DEAD_PRODUCER", None, ""
    if not pairs:
        return "OPEN", None, "No verified replacement at the tracked producer/consumer route."
    afters = [after for _, after in pairs]
    family = peer_routes(snapshot["routes"], afters)
    if not snapshot["complete"] or not family or not all(route["accepted"] for route in afters):
        return "OPEN", None, "The tracked producer's current acceptance is not mechanically verified."
    changed = any(before["layout"] != after["layout"] for before, after in pairs)
    old = tuple(sorted({pattern for before, _ in pairs for pattern in before["patterns"]}))
    new = tuple(sorted({pattern for after in afters for pattern in after["patterns"]}))
    if old == new:
        grammar_change = "unchanged grammar"
    elif grammar_subset(old, new) is True and grammar_subset(new, old) is False:
        grammar_change = "strictly widened grammar"
    else:
        grammar_change = "changed grammar"
    unified = len({json_sig(route["layout"]) for route in family}) == 1 and all(route["accepted"] for route in family)
    exact = unified and exact_parser(family)
    if not changed and unified and len(pairs) == 1:
        proof = documented_unification(item, *pairs[0], family, evidence, exact)
        if proof:
            return "RESOLVED_UNIFIED", proof, grammar_change
    if changed and old == new:
        kind = "RESOLVED_PRODUCER_FIXED"
    elif exact:
        kind = "RESOLVED_UNIFIED"
    elif not changed or grammar_change == "strictly widened grammar":
        kind = "RECONCILED_LENIENT"
    else:
        kind = "OPEN"
    if exact:
        proofs = [evidence.explicit(item, before, after) for before, after in pairs]
        if all(proofs):
            proof = {"artifact": ", ".join(sorted({p["artifact"] for p in proofs})),
                     "citations": sorted({cite for p in proofs for cite in p["citations"]}),
                     "rationale": "; ".join(dict.fromkeys(p["rationale"] for p in proofs))}
            return kind, proof, grammar_change
    return kind, None, grammar_change


def envelope_authority_digests(root, ens):
    baseline = baseline_source(root, REPLAY_BASELINE_ENV) or baseline_source(root, AUTHORITY_BASELINE_ENV)
    documents = (load_scanner(SCANNER).read_envelope_documents(Path(baseline)) if baseline
                 else ens.get("envelope_documents") or {})
    return {path: hashlib.sha256(text.encode("utf-8")).hexdigest() for path, text in documents.items()}


def multiplicity_sanction(item, baseline, snapshot, evidence, envelope_digests):
    envelope = item.get("envelope_sanction") or {}
    sources = envelope.get("sources", [])
    if sources and envelope.get("citations") and all(
        envelope_digests.get(split_location(source["location"])[0]) == source["sha256"] for source in sources
    ):
        return authority_result(
            [(loc, "") for loc in envelope["citations"]] + [(source["location"], "") for source in sources],
            "Each retained producer matches a layout in the hash-verified closed input contract.",
        ), []
    if not baseline or not snapshot.get("complete") or not item["anchors"]:
        return None, []
    pairs, removed = route_pairs(baseline, snapshot)
    if removed or len(pairs) != len(item["producers"]) or len(pairs) != len(item["anchors"]):
        return None, []
    if any(before["shape"] != after["shape"] or not after["accepted"] for before, after in pairs):
        return None, []
    if {after["key"] for _, after in pairs} != {route["key"] for route in item["anchors"]}:
        return None, []
    family = peer_routes(snapshot["routes"], item["anchors"])
    if (not family or len({tuple(route["patterns"]) for route in family}) != 1
            or {json_sig(route["layout"]) for route in family} != {json_sig(route["layout"]) for route in item["anchors"]}
            or not all(route["accepted"] for route in family) or not exact_parser(family)):
        return None, []
    assessment = baseline.get("authority") or {}
    grouped = {json_sig(before["layout"]): (set(), set()) for before, _ in pairs}
    locations = {before["producer_location"]: json_sig(before["layout"]) for before, _ in pairs}
    for side, location in assessment.get("sides", {}).items():
        if location not in locations:
            continue
        signals = list(evidence.source_signals(assessment, side, {"external_constraint", "pinned_example"}))
        pins, declarations = grouped[locations[location]]
        pins.update(line for kind, cites in signals if kind == "pinned_example" for line in cites)
        declarations.update(line for kind, cites in signals if kind == "external_constraint"
                            and any(DOCUMENTED_MULTIPLICITY_RE.search(text) for _, text in cites) for line in cites)
    for supports in zip(*grouped.values()):
        if len(supports) < 2 or not all(supports):
            continue
        if all(support.difference(*(other for j, other in enumerate(supports) if i != j))
               for i, support in enumerate(supports)):
            proof = authority_result(set().union(*supports),
                                     "Each retained compatibility producer is externally sanctioned; the parser covers exactly their modeled layouts.")
            return proof, family
    return None, []


def set_lifecycle(item, kind, proof=None, escalation=None, detail=""):
    item["resolution_class"] = kind
    item["status"] = "ESCALATED" if escalation else "AUTHORITY_EVIDENCED" if proof else kind
    item["resolution_detail"] = detail
    if proof:
        item["authority_evidence"] = proof
    else:
        item.pop("authority_evidence", None)
    if escalation:
        item["escalation_line"] = escalation["line"]
    else:
        item.pop("escalation_line", None)


def id_family_sides(item):
    factory = item["factory_location"]
    fossils = {fossil["location"] for fossil in item["fossils"]}
    producers = fossils or ({factory} if factory else set())
    consumers = {item["location"], *item["grammar_locations"]}
    if fossils and factory:
        consumers.add(factory)
    return producers, consumers - producers


def id_family_entry(entry, current, evidence):
    producers, consumers = id_family_sides(current)
    cited = {f"{loc['path']}:{loc['line']}" for loc in entry["locations"]}

    def quotes_side(which, side):
        fragments = quoted(entry["data"][which], verbatim=True)
        for location in sorted(side & cited):
            rel, line = split_location(location)
            if rel not in evidence.lines:
                evidence.lines[rel] = [(text, json_sig(text)) for text in authority_lines(evidence.root, rel)]
            lines = evidence.lines[rel]
            if 0 < line <= len(lines) and any(fragment in lines[line - 1][0] for fragment in fragments):
                return True
        return False

    return ((quotes_side("authority_a", producers) and quotes_side("authority_b", consumers))
            or (quotes_side("authority_b", producers) and quotes_side("authority_a", consumers)))


def id_migration_states(item):
    states = defaultdict(set)
    for row in item["migrations"]:
        states[(row["entrypoint"], row["collection"], row["field"])].add(row["observed"])
    return states


def id_family_outcome(item, current, findings, evidence, entries):
    def pending(kind, detail):
        set_lifecycle(item, kind, detail=detail)
        return {**item, "authority_question": "Which layout is authoritative and what pristine evidence supports it?"}

    if not current or not current["complete"]:
        return pending("FAMILY_UNVERIFIED", "The scanner could not reverify the tracked registry and observer.")
    original_fossils = {id_fossil_key(fossil) for fossil in item["fossils"]}
    if not original_fossils.issubset(id_fossil_key(fossil) for fossil in current["fossils"]):
        return pending("FAMILY_FOSSIL_CHANGED", "A tracked live persisted identity route was removed, rewritten or hidden.")
    if (
        not current["modeled"] or item["factory"] and current["factory"] != item["factory"]
        or not {tuple(member) for member in item["members"]}.issubset(tuple(member) for member in current["members"])
    ):
        return pending("FAMILY_UNVERIFIED", "The tracked registry, factory or observer high-water update is not verified.")

    before, after = id_migration_states(item), id_migration_states(current)
    if before.keys() - after.keys() or any(None in values for values in after.values()):
        return pending("FAMILY_UNVERIFIED", "A tracked migration's high-water coverage is no longer verified.")
    missing = [f"{collection}.{field}" for (_, collection, field), values in after.items() if False in values]
    width = item["preferred_width"]
    mode = {finding["kind"] for finding in findings}
    if "FAMILY_ENVELOPE_MISMATCH" in mode or width is not None and (
        current["factory_width"] != width or not current["per_kind"] or not current["observer_accepts_minted_ids"]
        or any(fossil["width"] != width for fossil in current["fossils"])
    ):
        kind = "FAMILY_ENVELOPE_MISMATCH"
        detail = f"Mint the pinned minimum width {width} and continue each kind's sequence from its observed IDs."
        if missing:
            detail += " Migration also misses " + ", ".join(sorted(set(missing))) + "."
    elif missing:
        kind = "FAMILY_OBSERVATION_GAP"
        detail = "Imported IDs do not advance the installed generator: " + ", ".join(sorted(set(missing))) + "."
    else:
        kind = "FAMILY_EVIDENCE_REQUIRED"
        detail = "The family is mechanically conformant but the decision needs a verbatim pristine citation."
        if proof := evidence.explicit_family(item, current):
            set_lifecycle(item, "FAMILY_ADJUDICATED", proof=proof)
            return None

    covering = [entry for entry in entries if id_family_entry(entry, current, evidence)]
    if kind == "FAMILY_EVIDENCE_REQUIRED" and current["implementation_sha256"] == item["implementation_sha256"]:
        counter = next((entry for entry in covering if entry["kind"] in FALSE_KINDS), None)
        if counter:
            proof = {"artifact": "ESCALATIONS.jsonl", "citations": [f"ESCALATIONS.jsonl:{counter['line']}"],
                     "rationale": "The unchanged scanned implementation mechanically conforms to the tracked family."}
            set_lifecycle(item, "FALSE_POSITIVE", proof=proof)
            return None
    escalation = next((entry for entry in covering if not entry_is_counter_evidence(entry)), None)
    if escalation:
        direction = ("factory_suffix", "patterns", "per_kind")
        if any(item[key] != current[key] for key in direction) or before != after:
            set_lifecycle(item, ESCALATED_PROVISIONAL, escalation=escalation, detail=f"{detail} {PROVISIONAL_NOTICE}.")
        else:
            set_lifecycle(item, kind, escalation=escalation, detail=detail)
        return None
    return pending(kind, detail)


def id_family_location(item):
    producers, _ = id_family_sides(item)
    return ", ".join(sorted(producers)[:2]) or item["location"]


def id_family_issue_text(item):
    return (f"{item['resolution_class']} at {id_family_location(item)} ({item['registry']}): "
            f"{one_line(item['resolution_detail'], 280)}")


def pending_resolution(item, kind, detail):
    set_lifecycle(item, kind, detail=detail)
    return {**item, "authority_question": "Which emitted byte layout is authoritative, and what external evidence justifies it?"}


def cluster_current_nodes(cluster, current):
    return [current[i] for i in cluster.get("current", []) if 0 <= i < len(current)]


def block_reason(unresolved, deletion_issues, feedback, masked_issues=(), unresolved_inconsistencies=(),
                 incons_deletion_issues=(), incons_masked_issues=(), resolution_issues=(), envelope_issues=(),
                 provisional_notice="", family_issues=()):
    lines = ["Contract-enforcement gate: completion is blocked because mechanical contract conflict(s) are neither RESOLVED nor validly ESCALATED."]
    lines.extend(id_family_issue_text(item) for item in family_issues[:4])
    if len(family_issues) > 4:
        lines.append(f"... {len(family_issues) - 4} additional unresolved ID family obligation(s).")
    if family_issues:
        cites = sorted({cite for item in family_issues for cite in item["authority_citations"]})
        if cites:
            lines.append("Pristine evidence candidates: " + ", ".join(cites[:8]) + ".")
        lines.extend((FAMILY_PROTOCOL, "Escalations must cite both live family sides with byte-verbatim quotes."))
    lines.extend(envelope_issue_text(item) for item in envelope_issues[:4])
    if len(envelope_issues) > 4:
        lines.append(f"... {len(envelope_issues) - 4} additional envelope finding(s).")
    for number, item in enumerate(unresolved_inconsistencies[:4], 1):
        producers = item.get("producers") or []
        citations = " vs ".join(f"{p.get('location')} `{one_line(p.get('shape'), 90)}`" for p in producers[:3])
        difference = one_line("; ".join(item.get("differences") or []), 240)
        lines.append(
            f"[P{number}] PRODUCER-INCONSISTENCY ({item.get('emission_status')}): {citations}; difference: {difference}. "
            "These producers emit the same logical artifact class in mechanically different shapes. Reconciling the parser to accept both does NOT resolve this: the emission authority question — which shape should be emitted — remains undecided."
        )
    if len(unresolved_inconsistencies) > 4:
        lines.append(f"... {len(unresolved_inconsistencies) - 4} additional unresolved producer-inconsistency group(s).")
    for number, item in enumerate(unresolved[:4], 1):
        lines.append(
            f"[{number}] producer {item.get('producer_location')} `{one_line(item.get('producer_shape'), 100)}` vs "
            f"consumer {item.get('consumer_location')} `{one_line(item.get('consumer_function'), 60)}`; "
            f"mismatch: {one_line('; '.join(item.get('reasons') or []), 260)}"
        )
    if len(unresolved) > 4:
        lines.append(f"... {len(unresolved) - 4} additional unresolved conflict(s).")
    for item, unknown in list(masked_issues)[:4]:
        lines.append(
            f"Resolution mechanically unverified: original producer {item.get('producer_location')} "
            f"`{one_line(item.get('producer_shape'), 100)}` now reaches `{one_line(unknown.get('consumer'), 60) if isinstance(unknown, dict) else 'the consumer'}` "
            f"through scanner UNKNOWN dataflow at {(unknown or {}).get('location')}. UNKNOWN is not a conflict, but it is not resolution evidence either."
        )
    for item in deletion_issues[:4]:
        lines.append(
            f"Producer deletion needs dead-code evidence: original producer {item.get('producer_location')} "
            f"`{one_line(item.get('producer_shape'), 100)}` disappeared. Deletion is resolution only when the producer was genuinely dead code."
        )
    for item in incons_deletion_issues[:4]:
        lines.append(
            f"Producer deletion needs dead-code evidence: inconsistency producer {item.get('producer_location')} "
            f"`{one_line(item.get('producer_shape'), 100)}` disappeared. Removing one compatibility path is not shape unification; deletion is resolution only when the producer was genuinely dead code."
        )
    for item, unknown in list(incons_masked_issues)[:4]:
        lines.append(
            f"Unification mechanically unverified: inconsistency producer {item.get('producer_location')} "
            f"`{one_line(item.get('producer_shape'), 100)}` now reaches the consumer through scanner UNKNOWN dataflow at {(unknown or {}).get('location')}. UNKNOWN is not proof of unified emission."
        )
    for item in resolution_issues[:4]:
        location = item.get("producer_location") or " vs ".join(p["location"] for p in item["producers"])
        lines.append(
            f"{item['resolution_class']}: tracked authority at {location} remains unresolved "
            f"({item['resolution_detail']}). {item['authority_question']}"
        )
    if provisional_notice:
        lines.append(provisional_notice)
    if envelope_issues:
        lines.append("For a tracked witness, verify rejection without dropping sanctioned layouts. An inconclusive scan, workspace-authored justification, or emission-only escalation is not proof of rejection.")
    if not envelope_issues or any((unresolved, deletion_issues, masked_issues, unresolved_inconsistencies,
                                    incons_deletion_issues, incons_masked_issues, resolution_issues, family_issues)):
        lines.extend([
            "Two acceptable outcomes for each active emission conflict:" if envelope_issues else "Two acceptable outcomes for each active conflict:",
            "1. RESOLVE: prove a unified emitted shape and ground the choice in exogenous evidence, or preserve a documented compatibility union. A clean scan after widening parsing or rewriting a producer is not authority evidence.",
            AUTHORITY_PROTOCOL,
            "2. ESCALATE: write one valid JSON object per line in ESCALATIONS.jsonl with locations citing file:line evidence for both sides, authority_a/authority_b with byte-verbatim quotes from current cited files, conflict, decision_needed as an explicit question, and evidence_tried. If alternative producers are the contradiction, cite both producer lines.",
            "False positive/dead-code escape: use kind:\"false_positive\" or kind:\"dead_code\" plus mechanical_counter_evidence; ordinary authority escalations do not justify deleting a producer.",
        ])
    if feedback:
        lines.append("ESCALATIONS.jsonl corrective feedback:")
        lines.extend("- " + one_line(item, 360) for item in feedback[:6])
    text = "\n".join(lines)
    if len(text) > MAX_BLOCK_CHARS:
        text = text[:MAX_BLOCK_CHARS - 80].rstrip() + "\n...[block reason truncated]"
    return text


def envelope_issue_text(item):
    if item["kind"] == "UNKNOWN_ACCEPTANCE":
        witness = f" for witness {item['witness']!r}" if "witness" in item else ""
        return (f"UNKNOWN_ACCEPTANCE at {item['location']} `{item['consumer']}`{witness}: "
                f"{item['reason']} Closed authority: {item['authority_location']}.")
    site = " (tracked witness re-probed)" if item.get("reprobe_only") else f" (grammar {item['grammar_location']})"
    return (
        f"DEAD_ACCEPTANCE at {item['location']} `{item['consumer']}`{site}: "
        f"accepts {item['witness']!r} ({one_line(item['witness_class'], 160)}), outside "
        f"{one_line(item['authority_id'], 100)} at {item['authority_location']}. {item['remediation']}"
    )


def on_scan_event(root, state, event):
    try:
        report, _fingerprint, _scanned, error = scan_cached(root, state, force=False, capture_authority=event == "SessionStart")
        if error or not report:
            detail = error or "missing report"
            log_error(detail)
            return {"context": "Contract scanner unavailable; there is no scan verdict. " + one_line(detail, 320)}
        snapshots, inconsistencies, _, family_findings = remember_findings(root, state, report, prework=True)
    except ScannerReportError as exc:
        state.pop("scan", None)
        detail = f"scanner report inconsistent: {exc}"
        log_error(detail)
        return {"context": "Contract scanner unavailable; there is no scan verdict. " + one_line(detail, 320)}
    ens = enforcement_state(state)
    active_ids = {item["id"] for item in snapshots + inconsistencies}
    evidence = [
        item for item in ens.get("tracked", []) + ens.get("tracked_inconsistencies", [])
        if item["id"] in active_ids or item.get("status") not in {"AUTHORITY_EVIDENCED", "ESCALATED"}
    ]
    evidence.sort(key=lambda item: item["id"] not in active_ids)
    conflict_context = (
        injection_text(report, snapshots, post_compaction=(event == "PostCompaction"),
                       inconsistencies=inconsistencies, evidence=evidence)
        if snapshots or inconsistencies or evidence else None
    )
    families = [
        item for key, item in ens.get("tracked_id_families", {}).items()
        if key in family_findings or item["status"] not in {"AUTHORITY_EVIDENCED", "ESCALATED"}
    ]
    if families:
        lines = ["CONTRACT_ENFORCEMENT: a clean scan does not close tracked ID families."]
        for item in families[:MAX_INJECT_CONFLICTS]:
            kinds = ", ".join(sorted({issue["kind"] for issue in item["initial_findings"]}))
            citations = ", ".join(item["authority_citations"][:4])
            lines.append(f"{kinds} at {id_family_location(item)} ({item['registry']}); "
                         f"pinned minimum width: {item['preferred_width']}; pristine evidence: {citations or 'unconfirmed'}.")
            if consumers := id_family_sides(item)[1]:
                lines.append("Linked sites: " + ", ".join(sorted(consumers)[:3]) + ".")
        lines.extend((FAMILY_PROTOCOL, AUTHORITY_PROTOCOL,
                      "Or ESCALATE in ESCALATIONS.jsonl with both live citations, verbatim quotes and an explicit question."))
        if conflict_context:
            lines.append(conflict_context)
        return {"context": "\n".join(lines)[:MAX_CONTEXT_CHARS]}
    if conflict_context:
        return {"context": conflict_context}
    if envelope := (report.get("dead_acceptances") or []) + (report.get("unknown_acceptances") or []):
        return {"context": "\n".join(envelope_issue_text(item) for item in envelope[:MAX_INJECT_CONFLICTS])[:MAX_CONTEXT_CHARS]}
    return None


def strings_in(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for value in obj.values():
            yield from strings_in(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from strings_in(value)


def json_sig(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def budget_limits():
    limits = {}
    for name, default in BUDGET_DEFAULTS.items():
        try:
            value = int(os.environ.get(f"CONTRACT_ENFORCEMENT_{name.upper()}", default))
        except ValueError:
            value = default
        limits[name] = value if value > 0 else default
    return limits


class BudgetFingerprints:
    def __init__(self, root, semantic=True):
        self.root = os.path.realpath(root)
        self.semantic = semantic
        self.files = {}
        self.fallback = None

    def file(self, rel):
        if rel not in self.files:
            self.files[rel] = self.read_file(rel)
        return self.files[rel]

    def read_file(self, rel):
        try:
            path = os.path.realpath(os.path.join(self.root, rel))
            if os.path.normcase(os.path.commonpath((self.root, path))) != os.path.normcase(self.root):
                return "outside-workspace", "outside-workspace"
            if not os.path.isfile(path):
                return "missing", "missing"
            with open(path, "rb") as handle:
                content = handle.read(MAX_BUDGET_FILE_BYTES + 1)
                if len(content) > MAX_BUDGET_FILE_BYTES:
                    size = handle.seek(0, os.SEEK_END)
                    handle.seek(max(0, size - 4096))
                    sampled = hashlib.sha256(content + handle.read(4096)).hexdigest()
                    signature = f"sampled:{size}:{sampled}"
                    return signature, signature
        except (OSError, ValueError):
            return "unreadable", "unreadable"
        raw = hashlib.sha256(content).hexdigest()
        if not self.semantic or not rel.endswith(".py"):
            return raw, raw
        try:
            semantic = ast.dump(ast.parse(content), include_attributes=False)
        except (SyntaxError, ValueError, RecursionError):
            return raw, raw
        return raw, json_sig(semantic)

    def fallback_paths(self):
        if self.fallback is None:
            self.fallback = []
            for folder, dirs, files in os.walk(self.root):
                dirs[:] = sorted(set(dirs) - FINGERPRINT_SKIP_DIRS)
                for name in sorted(files):
                    if name.endswith(".py"):
                        rel = os.path.relpath(os.path.join(folder, name), self.root).replace(os.sep, "/")
                        self.fallback.append(rel)
                        if len(self.fallback) >= MAX_FALLBACK_FILES:
                            return self.fallback
        return self.fallback

    def for_paths(self, paths, fallback=False):
        if fallback:
            paths = paths.union(self.fallback_paths())
        signatures = [(path, *self.file(path)) for path in sorted(paths)]
        return (
            json_sig([(path, raw) for path, raw, _ in signatures]),
            json_sig([(path, semantic) for path, _, semantic in signatures]),
        )


def normalized_tool_input(value):
    if isinstance(value, dict):
        return {key: normalized_tool_input(item) for key, item in value.items()}
    if isinstance(value, list):
        return [normalized_tool_input(item) for item in value]
    return " ".join(value.split()) if isinstance(value, str) else value


def tool_paths(root, tool_input):
    paths = set()
    if not isinstance(tool_input, dict):
        return paths
    for key in ("file_path", "filePath", "path", "paths", "target_file", "patch"):
        for text in strings_in(tool_input.get(key)):
            candidates = (match.group(1) for match in PATCH_PATH_RE.finditer(text)) if key == "patch" else (text,)
            for candidate in candidates:
                if not candidate or len(candidate) > 500 or "\n" in candidate or "\r" in candidate:
                    continue
                rel = normalize_rel(candidate, root)
                if rel and not os.path.isabs(rel) and not os.path.splitdrive(rel)[0]:
                    paths.add(rel)
                    if len(paths) >= 32:
                        return paths
    return paths


def assistant_fingerprint(message):
    words = re.findall(r"[^\W_]+", str(message or "")[:8000].casefold())[:160]
    grams = sorted({json_sig(words[i:i + 4])[:16] for i in range(len(words) - 3)})
    return json_sig(words) if words else None, grams


def record_heartbeat(root, ens, data):
    event = data["hook_event_name"]
    ring = ens.setdefault("heartbeats", [])
    heartbeat = {
        "seq": ring[-1]["seq"] + 1 if ring else 1,
        "time": time.time(),
        "event": event,
        "prompt_id": one_line(data.get("prompt_id"), 160) or None,
    }
    if event == "PostToolUse":
        tool = one_line(data.get("tool_name"), 80) or None
        tool_input = data.get("tool_input")
        response = data.get("tool_response")
        paths = tool_paths(root, tool_input)
        hits = set()
        if paths:
            for item in ens.get("tracked", []):
                hits.update(paths.intersection(item.get(key) for key in ("producer_path", "consumer_path", "grammar_path")))
            for item in ens.get("tracked_inconsistencies", []):
                hits.update(paths.intersection(p.get("path") for p in item.get("producers", [])))
            for record in (ens.get("clusters") or {}).values():
                hits.update(paths.intersection(record.get("artifact_paths", [])))
        heartbeat.update({
            "tool": tool,
            "tool_use_id": one_line(data.get("tool_use_id"), 160) or None,
            "input_sha": json_sig(normalized_tool_input(tool_input)),
            "response_sha": json_sig(response),
            "success": response.get("success") is True if isinstance(response, dict) and "success" in response else None,
            "touched_paths": sorted(paths),
            "artifact_paths_hit": sorted(hits),
            "validation": tool == "exec" and any(VALIDATION_RE.search(text) for text in strings_in(tool_input)),
        })
        if tool in MUTATION_TOOLS and (hits or "ESCALATIONS.jsonl" in paths):
            fingerprints = BudgetFingerprints(root, semantic=False)
            if hits:
                heartbeat["artifact_content_sig"] = fingerprints.for_paths(hits)[0]
            if "ESCALATIONS.jsonl" in paths:
                heartbeat["escalation_sig"] = fingerprints.file("ESCALATIONS.jsonl")[0]
    elif event == "Stop":
        heartbeat["stop_hook_active"] = data.get("stop_hook_active") is True
    ring.append(heartbeat)
    del ring[:-MAX_HEARTBEATS]
    return heartbeat["seq"]


def producer_site(path, line, shape):
    return {json_sig(("producer-site", path, line, shape))} if path and line else set()


def producer_alias(path, shape, source):
    text = (source or {}).get("line_text")
    return {json_sig(("producer-expression", path, shape, text))} if path and shape and text else set()


def conflict_budget_family(nodes, findings):
    aliases, sites, paths = set(), set(), set()
    incomplete = False
    for item in nodes:
        producer, consumer, grammar = (item.get(key) for key in ("producer_path", "consumer_path", "grammar_path"))
        function, pattern, shape = (item.get(key) for key in ("consumer_function", "grammar_pattern", "producer_shape"))
        paths.update(filter(None, (producer, consumer, grammar)))
        incomplete |= not (producer and consumer and grammar)
        aliases.add(json_sig(("edge", item["id"])))
        if consumer and function:
            aliases.add(json_sig(("consumer", consumer, function)))
        if grammar and pattern:
            aliases.add(json_sig(("grammar", grammar, pattern)))
        if shape and function:
            aliases.add(json_sig(("shape-family", shape, function)))
        aliases.update(producer_alias(producer, shape, item.get("producer_source")))
        sites.update(producer_site(producer, item.get("producer_line"), shape))
    return {"aliases": aliases, "sites": sites, "paths": paths, "incomplete": incomplete, "findings": findings}


def inconsistency_budget_family(item, findings):
    aliases = {json_sig(("producer-class", item["class_key"], family)) for family in item["consumer_family"] or [""]}
    paths, sites = set(), set()
    for producer in item["producers"]:
        if producer["path"]:
            paths.add(producer["path"])
            aliases.update(producer_alias(producer["path"], producer["shape"], producer.get("source")))
            sites.update(producer_site(producer["path"], producer["line"], producer["shape"]))
    incomplete = any(not producer["path"] for producer in item["producers"])
    return {"aliases": aliases, "sites": sites, "paths": paths, "incomplete": incomplete, "findings": findings}


def envelope_budget_family(item):
    consumer, _ = split_location(item["location"])
    grammar, _ = split_location(item["grammar_location"])
    alias = json_sig(("envelope", consumer, item["consumer"], item["parameter"]))
    return {
        "aliases": {alias}, "sites": set(), "paths": {consumer, grammar} - {""}, "incomplete": False,
        "findings": {item["kind"].lower(): [{**item, "id": json_sig((alias, item.get("witness_class")))}]},
    }


def id_family_budget(item):
    producers, consumers = id_family_sides(item)
    paths = {split_location(loc)[0] for loc in producers | consumers | set(item["authority_citations"])}
    paths.update(split_location(row["location"])[0] for row in item["migrations"])
    return {"aliases": {item["id"]}, "sites": set(), "paths": paths - {""}, "incomplete": False,
            "findings": {"resolution_classes": [item]}}


def budget_components(families, previous):
    old_keys = list(previous)
    links = [family["aliases"] | family["sites"] for family in families]
    links.extend(set(previous[key]["aliases"]) for key in old_keys)
    by_alias = {}
    for index, aliases in enumerate(links):
        for alias in aliases:
            by_alias.setdefault(alias, []).append(index)
    seen = set()
    for start in range(len(families)):
        if start in seen:
            continue
        pending, component, matches = [start], [], []
        while pending:
            index = pending.pop()
            if index in seen:
                continue
            seen.add(index)
            if index < len(families):
                component.append(index)
            else:
                matches.append(old_keys[index - len(families)])
            for alias in links[index]:
                pending.extend(by_alias.pop(alias, ()))
        yield [families[index] for index in sorted(component)], [previous[key] for key in sorted(matches)]


def scan_budget_signals(findings):
    tokens, edges = set(), set()
    for kind, items in findings.items():
        for finding in items:
            item, unknown = finding if kind.endswith("_masked") else (finding, None)
            identity = item.get("id") or json_sig((item.get("producer_path"), item.get("producer_shape")))
            if kind in ("conflicts", "producer_inconsistencies", "dead_acceptance"):
                edges.add((kind, identity))
            marker = item.get("resolution_class", "") if kind == "resolution_classes" else item.get("emission_status", "")
            tokens.add((kind, identity, marker, unknown_key(unknown) if unknown else ""))
    return json_sig(sorted(tokens)), len(edges), len(tokens) > len(edges)


def tool_signals(ring, last_seq, paths):
    def signature(beat):
        return beat["tool"], beat["input_sha"], beat["response_sha"]

    seen, repeated, novel, validation, mutation_seen, count = set(), False, False, False, False, 0
    for beat in ring:
        if beat["event"] != "PostToolUse":
            continue
        key = signature(beat)
        if beat["seq"] > last_seq:
            count += 1
            repeated |= key in seen
            novel |= key not in seen and (bool(paths.intersection(beat["touched_paths"])) or beat["validation"])
            validation |= mutation_seen and beat["validation"] and beat["success"] is not False
            mutation_seen |= beat.get("artifact_content_sig") is not None and bool(paths.intersection(beat["artifact_paths_hit"]))
        seen.add(key)
    return repeated, novel, validation, count


def stall_sample(previous, history, signals, ring, paths, points):
    if not previous:
        return points, {"classification": "baseline", "score": None}
    same_content = signals["last_artifact_content_sig"] == previous["last_artifact_content_sig"]
    same_semantic = signals["last_artifact_semantic_sig"] == previous["last_artifact_semantic_sig"]
    same_scan = signals["last_scan_sig"] == previous["last_scan_sig"]
    same_escalation = signals["last_escalation_sig"] == previous["last_escalation_sig"]
    oscillation = not same_semantic and signals["last_artifact_semantic_sig"] in history
    similarity = None
    if signals["last_assistant_sig"] and previous["last_assistant_sig"]:
        prev_grams, grams = set(previous["assistant_ngrams"]), set(signals["assistant_ngrams"])
        similarity = 1.0 if signals["last_assistant_sig"] == previous["last_assistant_sig"] else (
            len(grams & prev_grams) / len(grams | prev_grams) if grams and prev_grams else 0.0
        )
    repeated, novel, validation, tool_count = tool_signals(ring, previous["last_heartbeat_seq"], paths)
    fewer_edges = signals["last_edge_count"] < previous["last_edge_count"]
    strong = not oscillation and not signals["last_suspicious"] and (
        fewer_edges or (not same_semantic and (not same_scan or validation))
    )
    exploratory = not same_content or not same_escalation or novel
    score = (same_semantic + same_scan + same_escalation + (similarity is not None and similarity >= 0.8)
             + repeated + 2 * oscillation - 2 * strong - exploratory)
    repeat_leniency = (signals.get("last_lenient_authority") and previous.get("last_lenient_authority")
                      and same_scan and same_escalation)
    if repeat_leniency or (same_content and same_scan and same_escalation) or score >= 3:
        points += 2
        classification = "stagnant"
    elif score > 0:
        points += 1
        classification = "uncertain"
    else:
        points = 0
        classification = "productive"
    return points, {
        "classification": classification,
        "score": score,
        "unchanged_artifacts": same_content,
        "unchanged_semantics": same_semantic,
        "unchanged_scan": same_scan,
        "unchanged_escalation": same_escalation,
        "oscillation": oscillation,
        "assistant_similarity": similarity,
        "repeated_tool": repeated,
        "tool_heartbeats": tool_count,
    }


def observe_budget_clusters(root, ens, families, entries, feedback, data, now, seq):
    active, evidence = {}, {}
    if not families:
        return active, evidence
    fingerprints = BudgetFingerprints(root)
    escalation_sig = json_sig((fingerprints.file("ESCALATIONS.jsonl")[0], len(entries), feedback))
    assistant_sig, grams = assistant_fingerprint(data.get("last_assistant_message"))
    for component, prior in budget_components(families, ens.get("clusters") or {}):
        aliases, paths, findings = set(), set(), {}
        for family in component:
            aliases.update(family["aliases"])
            paths.update(family["paths"])
            for kind, items in family["findings"].items():
                findings.setdefault(kind, []).extend(items)
        for record in prior:
            aliases.update(record["aliases"])
        aliases = sorted(aliases)
        first = min(prior, key=lambda record: (record["first_seen"], record["key"]), default=None)
        previous = max(prior, key=lambda record: (record["last_heartbeat_seq"], record["key"]), default=None)
        key = first["key"] if first else f"cluster-{json_sig(aliases)[:20]}"
        ordinals = sorted({ordinal for record in prior for ordinal in record["block_ordinals"]})
        samples = {sample["seq"]: sample for record in prior for sample in record["stall_history"]}
        history = [signature for record in prior for signature in record["artifact_hash_history"]]
        content, semantic = fingerprints.for_paths(paths, fallback=not paths or any(family["incomplete"] for family in component))
        scan_sig, edges, suspicious = scan_budget_signals(findings)
        signals = {
            "last_scan_sig": scan_sig,
            "last_escalation_sig": escalation_sig,
            "last_artifact_content_sig": content,
            "last_artifact_semantic_sig": semantic,
            "last_assistant_sig": assistant_sig,
            "assistant_ngrams": grams,
            "last_edge_count": edges,
            "last_suspicious": suspicious,
            "last_lenient_authority": any(item["resolution_class"] == "RECONCILED_LENIENT"
                                          for item in findings.get("resolution_classes", [])),
            "last_heartbeat_seq": seq,
        }
        points, sample = stall_sample(previous, history, signals, ens.get("heartbeats", []), paths,
                                      max((record["stall_points"] for record in prior), default=0))
        sample.update(
            seq=seq, time=now, stall_points=points, blocked=False,
            artifact_content_sig=content, artifact_semantic_sig=semantic, scan_sig=scan_sig,
            stop_hook_active=data.get("stop_hook_active") is True,
        )
        active[key] = {
            **signals,
            "key": key,
            "aliases": aliases,
            "artifact_paths": sorted(paths),
            "first_seen": first["first_seen"] if first else now,
            "last_seen": now,
            "last_stop_time": previous["last_stop_time"] if previous else None,
            "stop_blocks": len(ordinals),
            "block_ordinals": ordinals,
            "stall_points": points,
            "stall_history": [samples[index] for index in sorted(samples)[-(MAX_STALL_HISTORY - 1):]] + [sample],
            "artifact_hash_history": (history + [semantic])[-MAX_STALL_HISTORY:],
            "status": "active",
        }
        evidence[key] = findings
    return active, evidence


def write_termination_copy(folder, diagnostic):
    path = os.path.join(folder, TERMINATION_ARTIFACT)
    atomic_write_text(path, json.dumps(diagnostic, indent=2) + "\n")


def write_termination_artifact(root, diagnostic):
    devin = os.path.join(root, ".devin")
    destinations = [root]
    real_root = os.path.realpath(root)
    expected = os.path.normcase(os.path.normpath(os.path.join(real_root, ".devin")))
    actual = os.path.normcase(os.path.normpath(os.path.realpath(devin)))
    if os.path.isdir(devin) and actual == expected:
        destinations.insert(0, devin)
    written, errors = [], []
    for folder in destinations:
        try:
            write_termination_copy(folder, diagnostic)
        except OSError as exc:
            errors.append(exc)
        else:
            written.append(os.path.relpath(os.path.join(folder, TERMINATION_ARTIFACT), root))
    if not written:
        raise errors[0]
    return written[0]


def diagnostic_findings(value):
    if isinstance(value, dict):
        return {key: diagnostic_findings(item) for key, item in value.items() if key != "evidence_snapshot"}
    if isinstance(value, (tuple, list)):
        return [diagnostic_findings(item) for item in value]
    return value


def finish_budget(root, ens, clusters, evidence, reason, keys, limits, report, entries, feedback, data, now):
    primary = clusters[keys[0]]
    termination = {"reason": reason, "terminated_at": now, "cluster_key": keys[0], "triggering_cluster_keys": keys}
    for key, record in clusters.items():
        record["status"] = "terminated"
        record["termination"] = {"reason": reason, "triggered": key in keys, "time": now}
    ens["termination"] = termination
    diagnostic = {
        "schema_version": 1,
        "status": "terminated_unresolved",
        "session_id": data.get("session_id"),
        **termination,
        "blocks": ens["blocks"],
        "limits": limits,
        "clusters": clusters,
        "active_conflicts": diagnostic_findings(evidence),
        "scanner_coverage": report.get("coverage") or {},
        "valid_escalations": len(entries),
        "parse_feedback": [one_line(item, 420) for item in feedback[:20]],
        "heartbeats": ens.get("heartbeats", [])[-24:],
        "recommended_human_action": HUMAN_ACTION,
    }
    counts = (
        f"{ens['blocks']}/{limits['session_blocks']} session blocks, "
        f"{primary['stop_blocks']}/{limits['cluster_blocks']} blocks and "
        f"{primary['stall_points']}/{limits['stall_points']} stall points for {keys[0]}"
    )
    try:
        artifact = write_termination_artifact(root, diagnostic)
        termination["artifact_written"] = True
        artifact_note = f"See {artifact} for the diagnostic."
    except OSError as exc:
        termination["artifact_written"] = False
        termination["artifact_error"] = one_line(exc, 420)
        artifact_note = f"Could not write {TERMINATION_ARTIFACT}: {termination['artifact_error']}."
    return {
        "context": f"Contract enforcement is terminating for this session (fail-open: {reason}; {counts}). "
                   f"This Stop is allowed, but the conflicts have not been resolved or validly escalated. "
                   f"Do not report a clean pass. {artifact_note} {HUMAN_ACTION}",
        "termination_notice": True,
    }


def apply_stop_budget(root, ens, families, report, entries, feedback, data, seq):
    now = time.time()
    clusters, evidence = observe_budget_clusters(root, ens, families, entries, feedback, data, now, seq)
    if clusters or "clusters" in ens:
        ens["clusters"] = clusters
    if not clusters:
        return None
    limits = budget_limits()
    ens["blocks"] = int(ens.get("blocks") or 0)
    if ens["blocks"] >= limits["session_blocks"]:
        reason, keys = "session-budget-exhausted", sorted(clusters)
    elif keys := sorted(key for key, record in clusters.items() if record["stop_blocks"] >= limits["cluster_blocks"]):
        reason = "cluster-budget-exhausted"
    elif keys := sorted(key for key, record in clusters.items() if record["stall_points"] >= limits["stall_points"]):
        reason = "stagnant-loop"
    else:
        ens["blocks"] += 1
        for record in clusters.values():
            record["stop_blocks"] += 1
            record["block_ordinals"].append(ens["blocks"])
            record["last_stop_time"] = now
            record["stall_history"][-1]["blocked"] = True
        cluster_remaining = min((limits["cluster_blocks"] - record["stop_blocks"]) for record in clusters.values())
        session_remaining = limits["session_blocks"] - ens["blocks"]
        stall_worst = max((record["stall_points"] for record in clusters.values()), default=0)
        stall_remaining = limits["stall_points"] - stall_worst
        remaining = min(cluster_remaining, session_remaining)
        parts = []
        if remaining <= 2:
            parts.append(f"{remaining} further blocked Stop(s) remain before this session is terminated unresolved")
        if 0 < stall_remaining <= 2:
            parts.append(f"the stagnation budget is {stall_remaining} point(s) from termination")
        if parts:
            ens["budget_nudge"] = (
                "Contract enforcement budget warning: " + "; ".join(parts) + ". "
                "Repeating the same approach will end the session without resolution. Either resolve the conflict with NEW mechanical evidence, "
                "correct and refile the escalation with byte-verbatim citations, or change approach entirely — do not retry a blocked path unchanged."
            )
        else:
            ens.pop("budget_nudge", None)
        return None
    return finish_budget(root, ens, clusters, evidence, reason, keys, limits, report, entries, feedback, data, now)


def on_post_tool(root, state, data, state_file):
    tool = str(data.get("tool_name") or "").lower()
    tool_input = data.get("tool_input") or {}
    paths = tool_paths(root, {"patch": tool_input} if tool == "apply_patch" and isinstance(tool_input, str) else tool_input)
    touched_escalations = "ESCALATIONS.jsonl" in paths or any(
        os.path.basename(text.replace("\\", "/")) == "ESCALATIONS.jsonl" for text in strings_in(tool_input)
    )
    response = data.get("tool_response")
    mutated = tool in MUTATION_TOOLS and not (isinstance(response, dict) and response.get("success") is False)
    touched = {os.path.normcase(rel) for rel in paths} if mutated else set()
    if not (touched_escalations or touched):
        return None
    ens = enforcement_state(state)
    tracked = ens.get("tracked", [])
    groups = ens.get("tracked_inconsistencies", [])
    affected = {
        item["id"]: item for item in tracked + groups
        if touched and any(os.path.normcase(region["path"]) in touched for region in evidence_regions(item))
    }
    if not (touched_escalations or affected):
        return None
    entries, feedback = parse_escalations(root, tracked + groups)
    context = []
    if touched_escalations:
        if feedback:
            context.append("Contract enforcement corrective feedback for ESCALATIONS.jsonl:\n" +
                           "\n".join("- " + x for x in feedback[:8]))
        else:
            context.append("Contract enforcement: ESCALATIONS.jsonl is parseable. Entries still count only when their file:line citations cover the active conflict evidence.")
    if entries and affected:
        latest = (state.get("scan") or {}).get("report")
        tracked_ids = {item["id"] for item in tracked}
        current = [item for item in conflict_snapshots(latest, root, include_source=False) if item["id"] in tracked_ids]
        for cluster in union_clusters(tracked, current):
            nodes = cluster["nodes"]
            if any(item["id"] in affected for item in nodes) and any(entry_covers_cluster(entry, nodes) for entry in entries):
                for item in nodes:
                    affected.pop(item["id"], None)
        for item in groups:
            if item["id"] in affected and any(entry_covers_inconsistency(entry, item) for entry in entries):
                affected.pop(item["id"])
    if affected:
        citations = "; ".join(conflict_citation(item) for item in list(affected.values())[:MAX_INJECT_CONFLICTS])
        context.append(f"Contract enforcement: you are modifying conflict evidence before escalation ({citations}). "
                       "If the conflict is not evidence-resolvable, the escalation must quote the original bytes this edit may overwrite; "
                       f"original evidence preserved in enforcement state at {state_file} (evidence_snapshot).")
    return {"context": "\n".join(context)} if context else None


def anchor_keys(item):
    return {route["key"] for route in item.get("anchors", [])}


def applicable_sanction(item, sanctions):
    keys = anchor_keys(item)
    if not keys or not keys.issubset(sanctions):
        return None
    proof = sanctions[min(keys)]
    return proof if all(sanctions[key] == proof for key in keys) else None


def tracked_outcome(root, item, snapshot, report, ens, evidence, covering, active=False, sanction=None):
    views = inconsistency_tracked_views([item]) if "producers" in item else [item]
    escalation = covering[0] if covering else None
    if active:
        if item.get("anchors") and route_pairs(item, snapshot)[1]:
            kind, proof, detail = "DEAD_PRODUCER", None, "The tracked route is no longer live."
        else:
            set_lifecycle(item, "OPEN", escalation=escalation)
            return None, None
    elif sanction:
        set_lifecycle(item, "DOCUMENTED_MULTIPLICITY", proof=sanction)
        return None, None
    else:
        masked = [(view, masking_unknown(view, report, ens, root)) for view in views]
        masked = [(view, unknown) for view, unknown in masked if unknown]
        if masked and not escalation:
            set_lifecycle(item, "OPEN", detail="Resolution mechanically unverified due to new scanner UNKNOWN dataflow.")
            return "masked", masked
        kind, proof, detail = classify_resolution(item, snapshot, evidence)
        if not item.get("anchors") and any(producer_removed(view, root) for view in views):
            kind = "DEAD_PRODUCER"
    if kind == "DEAD_PRODUCER":
        counter = next((entry for entry in covering if entry_is_counter_evidence(entry)), None)
        set_lifecycle(item, kind, escalation=counter, detail="The tracked route is no longer live.")
        return (None, None) if counter else ("deletion", views)
    if escalation or proof:
        if not proof and kind in {"RESOLVED_PRODUCER_FIXED", "RESOLVED_UNIFIED"} and (
            open_escalation := next((entry for entry in covering if not entry_is_counter_evidence(entry)), None)
        ):
            set_lifecycle(item, ESCALATED_PROVISIONAL, escalation=open_escalation,
                          detail=f"{detail}; {PROVISIONAL_NOTICE}")
        else:
            set_lifecycle(item, kind, proof=proof, escalation=escalation, detail=detail)
        return None, None
    return "resolution", [pending_resolution(item, kind, detail)]


def on_stop(root, state, data=None):
    ens = enforcement_state(state)
    if ens.get("termination"):
        return None
    data = data or {}
    seq = record_heartbeat(root, ens, {**data, "hook_event_name": "Stop"})
    report, _fingerprint, _scanned, error = scan_cached(root, state, force=True)
    if error or report is None:
        message = f"Contract enforcement: reason=scanner-error. {one_line(error or 'missing report', 420)}."
        log_error(message)
        cached = (state.get("scan") or {}).get("report") or {}
        if (any(ens.get(key) for key in ("tracked", "tracked_inconsistencies", "tracked_envelope_witnesses",
                                       "tracked_id_families", "baseline_inconsistencies", "baseline_scan_error", "clusters"))
                or any(cached.get(key) for key in ("conflict_count", "producer_inconsistency_count",
                                                  "dead_acceptances", "unknown_acceptances", "family_findings"))
                or baseline_source(root, REPLAY_BASELINE_ENV) or baseline_source(root, AUTHORITY_BASELINE_ENV)):
            return {"block": message + " Cannot verify the known or initial contract obligations; retry the scanner."}
        print(message, file=sys.stderr)
        return None
    # Stop can be the first hook event, so baseline and current findings are captured here.
    current, current_inconsistencies, family_snapshots, family_findings = remember_findings(root, state, report)
    if error := ens.get("baseline_scan_error"):
        return {"block": f"Contract enforcement: reason=scanner-error. {one_line(error, 420)}. Retry the scanner."}
    tracked_families = ens.get("tracked_id_families", {})
    tracked = [item for item in ens.get("tracked") or [] if not id_family_owns_edge(item, tracked_families, family_snapshots)]
    tracked_inconsistencies = list(ens.get("tracked_inconsistencies") or [])
    entries, feedback = parse_escalations(root, tracked + tracked_inconsistencies)
    snapshot = report.get("resolution_snapshot") or {}
    evidence = AuthorityEvidence(root, ens["authority_baseline"])
    initial_groups = {**ens.get("baseline_inconsistencies", {}),
                      **{item["id"]: item for item in tracked_inconsistencies if item.get("initial")}}
    digests = (envelope_authority_digests(root, ens)
               if any(group.get("envelope_sanction") for group in current_inconsistencies) else {})
    route_sanctions, group_sanctions = {}, {}
    for group in current_inconsistencies:
        proof, family = multiplicity_sanction(group, initial_groups.get(group["id"]), snapshot, evidence, digests)
        if proof:
            group_sanctions[group["id"]] = proof
            route_sanctions.update((route["key"], proof) for route in family)
    clusters = union_clusters(tracked, current)
    unresolved = []
    deletion_issues = []
    masked_issues = []
    resolution_issues = []
    envelope_issues = active_envelope_findings(report, ens)
    budget_families = [envelope_budget_family(item) for item in envelope_issues]
    family_issues = []
    for key, item in tracked_families.items():
        if issue := id_family_outcome(item, family_snapshots.get(key), family_findings.get(key, ()), evidence, entries):
            family_issues.append(issue)
            budget_families.append(id_family_budget(issue))
    for cluster in clusters:
        findings = {}
        covering_entries = [entry for entry in entries if entry_covers_cluster(entry, cluster["nodes"])]
        current_nodes = [item for item in cluster_current_nodes(cluster, current) if not applicable_sanction(item, route_sanctions)]
        if current_nodes and not covering_entries:
            unresolved.extend(current_nodes)
            findings["conflicts"] = current_nodes
        active_ids = {item["id"] for item in current_nodes}
        active_routes = {key for node in current_nodes for key in anchor_keys(node)}
        for index in cluster["tracked"]:
            item = tracked[index]
            active = item["id"] in active_ids or bool(anchor_keys(item) & active_routes)
            kind, issues = tracked_outcome(root, item, snapshot, report, ens, evidence, covering_entries, active,
                                           applicable_sanction(item, route_sanctions))
            if kind == "deletion":
                deletion_issues.extend(issues)
                findings.setdefault("producer_deletion", []).extend(issues)
            elif kind == "masked":
                masked_issues.extend(issues)
                findings.setdefault("producer_masked", []).extend(issues)
            elif kind == "resolution":
                resolution_issues.extend(issues)
                findings.setdefault("resolution_classes", []).extend(issues)
        if findings:
            budget_families.append(conflict_budget_family(cluster["nodes"], findings))
    unique, seen = [], set()
    for item in unresolved:
        key = (item.get("producer_location"), item.get("consumer_location"), item.get("producer_shape"))
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unresolved = unique

    # Parsing alternatives alone do not resolve emission authority: compare each
    # retained producer with the baseline, and require evidence for each declared
    # compatibility layout before accepting the group or its pairwise scan edges as
    # resolved.
    unresolved_inconsistencies = []
    active_groups = []
    for item in current_inconsistencies:
        if item["id"] in group_sanctions:
            continue
        active_groups.append(item)
        covering = [entry for entry in entries if entry_covers_inconsistency(entry, item)]
        if not covering:
            unresolved_inconsistencies.append(item)
            budget_families.append(inconsistency_budget_family(item, {"producer_inconsistencies": [item]}))
    incons_deletion_issues = []
    incons_masked_issues = []
    current_ids = {item["id"] for item in active_groups}
    current_members = {frozenset(anchor_keys(item)) for item in active_groups if item.get("anchors")}
    for item in tracked_inconsistencies:
        covering = [entry for entry in entries if entry_covers_inconsistency(entry, item)]
        findings = {}
        # Historical groups are rechecked even after their scanner finding disappears.
        # A changed group still shares its budget with the original producer routes.
        # Evidence and escalations can be revoked; they are not permanent closure flags.
        # The full group, not a single surviving producer, must be justified.
        active = item["id"] in current_ids or frozenset(anchor_keys(item)) in current_members
        kind, issues = tracked_outcome(root, item, snapshot, report, ens, evidence, covering, active,
                                       group_sanctions.get(item["id"]))
        if kind == "deletion":
            incons_deletion_issues.extend(issues)
            findings["inconsistency_deletion"] = issues
        elif kind == "masked":
            incons_masked_issues.extend(issues)
            findings["inconsistency_masked"] = issues
        elif kind == "resolution":
            resolution_issues.extend(issues)
            findings["resolution_classes"] = issues
        if findings:
            budget_families.append(inconsistency_budget_family(item, findings))
    awaiting_answers = sorted({item["escalation_line"] for item in tracked + tracked_inconsistencies + list(tracked_families.values())
                               if item.get("resolution_class") == ESCALATED_PROVISIONAL})
    provisional_notice = ""
    if awaiting_answers:
        cites = ", ".join(f"ESCALATIONS.jsonl:{line}" for line in awaiting_answers[:MAX_INJECT_CONFLICTS])
        provisional_notice = f"Contract enforcement: {PROVISIONAL_NOTICE}. See {cites}."
    terminal = apply_stop_budget(root, ens, budget_families, report, entries, feedback, data, seq)
    if terminal:
        if provisional_notice:
            terminal["context"] += "\n" + provisional_notice
        return terminal
    if budget_families:
        block_text = block_reason(unresolved, deletion_issues, feedback, masked_issues,
                                  unresolved_inconsistencies, incons_deletion_issues, incons_masked_issues,
                                  resolution_issues, envelope_issues, provisional_notice, family_issues)
        if ens.get("budget_nudge"):
            block_text += "\n" + ens["budget_nudge"]
        return {"block": block_text}
    context = [provisional_notice] if provisional_notice else []
    if feedback and (tracked or tracked_inconsistencies or tracked_families):
        context.append("Contract enforcement corrective feedback: defective entries in ESCALATIONS.jsonl do not count and should be fixed or removed.\n"
                       + "\n".join("- " + one_line(item, 420) for item in feedback[:8]))
    return {"context": "\n".join(context)} if context else None


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--scan-contract-snapshot":
        return scan_contract_snapshot(sys.argv[2], sys.argv[3], json.loads(sys.stdin.read() or "{}"))
    if not enabled():
        return 0
    try:
        data = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    if not isinstance(data, dict):
        return 0
    event = data.get("hook_event_name")
    if event not in ("SessionStart", "UserPromptSubmit", "PostCompaction", "PostToolUse", "Stop"):
        return 0
    root = project_dir(data)
    path, result = state_path(data, root), None
    with Lock(path) as lock:
        if not lock.owned:
            print("Contract enforcement: session state lock unavailable; failing open.", file=sys.stderr)
            return 0
        state = load_state(path)
        if state.get("workspace") not in {None, norm_root(root)}:
            state = {}
        ens = enforcement_state(state)
        if ens.get("termination"):
            return 0
        state["workspace"] = norm_root(root)
        if event != "Stop":
            record_heartbeat(root, ens, data)
        if event in ("SessionStart", "UserPromptSubmit", "PostCompaction"):
            result = on_scan_event(root, state, event)
        elif event == "PostToolUse":
            result = on_post_tool(root, state, data, path)
        elif event == "Stop":
            try:
                result = on_stop(root, state, data)
            except (ScannerLoadError, ScannerReportError) as exc:
                result = {"block": f"Contract enforcement: reason=scanner-error. {one_line(exc, 420)}. Retry the scanner."}
        save_error = None
        try:
            save_state(path, state)
        except OSError as exc:
            if result and result.get("termination_notice"):
                result["context"] += f" Could not persist the final enforcement state: {one_line(exc, 420)}."
            elif result and result.get("block"):
                save_error = exc
            else:
                raise
    if result and result.get("block"):
        if save_error is not None:
            print(f"Contract enforcement: could not persist session state: {one_line(save_error, 420)}.", file=sys.stderr)
        print(json.dumps({"decision": "block", "reason": result["block"]}))
        print(result["block"], file=sys.stderr)
        return 2
    if result and result.get("context"):
        if result.get("termination_notice"):
            print(result["context"], file=sys.stderr)
        print(json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": result["context"]}}))
    return 0


def log_error(message=None):
    try:
        import traceback
        os.makedirs(STATE_DIR, exist_ok=True)
        path = os.path.join(STATE_DIR, "errors.log")
        if os.path.exists(path) and os.path.getsize(path) > 200_000:
            os.remove(path)
        with open(path, "a", encoding="utf-8") as handle:
            detail = traceback.format_exc() if message is None else one_line(message, 500)
            handle.write(time.strftime("%Y-%m-%d %H:%M:%S ") + detail + chr(10))
    except Exception:
        pass


if __name__ == "__main__":
    try:
        code = main()
    except Exception as exc:
        log_error()
        if sys.argv[1:2] == ["--scan-contract-snapshot"]:
            print(f"{type(exc).__name__}: {one_line(exc, 420)}", file=sys.stderr)
            code = 1
        else:
            code = 0
    sys.exit(code)
