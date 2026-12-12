"""Experimental typed-memory hook for incremental HOTSTATE maintenance and compaction recovery.

The durable decision memory is the agent-maintained, fixed-format ``.devin-state/DECISIONS.md``
ledger. This hook does not parse free-form assistant prose (the documented PostToolUse payload
does not include it). It parses the structured ledger after tool use, tracks verification and
edit receipts, and generates ``.devin-state/HOTSTATE.md``. After compaction it re-injects that
checkpoint as additionalContext. It never blocks.
"""
import hashlib
import json
import os
import posixpath
import re
import shlex
import sys
import tempfile
import time
from pathlib import Path

STATE_DIR = os.path.join(tempfile.gettempdir(), "devin-swe-harness-memory")
LOCK_STALE_S = 120

MAX_HOTSTATE_CHARS = 2500
MAX_INJECT_CHARS = 2900
MAX_DECISIONS_RENDER = 8
MAX_CHECKS = 6
MAX_EDITS = 12
MAX_LEDGER_BYTES = 65536
REQUIRED_FIELDS = ("decision", "evidence", "rejected")
VALID_KINDS = {"authority", "test", "repair", "approach"}

HEAD_RE = re.compile(r"^##\s+(D\d+)\b(.*)$")
FIELD_RE = re.compile(r"^(Decision|Evidence|Rejected)\s*:\s*(.*)$", re.I)
META_SPLIT_RE = re.compile(r"\s+[—–]\s+|\s+-\s+")
TEST_CMD_RE = re.compile(
    r"(?:^|(?<=[;&|\r\n]))\s*(?:\w+=\S*\s+)*(?:"
    r"(?:python(?:\d(?:\.\d+)?)?|py)(?:\s+-\w+)*\s+-m\s+(?:unittest|pytest|ruff|mypy|pyright|py_compile|compileall|json\.tool)(?=\s|$)|"
    r"(?:npx\s+)?(?:unittest|pytest|py\.test|tox|nox|ruff|flake8|pylint|mypy|pyright|py_compile|compileall|tsc|eslint|biome|vitest|jest|"
    r"mocha|playwright|cypress|phpunit|rspec|shellcheck|yamllint|clippy|ctest)(?=\s|$)|"
    r"go\s+(?:test|vet|build)(?=\s|$)|cargo\s+(?:test|check|build|clippy)(?=\s|$)|dotnet\s+(?:test|build)(?=\s|$)|mvn(?=\s|$)|(?:\./)?gradlew?(?=\s|$)|"
    r"node\s+--(?:check|test)(?=\s|$)|bash\s+-n(?=\s|$)|terraform\s+validate(?=\s|$)|pre-commit\s+run(?=\s|$)|deno\s+(?:test|lint|check)(?=\s|$)|"
    r"make\s+[\w-]*(?:test|check|lint|build)[\w-]*(?=\s|$)|(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?[\w:-]*(?:test|lint|build|typecheck|check)[\w:-]*(?=\s|$))",
    re.I)
FAIL_RE = re.compile(
    r"^FAILED \((?:failures|errors|unexpected successes)=|"
    r"\b\d+ (?:failed|errors?)\b[^\n]* in [\d.]+s|"
    r"^(?:FAILED|ERROR) [\w/\x5c.:-]+::|"
    r"Tests?:\s+[^\n]*\b\d+ failed|Test Files\s+[^\n]*\b\d+ failed|"
    r"error TS\d+:|^--- FAIL:|^FAIL\s|test result: FAILED|"
    r"^Found [1-9]\d* errors?|\b[1-9]\d* errors?, \d+ warnings?|BUILD FAILED|COMPILATION ERROR",
    re.M,
)
AUTHORITY_CUE_RE = re.compile(
    r"\b(authority|adjudicat\w*|oracle|acceptance criteria|user instruction|external contract|compatibilit\w+ requirement|"
    r"spec(?:ification)?\s*(?:§|says|requires|mandates))\b",
    re.I,
)
TEST_CUE_RE = re.compile(r"\b(test|tests|pytest|unittest|probe|assertion|vector|failing|passing|repro)\b", re.I)
REPAIR_CUE_RE = re.compile(r"\b(repair|hypothesis|dead[- ]end|failed approach|root cause|regression)\b", re.I)
STATUS_RE = re.compile(r"^(?:active|reversed|superseded-by-D\d+)$")


def enabled():
    if os.environ.get("SWE_HARNESS", "1").strip().lower() in {"0", "false", "no", "off"}:
        return False
    return os.environ.get("TYPED_MEMORY", "1").strip().lower() not in {"0", "false", "no", "off"}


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
    """Best-effort cross-process mutex based on atomic directory creation."""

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
                    if time.time() - os.path.getmtime(self.path) > LOCK_STALE_S:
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


def one_line(text, limit=160):
    compact = re.sub(r"\s+", " ", str(text or "")).strip()
    return compact if len(compact) <= limit else compact[: max(0, limit - 3)].rstrip() + "..."


def session(state):
    ses = state.setdefault("session", {})
    ses.setdefault("goal", "")
    ses.setdefault("edits", [])
    ses.setdefault("checks", [])
    ses.setdefault("decisions", [])
    ses.setdefault("compactions", 0)
    ses.setdefault("actions", 0)
    ses.setdefault("warned", {})
    return ses


def memory_dir(root):
    return os.path.join(root, ".devin-state")


def decisions_path(root):
    return os.path.join(memory_dir(root), "DECISIONS.md")


def hotstate_path(root):
    return os.path.join(memory_dir(root), "HOTSTATE.md")


def normalize_rel(value, root):
    text = str(value or "").strip().strip("`").strip('"').replace("\\", "/")
    if not text:
        return ""
    root_text = os.path.abspath(root).replace("\\", "/").rstrip("/")
    if text.lower().startswith(root_text.lower() + "/"):
        text = text[len(root_text) + 1:]
    while text.startswith("./"):
        text = text[2:]
    if re.match(r"^[A-Za-z]:/", text):
        return ""
    norm = posixpath.normpath(text)
    if norm in {"", ".", ".."} or norm.startswith("../"):
        return ""
    return norm


def parse_meta(rest):
    rest = (rest or "").strip()
    if rest.startswith(("—", "–", "-")):
        rest = rest[1:].strip()
    meta = {}
    for part in META_SPLIT_RE.split(rest):
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        key, value = key.strip().lower(), value.strip()
        if key and value:
            meta[key] = value
    return meta


def finish_raw_entry(raw, entries, warnings):
    if raw is None:
        return
    fields = raw.get("fields") or {}
    missing = [name for name in REQUIRED_FIELDS if not one_line(fields.get(name), 1)]
    if missing:
        warnings.append(f"{raw['id']} at line {raw['line']}: missing required {', '.join(missing)} field(s)")
        return
    meta = raw.get("meta") or {}
    decision = one_line(fields.get("decision"), 180)
    evidence = one_line(fields.get("evidence"), 180)
    rejected_text = one_line(fields.get("rejected"), 360)
    rejected = [one_line(part, 130) for part in re.split(r"\s*\|\s*", rejected_text) if one_line(part, 1)]
    if not rejected:
        warnings.append(f"{raw['id']} at line {raw['line']}: Rejected must contain at least one alternative")
        return
    status = one_line(meta.get("status") or "active", 50)
    if not STATUS_RE.match(status):
        warnings.append(f"{raw['id']} at line {raw['line']}: invalid status {status!r}; use active, reversed, or superseded-by-Dn")
        return
    explicit_kind = str(meta.get("kind") or "").strip().lower()
    if explicit_kind and explicit_kind not in VALID_KINDS:
        warnings.append(f"{raw['id']} at line {raw['line']}: invalid kind {explicit_kind!r}; use authority, test, repair, or approach")
        return
    kind = explicit_kind
    if not kind:
        # Rejected alternatives often mention later probes; excluding them keeps kind
        # classification anchored to the decision's own context.
        cue_text = " ".join([str(meta.get("phase") or ""), decision, evidence])
        if AUTHORITY_CUE_RE.search(cue_text):
            kind = "authority"
        elif TEST_CUE_RE.search(cue_text):
            kind = "test"
        elif REPAIR_CUE_RE.search(cue_text) or str(meta.get("phase") or "").lower() == "repair":
            kind = "repair"
        else:
            kind = "approach"
    entries.append({
        "id": raw["id"],
        "n": int(raw["id"][1:]),
        "phase": one_line(meta.get("phase") or "", 40),
        "status": status,
        "kind": kind,
        "decision": decision,
        "evidence": evidence,
        "rejected": rejected,
        "source_line": raw["line"],
    })


def parse_decisions_text(text):
    """Parse fixed-format DECISIONS.md text into (valid_entries, warnings)."""
    entries, warnings, raw, field = [], [], None, None
    for line_no, line in enumerate(str(text or "").splitlines(), 1):
        head = HEAD_RE.match(line)
        if head:
            finish_raw_entry(raw, entries, warnings)
            raw = {"id": head.group(1), "line": line_no, "meta": parse_meta(head.group(2)), "fields": {}}
            field = None
            continue
        if raw is None:
            continue
        match = FIELD_RE.match(line)
        if match:
            field = match.group(1).lower()
            raw["fields"][field] = match.group(2).strip()
            continue
        if line.strip() and field:
            raw["fields"][field] = (raw["fields"].get(field) or "") + " " + line.strip()
    finish_raw_entry(raw, entries, warnings)
    unique, seen = [], set()
    for entry in entries:
        if entry["id"] in seen:
            warnings.append(f"{entry['id']}: duplicate entry heading ignored; edit the original entry status instead")
            continue
        seen.add(entry["id"])
        unique.append(entry)
    return sorted(unique, key=lambda item: item["n"]), warnings


def merge_decisions(ses, parsed, prompt_id):
    existing = {str(item.get("id")): dict(item) for item in ses.get("decisions", []) if isinstance(item, dict) and item.get("id")}
    current_ids = {entry["id"] for entry in parsed}
    for item in existing.values():
        item["ledger_missing"] = item.get("id") not in current_ids
    now = time.time()
    for entry in parsed:
        old = existing.get(entry["id"]) or {}
        merged = dict(entry)
        merged["turn"] = old.get("turn") or str(prompt_id or "unknown")
        merged["first_seen"] = float(old.get("first_seen") or now)
        content_keys = ("phase", "status", "kind", "decision", "evidence", "rejected")
        changed = not old or any(old.get(key) != merged.get(key) for key in content_keys)
        merged["updated"] = now if changed else float(old.get("updated") or now)
        merged["ledger_missing"] = False
        existing[entry["id"]] = merged
    ses["decisions"] = sorted(existing.values(), key=lambda item: int(item.get("n") or 0))


def scan_decisions(root, ses, prompt_id):
    path = decisions_path(root)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_LEDGER_BYTES + 1)
    except OSError:
        return []
    oversize = len(raw) > MAX_LEDGER_BYTES
    text = raw[:MAX_LEDGER_BYTES].decode("utf-8-sig", "replace")
    # Correctness matters more than caching here: mtime/size fingerprints can miss
    # same-size rapid corrections on some filesystems.
    parsed, warnings = parse_decisions_text(text)
    if oversize:
        warnings.insert(0, f"DECISIONS.md exceeds {MAX_LEDGER_BYTES} bytes; only the prefix was parsed")
    merge_decisions(ses, parsed, prompt_id)
    return warnings


def extract_goal(prompt):
    lines = str(prompt or "").splitlines()
    for line in lines:
        text = line.strip()
        if not text or text.startswith(("<", "```", "#", "|")):
            continue
        text = re.sub(r"^\s*(?:[-*]|\d+[.)])\s+", "", text)
        text = text.replace("**", "")
        if len(text) >= 18 and re.search(r"[A-Za-z]", text):
            return one_line(text, 180)
    return one_line(prompt, 180)


def remember(seq, value, cap):
    value = str(value or "")
    if not value:
        return
    try:
        seq.remove(value)
    except ValueError:
        pass
    seq.append(value)
    del seq[:-cap]


def failure_detail(output):
    for line in str(output or "").splitlines():
        if re.search(r"FAILED|FAIL\b|AssertionError|error TS\d+|BUILD FAILED|COMPILATION ERROR|\berror\b", line, re.I):
            return one_line(line, 140)
    return ""


def pass_detail(output):
    for line in reversed(str(output or "").splitlines()[-12:]):
        if re.search(r"\bOK\b|\bpassed\b|\bsuccess\b|\b0 failed\b", line, re.I):
            return one_line(line, 100)
    return ""


def heredoc_delimiters(line):
    specs, i, quote, arithmetic = [], 0, None, 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < len(line):
                i += 1
            i += 1
            continue
        if arithmetic:
            if ch == "\\":
                i += 1
            elif ch == "(":
                arithmetic += 1
            elif ch == ")":
                arithmetic -= 1
            i += 1
            continue
        if line.startswith("$((", i):
            arithmetic = 2
            i += 3
            continue
        if line.startswith("((", i) and (i == 0 or line[i - 1].isspace() or line[i - 1] in ";&|"):
            arithmetic = 2
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "\\":
            i += 1
        elif ch == "#" and (i == 0 or line[i - 1].isspace() or line[i - 1] in ";&|()"):
            break
        elif line.startswith("<<", i) and not line.startswith("<<<", i) and (i == 0 or line[i - 1] != "<"):
            j = i + 2
            strip_tabs = j < len(line) and line[j] == "-"
            if strip_tabs:
                j += 1
            while j < len(line) and line[j] in " \t":
                j += 1
            delimiter, inner = "", None
            while j < len(line):
                ch = line[j]
                if inner is None and ch in " \t\r\n;&|<>()":
                    break
                if inner:
                    if ch == inner:
                        inner = None
                    elif ch == "\\" and inner == '"' and j + 1 < len(line):
                        j += 1
                        delimiter += line[j]
                    else:
                        delimiter += ch
                elif ch in ("'", '"'):
                    inner = ch
                elif ch == "\\" and j + 1 < len(line):
                    j += 1
                    delimiter += line[j]
                else:
                    delimiter += ch
                j += 1
            if delimiter:
                specs.append((delimiter, strip_tabs))
                i = j
                continue
        i += 1
    return specs


def without_heredoc_bodies(cmd):
    lines = str(cmd or "").splitlines(True)
    kept, i = [], 0
    while i < len(lines):
        line = lines[i]
        kept.append(line)
        specs = heredoc_delimiters(line)
        i += 1
        for delimiter, strip_tabs in specs:
            while i < len(lines):
                end = lines[i].rstrip("\r\n")
                if strip_tabs:
                    end = end.lstrip("\t")
                i += 1
                if end == delimiter:
                    break
    return "".join(kept)


def shell_tokens(cmd):
    text = without_heredoc_bodies(cmd).replace("\r\n", ";").replace("\r", ";").replace("\n", ";")
    lex = shlex.shlex(text, posix=True, punctuation_chars=";&|><")
    lex.whitespace_split = True
    try:
        return list(lex)
    except ValueError:
        return None


def shell_segments(cmd):
    tokens = shell_tokens(cmd)
    if tokens is None:
        return None
    segments, current = [], []
    for token in tokens:
        if token in (";", "&", "&&", "|", "||"):
            if current:
                segments.append(current)
                current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    return segments


def validation_command(cmd):
    segments = shell_segments(cmd)
    return bool(segments) and any(TEST_CMD_RE.match(" ".join(segment)) for segment in segments)


def track_post_tool(root, ses, data):
    tool = str(data.get("tool_name") or "")
    inp = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
    resp = data.get("tool_response") if isinstance(data.get("tool_response"), dict) else {}
    turn = str(data.get("prompt_id") or "unknown")
    ses["last_turn"] = turn
    ses["actions"] = int(ses.get("actions") or 0) + 1
    if tool in {"edit", "write", "apply_patch"}:
        rel = normalize_rel(inp.get("file_path") or inp.get("path"), root)
        if rel and not rel.startswith(".devin-state/"):
            remember(ses.setdefault("edits", []), rel, MAX_EDITS)
    if tool == "exec":
        cmd = str(inp.get("command") or "")
        if validation_command(cmd):
            output = str(resp.get("output") or "")
            failed = resp.get("success") is False or bool(resp.get("error")) or bool(FAIL_RE.search(output))
            entry = {
                "cmd": one_line(cmd, 90),
                "status": "FAIL" if failed else "PASS",
                "turn": turn,
                "detail": failure_detail(output) if failed else pass_detail(output),
            }
            checks = ses.setdefault("checks", [])
            checks.append(entry)
            del checks[:-MAX_CHECKS]


def decision_sort_key(item):
    return int(item.get("n") or 0)


def select_decisions(decisions, count):
    ordered = sorted(decisions, key=decision_sort_key)
    if count <= 0:
        return [], len(ordered)
    if len(ordered) <= count:
        return ordered, 0
    active = [item for item in ordered if str(item.get("status") or "active") == "active"]
    inactive = [item for item in ordered if str(item.get("status") or "active") != "active"]
    # Active decisions are the operative constraints. Reserve one slot for the latest
    # superseded/reversed entry when possible because reversal history helps avoid repeating abandoned approaches.
    reserve_inactive = 1 if inactive and count >= 2 else 0
    active_slots = count - reserve_inactive
    selected = active[-active_slots:] if active_slots else []
    for item in reversed(inactive):
        if len(selected) >= count:
            break
        selected.append(item)
    selected = sorted(selected, key=decision_sort_key)
    return selected, len(ordered) - len(selected)


def format_decision(entry):
    status = str(entry.get("status") or "active")
    label = str(entry.get("kind") or "approach") + ("" if status == "active" else "/" + status)
    rejected = "; ".join(one_line(item, 90) for item in (entry.get("rejected") or []))
    rejected = one_line(rejected, 190)
    text = (
        f"- {entry.get('id')} [{label}] @{entry.get('turn') or 'unknown'}: {one_line(entry.get('decision'), 135)}"
        f" | ev: {one_line(entry.get('evidence'), 115)} | rejected: {rejected}"
    )
    return text


def render_hotstate(ses, decision_count=MAX_DECISIONS_RENDER):
    decisions = list(ses.get("decisions") or [])
    selected, omitted = select_decisions(decisions, decision_count)
    lines = [
        "# HOTSTATE — hook-maintained typed memory",
        f"UPDATED: turn {ses.get('last_turn') or 'unknown'} | decisions: {len(decisions)} | compactions: {int(ses.get('compactions') or 0)}",
    ]
    if ses.get("goal"):
        lines.append("GOAL: " + one_line(ses.get("goal"), 180))
    if decisions:
        lines.append("DECISIONS (do not re-probe rejected alternatives unless their evidence artifacts changed):")
        lines.extend(format_decision(item) for item in selected)
        if omitted:
            lines.append(f"- omitted: {omitted} older/lower-priority entries; see .devin-state/DECISIONS.md")
        missing = [str(item.get("id")) for item in decisions if item.get("ledger_missing")]
        if missing:
            lines.append("LEDGER-MISSING (preserved in hook memory, absent from current DECISIONS.md): " + ",".join(missing[:8]))
    checks = list(ses.get("checks") or [])[-3:]
    edits = list(ses.get("edits") or [])[-MAX_EDITS:]
    mechanical = []
    if checks:
        chunks = []
        for check in checks:
            piece = f"{check.get('status')} `{check.get('cmd')}` @{check.get('turn')}"
            if check.get("detail"):
                piece += f" ({one_line(check.get('detail'), 90)})"
            chunks.append(piece)
        mechanical.append("checks: " + " ; ".join(chunks))
    if edits:
        mechanical.append("edits: " + ",".join(edits[-8:]))
    mechanical.append(f"compactions-this-session: {int(ses.get('compactions') or 0)}")
    lines.append("MECHANICAL (hook-maintained, do not edit): " + " | ".join(mechanical))
    return "\n".join(lines).rstrip() + "\n"


def render_capped(ses):
    decisions = list(ses.get("decisions") or [])
    upper = min(MAX_DECISIONS_RENDER, len(decisions))
    for count in range(upper, -1, -1):
        text = render_hotstate(ses, count)
        if len(text) <= MAX_HOTSTATE_CHARS:
            return text
    suffix = "\nTRUNCATED: memory budget exhausted; see .devin-state/DECISIONS.md\n"
    return text[: MAX_HOTSTATE_CHARS - len(suffix)].rstrip() + suffix


def write_hotstate(root, text):
    path = hotstate_path(root)
    ensure_private_dir(os.path.dirname(path))
    try:
        with open(path, encoding="utf-8") as handle:
            if handle.read() == text:
                harden_private_file(path)
                return
    except OSError:
        pass
    atomic_write_text(path, text, newline="\n")


def has_memory_content(ses):
    # Compaction count alone does not justify re-injection tokens; the compactor already carries a generic goal summary.
    return bool(ses.get("decisions") or ses.get("checks") or ses.get("edits"))


def refresh_memory(root, state, data):
    ses = session(state)
    warnings = scan_decisions(root, ses, data.get("prompt_id"))
    text = ""
    if has_memory_content(ses):
        text = render_capped(ses)
        write_hotstate(root, text)
    return text, warnings


def warning_context(warnings):
    return (
        "Typed memory warning: DECISIONS.md entries were not admitted because the fixed schema is incomplete or invalid. "
        "Each entry needs Decision:, Evidence:, and non-empty Rejected: alternatives. "
        + " | ".join(one_line(item, 180) for item in warnings[:4])
    )


def on_session_start(root, state, data):
    # Transient hook state can be lost across resume; rebuild HOTSTATE from the durable ledger.
    refresh_memory(root, state, data)
    return None


def on_user_prompt(root, state, data):
    ses = session(state)
    goal = extract_goal(data.get("prompt"))
    turn = str(data.get("prompt_id") or "unknown")
    ses["last_turn"] = turn
    if goal:
        ses["goal"] = goal
        ses["goal_turn"] = turn
    if has_memory_content(ses):
        refresh_memory(root, state, data)
    return None


def on_post_tool(root, state, data):
    ses = session(state)
    track_post_tool(root, ses, data)
    _text, warnings = refresh_memory(root, state, data)
    if warnings:
        fingerprint = hashlib.sha1("\n".join(warnings).encode("utf-8")).hexdigest()[:16]
        turn = str(data.get("prompt_id") or "unknown")
        if ses.setdefault("warned", {}).get(fingerprint) != turn:
            ses["warned"][fingerprint] = turn
            return {"context": warning_context(warnings)}
    return None


def compaction_injection(text):
    prefix = (
        "POST-COMPACTION TYPED MEMORY: re-injecting the hook-maintained HOTSTATE checkpoint. "
        "Use DECISIONS as negative memory: do not re-probe rejected alternatives unless the cited artifact changed; "
        "verify the mechanical receipts before editing.\n"
    )
    body = str(text or "")
    return prefix + body[: max(0, MAX_INJECT_CHARS - len(prefix))]


def on_post_compaction(root, state, data):
    ses = session(state)
    ses["last_turn"] = str(data.get("prompt_id") or ses.get("last_turn") or "unknown")
    ses["compactions"] = int(ses.get("compactions") or 0) + 1
    text, _warnings = refresh_memory(root, state, data)
    if not text:
        try:
            with open(hotstate_path(root), encoding="utf-8", errors="replace") as handle:
                text = handle.read()[:MAX_HOTSTATE_CHARS]
        except OSError:
            text = ""
    if text:
        return {"context": compaction_injection(text)}
    return None


def main():
    if not enabled():
        return 0
    try:
        data = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    if not isinstance(data, dict):
        return 0
    event = data.get("hook_event_name")
    if event not in ("SessionStart", "UserPromptSubmit", "PostToolUse", "PostCompaction"):
        return 0
    root = project_dir(data)
    base = Path(root).resolve()
    if any(
        not Path(path).resolve().is_relative_to(base)
        for path in (memory_dir(root), decisions_path(root), hotstate_path(root))
    ):
        return 0
    path, result = state_path(data, root), None
    with Lock(path) as lock:
        if not lock.owned:
            return 0
        state = load_state(path)
        state["workspace"] = norm_root(root)
        if event == "SessionStart":
            result = on_session_start(root, state, data)
        elif event == "UserPromptSubmit":
            result = on_user_prompt(root, state, data)
        elif event == "PostToolUse":
            result = on_post_tool(root, state, data)
        elif event == "PostCompaction":
            result = on_post_compaction(root, state, data)
        save_state(path, state)
    if result and result.get("context"):
        print(json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": result["context"]}}))
    return 0


def log_error():
    try:
        import traceback
        os.makedirs(STATE_DIR, exist_ok=True)
        path = os.path.join(STATE_DIR, "errors.log")
        if os.path.exists(path) and os.path.getsize(path) > 200_000:
            os.remove(path)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(time.strftime("%Y-%m-%d %H:%M:%S ") + traceback.format_exc() + chr(10))
    except Exception:
        pass


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        log_error()
        code = 0
    sys.exit(code)
