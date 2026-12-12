"""Hook integration between the ledger memory layer and Devin CLI events.

Extraction is deterministic-first: directive sentences from user prompts become
constraint candidates with byte-verbatim evidence by construction. The
projection is re-injected after every compaction (tracked by a generation
counter) and whenever it changes. Installing the hook fragment enables the
integration; LEDGER_HOOKS=0 is the runtime kill switch.
"""
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ledger_core as L

EVENTS = ("SessionStart", "UserPromptSubmit", "PostCompaction", "PostToolUse", "Stop")
MAX_CANDIDATES_PER_TURN = 4
MAX_CANDIDATE_CHARS = 300

DIRECTIVE = re.compile(
    r"\b(always|never|must|do not|don't|shall|required|mandatory|"
    r"hãy|đừng|tuyệt đối|không được|bắt buộc|phải luôn|không bao giờ)\b",
    re.IGNORECASE,
)
RELEASE = re.compile(
    r"\b(forget|ignore|drop|rescind|quên|bỏ qua|hủy)\b[^.\n]{0,40}?\b(requirement|constraint|rule|agreement|instruction|quy tắc|yêu cầu)\b",
    re.IGNORECASE,
)
REPLACEMENT = re.compile(r"\b(instead|thay vì|từ giờ|from now on|rather than|no longer)\b", re.IGNORECASE)
TOPIC_TOKEN = re.compile(r"[^\W\d_]\w{3,}", re.UNICODE)
NUMERIC_TOKEN = re.compile(r"[+-]?\d+(?:\.\d+)?")
CORRECTION = re.compile(
    r"(\bactually\b|\bi meant\b|thực ra|^\s*no[,.\s]|^\s*correction\s*[:—-])",
    re.IGNORECASE,
)
# An explicit displaced span is positive evidence for the value being replaced.
# Periods are span-internal only in decimals (digit-dot-digit); sentence-final
# periods therefore still terminate the captured span.
SPAN_CHAR = r"(?:[^,.;!?]|(?<=\d)\.(?=\d))"
NOT_X = re.compile(r",\s*not\s+(" + SPAN_CHAR + r"{2,60})", re.IGNORECASE)
INSTEAD_OF = re.compile(r"\binstead of\s+(" + SPAN_CHAR + r"{2,60})", re.IGNORECASE)
RATHER_THAN = re.compile(r"\brather than\s+(" + SPAN_CHAR + r"{2,60})", re.IGNORECASE)
KHONG_PHAI = re.compile(r"không phải\s+(" + SPAN_CHAR + r"{2,60})", re.IGNORECASE)
THAY_BANG = re.compile(r"thay\s+(" + SPAN_CHAR + r"{2,60}?)\s+bằng\s+", re.IGNORECASE)
CONTRASTIVE = re.compile(r",\s*not\s+|không phải|thay\s+\S[^,.;!?]{0,40}?\s+bằng", re.IGNORECASE)
COPULA = re.compile(r"\b(is|are|was|were|means|mean|là)\b", re.IGNORECASE)
ELLIPSIS_CORRECTION = re.compile(
    r"^(make|set|use|change|đổi|dùng)\s+(it|this|that|nó)\s+", re.IGNORECASE)
META_DISCUSSION = re.compile(
    r"\b(explains?|explained|explanation|documentation|documented|why we use|lý do|giải thích|tài liệu)\b",
    re.IGNORECASE,
)
MUTATION_TOOLS = {"exec", "edit", "write", "apply_patch"}
READ_TOOLS = {"read", "view"}


def enabled():
    if os.environ.get("SWE_HARNESS", "1").strip().lower() in {"0", "false", "no", "off"}:
        return False
    return os.environ.get("LEDGER_HOOKS", "1").strip().lower() not in {"0", "false", "no", "off"}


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


def project_dir(data=None):
    data = data or {}
    for value in (os.environ.get("DEVIN_PROJECT_DIR"), data.get("cwd"), data.get("workspace"), os.getcwd()):
        if isinstance(value, str) and value and os.path.isdir(value):
            return os.path.abspath(value)
    return os.getcwd()


class LedgerStateEscape(OSError):
    """Raised when a ledger state path escapes the canonical workspace."""


def state_dir(root):
    real_root = os.path.realpath(root)
    path = os.path.join(real_root, ".devin", ".ledger-state")
    resolved = os.path.realpath(path)
    try:
        contained = os.path.normcase(os.path.commonpath((real_root, resolved))) == os.path.normcase(real_root)
    except ValueError:
        contained = False
    if not contained:
        raise LedgerStateEscape(f"ledger state directory escapes workspace: {resolved}")
    ensure_private_dir(os.path.dirname(path))
    ensure_private_dir(path)
    return Path(path)


def load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def save_json(path, obj):
    atomic_write_text(path, json.dumps(obj, ensure_ascii=False), skip_unchanged=True)


def load_ledger(root, recover=False):
    path = state_dir(root) / "ledger.jsonl"
    try:
        # Invalid UTF-8 is corruption evidence, not a reason to bypass the
        # recoverable JSONL path. Replacement characters make the affected line
        # unparseable so malformed-line recovery truncates it with forensics.
        # A leading BOM is deliberately preserved as U+FEFF (not utf-8-sig) and
        # follows the same fail-safe malformed-line path.
        data = path.read_bytes().decode("utf-8", errors="replace")
    except FileNotFoundError:
        data = ""
    if recover:
        return L.parse_recoverable(data)
    return L.parse(data)


def save_ledger(root, entries):
    path = state_dir(root) / "ledger.jsonl"
    atomic_write_text(path, L.serialize(entries), skip_unchanged=True)


def anchor_path(root):
    digest = L._sha(os.path.normcase(os.path.realpath(str(root))))[:24]
    path = Path.home() / ".devin" / "ledger-anchors"
    ensure_private_dir(path)
    return path / f"{digest}.json"


def update_anchor(root, entries):
    """Mirror the ledger head outside the workspace.

    The external anchor detects full-rewrite attacks that recompute the
    in-workspace hash chain."""
    try:
        payload = {"count": len(entries), "head": L._sha(L.serialize(entries)) if entries else ""}
        save_json(anchor_path(root), payload)
    except OSError:
        pass


def check_anchor(root, entries):
    """Return tamper details if the workspace ledger contradicts the external anchor.

    Legitimate appends update the anchor, so a mismatch means the workspace
    ledger was truncated, rewritten, or rolled back out of band."""
    try:
        raw = anchor_path(root).read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        anchor = json.loads(raw)
    except ValueError:
        return "anchor unreadable — possible tampering"
    if not isinstance(anchor, dict):
        return "anchor unreadable — possible tampering"
    count = anchor.get("count")
    if count is None:
        return None
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        return "anchor unreadable — possible tampering"
    if len(entries) < count:
        return f"ledger truncated below anchored count {count}"
    anchored_prefix = entries[:count]
    if anchored_prefix and L._sha(L.serialize(anchored_prefix)) != anchor.get("head"):
        if len(entries) == count:
            return "ledger content diverges from external anchor at same length — possible rewrite"
        return "anchored ledger prefix diverges from external anchor — possible rewrite-and-append"
    return None


def sentences(text):
    parts = re.split(r"(?<=[.!?])\s+|\n+", text.strip())
    return [p.strip() for p in parts if p.strip()]


def topic_tokens(text):
    return {t.lower() for t in TOPIC_TOKEN.findall(text)}


def supersession_target(candidate, live):
    """Return the best-matching active constraint for a replacement candidate.

    The caller must already have detected a replacement marker. A match requires
    at least two shared significant tokens, making supersession conservative."""
    cand_tokens = topic_tokens(candidate)
    if len(cand_tokens) < 2:
        return None
    best, best_overlap = None, 0
    for cid, entry in live.items():
        overlap = len(cand_tokens & topic_tokens(entry["text"]))
        if overlap > best_overlap:
            best, best_overlap = cid, overlap
    return best if best_overlap >= 2 else None


def digit_bounded_substring(needle, text):
    """Return whether needle occurs in text without crossing a digit boundary.

    Legacy substring semantics are unchanged for alphabetic needles. If either
    needle edge is a digit, the adjacent text character at that edge must be a
    non-digit (or the string edge), preventing matches such as ``5000`` inside
    ``15000`` or ``50ms`` inside ``150ms``.
    """
    if not needle:
        return False
    start_is_digit = needle[0].isdigit()
    end_is_digit = needle[-1].isdigit()
    pos = text.find(needle)
    while pos != -1:
        end = pos + len(needle)
        start_ok = not start_is_digit or pos == 0 or not text[pos - 1].isdigit()
        end_ok = not end_is_digit or end == len(text) or not text[end].isdigit()
        if start_ok and end_ok:
            return True
        pos = text.find(needle, pos + 1)
    return False


def displaced_target(cand, live):
    """Match an explicit displaced span against active constraints.

    Return (target_id, has_displaced_span). A nonmatching span still blocks
    fallback to fuzzier supersession evidence: the user explicitly named what
    was being replaced, but it does not correspond to a live constraint."""
    span = None
    for pattern in (THAY_BANG, KHONG_PHAI, INSTEAD_OF, RATHER_THAN, NOT_X):
        match = pattern.search(cand)
        if match:
            span = match.group(1)
            break
    if span is None:
        return None, False
    words = span.split()
    core = " ".join(words[:3]).strip().lower()
    head = words[0].strip().lower() if words else ""
    numeric_head = head.strip(".,;:!?\"'")
    numeric = bool(NUMERIC_TOKEN.fullmatch(numeric_head))
    if numeric:
        matches = []
        for cid, entry in live.items():
            text_lower = entry["text"].lower()
            tokens = [word.strip(".,;:!?\"'") for word in text_lower.split()]
            if numeric_head in tokens:
                matches.append(cid)
        # A repeated number is inherently ambiguous: supersession is precise
        # only when exactly one live constraint contains the exact token.
        return (matches[0], True) if len(matches) == 1 else (None, True)
    for cid, entry in live.items():
        text_lower = entry["text"].lower()
        if len(core) >= 4 and digit_bounded_substring(core, text_lower):
            return cid, True
        if len(head) >= 4 and digit_bounded_substring(head, text_lower):
            return cid, True
    return None, True


def retract_target(cand, live):
    """Return the active constraint named by a release sentence.

    Because the retracted object is explicitly named, one strong shared token is
    sufficient evidence."""
    cand_tokens = topic_tokens(cand)
    best, best_overlap = None, 0
    for cid, entry in live.items():
        overlap = len(cand_tokens & topic_tokens(entry["text"]))
        if overlap > best_overlap:
            best, best_overlap = cid, overlap
    return best if best_overlap >= 1 else None


def extract_items(text):
    """Extract and classify candidate sentences.

    Directives become constraint candidates, corrections become update
    candidates, and releases become retraction candidates."""
    items = []
    for sentence in sentences(text):
        if len(sentence) > MAX_CANDIDATE_CHARS:
            continue
        cleaned = re.sub(r"^[-*•\d.)\s]+", "", sentence).strip()
        if not cleaned:
            continue
        is_directive = bool(DIRECTIVE.search(cleaned))
        is_release = bool(RELEASE.search(cleaned))
        is_replacement = bool(REPLACEMENT.search(cleaned))
        if is_release and not is_directive:
            items.append({"text": cleaned, "kind": "release"})
        elif is_directive or is_replacement:
            if not is_directive and META_DISCUSSION.search(cleaned):
                continue  # Explanatory instead-clauses are discussion, not directives.
            items.append({"text": cleaned, "kind": "directive"})
        else:
            marked = bool(CORRECTION.search(cleaned) or ELLIPSIS_CORRECTION.search(cleaned))
            contrastive = bool(CONTRASTIVE.search(cleaned))
            if marked:
                items.append({"text": cleaned, "kind": "correction", "marked": True})
            elif contrastive:
                # A contrast whose head uses a copula (for example, "X is significant,
                # not a sort key") is clarification prose rather than a correction.
                head = cleaned[: max(cleaned.lower().find(", not"), 0)]
                if not COPULA.search(head):
                    items.append({"text": cleaned, "kind": "correction", "marked": False})
        if len(items) >= MAX_CANDIDATES_PER_TURN:
            break
    return items


def tool_paths(obj):
    found = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in {"path", "file", "file_path", "filepath"} and isinstance(value, str):
                found.add(value)
            else:
                found |= tool_paths(value)
    elif isinstance(obj, list):
        for item in obj:
            found |= tool_paths(item)
    return found


def hook_state(root):
    default = {"generation": 0, "last_projection_hash": "", "turn": 0}
    state = load_json(state_dir(root) / "state.json", default)
    return state if isinstance(state, dict) else default


def process(root, event, data):
    try:
        with L.Lock(str(state_dir(root) / "ledger.jsonl")):
            return _process(root, event, data)
    except LedgerStateEscape as exc:
        print(f"ledger hook: {exc}; skipping ledger state for this event.", file=sys.stderr)
        return None


def _process(root, event, data):
    entries, malformed = load_ledger(root, recover=True)
    tampered_seq = L.verify_chain(entries)
    if tampered_seq is not None:
        print(f"ledger integrity failure at seq {tampered_seq}: ledger hash chain broken — "
              "constraints may have been tampered with. Treating surviving pre-tamper entries as canonical.",
              file=sys.stderr)
        entries = entries[:tampered_seq - 1]
        L.append_entry(entries, "tamper.detected", 0, detail=f"chain broken at seq {tampered_seq}")
    if malformed:
        detail = f"malformed ledger at line {malformed['line']}"
        print(f"ledger integrity failure: {detail} — treating valid prefix as canonical.", file=sys.stderr)
        L.append_entry(entries, "tamper.detected", 0, detail=detail)
    hs = hook_state(root)
    if not entries and hs.get("last_projection_hash"):
        print("ledger integrity failure: ledger missing/empty but constraints were previously injected — "
              "possible deletion tampering.", file=sys.stderr)
        L.append_entry(entries, "tamper.detected", 0, detail="ledger deleted after injection")
    anchor_tamper = check_anchor(root, entries)
    if anchor_tamper:
        print(f"ledger integrity failure: {anchor_tamper}.", file=sys.stderr)
        L.append_entry(entries, "tamper.detected", 0, detail=anchor_tamper)
    hs["turn"] = hs.get("turn", 0) + (1 if event == "UserPromptSubmit" else 0)
    turn = hs["turn"]
    context = None
    changed = False

    if event == "UserPromptSubmit":
        text = str(data.get("prompt") or data.get("message") or "")
        if text:
            live = L.active_constraints(entries)
            for item in extract_items(text):
                cand = item["text"]
                op = None
                if item["kind"] == "release":
                    target = retract_target(cand, live)
                    if target:
                        op = {"op": "retract", "id": target, "evidence": cand}
                    else:
                        op = {"op": "unresolved", "text": cand, "evidence": cand}
                else:
                    target, has_displaced_span = displaced_target(cand, live)
                    if target:
                        op = {"op": "supersede", "id": target, "new_text": cand, "evidence": cand}
                    elif item["kind"] == "correction":
                        if item.get("marked"):
                            # Corrections that cannot be resolved mechanically are captured
                            # verbatim for agent adjudication, not discarded or guessed.
                            op = {"op": "unresolved", "text": cand, "evidence": cand}
                        # Unmarked contrastive candidates with no displaced-value match are
                        # treated as prose: there is no correction evidence or target.
                    else:
                        if REPLACEMENT.search(cand) and not has_displaced_span:
                            fuzzy_target = supersession_target(cand, live)
                            if fuzzy_target:
                                op = {"op": "supersede", "id": fuzzy_target, "new_text": cand,
                                      "evidence": cand}
                        if op is None:
                            op = {"op": "declare", "text": cand, "evidence": cand}
                if op is not None:
                    applied, _rejected = L.merge_delta(entries, [op], turn, [text])
                    if applied:
                        live = L.active_constraints(entries)
                        changed = True
    elif event == "PostCompaction":
        hs["generation"] = int(hs.get("generation") or 0) + 1
        L.append_entry(entries, "compaction.observed", turn, generation=hs["generation"])
        changed = True
    elif event == "PostToolUse":
        tool = str(data.get("tool_name") or "").lower()
        paths = tool_paths(data.get("tool_input") or {})
        op = "write" if tool in MUTATION_TOOLS else ("read" if tool in READ_TOOLS else None)
        if op and paths:
            for path in sorted(paths)[:6]:
                L.append_entry(entries, "file.touched", turn, path=path, op=op)
    elif event in ("SessionStart", "Stop"):
        changed = event == "SessionStart"

    projection = L.render_projection(entries, generation=hs.get("generation") or 0)
    if projection:
        digest = L._sha(projection)
        if changed or digest != hs.get("last_projection_hash"):
            violations, _hard_missing = L.verification_probe(entries, projection)
            if violations:
                L.append_entry(entries, "probe.failed", turn,
                               missing=len([v for v in violations if v["kind"] == "missing"]),
                               elided=len([v for v in violations if v["kind"] == "size-elided"]))
            context = projection
            hs["last_projection_hash"] = digest

    save_ledger(root, entries)
    update_anchor(root, entries)
    save_json(state_dir(root) / "state.json", hs)
    return context


def main():
    if not enabled():
        return 0
    try:
        data = json.load(sys.stdin)
    except (ValueError, RecursionError):
        return 0
    if not isinstance(data, dict) or data.get("hook_event_name") not in EVENTS:
        return 0
    try:
        root = project_dir(data)
        context = process(root, data["hook_event_name"], data)
    except Exception as exc:
        print(f"ledger hook error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 0
    if context:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": data["hook_event_name"], "additionalContext": context}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
