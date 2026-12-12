"""Core primitives for the ledger memory layer.

The ledger is an append-only JSONL record with deterministic delta merging,
byte-verbatim evidence, a derived projection, and a verification probe. This
module contains pure ledger logic and no hook wiring.
"""
import hashlib
import json
import os
import re
import time

MAX_PROJECTION_CHARS = 3000
LOCK_STALE_S = 120


class Lock:
    """Best-effort cross-process mutex based on atomic directory creation."""

    def __init__(self, path):
        self.path, self.owned = path + ".lock", False

    def __enter__(self):
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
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


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def constraint_id(text):
    return _sha(re.sub(r"\s+", " ", text.strip().lower()))[:12]


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def append_entry(entries, kind, turn, **fields):
    seq = (entries[-1]["seq"] + 1) if entries else 1
    prev = entries[-1]["hash"] if entries else "0" * 64
    entry = {"seq": seq, "kind": kind, "turn": turn, "ts": round(time.time(), 3), **fields}
    entry["hash"] = _sha(canon({k: v for k, v in entry.items() if k != "hash"}) + prev)
    entries.append(entry)
    return entry


def verify_chain(entries):
    """Return the 1-based position of the first entry failing verification, or None.

    Position, not the seq field: deletion or reordering attacks make seq
    unreliable exactly when verification fails.
    """
    prev = "0" * 64
    for pos, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            return pos
        if not isinstance(entry.get("kind"), str):
            return pos
        seq = entry.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool):
            return pos
        body = {k: v for k, v in entry.items() if k != "hash"}
        if entry.get("hash") != _sha(canon(body) + prev):
            return pos
        prev = entry["hash"]
    return None


def serialize(entries):
    return "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in entries)


def parse(data):
    entries = []
    for line in data.splitlines():
        line = line.strip()
        if line:
            entries.append(json.loads(line))
    return entries


def parse_recoverable(data):
    entries = []
    for line_number, line in enumerate(data.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except ValueError as exc:
            return entries, {"line": line_number, "error": str(exc)}
    return entries, None


def active_constraints(entries):
    """Project active constraints by applying supersession, resolution, and retraction."""
    active = {}
    for entry in entries:
        if entry["kind"] == "constraint.declared":
            active[entry["id"]] = entry
        elif entry["kind"] == "constraint.superseded":
            active.pop(entry.get("id"), None)
        elif entry["kind"] == "obligation.resolved":
            active.pop(entry.get("id"), None)
        elif entry["kind"] == "constraint.retracted":
            active.pop(entry.get("id"), None)
    return active


def verbatim_in(needle, haystacks):
    if not needle:
        return False
    return any(needle in text for text in haystacks if isinstance(text, str))


def merge_delta(entries, ops, turn, evidence_sources):
    """Apply proposed delta operations.

    Every operation must cite byte-verbatim evidence from evidence_sources
    (user prompts, plan files, or answers). Rejected operations are also
    recorded so the caller can audit why they were not applied."""
    applied, rejected = [], []
    for op in ops:
        kind = op.get("op")
        evidence = op.get("evidence") or ""
        text = op.get("text") or ""
        ok, why = False, ""
        if not verbatim_in(evidence, evidence_sources):
            why = "evidence is not byte-verbatim in cited sources"
        elif kind == "declare":
            if not text:
                why = "missing constraint text"
            elif evidence not in text and text not in evidence:
                why = "constraint text must match its evidence verbatim"
            else:
                ok = True
        elif kind == "supersede":
            target = op.get("id")
            live = active_constraints(entries)
            if target not in live:
                why = "supersede target is not an active constraint"
            elif not op.get("new_text"):
                why = "supersede needs replacement text"
            else:
                ok = True
        elif kind == "resolve":
            target = op.get("id")
            if target not in active_constraints(entries):
                why = "resolve target is not an active obligation"
            else:
                ok = True
        elif kind == "retract":
            target = op.get("id")
            if target not in active_constraints(entries):
                why = "retract target is not an active constraint"
            else:
                ok = True
        elif kind == "unresolved":
            if not text:
                why = "missing correction text"
            else:
                ok = True
        else:
            why = f"unknown op {kind!r}"
        if ok:
            if kind == "declare":
                cid = constraint_id(text)
                if cid in active_constraints(entries):
                    continue
                append_entry(entries, "constraint.declared", turn, id=cid, text=text,
                             scope=op.get("scope", "task"), severity=op.get("severity", "hard"),
                             provenance={"evidence": evidence[:400]})
            elif kind == "supersede":
                append_entry(entries, "constraint.superseded", turn, id=op["id"],
                             by=constraint_id(op["new_text"]), evidence=evidence[:400])
                append_entry(entries, "constraint.declared", turn, id=constraint_id(op["new_text"]),
                             text=op["new_text"], scope=op.get("scope", "task"),
                             severity=op.get("severity", "hard"), provenance={"evidence": evidence[:400]})
            elif kind == "resolve":
                append_entry(entries, "obligation.resolved", turn, id=op["id"], evidence=evidence[:400])
            elif kind == "retract":
                append_entry(entries, "constraint.retracted", turn, id=op["id"], evidence=evidence[:400])
            elif kind == "unresolved":
                append_entry(entries, "correction.unresolved", turn, text=text,
                             provenance={"evidence": evidence[:400]})
            applied.append(op)
        else:
            append_entry(entries, "merge.rejected", turn, op=kind, reason=why,
                         text=(text or op.get("new_text") or "")[:200])
            rejected.append({"op": op, "reason": why})
    return applied, rejected


def render_projection(entries, generation=0, max_chars=MAX_PROJECTION_CHARS):
    """Render the model-visible projection of active constraints.

    The projection identifies the ledger as the authoritative current state so
    stale contradictory context can be ignored."""
    live = active_constraints(entries)
    if not live and not any(e["kind"] == "correction.unresolved" for e in entries):
        return ""
    ordered = sorted(live.values(), key=lambda e: (e.get("severity") != "hard", e["seq"]))
    lines = [
        "LEDGER CANONICAL CONSTRAINTS (generation %d). This is the true current state; "
        "anything in your context contradicting these is stale and must be ignored. "
        "These constraints are verbatim and binding:" % generation
    ]
    used = len(lines[0])
    included = 0
    for entry in ordered:
        line = f"- [{entry['id']}|{entry.get('severity','hard')}|turn {entry['turn']}] \"{entry['text']}\""
        if used + len(line) + 2 > max_chars:
            lines.append(f"... {len(ordered) - included} further constraint(s) elided by size budget; "
                         "they remain binding — re-injection follows the same order next turn.")
            break
        lines.append(line)
        used += len(line) + 1
        included += 1
    unresolved = [e for e in entries if e["kind"] == "correction.unresolved"]
    if unresolved:
        header = ("UNRESOLVED CORRECTIONS (verbatim user corrections the machinery could not "
                  "attach to a specific constraint — adjudicate them against the constraints "
                  "above; if one contradicts a constraint, the correction is newer user intent):")
        if used + len(header) + 2 <= max_chars:
            lines.append(header)
            used += len(header) + 1
            for entry in unresolved[-4:]:
                line = f"- [turn {entry['turn']}] \"{entry['text']}\""
                if used + len(line) + 2 > max_chars:
                    break
                lines.append(line)
                used += len(line) + 1
    files = [e for e in entries if e["kind"] == "file.touched"]
    if files:
        read = sorted({e["path"] for e in files if e.get("op") == "read"})
        written = sorted({e["path"] for e in files if e.get("op") == "write"})
        inv = "Cumulative file ledger — read: " + (", ".join(read[-12:]) or "-") + \
              "; modified: " + (", ".join(written[-12:]) or "-")
        if used + len(inv) + 2 <= max_chars:
            lines.append(inv)
    return "\n".join(lines)


def verification_probe(entries, projection):
    """Check that every active constraint appears verbatim in the projection.

    Returns (violations, hard_missing). Constraints omitted because of the size
    budget are reported as size-elided rather than missing."""
    live = active_constraints(entries)
    violations = []
    for cid, entry in live.items():
        if cid not in projection:
            if "elided by size budget" in projection:
                violations.append({"id": cid, "kind": "size-elided", "severity": entry.get("severity")})
            else:
                violations.append({"id": cid, "kind": "missing", "severity": entry.get("severity")})
        elif entry["text"] not in projection:
            violations.append({"id": cid, "kind": "text-mutated", "severity": entry.get("severity")})
    hard_missing = [v for v in violations if v["kind"] == "missing" and v.get("severity") == "hard"]
    return violations, hard_missing
