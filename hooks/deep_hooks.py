"""Opt-in Deep Mode hooks for the standalone harness.

Register config/deep-hooks.fragment.json to enable these events:
  UserPromptSubmit -> record metadata for changed and untracked files at the start of the turn
  PreToolUse       -> run_subagent: enforce the concurrency cap (4) and rate-limit backoff
  PostToolUse      -> track checks, edits, subagents; syntax-check edited files; detect rate limits
  ContextInput     -> observe background-subagent completion notifications (frees a concurrency slot)
  PostCompaction   -> prompt the agent to restore task context after a context compaction
  Stop             -> block finishing while code changed this turn without passing checks;
                      review subagents are optional, not required for completion
Put `[no-gate]` in a prompt to skip the Stop gate for that turn.
Every failure path is fail-open (exit 0): a hook bug must never block normal work.
"""
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

STATE_DIR = os.path.join(tempfile.gettempdir(), "devin-swe-harness-deep")
LOCK_STALE_S = 120
CAP = 4                    # hard maximum; rate limiting can lower the session cap
MAX_BLOCKS = 4             # fail open rather than block a turn forever
GATE_BUDGET = {"S": 2, "M": 4, "L": 6}   # review/verification subagent launches per turn, by change size
MAX_ROUNDS = 2             # one initial round plus one follow-up
WAIT_BG_S = 25 * 60        # age after which an incomplete background subagent no longer blocks Stop
STALE_BG_S = 2 * 3600      # discard background-subagent state if completion is never observed
STALE_FG_S = 3 * 3600
MAX_TREE = 5000            # larger change sets fall back to tool-tracked edits
MISSING_MTIME = 10 ** 15   # sentinel only: the first observation of a missing file supplies the freshness boundary
BACKOFF_S = [60, 180, 300]
REVIEW_PROFILES = {"reviewer", "security", "architect"}
PLANNERS, IMPLEMENTERS, GATES = {"architect"}, {"backend", "frontend"}, {"reviewer", "security", "verifier"}
MAX_ORDER_BLOCKS = 3       # stale ordering state must not deadlock a turn
NON_CODE_EXT = {".md", ".txt", ".rst", ".adoc", ".log", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf"}
SKIP_PARTS = {"__pycache__", ".pytest_cache", "node_modules", ".devin", ".git", ".venv", "venv", ".mypy_cache", ".ruff_cache"}
HARNESS_ARTIFACTS = {"ESCALATIONS.jsonl", "ENFORCEMENT_TERMINATED.json"}
TEST_PATH_RE = re.compile(r"(^|/)(tests?|__tests__|specs?|testing)/|(^|/)(test_[^/]*|conftest)\.py$|_test\.(py|go|rb)$|\.(test|spec)\.[cm]?[jt]sx?$", re.I)
MAX_REVIEW_RE = re.compile(r"\[max-review\]", re.I)
NO_GATE_RE = re.compile(r"\[no-gate\]|#nogate", re.I)
RL_RE = re.compile(r"rate.?limit|\b429\b|overloaded|too many requests|quota", re.I)
EXIT_RE = re.compile(r"Exit code: (-?\d+)\s*$")
TEST_RE = re.compile(
    r"(?:^|(?<=[;&|\r\n]))\s*(?:\w+=\S*\s+)*(?:"
    r"(?:python(?:\d(?:\.\d+)?)?|py)(?:\s+-\w+)*\s+-m\s+(?:unittest|pytest|ruff|mypy|pyright|py_compile|compileall|json\.tool)(?=\s|$)|"
    r"(?:npx\s+)?(?:unittest|pytest|py\.test|tox|nox|ruff|flake8|pylint|mypy|pyright|py_compile|compileall|tsc|eslint|biome|vitest|jest|"
    r"mocha|playwright|cypress|phpunit|rspec|shellcheck|yamllint|clippy|ctest)(?=\s|$)|"
    r"go\s+(?:test|vet|build)(?=\s|$)|cargo\s+(?:test|check|build|clippy)(?=\s|$)|dotnet\s+(?:test|build)(?=\s|$)|mvn(?=\s|$)|(?:\./)?gradlew?(?=\s|$)|"
    r"node\s+--(?:check|test)(?=\s|$)|bash\s+-n(?=\s|$)|terraform\s+validate(?=\s|$)|pre-commit\s+run(?=\s|$)|deno\s+(?:test|lint|check)(?=\s|$)|"
    r"make\s+[\w-]*(?:test|check|lint|build)[\w-]*(?=\s|$)|(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?[\w:-]*(?:test|lint|build|typecheck|check)[\w:-]*(?=\s|$))",
    re.I)
PATCH_PATH_RE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): ([^\r\n]+)", re.MULTILINE)
PATCH_HEADER_RE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to)\b", re.MULTILINE)
FAIL_RE = re.compile(
    r"^FAILED \((?:failures|errors|unexpected successes)=|"            # unittest
    r"\b\d+ (?:failed|errors?)\b[^\n]* in [\d.]+s|"                    # pytest summary line
    r"^(?:FAILED|ERROR) [\w/\x5c.:-]+::|"                                # pytest short summary
    r"Tests?:\s+[^\n]*\b\d+ failed|Test Files\s+[^\n]*\b\d+ failed|"   # jest / vitest
    r"error TS\d+:|^--- FAIL:|^FAIL\s|test result: FAILED|"            # tsc / go / cargo
    r"^Found [1-9]\d* errors?|\b[1-9]\d* errors?, \d+ warnings?|BUILD FAILED|COMPILATION ERROR",
    re.M)
RO_CMD = re.compile(
    r"^\s*(?:\w+=\S*\s+)*(rg|grep|cat|head|tail|ls|fd|wc|pwd|echo|printf|uniq|cut|tr|jq|cd|true|test|\[|which|type|"
    r"date|sleep|git\s+(--no-pager\s+)?(status|diff|log|show|branch|rev-parse|ls-files|blame|describe|remote)|"
    r"python3?\s+(-\w+\s+)*-m\s+(unittest|pytest|ruff|mypy|pyright|py_compile)|pytest|ruff\s+check|mypy|pyright|eslint)\b")
ENV_ASSIGN_RE = re.compile(r"^\w+=\S*$")
MUTATE_RE = re.compile(r"<<|\btee\b|-delete\b|-exec\b|--fix\b|--write\b|\b(?:sed|perl)\b[^|;&]*\s-i\b")


def enabled():
    if os.environ.get("SWE_HARNESS", "1").strip().lower() in {"0", "false", "no", "off"}:
        return False
    return os.environ.get("SWE_DEEP_HOOKS", "1").strip().lower() not in {"0", "false", "no", "off"}


def project_dir(data=None):
    data = data or {}
    for value in (os.environ.get("DEVIN_PROJECT_DIR"), data.get("cwd"), os.getcwd()):
        if isinstance(value, str) and value and os.path.isdir(value):
            return os.path.abspath(value)
    return os.getcwd()


def state_path(data):
    root = os.path.normcase(os.path.realpath(project_dir(data)))
    key = f"{root}\0{data.get('session_id') or ''}"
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
    """Tiny cross-process lock (hooks from parallel subagents share one state file)."""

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
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    directory = os.path.dirname(path)
    if directory:
        ensure_private_dir(directory)
    atomic_write_text(path, json.dumps(state))


def git(args, timeout=10, data=None):
    try:
        out = subprocess.run(["git", "-c", "core.quotepath=false"] + args, cwd=project_dir(data), capture_output=True, timeout=timeout)
    except Exception:
        return None
    return out.stdout.decode("utf-8", "replace") if out.returncode == 0 else None


def workspace_rel(path, data=None):
    text = str(path or "").replace("\\", "/")
    if os.path.isabs(text):
        try:
            rel = os.path.relpath(text, project_dir(data))
        except ValueError:
            return text
        if rel != ".." and not rel.startswith(".." + os.sep):
            text = rel.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def patch_strings(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [text for item in value for text in patch_strings(item)]
    if isinstance(value, dict):
        return [text for key in ("patch", "command") for text in patch_strings(value.get(key))]
    return []


def patch_paths(inp, data=None):
    paths, seen, headers, extracted = [], set(), 0, 0
    for text in patch_strings(inp):
        headers += len(PATCH_HEADER_RE.findall(text))
        for match in PATCH_PATH_RE.finditer(text):
            candidate = match.group(1).strip()
            if not candidate or len(candidate) > 500:
                continue
            extracted += 1
            path = workspace_rel(candidate, data)
            if path not in seen:
                seen.add(path)
                paths.append(path)
    partial = extracted < headers
    if isinstance(inp, dict):
        direct = str(inp.get("file_path") or inp.get("path") or inp.get("target_file") or "")
        if direct:
            path = workspace_rel(direct, data)
            if path not in seen:
                paths.append(path)
    if partial:
        paths.append("")
    return paths


def is_code(path, data=None):
    rel = workspace_rel(path, data)
    parts = re.split(r"[/\x5c]", rel)
    artifacts = {os.path.normcase(name) for name in HARNESS_ARTIFACTS}
    return (os.path.normcase(rel) not in artifacts and parts[0] != ".devin-state" and not (set(parts) & SKIP_PARTS)
            and os.path.splitext(rel)[1].lower() not in NON_CODE_EXT)


def tree(data=None):
    """[[path, mtime, size, status], ...] for changed/untracked files.

    None means git is unavailable or the change set is too large to snapshot.
    """
    out = git(["status", "--porcelain=v1", "-uall", "-z"], data=data)
    if out is None:
        return None
    files, tokens, i = [], out.split("\0"), 0
    if len(tokens) > MAX_TREE:
        return None  # very large change set (e.g. an unignored dependency tree): fall back to tool-tracked edits
    seen = set()

    def add_file(path, status):
        if not path or path in seen:
            return
        seen.add(path)
        try:
            st = os.stat(os.path.join(project_dir(data), path))
            files.append([path, round(st.st_mtime, 3), st.st_size, status])
        except OSError:
            files.append([path, MISSING_MTIME, -1, status])

    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if len(tok) < 4:
            continue
        code, path = tok[:2], tok[3:]
        if "R" in code or "C" in code:
            source = tokens[i] if i < len(tokens) else ""
            i += 1  # porcelain v1 -z is `R  destination\0source\0` (verified empirically)
            if "R" in code:
                add_file(source, "D")
        add_file(path, code)
    return sorted(files)


EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def current_head(data=None):
    out = git(["rev-parse", "--verify", "HEAD"], timeout=5, data=data)
    return out.strip() if out and out.strip() else None


def committed_names(start, end, data=None):
    """Net file names differing between two commits; None means the diff is unknown."""
    if not start or not end or start == end:
        return []
    # --no-renames keeps the source side of a move visible: deleting a source path is itself a change.
    out = git(["diff", "--name-only", "--no-renames", "-z", f"{start}..{end}", "--"], timeout=5, data=data)
    if out is None:
        return None
    return [path for path in out.split("\0") if path]


def tree_key(entry):
    return "\0".join(str(part) for part in entry[:3])


def observe_freshness(turn, cur, now, data=None, head=None):
    """Remember when newly reported worktree states and HEAD transitions were first observed.

    File mtimes are useful evidence but are not a trust boundary: renames and copies can carry
    an old mtime forward, and deletion has no mtime at all. The first hook observation is the
    conservative ordering boundary for those git-reported state changes.
    """
    observed = turn.setdefault("observed", {})
    if cur is not None and turn.get("tree0") is not None:
        before = {tuple(x[:3]) for x in turn["tree0"]}
        live = set()
        for entry in cur:
            if tuple(entry[:3]) in before:
                continue
            key, path = tree_key(entry), entry[0]
            live.add(path)
            prior = observed.get(path)
            if not (isinstance(prior, list) and len(prior) == 2 and prior[0] == key):
                observed[path] = [key, now]
        for path in list(observed):
            if path not in live:
                observed.pop(path, None)
    turn.setdefault("committed_t", 0)
    if not head:
        return
    if turn.get("head0") is None:
        turn["head0"] = head
    if turn.get("head_pin") is None:
        turn["head_pin"] = head
    if turn.get("head_seen") is None:
        turn["head_seen"] = head
    seen = turn.get("head_seen")
    if seen == head:
        return
    names = committed_names(seen, head, data)
    if names is None or any(is_code(path, data) for path in names):
        turn["committed_t"] = now
    turn["head_seen"] = head


def committed_code(turn, data=None):
    """Source-path entries introduced by commits since the validation baseline HEAD."""
    pin, head = turn.get("head_pin"), turn.get("head_seen")
    if not pin or not head or pin == head:
        return []
    names = committed_names(pin, head, data)
    paths = [""] if names is None else [path for path in names if is_code(path, data)]
    if not paths:
        return []
    stamp = turn.get("committed_t")
    if not stamp:
        stamp = time.time()
        turn["committed_t"] = stamp
    return [[path, stamp, 0, "HEAD"] for path in paths]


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


COMMAND_SEPARATORS = {";", "&", "&&", "|", "||"}
REDIRECT_OPERATORS = {">", ">>", "<", "<<", "<<<", "&>", "&>>", ">&", "<&", "<>", ">|"}


def shell_command_parts(cmd):
    """Separator-preserving command decomposition used only for validation-receipt soundness."""
    tokens = shell_tokens(cmd)
    if tokens is None:
        return None
    segments, separators, current, bad_punctuation = [], [], [], False
    for token in tokens:
        if token in COMMAND_SEPARATORS:
            segments.append(current)
            separators.append(token)
            current = []
            continue
        if token and all(char in ";&|><" for char in token) and token not in REDIRECT_OPERATORS:
            bad_punctuation = True
        current.append(token)
    segments.append(current)
    return {"segments": segments, "separators": separators, "bad_punctuation": bad_punctuation}


def opaque_shell_syntax(cmd):
    """Whether the raw shell text hides control flow or substitution effects across shell dialects."""
    text = str(cmd or "")
    return (any(marker in text for marker in ('$(', "`", "<(", ">("))
            or re.search(r"\\[;&|><]", text) is not None)


def validation_command(cmd):
    if opaque_shell_syntax(cmd):
        return False
    parts = shell_command_parts(cmd)
    if parts is None or parts["bad_punctuation"]:
        return False
    segments, separators = list(parts["segments"]), list(parts["separators"])
    trailing_newline = without_heredoc_bodies(cmd).endswith(("\n", "\r"))
    if trailing_newline and separators and separators[-1] == ";" and not segments[-1]:
        # A trailing newline terminates the command list without masking the final command's exit status
        # (unlike a separator before another command). This also keeps heredoc command lines analyzable.
        segments = segments[:-1]
        separators = separators[:-1]
    if any(not segment for segment in segments):
        return False
    if any(separator != "&&" for separator in separators):
        return False
    return bool(TEST_RE.match(" ".join(segments[-1])))


def composite_command(cmd):
    segments = shell_segments(cmd)
    return segments is None or len(segments) > 1


def redirect_write(tokens):
    operators = {";", "&", "&&", "|", "||", ">", ">>", "<", "<<", "&>", "&>>", ">&", "<>", ">|"}
    for i, token in enumerate(tokens):
        if token not in (">", ">>", "&>", "&>>", ">&", "<>", ">|"):
            continue
        target = tokens[i + 1] if i + 1 < len(tokens) else ""
        if token == ">&" and (target.isdigit() or target == "-"):
            continue
        if not target or target in operators:
            return True
        normalized = target.replace("\\", "/")
        if normalized.lower() == "nul":
            return True
        if normalized != "/dev/null" or os.name != "posix":
            return True
    return False


def read_only_segment(segment):
    if RO_CMD.match(" ".join(segment)):
        return True
    index = 0
    while index < len(segment) and ENV_ASSIGN_RE.fullmatch(segment[index]):
        index += 1
    return index < len(segment) and segment[index] == "tsc" and "--noEmit" in segment[index + 1:]


def possibly_mutating(cmd):
    text = str(cmd or "")
    if opaque_shell_syntax(text):
        return True
    segments = shell_segments(text)
    if segments is None:
        return True
    tokens = [token for segment in segments for token in segment]
    normalized_mutating = any(MUTATE_RE.search(" ".join(segment)) for segment in segments)
    if redirect_write(tokens) or MUTATE_RE.search(text) or normalized_mutating:
        return True
    return any(not read_only_segment(segment) for segment in segments)


def session(state):
    ses = state.setdefault("session", {})
    ses.setdefault("cap", CAP)
    ses.setdefault("bg", {})
    ses.setdefault("pending", {})
    return ses


def new_turn(prompt_id, tree0, prompt="", head=None):
    return {"prompt_id": prompt_id, "tree0": tree0, "blocks": 0, "acted_t": 0, "reviews": [], "runs": [], "edits": [],
            "fail_prompted": False, "rereview_prompted": False, "no_gate": bool(NO_GATE_RE.search(prompt)),
            "gate_launches": 0, "rounds": 0, "max_review": bool(MAX_REVIEW_RE.search(prompt)),
            "head0": head, "head_pin": head, "head_seen": head, "committed_t": 0, "observed": {}}


def get_turn(state, prompt_id):
    turn = state.get("turn")
    if not turn or turn.get("prompt_id") != prompt_id:
        turn = state["turn"] = new_turn(prompt_id, None)  # turn start not observed: rely on tool-tracked edits
    return turn


def parse_error(ext, text, path):
    try:
        if ext == ".py":
            compile(text, path, "exec", dont_inherit=True)
        elif ext == ".json":
            json.loads(text)
        else:
            import tomllib
            tomllib.loads(text)
    except SyntaxError as e:
        return f"{path}:{e.lineno}: SyntaxError: {e.msg}"
    except ValueError as e:
        return f"{path}: invalid {ext[1:].upper()}: {e}"
    except Exception:
        return None
    return None


def syntax_error(path, data=None):
    """Parse error introduced by an edit, or None. Files whose committed version does not parse either
    (templates, JSON with comments, legacy syntax) are ignored."""
    root = Path(project_dir(data)).resolve()
    try:
        target = root / path
        ext = target.suffix.lower()
        if ext not in (".py", ".json", ".toml") or not target.resolve().is_relative_to(root):
            return None
        if not target.is_file() or target.stat().st_size > 2_000_000:
            return None
        path = str(target)
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
    except (OSError, ValueError, RuntimeError):
        return None
    err = parse_error(ext, text, path)
    if err:
        try:
            rel = os.path.relpath(path, project_dir(data)).replace(os.sep, "/")
        except ValueError:
            rel = ".."
        base = git(["show", "HEAD:" + rel], data=data) if not rel.startswith("..") else None
        if base is not None and parse_error(ext, base, path):
            return None
    return err


def prune(ses, now):
    ses["bg"] = {k: v for k, v in ses["bg"].items() if now - v["t"] < STALE_BG_S}
    ses["pending"] = {k: v for k, v in ses["pending"].items() if now - v["t"] < (120 if v.get("bg") else STALE_FG_S)}


def note_rate_limit(ses, now):
    ses["rl_level"] = ses.get("rl_level", 0) + 1
    ses["cap"] = max(1, ses["cap"] // 2)
    wait = BACKOFF_S[min(ses["rl_level"], len(BACKOFF_S)) - 1]
    ses["rl_until"] = now + wait
    return (f"Deep Mode: a rate-limit error was detected. The subagent concurrency cap is now {ses['cap']} for this session. "
            f"Wait {wait}s (`sleep {wait}` via exec) before launching or retrying a subagent; after 3 failed retries do that "
            "step yourself inline.")


def is_test(path):
    return bool(TEST_PATH_RE.search(path.replace(chr(92), "/")))


def product(entries):
    """Changed code entries excluding tests; sizing and re-review diffs ignore test files."""
    return [e for e in entries if not is_test(e[0])]


def tier_for(lines, files):
    if lines <= 150 and files <= 3:
        return "S"
    return "M" if lines <= 600 else "L"


def snap_path(data):
    return state_path(data)[:-5] + ".snap.json"


def save_snapshot(data, entries):
    """Snapshot changed-file content at review time so later changes can be measured."""
    snap, total = {}, 0
    for e in entries:
        try:
            with open(os.path.join(project_dir(data), e[0]), encoding="utf-8", errors="replace") as f:
                text = f.read(300_001)
        except OSError:
            text = ""
        total += len(text)
        snap[e[0]] = None if len(text) > 300_000 or total > 3_000_000 else text
    try:
        with open(snap_path(data), "w", encoding="utf-8") as f:
            json.dump(snap, f)
    except OSError:
        pass


def lines_changed_since_review(data, entries):
    import difflib
    try:
        with open(snap_path(data), encoding="utf-8") as f:
            snap = json.load(f)
    except (OSError, ValueError):
        return 10 ** 6
    total = 0
    for e in entries:
        old = snap.get(e[0], "")
        if old is None:
            return 10 ** 6
        try:
            with open(os.path.join(project_dir(data), e[0]), encoding="utf-8", errors="replace") as f:
                new = f.read(300_001)
        except OSError:
            new = ""
        if old != new:
            diff = difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0)
            total += sum(1 for line in diff if line[:1] in "+-" and line[:3] not in ("+++", "---"))
    return total


def gate_budget(turn, cur, data=None):
    """(tier, budget, changed lines, entries) for the code changed this turn."""
    entries, _ = changed_code(turn, cur, data)
    lines = diff_size(product(entries), cur is not None and turn.get("tree0") is not None, data)
    tier = tier_for(lines, len(product(entries)))
    return tier, GATE_BUDGET[tier], lines, entries


def on_pre_tool(data, state, cur):
    if data.get("tool_name") != "run_subagent":
        return None
    inp = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
    ses, now = session(state), time.time()
    prune(ses, now)
    if now < ses.get("rl_until", 0):
        wait = int(ses["rl_until"] - now) + 1
        return {"block": f"Deep Mode rate-limit backoff: wait {wait}s more (`sleep {wait}` via exec) before launching a "
                         f"subagent. The concurrency cap is currently {ses['cap']}."}
    running = len(ses["bg"]) + len(ses["pending"])
    if running >= ses["cap"]:
        ids = ", ".join(list(ses["bg"])[:6]) or "foreground subagents"
        ses["cap_blocks"] = ses.get("cap_blocks", 0) + 1
        return {"block": f"Deep Mode concurrency cap: {running} subagents are already in flight (cap {ses['cap']}, harness limit: "
                         f"at most {CAP} at once). Wait for one to finish first with read_subagent(agent_id=..., block=true) "
                         f"[running: {ids}], then launch the next one."}
    profile, reviews_code, counted = str(inp.get("profile") or ""), False, False
    flying = list(ses["bg"].items()) + list(ses["pending"].items())
    turn = get_turn(state, data.get("prompt_id"))
    if turn.get("order_blocks", 0) < MAX_ORDER_BLOCKS:
        waiting_for = None
        if profile in IMPLEMENTERS:
            waiting_for = [k for k, v in flying if v.get("profile") in PLANNERS]
            why = "the `architect` plan is not back yet; read it before launching implementers"
        elif profile in GATES:
            busy = IMPLEMENTERS | {"qa"} if profile == "verifier" else IMPLEMENTERS
            waiting_for = [k for k, v in flying if v.get("profile") in busy]
            why = "subagents are still changing files; review and verification must see the finished code"
        if waiting_for:
            turn["order_blocks"] = turn.get("order_blocks", 0) + 1
            return {"block": f"Deep Mode ordering: {why}. Wait with read_subagent(agent_id=..., block=true) "
                             f"[running: {', '.join(waiting_for[:4])}], then launch `{profile}`. Dependent steps wait for their inputs."}
    if turn["acted_t"] and (profile in GATES or profile in PLANNERS or profile == "qa"):
        tier, budget, lines, entries = gate_budget(turn, cur, data)
        if entries and not turn["max_review"] and turn["gate_launches"] >= budget:
            return {"block": f"Deep Mode review budget spent: {turn['gate_launches']} review/verification subagents already ran "
                             f"for this {tier}-size change ({lines} changed non-test lines). Do not start another review round. Finalize "
                             "now: fix only confirmed defects, run your checks, and list unresolved findings and assumptions "
                             "in the final answer."}
        if entries and profile in REVIEW_PROFILES:
            rounds = turn.get("rounds", 0)
            if rounds and lines_changed_since_review(data, product(entries)) > 0:
                if rounds >= MAX_ROUNDS and not turn["max_review"]:
                    return {"block": "Deep Mode review rounds exhausted: the initial review and one re-review already ran and product "
                                     "code changed again. Do not start another review. Finalize now: run your checks, keep only "
                                     "minimal fixes for confirmed defects, and list unresolved findings and assumptions in the "
                                     "final answer."}
                rounds += 1
            turn["rounds"] = max(rounds, 1)
            reviews_code = True
            save_snapshot(data, entries)
        if entries:
            turn["gate_launches"] += 1
            counted = True
    key = str(data.get("tool_use_id") or f"anon-{now}")
    ses["pending"][key] = {"t": now, "profile": profile, "bg": bool(inp.get("is_background")), "review": reviews_code, "gate": counted}
    return None


def on_post_tool(data, state):
    tool = str(data.get("tool_name") or "")
    inp = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
    resp = data.get("tool_response") if isinstance(data.get("tool_response"), dict) else {}
    out = str(resp.get("output") or "")
    failed_call = resp.get("success") is False or bool(resp.get("error"))
    ses, turn, now, notes = session(state), get_turn(state, data.get("prompt_id")), time.time(), []
    if tool == "exec":
        cmd = str(inp.get("command") or "")
        mutating = possibly_mutating(cmd)
        if mutating and not turn["acted_t"]:
            turn["acted_t"] = now
        m = EXIT_RE.search(out)
        composite_mutating = composite_command(cmd) and mutating
        # validation_command accepts only shapes whose shell exit status is the validation command's own
        # status. Independently, a composite command containing a possibly-mutating part earns no receipt:
        # its completion timestamp cannot order the check against writes inside that same shell invocation.
        if validation_command(cmd) and not composite_mutating and (m or FAIL_RE.search(out)):
            fail = FAIL_RE.search(out)
            ok = bool(m) and m.group(1) == "0" and not fail
            summary = fail.group(0).strip()[:90] if fail else ("" if ok else f"exit code {m.group(1) if m else '?'}")
            turn["runs"] = (turn["runs"] + [[now, ok, bool(fail), " ".join(cmd.split())[:90], summary]])[-40:]
            if ok and turn.get("head_seen"):
                # A passing receipt covers the exact HEAD observed before this tool result was recorded.
                # Later HEAD movements are measured from this point; non-source movements remain irrelevant.
                turn["head_pin"] = turn["head_seen"]
                turn["committed_t"] = 0
    elif tool in ("edit", "write", "apply_patch"):
        paths = patch_paths(data.get("tool_input"), data) if tool == "apply_patch" else []
        if not paths:
            paths = [str(inp.get("file_path") or inp.get("path") or "")]
        turn["acted_t"] = turn["acted_t"] or now
        turn["edits"] = (turn["edits"] + [[path, now] for path in paths])[-200:]
        for path in paths:
            err = syntax_error(path, data) if path else None
            if err:
                notes.append(f"Deep Mode syntax check failed right after this edit: {err}. Fix it before doing anything else.")
    elif tool == "run_subagent":
        pend = ses["pending"].pop(str(data.get("tool_use_id") or ""), None)
        m = re.search(r"agent_id=([\w-]+)", out)
        if not failed_call:
            profile = pend["profile"] if pend else str(inp.get("profile") or "")
            if m and "ackground subagent started" in out:
                ses["bg"][m.group(1)] = {"t": now, "profile": profile}
            if pend.get("review") if pend else profile in REVIEW_PROFILES:
                turn["reviews"].append(pend["t"] if pend else now)
        else:
            if pend and pend.get("gate"):
                turn["gate_launches"] = max(0, turn["gate_launches"] - 1)  # a launch that failed does not use the budget
            if RL_RE.search(out + str(resp.get("error") or "")):
                notes.append(note_rate_limit(ses, now))
    elif tool == "read_subagent":
        if failed_call and RL_RE.search(out + str(resp.get("error") or "")):
            notes.append(note_rate_limit(ses, now))
        if "is still running" not in out:
            ses["bg"].pop(str(inp.get("agent_id") or ""), None)
    return {"context": " ".join(notes)} if notes else None


def on_context_input(data, state):
    text = str(data.get("text") or "")
    m = re.search(r"\[Background subagent with agent_id=([\w-]+) (\w+)", text[:400])
    if m:
        ses = session(state)
        ses["bg"].pop(m.group(1), None)
        if m.group(2) != "completed" and RL_RE.search(text[:1500]):
            note_rate_limit(ses, time.time())  # the backoff is surfaced on the next run_subagent attempt
    return None


def changed_code(turn, cur, data=None):
    """(entries, last change time) for code files changed during this turn."""
    if cur is not None and turn.get("tree0") is not None:
        # Status is excluded so staging the same content does not count as a new change.
        # The first-observation timestamp is part of freshness: git-visible additions, renames,
        # and deletions are changes even when their payload mtime is old or absent.
        before = {tuple(x[:3]) for x in turn["tree0"]}
        observed = turn.setdefault("observed", {})
        entries, now = [], time.time()
        for entry in cur:
            if tuple(entry[:3]) in before or not is_code(entry[0], data):
                continue
            key = tree_key(entry)
            prior = observed.get(entry[0])
            if isinstance(prior, list) and len(prior) == 2 and prior[0] == key:
                seen_t = prior[1]
            else:
                seen_t = now
                observed[entry[0]] = [key, seen_t]
            fresh = seen_t if entry[1] == MISSING_MTIME else max(entry[1], seen_t)
            item = list(entry)
            item[1] = fresh
            entries.append(item)
    else:
        edits = {e[0]: e[1] for e in turn.get("edits", []) if is_code(e[0], data)}
        entries = [[p, t, -1, "??"] for p, t in edits.items()]
    merged = {}
    for entry in entries + committed_code(turn, data):
        old = merged.get(entry[0])
        if old is None or entry[1] >= old[1]:
            merged[entry[0]] = entry
    entries = list(merged.values())
    return entries, max([x[1] for x in entries], default=0)


def diff_size(entries, have_git, data=None):
    """Approximate the changed-line count of touched files versus HEAD; return a large value when unknown."""
    if not have_git:
        return 10 ** 6
    tracked = [e[0] for e in entries if e[3] != "??"][:300]
    total = 0
    if tracked:
        out = git(["diff", "--numstat", "HEAD", "--"] + tracked, data=data)
        if out is None:
            return 10 ** 6
        for line in out.splitlines():
            total += sum(int(x) if x.isdigit() else 100 for x in line.split("\t")[:2])
    for e in entries:
        if e[3] == "??":
            try:
                with open(os.path.join(project_dir(data), e[0]), "rb") as f:
                    total += f.read(200_000).count(b"\n") + 1
            except OSError:
                total += 100
    return total


def on_stop(data, state, cur):
    ses, turn = session(state), get_turn(state, data.get("prompt_id"))
    ses["pending"] = {k: v for k, v in ses["pending"].items() if v.get("bg")}
    if turn["no_gate"] or turn["blocks"] >= MAX_BLOCKS:
        return None
    now = time.time()
    prune(ses, now)
    waiting = [k for k, v in ses["bg"].items() if now - v["t"] < WAIT_BG_S]
    if waiting:
        turn["blocks"] += 1
        return {"block": f"Deep Mode gate: {len(waiting)} background subagent(s) are still running "
                         f"({', '.join(waiting[:6])}). Wait for each report with read_subagent(agent_id=..., block=true, "
                         "timeout=600), use the results, then finish. (A subagent silent for more than 25 minutes may be left "
                         "behind: list its lens under Unverified Gaps.)"}
    if not turn["acted_t"]:
        return None
    entries, last_change = changed_code(turn, cur, data)
    if not entries:
        return None
    shown = ", ".join(e[0] for e in entries[:6]) + (" ..." if len(entries) > 6 else "")
    after = [r for r in turn["runs"] if r[0] >= last_change]
    reason = None
    if not any(r[1] for r in after):
        reason = (f"Deep Mode gate: code changed ({shown}) and no check has passed since the last change. Run the relevant "
                  "tests/lint/typecheck/build now (at least the closest syntax or smoke check if the project has none), fix "
                  "any failure, then finish. Never claim a check passed without running it.")
    if not reason and not turn["fail_prompted"]:
        latest = {}
        for r in after:
            latest[r[3]] = r
        bad = [r for r in latest.values() if r[2]]
        if bad:
            turn["fail_prompted"] = True
            reason = (f"Deep Mode gate: your latest run of `{bad[0][3]}` still reports failures ({bad[0][4]}). Fix the root "
                      "cause and re-run it. Only if the failure is provably pre-existing and unrelated, say so in the final "
                      "answer with the evidence.")
    if not reason:
        return None
    turn["blocks"] += 1
    return {"block": reason}


def cleanup_old_states():
    try:
        names = os.listdir(STATE_DIR)
    except OSError:
        return
    now = time.time()
    for name in names:
        p = os.path.join(STATE_DIR, name)
        try:
            if now - os.path.getmtime(p) > 3 * 86400 and name != "errors.log":
                os.rmdir(p) if os.path.isdir(p) else os.remove(p)
        except OSError:
            pass


def emit_context(event, context):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": context}}))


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
    if event not in ("UserPromptSubmit", "PreToolUse", "PostToolUse", "ContextInput", "PostCompaction", "Stop"):
        return 0
    if event == "PostCompaction":
        emit_context(event, "Deep Mode reminder: a context compaction just happened in this session. If your earlier context was "
                            "summarized, recover the original task, acceptance ledger, changed files, and check receipts. "
                            "Only re-run focused checks if their evidence is missing or invalidated by changes.")
        try:
            path = state_path(data)
            with Lock(path) as lock:
                if lock.owned:
                    save_state(path, load_state(path))
        except Exception:
            pass
        return 0
    freshness_events = ("UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop")
    cur = tree(data) if event in freshness_events else None
    head = current_head(data) if event in freshness_events else None
    if head is None and cur is not None:
        head = EMPTY_TREE  # a worktree before its first commit: diff against Git's empty tree
    path, result = state_path(data), None
    with Lock(path) as lock:
        if not lock.owned:
            return 0
        state = load_state(path)
        if event == "UserPromptSubmit":
            ses = session(state)
            ses["pending"] = {k: v for k, v in ses["pending"].items() if v.get("bg")}
            state["turn"] = new_turn(data.get("prompt_id"), cur, str(data.get("prompt") or ""), head)
            cleanup_old_states()
        else:
            if event in ("PreToolUse", "PostToolUse", "Stop"):
                observe_freshness(get_turn(state, data.get("prompt_id")), cur, time.time(), data, head)
            if event == "PreToolUse":
                result = on_pre_tool(data, state, cur)
            elif event == "PostToolUse":
                result = on_post_tool(data, state)
            elif event == "ContextInput":
                result = on_context_input(data, state)
            elif event == "Stop":
                result = on_stop(data, state, cur)
        save_state(path, state)
    if result and result.get("block"):
        print(json.dumps({"decision": "block", "reason": result["block"]}))
        print(result["block"], file=sys.stderr)
        return 2
    if result and result.get("context"):
        emit_context(event, result["context"])
    return 0


def log_error():
    """Hook failures never block work, but leave a trace for debugging (STATE_DIR/errors.log, capped)."""
    try:
        import traceback
        os.makedirs(STATE_DIR, exist_ok=True)
        path = os.path.join(STATE_DIR, "errors.log")
        if os.path.exists(path) and os.path.getsize(path) > 200_000:
            os.remove(path)
        with open(path, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + traceback.format_exc() + chr(10))
    except Exception:
        pass


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        log_error()
        code = 0
    sys.exit(code)
