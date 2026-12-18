#!/usr/bin/env bash
# Every check a PR must pass: the same ruff and pytest commands as CONTRIBUTING.md and CI.
# Runs from a fresh clone on Ubuntu (cloud sessions, CI) and under Git Bash on Windows.
# The .claude/hooks/on-stop.sh Stop hook and CI both call this file, so keep them in step here.
set -u
cd "$(dirname "$0")/.." || exit 1

# PYTHON pins the interpreter (CI sets it to the matrix version). Otherwise probe, testing that
# the interpreter really runs: Windows ships a python3 stub that only opens the Store.
py=""
for candidate in ${PYTHON:-} python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 &&
    "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    py=$candidate
    break
  fi
done
if [ -z "$py" ]; then
  echo "check.sh: need Python 3.11+ on PATH" >&2
  exit 1
fi

# Tool versions are pinned to match CI. When they are missing, install them into .venv
# (gitignored) instead of the system interpreter, which Ubuntu marks externally managed.
pins="pytest==9.2.0 ruff==0.15.17"
has_pins() {
  "$1" -m pytest --version 2>/dev/null | grep -q 'pytest 9\.2\.0' &&
    "$1" -m ruff --version 2>/dev/null | grep -q 'ruff 0\.15\.17'
}
ver() { "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null; }
if ! has_pins "$py"; then
  venv_py=.venv/bin/python
  [ -x .venv/Scripts/python.exe ] && venv_py=.venv/Scripts/python.exe
  # A .venv built by another interpreter would test the wrong Python and still pass.
  if [ -x "$venv_py" ] && [ "$(ver "$venv_py")" != "$(ver "$py")" ]; then
    echo "== .venv is Python $(ver "$venv_py"), want $(ver "$py"): rebuilding"
    rm -rf .venv
    venv_py=.venv/bin/python
  fi
  if ! has_pins "$venv_py"; then
    echo "== installing $pins into .venv"
    # Ubuntu without python3-venv lacks ensurepip: fall back to a pip-less venv filled by the
    # interpreter's own pip through --python (pip 22.3+).
    pip_cmd=()
    if [ ! -x "$venv_py" ]; then
      if ! "$py" -m venv .venv 2>/dev/null; then
        rm -rf .venv
        "$py" -m venv --without-pip .venv || { echo "check.sh: cannot create .venv" >&2; exit 1; }
      fi
    fi
    [ -x .venv/Scripts/python.exe ] && venv_py=.venv/Scripts/python.exe
    if "$venv_py" -m pip --version >/dev/null 2>&1; then
      pip_cmd=("$venv_py" -m pip)
    else
      pip_cmd=("$py" -m pip --python "$venv_py")
    fi
    # shellcheck disable=SC2086 # pins is a deliberate word list
    "${pip_cmd[@]}" install --no-input --quiet $pins || { echo "check.sh: pip install failed" >&2; exit 1; }
  fi
  py=$venv_py
fi

failed=""
run() {
  local name=$1
  shift
  echo "== $name"
  "$@" || failed="$failed $name"
}
run ruff "$py" -m ruff check --no-cache --quiet --target-version py311 .
run pytest "$py" -B -m pytest -q --tb=short --no-header -p no:cacheprovider tests

if [ -n "$failed" ]; then
  echo "FAILED:$failed"
  exit 1
fi
echo "All checks passed"
