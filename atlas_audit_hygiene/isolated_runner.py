# SPDX-License-Identifier: MIT
"""Bare `python3 -I` zero-.pyc isolated runner, pragma exclusion scanner, and stdlib trace coverage.

Executes Python scripts or unittest suites under isolated bare `python3 -I` (without requiring `-B`)
while enforcing `sys.dont_write_bytecode = True` before any module import, verifying strictly zero
`.pyc`/`__pycache__` files are created on both writable and chmod 0555/0444 read-only directories.
"""

from __future__ import annotations

import ast
import io
import os
import runpy
import subprocess
import sys
import time
import tokenize
import trace
from pathlib import Path
from typing import Any, Sequence

SCHEMA_RUNNER = "atlas-audit-runner-v1"
PRAGMA_TOKEN = "pragma:" + " no cover"

# Minimal bootstrap invoked via `python3 -I -c ...` so bytecode emission is disabled
# BEFORE the target script or any imported package is loaded (zero .pyc even without -B).
_ZERO_PYC_BOOTSTRAP = (
    "import os, runpy, sys; "
    "sys.dont_write_bytecode = True; "
    "target = sys.argv[1]; "
    "sys.argv = sys.argv[1:]; "
    "tdir = os.path.dirname(os.path.abspath(target)); "
    "sys.path.insert(0, tdir) if tdir not in sys.path else None; "
    "runpy.run_path(target, run_name='__main__')"
)


def _find_bytecode_artifacts(dirs: Sequence[Path]) -> set[str]:
    found: set[str] = set()
    for d in dirs:
        if not d.exists():
            continue
        for root, dnames, fnames in os.walk(d):
            if "__pycache__" in dnames:
                found.add(str(Path(root) / "__pycache__"))
            for fn in fnames:
                if fn.endswith((".pyc", ".pyo")):
                    found.add(str(Path(root) / fn))
    return found


def run_zero_pyc(
    script_path: Path | str,
    script_args: Sequence[str] = (),
    *,
    python_exe: str | None = None,
    cwd: Path | str | None = None,
    check_dirs: Sequence[Path | str] = (),
    extra_env: dict[str, str] | None = None,
    timeout_s: float = 300.0,
) -> dict[str, Any]:
    """Execute a Python script under bare `python3 -I` (no -B) and assert zero .pyc/__pycache__ creation."""
    target = Path(script_path).resolve()
    if not target.is_file():
        return {
            "schema": SCHEMA_RUNNER,
            "script": target.name,
            "passed": False,
            "status": "RUNNER_FAIL",
            "returncode": 2,
            "pyc_created": [],
            "stdout": "",
            "stderr": f"Script not found: {target.name}",
            "elapsed_s": 0.0,
        }

    py = python_exe or sys.executable
    work_dir = Path(cwd).resolve() if cwd is not None else target.parent
    watch: list[Path] = [Path(d).resolve() for d in check_dirs] if check_dirs else [target.parent, work_dir]
    # Deduplicate watched dirs while preserving order
    unique_watch: list[Path] = []
    for wd in watch:
        if wd not in unique_watch:
            unique_watch.append(wd)

    before_pyc = _find_bytecode_artifacts(unique_watch)
    env = dict(os.environ)
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    if extra_env:
        env.update(extra_env)

    cmd = [py, "-I", "-c", _ZERO_PYC_BOOTSTRAP, str(target), *[str(a) for a in script_args]]
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(work_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    elapsed_s = round(time.monotonic() - t0, 4)
    after_pyc = _find_bytecode_artifacts(unique_watch)
    created_pyc = sorted(after_pyc - before_pyc)
    passed = (proc.returncode == 0) and (len(created_pyc) == 0)
    return {
        "schema": SCHEMA_RUNNER,
        "script": target.name,
        "passed": passed,
        "status": "ZERO_PYC_PASS" if passed else "ZERO_PYC_FAIL",
        "returncode": proc.returncode,
        "pyc_created": created_pyc,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "elapsed_s": elapsed_s,
    }


def scan_pragma_exclusions(paths: Sequence[Path | str]) -> dict[str, Any]:
    """Use Python's tokenize module to detect `# pragma: no cover` comments (ignoring string literals)."""
    py_files: list[Path] = []
    for raw_p in paths:
        p = Path(raw_p).resolve()
        if p.is_dir():
            for child in sorted(p.rglob("*.py")):
                if ".git" not in child.parts and "__pycache__" not in child.parts:
                    py_files.append(child)
        elif p.is_file() and p.suffix == ".py":
            py_files.append(p)

    findings: list[dict[str, Any]] = []
    for fpath in py_files:
        src = fpath.read_text(encoding="utf-8")
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT and PRAGMA_TOKEN in tok.string.lower():
                findings.append({
                    "file": fpath.name,
                    "line": tok.start[0],
                    "comment": tok.string.strip(),
                })

    passed = len(findings) == 0
    return {
        "schema": SCHEMA_RUNNER,
        "check": "TOKENIZE_PRAGMA_SCAN",
        "files_scanned": len(py_files),
        "n_findings": len(findings),
        "passed": passed,
        "status": "ZERO_PRAGMA_OK" if passed else "PRAGMA_EXCLUSIONS_FOUND",
        "findings": findings,
    }


def _ast_executable_lines(path: Path) -> set[int]:
    """Return executable statement line numbers, auto-excluding only `if __name__ == '__main__'`."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    excluded: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            if (
                isinstance(node.test.left, ast.Name)
                and node.test.left.id == "__name__"
                and node.lineno
                and node.end_lineno
            ):
                excluded.update(range(node.lineno, node.end_lineno + 1))

    exec_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            if (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                continue
            if getattr(node, "lineno", None):
                exec_lines.add(node.lineno)
    return exec_lines - excluded


def run_strict_trace_coverage(
    *,
    test_script: Path | str,
    target_files: Sequence[Path | str],
    threshold: float = 90.0,
) -> dict[str, Any]:
    """Run a unittest script under stdlib `trace` and enforce pragma-free executable line coverage."""
    targets = [Path(p).resolve() for p in target_files]
    pragma_rep = scan_pragma_exclusions(targets)
    if not pragma_rep["passed"]:
        return {
            "schema": SCHEMA_RUNNER,
            "status": "FAIL_PRAGMA_EXCLUSIONS",
            "passed": False,
            "threshold": threshold,
            "pragma_scan": pragma_rep,
            "targets": [],
        }

    test_path = Path(test_script).resolve()
    target_realpaths = {os.path.realpath(str(tp)) for tp in targets}
    target_dirs = {os.path.dirname(tp) for tp in target_realpaths}
    target_stems = {os.path.splitext(os.path.basename(tp))[0] for tp in target_realpaths}

    prev_trace = sys.gettrace()
    tracer = trace.Trace(count=True, trace=False)
    old_argv = sys.argv[:]
    sys.argv = [str(test_path)]
    pre_keys = set(sys.modules.keys())
    stashed: dict[str, Any] = {}
    for name, mod in list(sys.modules.items()):
        mfile = getattr(mod, "__file__", None)
        if not mfile:
            continue
        rfile = os.path.realpath(mfile)
        if (
            rfile in target_realpaths
            or os.path.dirname(rfile) in target_dirs
            or name.rsplit(".", 1)[-1] in target_stems
        ):
            stashed[name] = mod
            del sys.modules[name]

    added_dir = str(test_path.parent)
    inserted = added_dir not in sys.path
    if inserted:
        sys.path.insert(0, added_dir)

    exit_code = 0
    try:
        tracer.runfunc(runpy.run_path, str(test_path), run_name="__main__")
    except SystemExit as exc:
        sys.settrace(prev_trace)
        exit_code = int(exc.code) if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.settrace(prev_trace)
        if inserted and added_dir in sys.path:
            sys.path.remove(added_dir)
        for name in list(sys.modules.keys()):
            if name not in pre_keys:
                del sys.modules[name]
        for name, mod in stashed.items():
            sys.modules[name] = mod
        sys.argv = old_argv

    if exit_code != 0:
        return {
            "schema": SCHEMA_RUNNER,
            "status": "FAIL_TESTS_NONZERO",
            "passed": False,
            "test_exit_code": exit_code,
            "threshold": threshold,
            "pragma_scan": pragma_rep,
            "targets": [],
        }

    hit_by_file: dict[str, set[int]] = {}
    for (fname, lineno), count in tracer.results().counts.items():
        if count > 0:
            hit_by_file.setdefault(os.path.realpath(fname), set()).add(lineno)

    rows: list[dict[str, Any]] = []
    all_ok = True
    tot_hits = 0
    tot_active = 0
    for tp in targets:
        active = _ast_executable_lines(tp)
        hits = hit_by_file.get(os.path.realpath(str(tp)), set()) & active
        pct = (100.0 * len(hits) / len(active)) if active else 100.0
        ok = pct >= threshold
        if not ok:
            all_ok = False
        tot_hits += len(hits)
        tot_active += len(active)
        rows.append({
            "file": tp.name,
            "hits": len(hits),
            "total": len(active),
            "coverage_pct": round(pct, 2),
            "ok": ok,
            "missed_sample": sorted(active - hits)[:10],
        })

    combined = (100.0 * tot_hits / tot_active) if tot_active else 100.0
    return {
        "schema": SCHEMA_RUNNER,
        "status": "COVERAGE_OK" if all_ok else "COVERAGE_BELOW_THRESHOLD",
        "passed": all_ok,
        "threshold": threshold,
        "combined_coverage_pct": round(combined, 2),
        "pragma_scan": pragma_rep,
        "targets": rows,
    }
