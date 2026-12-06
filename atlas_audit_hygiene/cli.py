#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Zero-dependency CLI for atlas-audit-hygiene.

Runnable directly under bare `python3 -I atlas_audit_hygiene/cli.py <cmd> ...` with zero `.pyc`
bytecode emitted (without needing `-B`), or via `atlas-audit-hygiene <cmd> ...` when installed.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import json
from pathlib import Path
from typing import Sequence

_PKG_ROOT = str(Path(__file__).resolve().parent.parent)
if _PKG_ROOT not in sys.path:
    sys.path.insert(0, _PKG_ROOT)

from atlas_audit_hygiene.hashchain import (
    GENESIS_SHA256,
    append_jsonl_chain,
    loads_strict_json,
    verify_jsonl_chain,
    verify_sha256sums,
)
from atlas_audit_hygiene.hygiene import scan_directory, scan_text_leaks
from atlas_audit_hygiene.isolated_runner import run_zero_pyc, scan_pragma_exclusions
from atlas_audit_hygiene.png_check import audit_png


def _emit(payload: dict[str, object], *, ok: bool) -> int:
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if ok else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="atlas-audit-hygiene",
        description="Zero-dependency audit and hygiene checks (leaks, PNGs, JSONL hash chains, zero-pyc runner).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # (a) Directory hygiene & zero-leak scanner
    p_scan = sub.add_parser("scan", help="Scan a directory for leaks, symlinks, FIFOs, hardlinks, bytecode, and PNG issues.")
    p_scan.add_argument("target", type=Path, help="Directory to scan.")
    p_scan.add_argument("--no-pii", action="store_true", help="Disable email/SSN PII rules.")
    p_scan.add_argument("--no-network", action="store_true", help="Disable Tailscale/CGNAT network rules.")
    p_scan.add_argument("--no-png", action="store_true", help="Skip PNG structural/metadata auditing.")
    p_scan.add_argument("--allow-png-metadata", action="store_true", help="Allow non-leaking PNG text/EXIF chunks.")
    p_scan.add_argument("--allow-unknown-png-chunks", action="store_true", help="Allow non-standard/private PNG chunks.")
    p_scan.add_argument("--allow-hardlinks", action="store_true", help="Allow files with st_nlink > 1.")
    p_scan.add_argument("--reject-empty-dirs", action="store_true", help="Fail on empty subdirectories.")
    p_scan.add_argument("--ignore", action="append", default=[], help="Relative path to ignore (repeatable).")
    p_scan.add_argument("--allow-pattern", action="append", default=[], help="Regex allowlist for leak matches (repeatable).")

    # (b) PNG integrity & metadata chunk checker
    p_png = sub.add_parser("png", help="Verify PNG CRC-32, IDAT zlib scanlines, 0 trailing bytes, and metadata chunks.")
    p_png.add_argument("files", type=Path, nargs="+", help="One or more PNG files to audit.")
    p_png.add_argument("--min-width", type=int, default=1, help="Minimum image width in pixels.")
    p_png.add_argument("--min-height", type=int, default=1, help="Minimum image height in pixels.")
    p_png.add_argument("--allow-metadata", action="store_true", help="Allow non-leaking tEXt/zTXt/iTXt/eXIf chunks.")
    p_png.add_argument("--allow-unknown-chunks", action="store_true", help="Allow non-standard/private PNG chunks.")

    # (c) Strict append-only JSONL hash-chain verifier & appender + SHA256SUMS verifier
    p_cv = sub.add_parser("chain-verify", help="Verify a strict append-only SHA-256 hash-chained JSONL file.")
    p_cv.add_argument("file", type=Path, help="JSONL hash-chain file.")
    p_cv.add_argument("--seq-key", default="seq")
    p_cv.add_argument("--prev-key", default="prev_sha256")
    p_cv.add_argument("--hash-key", default="row_sha256")
    p_cv.add_argument("--genesis", default=GENESIS_SHA256)
    p_cv.add_argument("--start-seq", type=int, default=1)
    p_cv.add_argument("--allow-empty", action="store_true")

    p_ca = sub.add_parser("chain-append", help="Append one canonical SHA-256-linked JSON object to a JSONL chain.")
    p_ca.add_argument("file", type=Path, help="Target JSONL hash-chain file.")
    p_ca.add_argument("--json", dest="json_payload", required=True, help="JSON object payload to append.")
    p_ca.add_argument("--seq-key", default="seq")
    p_ca.add_argument("--prev-key", default="prev_sha256")
    p_ca.add_argument("--hash-key", default="row_sha256")
    p_ca.add_argument("--genesis", default=GENESIS_SHA256)
    p_ca.add_argument("--start-seq", type=int, default=1)

    p_sums = sub.add_parser("sha256sums", help="Bidirectionally verify SHA256SUMS.txt with non-blocking lstat.")
    p_sums.add_argument("target", type=Path, help="Bundle directory containing SHA256SUMS.txt.")
    p_sums.add_argument("--manifest", default="SHA256SUMS.txt")

    # (d) Bare `python3 -I` zero-pyc runner & pragma scanner
    p_run = sub.add_parser("run-zero-pyc", help="Run a Python script under bare `python3 -I` and verify zero .pyc emission.")
    p_run.add_argument("--cwd", type=Path, default=None, help="Working directory.")
    p_run.add_argument("--timeout", type=float, default=300.0, help="Timeout in seconds.")
    p_run.add_argument("--check-dir", type=Path, action="append", default=[], help="Extra directory to verify 0 .pyc created.")
    p_run.add_argument("script", type=Path, help="Python script to execute.")
    p_run.add_argument("script_args", nargs=argparse.REMAINDER, help="Arguments passed to script (prefix with --).")

    p_pr = sub.add_parser("pragmas", help="Scan Python source files for `# pragma: no cover` exclusions.")
    p_pr.add_argument("paths", type=Path, nargs="+", help="Python files or directories to scan.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        res = scan_directory(
            args.target,
            check_pii=not args.no_pii,
            check_network=not args.no_network,
            check_png=not args.no_png,
            allow_png_metadata_chunks=args.allow_png_metadata,
            allow_unknown_png_chunks=args.allow_unknown_png_chunks,
            reject_hardlinks=not args.allow_hardlinks,
            reject_empty_dirs=args.reject_empty_dirs,
            ignore_paths=args.ignore,
            allow_patterns=args.allow_pattern,
        )
        return _emit(res, ok=bool(res["passed"]))

    if args.command == "png":
        reports = [
            audit_png(
                fp,
                min_width=args.min_width,
                min_height=args.min_height,
                allow_metadata_chunks=args.allow_metadata,
                allow_unknown_chunks=args.allow_unknown_chunks,
                text_scanner=lambda t, s: scan_text_leaks(t, source_name=s),
            )
            for fp in args.files
        ]
        all_ok = all(r["passed"] for r in reports)
        out = {
            "passed": all_ok,
            "status": "PNG_OK" if all_ok else "PNG_FAIL",
            "n_files": len(reports),
            "results": reports,
        }
        return _emit(out, ok=all_ok)

    if args.command == "chain-verify":
        res = verify_jsonl_chain(
            args.file,
            seq_key=args.seq_key,
            prev_hash_key=args.prev_key,
            hash_key=args.hash_key,
            genesis_hash=args.genesis,
            start_seq=args.start_seq,
            require_nonempty=not args.allow_empty,
        )
        return _emit(res, ok=bool(res["passed"]))

    if args.command == "chain-append":
        try:
            payload = loads_strict_json(args.json_payload, source="--json")
            entry = append_jsonl_chain(
                args.file,
                payload,
                seq_key=args.seq_key,
                prev_hash_key=args.prev_key,
                hash_key=args.hash_key,
                genesis_hash=args.genesis,
                start_seq=args.start_seq,
            )
        except (TypeError, ValueError, OSError) as exc:
            return _emit({"passed": False, "status": "CHAIN_APPEND_FAIL", "error": str(exc)}, ok=False)
        return _emit({"passed": True, "status": "CHAIN_APPEND_OK", "entry": entry}, ok=True)

    if args.command == "sha256sums":
        res = verify_sha256sums(args.target, sums_filename=args.manifest)
        return _emit(res, ok=bool(res["passed"]))

    if args.command == "run-zero-pyc":
        s_args = list(args.script_args)
        if s_args and s_args[0] == "--":
            s_args = s_args[1:]
        res = run_zero_pyc(
            args.script,
            s_args,
            cwd=args.cwd,
            check_dirs=args.check_dir,
            timeout_s=args.timeout,
        )
        return _emit(res, ok=bool(res["passed"]))

    if args.command == "pragmas":
        res = scan_pragma_exclusions(args.paths)
        return _emit(res, ok=bool(res["passed"]))

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
