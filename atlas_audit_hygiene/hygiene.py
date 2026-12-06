# SPDX-License-Identifier: MIT
"""Zero-leak PII, GPU UUID, host-path, secret, symlink, FIFO, hardlink, and bytecode hygiene scanner.

Walks directory trees strictly with non-blocking os.lstat() so symlinks, named pipes (FIFOs),
symlinks-to-FIFOs, sockets, and device nodes are rejected immediately without ever blocking on open().
Scans every non-binary regular file regardless of filename extension (including .pem, id_rsa, .js,
.rs, .ipynb, .sql, .html, and extensionless files), reporting binary skips separately from scanned files.
"""

from __future__ import annotations

import gzip
import os
import re
import stat
from pathlib import Path
from typing import Any, Sequence

from atlas_audit_hygiene.png_check import audit_png

SCHEMA_HYGIENE = "atlas-audit-hygiene-v1"

# Construct pattern fragments safely so scanning this module itself reports zero self-matches.
_P_UNIX_HOME = r"(?:" + "/ho" + "me/" + "|" + "/Us" + "ers/" + r")[A-Za-z0-9._-]+" + r"(?:/[^\s\"'`<>)]*)?"
_P_WIN_USER = r"[A-Za-z]:\\" + "Use" + r"rs\\" + r"[A-Za-z0-9._-]+" + r"(?:\\[^\s\"'`<>)]*)?"
_P_GPU_UUID = "GP" + "U-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_P_PRIV_KEY = "-----BEG" + "IN [A-Z0-9 ]*PRI" + "VATE KEY-----"
_P_GH_TOKEN = r"\b(?:" + "gh" + r"p_|" + "gh" + r"o_|" + "gh" + r"u_|" + "gh" + r"s_|" + "gh" + r"r_)[A-Za-z0-9]{30,}\b|\b" + "github_" + r"pat_[A-Za-z0-9_]{40,}\b"
_P_AWS_KEY = r"\b(?:" + "AK" + "IA|" + "AS" + r"IA)[0-9A-Z]{16}\b"
_P_OPENAI_KEY = r"\b" + "s" + r"k-(?:proj-)?[A-Za-z0-9_-]{24,}\b"
_P_TAILSCALE = r"\b[a-zA-Z0-9-]+\.ts\.net\b"
_P_CGNAT_IP = r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"
_P_EMAIL_PII = r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net)\b|users\.noreply\.github\.com\b|noreply\.anthropic\.com\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
_P_SSN_PII = r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"

CORE_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unix_home_path", re.compile(_P_UNIX_HOME)),
    ("win_user_path", re.compile(_P_WIN_USER)),
    ("nvidia_gpu_uuid", re.compile(_P_GPU_UUID)),
    ("private_key_header", re.compile(_P_PRIV_KEY)),
    ("github_token", re.compile(_P_GH_TOKEN)),
    ("aws_access_key", re.compile(_P_AWS_KEY)),
    ("api_secret_key", re.compile(_P_OPENAI_KEY)),
)

NETWORK_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("tailscale_domain", re.compile(_P_TAILSCALE, re.IGNORECASE)),
    ("cgnat_tailscale_ip", re.compile(_P_CGNAT_IP)),
)

PII_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email_address", re.compile(_P_EMAIL_PII)),
    ("us_ssn", re.compile(_P_SSN_PII)),
)

MAX_GZ_SCAN_BYTES = 64 * 1024 * 1024  # 64 MiB cap on decompressed .gz text
MAX_TEXT_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB cap on plain text files
_BINARY_SNIFF_BYTES = 8192


def compile_leak_rules(
    *,
    check_pii: bool = True,
    check_network: bool = True,
    extra_rules: Sequence[tuple[str, str]] = (),
) -> list[tuple[str, re.Pattern[str]]]:
    """Assemble compiled leak detection rules from core, PII, network, and user-defined patterns."""
    rules: list[tuple[str, re.Pattern[str]]] = list(CORE_LEAK_RULES)
    if check_network:
        rules.extend(NETWORK_LEAK_RULES)
    if check_pii:
        rules.extend(PII_LEAK_RULES)
    for name, pattern in extra_rules:
        rules.append((str(name), re.compile(pattern)))
    return rules


def scan_text_leaks(
    text: str,
    *,
    source_name: str = "<text>",
    check_pii: bool = True,
    check_network: bool = True,
    extra_rules: Sequence[tuple[str, str]] = (),
    allow_patterns: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Scan UTF-8 text line-by-line for host paths, GPU UUIDs, secrets, and PII."""
    rules = compile_leak_rules(
        check_pii=check_pii, check_network=check_network, extra_rules=extra_rules
    )
    allow_res = [re.compile(p) for p in allow_patterns]
    hits: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.split("\n"), start=1):
        for rule_name, pat in rules:
            for match in pat.finditer(line):
                val = match.group(0)
                if any(ar.search(val) for ar in allow_res):
                    continue
                hits.append({
                    "source": source_name,
                    "line": lineno,
                    "rule": rule_name,
                    "match": val[:96],
                })
    return hits


def scan_gzip_leaks(
    gz_path: Path | str,
    *,
    source_name: str | None = None,
    max_bytes: int = MAX_GZ_SCAN_BYTES,
    check_pii: bool = True,
    check_network: bool = True,
    extra_rules: Sequence[tuple[str, str]] = (),
    allow_patterns: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Non-blocking lstat-guarded gzip decompression with byte ceiling and UTF-8 leak scan."""
    p = Path(gz_path)
    src = source_name or p.name
    if not os.path.lexists(p):
        raise FileNotFoundError(f"GZIP_MISSING: {src}")
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"SYMLINK_REJECTED: {src}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"NON_REGULAR_SPECIAL_FILE_REJECTED: {src} mode={oct(st.st_mode)}")

    with gzip.open(p, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Gzip file {src} exceeds {max_bytes} byte scan cap")
    return scan_text_leaks(
        raw.decode("utf-8", errors="replace"),
        source_name=src,
        check_pii=check_pii,
        check_network=check_network,
        extra_rules=extra_rules,
        allow_patterns=allow_patterns,
    )


def scan_directory(
    root_dir: Path | str,
    *,
    check_pii: bool = True,
    check_network: bool = True,
    check_png: bool = True,
    allow_png_metadata_chunks: bool = False,
    allow_unknown_png_chunks: bool = False,
    reject_symlinks: bool = True,
    reject_hardlinks: bool = True,
    reject_special_files: bool = True,
    reject_empty_dirs: bool = False,
    max_text_file_bytes: int = MAX_TEXT_FILE_BYTES,
    skip_dirs: Sequence[str] = (".git",),
    ignore_paths: Sequence[str] = (),
    extra_rules: Sequence[tuple[str, str]] = (),
    allow_patterns: Sequence[str] = (),
) -> dict[str, Any]:
    """Perform a full non-blocking os.lstat() hygiene and leak scan over all non-binary files in a directory."""
    root_input = Path(root_dir)
    if not os.path.lexists(root_input) or not root_input.is_dir():
        return {
            "schema": SCHEMA_HYGIENE,
            "root": root_input.name,
            "passed": False,
            "status": "HYGIENE_VIOLATION",
            "files_scanned": 0,
            "n_skipped_binary": 0,
            "skipped_binary": [],
            "n_fs_violations": 1,
            "fs_violations": [f"NOT_A_DIRECTORY: {root_input.name}"],
            "n_bytecode_clutter": 0,
            "bytecode_clutter": [],
            "n_leaks": 0,
            "leaks": [],
            "n_png_failures": 0,
            "png_failures": [],
        }

    root = root_input.resolve()
    skip_set = set(skip_dirs)
    ignore_set = {Path(p).as_posix().lstrip("./") for p in ignore_paths}
    fs_violations: list[str] = []
    bytecode_clutter: list[str] = []
    leaks: list[dict[str, Any]] = []
    png_failures: list[dict[str, Any]] = []
    skipped_binary: list[str] = []
    files_scanned = 0

    def _png_text_cb(txt: str, src: str) -> list[dict[str, Any]]:
        return scan_text_leaks(
            txt,
            source_name=src,
            check_pii=check_pii,
            check_network=check_network,
            extra_rules=extra_rules,
            allow_patterns=allow_patterns,
        )

    def _walk(cur: Path, rel_prefix: str) -> None:
        nonlocal files_scanned
        entries = sorted(os.scandir(cur), key=lambda e: e.name)
        if rel_prefix and not entries and reject_empty_dirs:
            fs_violations.append(f"EMPTY_DIRECTORY_REJECTED: {rel_prefix}")
            return
        for ent in entries:
            name = ent.name
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if name in skip_set or rel in ignore_set:
                continue
            st = os.lstat(ent.path)
            mode = st.st_mode
            if name == "__pycache__" or name.endswith((".pyc", ".pyo")):
                bytecode_clutter.append(rel)
                continue
            if stat.S_ISLNK(mode):
                if reject_symlinks:
                    fs_violations.append(f"SYMLINK_REJECTED: {rel}")
                continue
            if stat.S_ISDIR(mode):
                _walk(Path(ent.path), rel)
                continue
            if not stat.S_ISREG(mode):
                if reject_special_files:
                    fs_violations.append(f"NON_REGULAR_SPECIAL_FILE_REJECTED: {rel} mode={oct(mode)}")
                continue
            if reject_hardlinks and st.st_nlink != 1:
                fs_violations.append(f"HARDLINK_REJECTED: {rel} st_nlink={st.st_nlink}")

            fpath = Path(ent.path)
            suffix = fpath.suffix.lower()
            if suffix == ".png" and check_png:
                files_scanned += 1
                rep = audit_png(
                    fpath,
                    allow_metadata_chunks=allow_png_metadata_chunks,
                    allow_unknown_chunks=allow_unknown_png_chunks,
                    text_scanner=_png_text_cb,
                )
                if rep.get("text_leaks"):
                    leaks.extend(rep["text_leaks"])
                if not rep["passed"]:
                    png_failures.append({"file": rel, "errors": rep["errors"]})
            elif suffix == ".gz":
                files_scanned += 1
                try:
                    leaks.extend(
                        scan_gzip_leaks(
                            fpath,
                            source_name=rel,
                            check_pii=check_pii,
                            check_network=check_network,
                            extra_rules=extra_rules,
                            allow_patterns=allow_patterns,
                        )
                    )
                except (OSError, ValueError) as exc:
                    fs_violations.append(f"GZIP_SCAN_ERROR: {rel}: {exc}")
            else:
                # Sniff NUL bytes to distinguish binary blobs from non-binary UTF-8 files
                # (covers .pem, id_rsa, .js, .rs, .ipynb, .sql, .html, extensionless files, etc.).
                with fpath.open("rb") as fh:
                    head = fh.read(_BINARY_SNIFF_BYTES)
                    if b"\x00" in head:
                        skipped_binary.append(rel)
                        continue
                    rem_cap = max(0, max_text_file_bytes - len(head))
                    rest = fh.read(rem_cap + 1)
                raw_text_bytes = head + rest
                files_scanned += 1
                if len(raw_text_bytes) > max_text_file_bytes:
                    fs_violations.append(
                        f"TEXT_FILE_EXCEEDS_SCAN_CAP: {rel} limit={max_text_file_bytes}"
                    )
                    raw_text_bytes = raw_text_bytes[:max_text_file_bytes]
                leaks.extend(
                    scan_text_leaks(
                        raw_text_bytes.decode("utf-8", errors="replace"),
                        source_name=rel,
                        check_pii=check_pii,
                        check_network=check_network,
                        extra_rules=extra_rules,
                        allow_patterns=allow_patterns,
                    )
                )

    _walk(root, "")
    passed = (
        len(fs_violations) == 0
        and len(bytecode_clutter) == 0
        and len(leaks) == 0
        and len(png_failures) == 0
    )
    return {
        "schema": SCHEMA_HYGIENE,
        "root": root.name,
        "passed": passed,
        "status": "HYGIENE_OK" if passed else "HYGIENE_VIOLATION",
        "files_scanned": files_scanned,
        "n_skipped_binary": len(skipped_binary),
        "skipped_binary": skipped_binary,
        "n_fs_violations": len(fs_violations),
        "fs_violations": fs_violations,
        "n_bytecode_clutter": len(bytecode_clutter),
        "bytecode_clutter": bytecode_clutter,
        "n_leaks": len(leaks),
        "leaks": leaks,
        "n_png_failures": len(png_failures),
        "png_failures": png_failures,
    }
