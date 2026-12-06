# SPDX-License-Identifier: MIT
"""Strict RFC-8259 JSON parser, append-only JSONL SHA-256 hash-chain verifier, and SHA256SUMS checker.

Rejects NaN/Infinity/-Infinity constants, duplicate JSON object keys, boolean-as-int sequence numbers,
broken prev_hash links, tampered payloads, symlinks/FIFOs/hardlinks, and path-traversal escapes.
Splits JSONL strictly on ASCII LF (`\\n`) so Unicode U+2028/U+2029 inside string values never splits lines.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Sequence

SCHEMA_CHAIN = "atlas-audit-hashchain-v1"
SCHEMA_SUMS = "atlas-audit-sha256sums-v1"
GENESIS_SHA256 = "0" * 64
_SHA_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {val}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON object key rejected: {key!r}")
        out[key] = val
    return out


def loads_strict_json(text: str, *, source: str = "<json>") -> Any:
    """Parse strict RFC-8259 JSON, rejecting NaN, Infinity, -Infinity, and duplicate keys."""
    try:
        return json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except Exception as exc:
        raise ValueError(f"STRICT_JSON_ERROR ({source}): {exc}") from exc


def compute_entry_hash(
    record: dict[str, Any],
    *,
    exclude_keys: Sequence[str] = ("row_sha256",),
) -> str:
    """Compute canonical SHA-256 hex digest over a JSON record excluding specified hash key(s)."""
    excl = set(exclude_keys)
    payload = {k: v for k, v in record.items() if k not in excl}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_jsonl_chain(
    path: Path | str,
    *,
    seq_key: str = "seq",
    prev_hash_key: str = "prev_sha256",
    hash_key: str = "row_sha256",
    genesis_hash: str = GENESIS_SHA256,
    start_seq: int = 1,
    require_nonempty: bool = True,
    reject_hardlinks: bool = True,
) -> dict[str, Any]:
    """Verify an append-only SHA-256 hash-chained JSONL ledger strictly from genesis to head."""
    p = Path(path)
    errors: list[str] = []
    n_entries = 0
    head_hash = genesis_hash
    last_seq = start_seq - 1

    if not os.path.lexists(p):
        errors.append(f"MISSING_CHAIN_FILE: {p.name}")
    else:
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            errors.append(f"SYMLINK_REJECTED: {p.name}")
        elif not stat.S_ISREG(st.st_mode):
            errors.append(f"NON_REGULAR_FILE_REJECTED: {p.name}")
        elif reject_hardlinks and st.st_nlink != 1:
            errors.append(f"HARDLINK_REJECTED: {p.name} st_nlink={st.st_nlink}")

    if not errors:
        raw_bytes = p.read_bytes()
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"INVALID_UTF8: {exc}")
            raw_text = ""

        if not errors:
            # Split strictly on ASCII LF (`\n`), never str.splitlines(), so U+2028/U+2029 inside JSON strings stays intact.
            if raw_text == "":
                lines: list[str] = []
            else:
                body = raw_text[:-1] if raw_text.endswith("\n") else raw_text
                lines = body.split("\n")

            if not lines:
                if require_nonempty:
                    errors.append("EMPTY_CHAIN_REJECTED")
            else:
                expected_prev = genesis_hash
                expected_seq = start_seq
                for lineno, raw_line in enumerate(lines, start=1):
                    line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
                    if not line.strip():
                        errors.append(f"BLANK_LINE_REJECTED: line {lineno}")
                        continue
                    try:
                        obj = loads_strict_json(line, source=f"{p.name}:{lineno}")
                    except ValueError as exc:
                        errors.append(str(exc))
                        continue
                    if not isinstance(obj, dict):
                        errors.append(f"NON_OBJECT_JSON_LINE: line {lineno}")
                        continue
                    for req_k in (seq_key, prev_hash_key, hash_key):
                        if req_k not in obj:
                            errors.append(f"MISSING_CHAIN_KEY: line {lineno} key={req_k}")
                    if any(req_k not in obj for req_k in (seq_key, prev_hash_key, hash_key)):
                        continue

                    seq_val = obj[seq_key]
                    if isinstance(seq_val, bool) or not isinstance(seq_val, int):
                        errors.append(f"NON_INT_SEQ: line {lineno} got={type(seq_val).__name__}")
                    elif seq_val != expected_seq:
                        errors.append(
                            f"SEQ_DISCONTINUITY: line {lineno} got={seq_val} exp={expected_seq}"
                        )

                    prev_val = obj[prev_hash_key]
                    if not isinstance(prev_val, str) or prev_val != expected_prev:
                        errors.append(
                            f"PREV_HASH_MISMATCH: line {lineno} got={prev_val!r} exp={expected_prev!r}"
                        )

                    stored_hash = obj[hash_key]
                    if not isinstance(stored_hash, str) or not _SHA_HEX_RE.match(stored_hash):
                        errors.append(f"INVALID_HASH_FORMAT: line {lineno}")
                    else:
                        calc_hash = compute_entry_hash(obj, exclude_keys=(hash_key,))
                        if stored_hash != calc_hash:
                            errors.append(
                                f"ENTRY_HASH_MISMATCH: line {lineno} stored={stored_hash[:12]} calc={calc_hash[:12]}"
                            )
                        expected_prev = stored_hash
                        head_hash = stored_hash

                    last_seq = expected_seq
                    expected_seq += 1
                    n_entries += 1

    passed = len(errors) == 0
    return {
        "schema": SCHEMA_CHAIN,
        "file": p.name,
        "passed": passed,
        "status": "CHAIN_OK" if passed else "CHAIN_FAIL",
        "n_entries": n_entries,
        "last_seq": last_seq,
        "head_sha256": head_hash,
        "n_errors": len(errors),
        "errors": errors,
    }


def append_jsonl_chain(
    path: Path | str,
    payload: dict[str, Any],
    *,
    seq_key: str = "seq",
    prev_hash_key: str = "prev_sha256",
    hash_key: str = "row_sha256",
    genesis_hash: str = GENESIS_SHA256,
    start_seq: int = 1,
) -> dict[str, Any]:
    """Verify existing chain integrity, ensure trailing LF, append one ASCII-safe canonical SHA-256 record, and fsync."""
    if not isinstance(payload, dict):
        raise TypeError(f"payload must be a dict, got {type(payload).__name__}")
    for reserved in (seq_key, prev_hash_key, hash_key):
        if reserved in payload:
            raise ValueError(f"payload must not pre-populate reserved chain key: {reserved!r}")

    p = Path(path)
    need_leading_lf = False
    if os.path.lexists(p):
        cur = verify_jsonl_chain(
            p,
            seq_key=seq_key,
            prev_hash_key=prev_hash_key,
            hash_key=hash_key,
            genesis_hash=genesis_hash,
            start_seq=start_seq,
            require_nonempty=False,
        )
        if not cur["passed"]:
            raise ValueError(f"Refusing to append to invalid chain: {cur['errors'][0]}")
        next_seq = cur["last_seq"] + 1
        prev_hash = cur["head_sha256"]
        existing_bytes = p.read_bytes()
        need_leading_lf = len(existing_bytes) > 0 and not existing_bytes.endswith(b"\n")
    else:
        p.parent.mkdir(parents=True, exist_ok=True)
        next_seq = start_seq
        prev_hash = genesis_hash

    entry = dict(payload)
    entry[seq_key] = next_seq
    entry[prev_hash_key] = prev_hash
    entry[hash_key] = compute_entry_hash(entry, exclude_keys=(hash_key,))
    # ensure_ascii=True escapes U+2028/U+2029 so every record is strictly single-line JSONL on disk.
    line = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n"
    prefix = "\n" if need_leading_lf else ""

    with p.open("a", encoding="utf-8") as fh:
        fh.write(prefix + line)
        fh.flush()
        os.fsync(fh.fileno())
    return entry


def sha256_file(path: Path | str) -> str:
    """Stream-compute SHA-256 hex digest of a regular file after non-blocking os.lstat() check."""
    p = Path(path)
    if not os.path.lexists(p):
        raise FileNotFoundError(f"FILE_MISSING: {p.name}")
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"SYMLINK_REJECTED: {p.name}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"NON_REGULAR_SPECIAL_FILE_REJECTED: {p.name} mode={oct(st.st_mode)}")
    h = hashlib.sha256()
    with p.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _validate_relative_path(rel: str, root_resolved: Path) -> Path | None:
    if not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
        return None
    parts = Path(rel).parts
    if not parts or any(pt in ("", ".", "..") for pt in parts):
        return None
    cand = root_resolved / rel
    try:
        cand.resolve().relative_to(root_resolved)
    except Exception:
        return None
    return cand


def verify_sha256sums(
    root_dir: Path | str,
    *,
    sums_filename: str = "SHA256SUMS.txt",
    reject_hardlinks: bool = True,
) -> dict[str, Any]:
    """Bidirectionally verify a SHA256SUMS.txt manifest with strict containment and non-blocking lstat."""
    root_in = Path(root_dir)
    errors: list[str] = []
    walked_files: set[str] = set()

    if not os.path.lexists(root_in) or not root_in.is_dir():
        return {
            "schema": SCHEMA_SUMS,
            "root": root_in.name,
            "passed": False,
            "status": "SHA256SUMS_FAIL",
            "verified_files": 0,
            "n_errors": 1,
            "errors": ["ROOT_NOT_A_DIRECTORY"],
        }

    root = root_in.resolve()

    def _walk(cur: Path, prefix: str) -> None:
        for ent in sorted(os.scandir(cur), key=lambda e: e.name):
            rel = f"{prefix}/{ent.name}" if prefix else ent.name
            st = os.lstat(ent.path)
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                errors.append(f"SYMLINK_REJECTED: {rel}")
            elif stat.S_ISDIR(mode):
                _walk(Path(ent.path), rel)
            elif stat.S_ISREG(mode):
                if reject_hardlinks and st.st_nlink != 1:
                    errors.append(f"HARDLINK_REJECTED: {rel} st_nlink={st.st_nlink}")
                walked_files.add(rel)
            else:
                errors.append(f"NON_REGULAR_SPECIAL_FILE_REJECTED: {rel}")

    _walk(root, "")

    sp = root / sums_filename
    n_ok = 0
    hashed_rels: set[str] = set()
    if not os.path.lexists(sp) or not stat.S_ISREG(os.lstat(sp).st_mode):
        errors.append(f"MISSING_OR_INVALID_SUMS_FILE: {sums_filename}")
    else:
        utf8_ok = True
        try:
            sums_text = sp.read_bytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"INVALID_UTF8_SHA256SUMS: {exc}")
            sums_text = ""
            utf8_ok = False

        if utf8_ok:
            lines = [ln for ln in sums_text.split("\n") if ln.strip()]
            if not lines:
                errors.append("EMPTY_SHA256SUMS_REJECTED")
            for raw_ln in lines:
                ln = raw_ln[:-1] if raw_ln.endswith("\r") else raw_ln
                parts = ln.split("  ", 1)
                if len(parts) != 2:
                    errors.append(f"MALFORMED_SHA256SUMS_LINE: {ln[:80]}")
                    continue
                exp_h, rel = parts[0].strip(), parts[1].strip()
                if not _SHA_HEX_RE.match(exp_h):
                    errors.append(f"INVALID_SHA256_HEX: {rel}")
                    continue
                if rel in hashed_rels:
                    errors.append(f"DUPLICATE_ENTRY: {rel}")
                    continue
                cand = _validate_relative_path(rel, root)
                if cand is None:
                    errors.append(f"PATH_ESCAPE_REJECTED: {rel}")
                    continue
                cur_p = root
                bad = False
                for comp in Path(rel).parts:
                    cur_p = cur_p / comp
                    if not os.path.lexists(cur_p) or stat.S_ISLNK(os.lstat(cur_p).st_mode):
                        errors.append(f"MISSING_OR_SYMLINK_COMPONENT: {rel}")
                        bad = True
                        break
                if bad:
                    continue
                fst = os.lstat(cand)
                if not stat.S_ISREG(fst.st_mode) or (reject_hardlinks and fst.st_nlink != 1):
                    errors.append(f"NON_REGULAR_OR_HARDLINK_TARGET: {rel}")
                    continue
                hashed_rels.add(rel)
                if sha256_file(cand) != exp_h:
                    errors.append(f"SHA256_MISMATCH: {rel}")
                else:
                    n_ok += 1

            expected = walked_files - {sums_filename}
            if hashed_rels != expected:
                errors.append(
                    f"BIDIRECTIONAL_MISMATCH: unlisted={sorted(expected - hashed_rels)} extra={sorted(hashed_rels - expected)}"
                )

    passed = len(errors) == 0
    return {
        "schema": SCHEMA_SUMS,
        "root": root.name,
        "passed": passed,
        "status": "SHA256SUMS_OK" if passed else "SHA256SUMS_FAIL",
        "verified_files": n_ok,
        "n_errors": len(errors),
        "errors": errors,
    }
