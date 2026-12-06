# SPDX-License-Identifier: MIT
"""Zero-dependency pure-stdlib audit and hygiene suite for Atlas Omni and external Python projects."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from atlas_audit_hygiene.hashchain import (
    GENESIS_SHA256,
    append_jsonl_chain,
    compute_entry_hash,
    loads_strict_json,
    sha256_file,
    verify_jsonl_chain,
    verify_sha256sums,
)
from atlas_audit_hygiene.hygiene import (
    compile_leak_rules,
    scan_directory,
    scan_gzip_leaks,
    scan_text_leaks,
)
from atlas_audit_hygiene.isolated_runner import (
    run_strict_trace_coverage,
    run_zero_pyc,
    scan_pragma_exclusions,
)
from atlas_audit_hygiene.png_check import (
    audit_png,
    bounded_zlib_decompress,
    expected_idat_bytes,
)

__version__ = "0.1.0"

__all__ = [
    "GENESIS_SHA256",
    "__version__",
    "append_jsonl_chain",
    "audit_png",
    "bounded_zlib_decompress",
    "compile_leak_rules",
    "compute_entry_hash",
    "expected_idat_bytes",
    "loads_strict_json",
    "run_strict_trace_coverage",
    "run_zero_pyc",
    "scan_directory",
    "scan_gzip_leaks",
    "scan_pragma_exclusions",
    "scan_text_leaks",
    "sha256_file",
    "verify_jsonl_chain",
    "verify_sha256sums",
]
