# atlas-audit-hygiene

## What We Cannot Say

- **Event-horizon limit (`certifies_zero_unknowns: false`):** Passing every check in this repository does not certify the absence of undiscovered defects, unlisted leak patterns, hidden binary payloads, or out-of-scope failure modes.
- **No total leak-absence guarantee (`atlas_audit_hygiene/hygiene.py`):** `scan_directory` evaluates 11 built-in regex rules (plus caller-supplied `extra_rules`), skips `.git` by default, skips any file with a NUL byte (`0x00`) in its first 8,192 bytes as `skipped_binary` (including binary containers, PDFs, Office/SQLite files, executables, and UTF-16/UTF-32 text), and enforces scan ceilings of 16 MiB for plain text and 64 MiB for decompressed `.gz` streams. It cannot detect unlisted secret formats, encoded or obfuscated secrets, binary-embedded leaks, or non-US PII.
- **No TOCTOU protection or OS sandboxing (`hygiene.py`, `png_check.py`, `hashchain.py`, `isolated_runner.py`):** Pre-open `os.lstat()` guards block static symlinks, FIFOs, sockets, and device nodes, not concurrent file swaps between `lstat()` and `open()`. `python3 -I` isolates Python's `sys.path` and `PYTHON*` environment variables, not OS privileges, filesystem writes, or network access. `run_zero_pyc` detects new `.pyc`/`.pyo`/`__pycache__` files only inside watched directories (`check_dirs`, defaulting to `[script.parent, cwd]`).
- **No full PNG pixel or steganography audit (`atlas_audit_hygiene/png_check.py`):** `audit_png` does not verify scanline filter reconstruction, `PLTE` palette indices, visual image quality, pixel-level steganography, or hidden payloads inside allowed standard ancillary chunks (`iCCP`, `tIME`, `sPLT`, etc.). Input files are read into memory before parsing, and valid PNGs exceeding default decompression ceilings (64 MiB `IDAT`, 16 MiB text chunks) fail closed unless raised through the Python API.
- **No cryptographic authentication, external anchoring, or multi-writer locking (`atlas_audit_hygiene/hashchain.py`):** `verify_jsonl_chain` and `verify_sha256sums` verify local structural and SHA-256 consistency only. They do not verify digital signatures or external timestamps, cannot detect a complete rewrite from genesis by an actor with write access, rely on Python `json.dumps` canonicalization rather than cross-language RFC 8785 JCS, and `append_jsonl_chain` performs no file locking against concurrent writers.
- **No branch coverage or general exclusion detection (`atlas_audit_hygiene/isolated_runner.py`):** `scan_pragma_exclusions` matches only the comment substring `pragma: no cover` (case-insensitive), not other coverage-exclusion directives or dead-code patterns. `run_strict_trace_coverage` tracks executable statement lines in-process via stdlib `trace`, not branch coverage.
- **Unverified platforms and runtimes (`.github/workflows/ci.yml`):** CI tests only CPython `3.10`, `3.11`, and `3.12` on `ubuntu-latest` (Linux). Windows, macOS, CPython 3.13+, and non-CPython runtimes are unverified in CI, and filesystem checks rely on POSIX semantics (`st_nlink`, `/` relative paths rejecting `\`, FIFO/mode checks).

## What We Can Falsify

Each statement below applies strictly to the code shipped in this repository and carries a binary kill condition. Status labels record whether a counterexample has been observed, never unconditional truth.

1. **Zero third-party runtime dependencies (`pyproject.toml`, `atlas_audit_hygiene/*.py`)**
   - *Claim:* All modules under `atlas_audit_hygiene/` depend only on the Python standard library and sibling package modules (`dependencies = []`).
   - *Binary kill condition:* Any non-stdlib import appears in `atlas_audit_hygiene/*.py`, or `python3 -I tests/test_atlas_audit_hygiene.py -v` raises `ImportError` on bare CPython 3.10–3.12 with no third-party packages installed.
   - *Status:* `not yet falsified`.
2. **Fail-closed directory hygiene and non-blocking `os.lstat()` walk (`atlas_audit_hygiene/hygiene.py`)**
   - *Claim:* Under default flags, `scan_directory` and `cli.py scan` reject symlinks, FIFOs/sockets/special files, hardlinks (`st_nlink != 1`), `__pycache__`/`.pyc`/`.pyo` clutter, oversized plain-text (`> 16 MiB`) or `.gz` (`> 64 MiB`) files, and matches to the 11 built-in leak regexes across non-NUL-sniffed text files, `.gz` streams, and PNG metadata chunks without opening FIFOs or following symlinks.
   - *Binary kill condition:* `python3 -I atlas_audit_hygiene/cli.py scan <dir>` exits `0` or blocks on an unread FIFO / symlink-to-FIFO when `<dir>` contains any of those violating inputs.
   - *Status:* `not yet falsified`.
3. **Fail-closed PNG framing, bounded `zlib`, and metadata validation (`atlas_audit_hygiene/png_check.py`)**
   - *Claim:* Under default flags, `audit_png` and `cli.py png` reject missing/symlink/non-regular targets, invalid signatures, CRC-32 mismatches, invalid `IHDR` fields, missing `IDAT`/`IEND`, trailing bytes after `IEND`, non-interlaced or Adam7 scanline byte-length mismatches, `zlib` streams exceeding the byte cap, unknown/private chunks, and `tEXt`/`zTXt`/`iTXt`/`eXIf` metadata chunks.
   - *Binary kill condition:* `python3 -I atlas_audit_hygiene/cli.py png <file>` exits `0` on a fixture exhibiting any listed defect, trailing byte, banned metadata chunk, unknown chunk, or decompression cap breach.
   - *Status:* `not yet falsified`.
4. **Strict JSONL hash-chain and bidirectional `SHA256SUMS.txt` verification (`atlas_audit_hygiene/hashchain.py`)**
   - *Claim:* `verify_jsonl_chain` rejects `NaN`/`Infinity`/duplicate JSON keys, non-integer/boolean or discontinuous `seq`, mismatched `prev_sha256` or `row_sha256`, blank lines, and invalid UTF-8 while keeping `U+2028`/`U+2029` intact inside JSON strings; `verify_sha256sums` rejects digest mismatches, missing or unlisted files, duplicate entries, symlinks, hardlinks, and path-traversal escapes (`..`, absolute paths, `\`).
   - *Binary kill condition:* `cli.py chain-verify` or `cli.py sha256sums` exits `0` on any fixture violating those invariants.
   - *Status:* `not yet falsified`.
5. **Isolated zero-`.pyc` script execution and `# pragma: no cover` scan (`atlas_audit_hygiene/isolated_runner.py`, `cli.py`, `tests/test_atlas_audit_hygiene.py`)**
   - *Claim:* Direct execution via `python3 -I atlas_audit_hygiene/cli.py ...`, `python3 -I tests/test_atlas_audit_hygiene.py -v`, or `cli.py run-zero-pyc <script>` creates zero `.pyc`/`.pyo`/`__pycache__` artifacts inside watched directories without `-B`, and `cli.py pragmas` exits `2` on any `# pragma: no cover` comment, missing path, symlink, special file, non-`.py` file, or zero-file scan.
   - *Binary kill condition:* Any `.pyc`/`.pyo`/`__pycache__` entry is created inside watched directories during direct `python3 -I` execution, `run-zero-pyc` exits `0` despite watched bytecode creation or nonzero script exit, or `cli.py pragmas` exits `0` on an invalid path, zero-file input, or `# pragma: no cover` comment.
   - *Status:* `not yet falsified`.

## What We Cannot Falsify

The following are chosen human, packaging, and policy commitments quarantined from empirical verification; they carry **zero weight** inside any formal or empirical pass/fail verdict:

- **Licensing and dependency scope (`LICENSE`, `pyproject.toml`):** Shipping under the MIT License and restricting runtime dependencies to the Python standard library are governance and engineering-scope choices.
- **Default strictness rules and resource ceilings:** Rejecting hardlinks by default, banning PNG metadata and unknown chunks by default, skipping `.git` by default, selecting the 11 built-in regex patterns and default email allowlist (`example.{com,org,net}`, `users.noreply.github.com`, `noreply.anthropic.com`), choosing the 8,192-byte NUL-sniff window and 16 MiB / 64 MiB caps, disallowing `# pragma: no cover`, and defaulting `run_strict_trace_coverage` to a `90.0%` line threshold are operational policy choices rather than empirically derived optima.
- **Prior-art and open-question pointers:** Linking to `nulspec.com/questions` and Minimal Viable Corpus v1.1 in the footer is an open invitation for counterexamples and prior art, not an empirical claim.

## Overview

Zero-dependency, pure-stdlib Python 3.10+ audit and repository hygiene toolkit (MIT licensed).

Provides four self-contained verification primitives that run under isolated bare `python3 -I` with zero third-party packages and zero `.pyc` bytecode emission on direct script execution:

1. **Regex leak & filesystem hygiene scanner (`atlas_audit_hygiene.hygiene`)** — Non-blocking `os.lstat()` walk (skipping `.git` by default) rejecting symlinks, named pipes (FIFOs), sockets, hardlinks (`st_nlink > 1`), and `__pycache__`/`.pyc` clutter; sniffs the first 8,192 bytes for NUL to separate binaries from text, then scans non-binary regular files (regardless of extension, including `.pem`, `id_rsa`, `.js`, `.rs`, `.ipynb`, `.sql`, `.html`, extensionless files; capped at 16 MiB), `.gz` archives (capped at 64 MiB decompressed), and PNG metadata chunks against 11 built-in regex rules for unix/Windows user home paths, raw NVIDIA GPU UUIDs, private keys, API tokens, Tailscale/CGNAT addresses, and email/SSN PII, reporting binary skips separately.
2. **PNG integrity & metadata checker (`atlas_audit_hygiene.png_check`)** — Non-blocking `os.lstat()` guarded binary parser verifying PNG signature, chunk CRC-32 checksums, `IHDR` dimensions/encoding, `IDAT` presence and bounded `zlib` scanline decompression (both non-interlaced and Adam7 interlaced; default 64 MiB IDAT and 16 MiB text caps), zero trailing bytes after `IEND`, zero unknown/private ancillary chunks, and zero banned metadata chunks (`tEXt`, `zTXt`, `iTXt`, `eXIf`).
3. **Strict append-only JSONL hash-chain & `SHA256SUMS` verifier (`atlas_audit_hygiene.hashchain`)** — Strict RFC-8259 JSON parser (rejecting `NaN`, `Infinity`, and duplicate keys), ASCII-safe SHA-256 hash-chained JSONL appender and LF-strict verifier (`seq`, `prev_sha256`, `row_sha256`, escaping `U+2028`/`U+2029` on append, splitting strictly on ASCII LF, and inserting a leading LF when appending to a non-empty file missing a trailing newline), and bidirectional `SHA256SUMS.txt` containment verifier.
4. **Bare `python3 -I` zero-`.pyc` runner (`atlas_audit_hygiene.isolated_runner`)** — Executes Python scripts or `unittest` suites under `python3 -I` (without requiring `-B`) with `sys.dont_write_bytecode = True`, asserting zero new `.pyc`/`.pyo`/`__pycache__` creation inside watched directories (exercised by tests on both writable and `0555`/`0444` read-only directories), plus a fail-closed tokenize `# pragma: no cover` scanner and stdlib `trace` coverage helper.

## 5-Line CLI Quickstart

```sh
python3 -I atlas_audit_hygiene/cli.py scan .
python3 -I atlas_audit_hygiene/cli.py png charts/figure.png --min-width 1200 --min-height 800
python3 -I atlas_audit_hygiene/cli.py chain-verify ledger/events.jsonl
python3 -I atlas_audit_hygiene/cli.py sha256sums dist/release_bundle
python3 -I atlas_audit_hygiene/cli.py run-zero-pyc tests/test_atlas_audit_hygiene.py
```

Exit code is `0` on pass, `2` on detected violations or CLI argument errors, and nonzero on uncaught runtime errors (such as timeouts or permission errors).

## 5-Line GitHub Actions Snippet

```yaml
- name: Run zero-dep audit hygiene gate
  run: |
    python3 -I atlas_audit_hygiene/cli.py scan .
    python3 -I atlas_audit_hygiene/cli.py pragmas atlas_audit_hygiene tests
    python3 -I atlas_audit_hygiene/cli.py run-zero-pyc tests/test_atlas_audit_hygiene.py
```

## Python API

```python
from atlas_audit_hygiene import (
    append_jsonl_chain,
    audit_png,
    run_zero_pyc,
    scan_directory,
    verify_jsonl_chain,
)
```

Custom leak rules and allowlists are supported directly:

```python
report = scan_directory(
    "artifacts/",
    extra_rules=[("internal_tag", r"INTERNAL-[0-9]{4}")],
    allow_patterns=[r"example\.org"],
)
```

## Running Tests

```sh
python3 -I tests/test_atlas_audit_hygiene.py -v
```

Note: direct script execution (`python3 -I atlas_audit_hygiene/cli.py ...` and `python3 -I tests/test_atlas_audit_hygiene.py`) runs from an uninstalled checkout with zero `.pyc` creation. Invoking via `-m` (`python3 -I -B -m atlas_audit_hygiene` or `python3 -B -m unittest discover -s tests`) requires `-B` so CPython does not write module `__pycache__` before module code runs (and an installed package when combining `-I -m`).

## License

MIT — see [LICENSE](LICENSE).

---

*Open frontier questions & prior-art calls: [nulspec.com/questions](https://nulspec.com/questions/) · Minimal Viable Corpus v1.1 (`btih:6bb952396faccd6d30d9b3e5b76d51b30582cc0b`) — pointers to earlier work or concrete counterexamples are welcome.*
