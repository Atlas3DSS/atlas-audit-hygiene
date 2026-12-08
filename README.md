# atlas-audit-hygiene

Zero-dependency, pure-stdlib Python 3.10+ audit and repository hygiene toolkit (MIT licensed).

Provides four self-contained verification primitives that run under isolated bare `python3 -I` with zero third-party packages and zero `.pyc` bytecode emission:

1. **Zero-leak & filesystem hygiene scanner (`atlas_audit_hygiene.hygiene`)** — Non-blocking `os.lstat()` walk rejecting symlinks, named pipes (FIFOs), sockets, hardlinks (`st_nlink > 1`), and `__pycache__`/`.pyc` clutter; scans every non-binary regular file (regardless of extension, including `.pem`, `id_rsa`, `.js`, `.rs`, `.ipynb`, `.sql`, `.html`, extensionless files), `.gz` archives, and PNG metadata chunks for unix/Windows user home paths, raw NVIDIA GPU UUIDs, private keys, API tokens, Tailscale/CGNAT addresses, and email/SSN PII, reporting binary skips separately.
2. **PNG integrity & metadata checker (`atlas_audit_hygiene.png_check`)** — Non-blocking `os.lstat()` guarded binary parser verifying PNG signature, chunk CRC-32 checksums, `IHDR` dimensions/encoding, `IDAT` presence and bounded `zlib` scanline decompression (both non-interlaced and Adam7 interlaced), strictly zero trailing bytes after `IEND`, zero unknown/private ancillary chunks, and zero banned metadata chunks (`tEXt`, `zTXt`, `iTXt`, `eXIf`).
3. **Strict append-only JSONL hash-chain & `SHA256SUMS` verifier (`atlas_audit_hygiene.hashchain`)** — Strict RFC-8259 JSON parser (rejecting `NaN`, `Infinity`, and duplicate keys), ASCII-safe SHA-256 hash-chained JSONL appender and LF-strict verifier (`seq`, `prev_sha256`, `row_sha256`, safe for `U+2028`/`U+2029` and missing trailing newlines), and bidirectional `SHA256SUMS.txt` containment verifier.
4. **Bare `python3 -I` zero-`.pyc` runner (`atlas_audit_hygiene.isolated_runner`)** — Executes Python scripts or `unittest` suites under `python3 -I` (without requiring `-B`) with `sys.dont_write_bytecode = True`, asserting zero `.pyc`/`__pycache__` creation on writable and `0555`/`0444` read-only directories, plus a fail-closed tokenize `# pragma: no cover` scanner and stdlib `trace` coverage helper.

## 5-Line CLI Quickstart

```sh
python3 -I atlas_audit_hygiene/cli.py scan .
python3 -I atlas_audit_hygiene/cli.py png charts/figure.png --min-width 1200 --min-height 800
python3 -I atlas_audit_hygiene/cli.py chain-verify ledger/events.jsonl
python3 -I atlas_audit_hygiene/cli.py sha256sums dist/release_bundle
python3 -I atlas_audit_hygiene/cli.py run-zero-pyc tests/test_atlas_audit_hygiene.py
```

Exit code is `0` strictly on pass and `2` fail-closed on any violation.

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

Note: direct script execution (`python3 -I atlas_audit_hygiene/cli.py ...` and `python3 -I tests/test_atlas_audit_hygiene.py`) runs from an uninstalled checkout with strictly zero `.pyc` creation. Invoking via `-m` (`python3 -I -B -m atlas_audit_hygiene` or `python3 -B -m unittest discover -s tests`) requires `-B` so CPython does not write module `__pycache__` before module code runs (and an installed package when combining `-I -m`).

## License

MIT — see [LICENSE](LICENSE).

---

*Open frontier questions & prior-art calls: [nulspec.com/questions](https://nulspec.com/questions/) · Minimal Viable Corpus v1.1 (`btih:6bb952396faccd6d30d9b3e5b76d51b30582cc0b`) — pointers to earlier work or concrete counterexamples are welcome.*
