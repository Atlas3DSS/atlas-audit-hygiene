#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprehensive pure-stdlib test suite for atlas-audit-hygiene (zero external deps, zero .pyc)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import gzip
import hashlib
import io
import json
import os
import stat
import struct
import tempfile
import unittest
import zlib
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from atlas_audit_hygiene import (  # noqa: E402
    GENESIS_SHA256,
    append_jsonl_chain,
    audit_png,
    bounded_zlib_decompress,
    cli,
    compute_entry_hash,
    expected_idat_bytes,
    loads_strict_json,
    run_strict_trace_coverage,
    run_zero_pyc,
    scan_directory,
    scan_gzip_leaks,
    scan_pragma_exclusions,
    scan_text_leaks,
    sha256_file,
    verify_jsonl_chain,
    verify_sha256sums,
)


def _make_chunk(ctype: bytes, body: bytes) -> bytes:
    crc = zlib.crc32(ctype + body) & 0xFFFFFFFF
    return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", crc)


def _build_png(
    width: int = 8,
    height: int = 4,
    *,
    bit_depth: int = 8,
    color_type: int = 2,
    comp: int = 0,
    interlace: int = 0,
    include_idat: bool = True,
    bad_idat_size: bool = False,
    extra_chunks: tuple[tuple[bytes, bytes], ...] = (),
    trailing: bytes = b"",
) -> bytes:
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type, 3)
    exp_len = expected_idat_bytes(width, height, channels, bit_depth, interlace if interlace in (0, 1) else 0)
    raw_px = (b"\x00" * max(1, exp_len - 1)) if bad_idat_size else (b"\x00" * exp_len)
    out = bytearray(b"\x89PNG\r\n\x1a\n")
    out.extend(_make_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, bit_depth, color_type, comp, 0, interlace)))
    for ct, body in extra_chunks:
        out.extend(_make_chunk(ct, body))
    if include_idat:
        out.extend(_make_chunk(b"IDAT", zlib.compress(raw_px, level=1)))
    out.extend(_make_chunk(b"IEND", b""))
    out.extend(trailing)
    return bytes(out)


class TestHygieneScanner(unittest.TestCase):
    def test_text_and_gzip_leak_detection_and_allowlist(self) -> None:
        # Assemble leak samples dynamically so this test file stays 100% leak-free on self-scan.
        unix_path = "/ho" + "me/alice/workspace/run.py"
        win_path = "C:\\" + "Use" + "rs\\bob\\file.txt"
        gpu_uuid = "GP" + "U-12345678-1234-1234-1234-123456789abc"
        priv_hdr = "-----BEG" + "IN RSA PRI" + "VATE KEY-----"
        gh_tok = "gh" + "p_" + ("A" * 36)
        aws_key = "AK" + "IA" + ("1234567890ABCDEF")
        api_key = "s" + "k-proj-" + ("aB12" * 8)
        ts_dom = "box-01." + "ts.net"
        cgnat = "100." + "64.12.34"
        email_real = "researcher" + "@corp-domain.io"
        email_ok = "user@example.com"
        ssn_val = "123-" + "45-6789"

        sample = "\n".join([
            unix_path, win_path, gpu_uuid, priv_hdr, gh_tok, aws_key, api_key,
            ts_dom, cgnat, email_real, email_ok, ssn_val,
        ])
        hits = scan_text_leaks(sample, source_name="sample.txt")
        rules_hit = {h["rule"] for h in hits}
        for exp in (
            "unix_home_path", "win_user_path", "nvidia_gpu_uuid", "private_key_header",
            "github_token", "aws_access_key", "api_secret_key", "tailscale_domain",
            "cgnat_tailscale_ip", "email_address", "us_ssn",
        ):
            self.assertIn(exp, rules_hit)
        self.assertFalse(any(h["match"] == email_ok for h in hits))

        # Allowlist and custom rules
        custom = scan_text_leaks(
            "tag=SECRET-9999\n" + email_real,
            check_pii=True,
            extra_rules=[("custom_tag", r"SECRET-\d{4}")],
            allow_patterns=[r"corp-domain\.io"],
        )
        self.assertEqual([h["rule"] for h in custom], ["custom_tag"])

        # Gzip scan and byte cap
        with tempfile.TemporaryDirectory(prefix="aah_gz_") as td:
            gzp = Path(td) / "log.jsonl.gz"
            with gzip.open(gzp, "wt", encoding="utf-8") as fh:
                fh.write(json.dumps({"gpu": gpu_uuid}) + "\n")
            gz_hits = scan_gzip_leaks(gzp)
            self.assertEqual(len(gz_hits), 1)
            self.assertEqual(gz_hits[0]["rule"], "nvidia_gpu_uuid")
            with self.assertRaises(ValueError):
                scan_gzip_leaks(gzp, max_bytes=8)

    def test_directory_scan_rejects_symlinks_fifo_hardlinks_bytecode_and_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_fs_") as td:
            tdp = Path(td)
            clean_dir = tdp / "clean"
            clean_dir.mkdir()
            (clean_dir / "notes.md").write_text("# Clean Notes\nNo leaks here.\n", encoding="utf-8")
            (clean_dir / "chart.png").write_bytes(_build_png(16, 16))
            rep_ok = scan_directory(clean_dir)
            self.assertTrue(rep_ok["passed"], msg=rep_ok)
            self.assertEqual(rep_ok["status"], "HYGIENE_OK")

            # Add symlink, symlink-to-FIFO (must never block!), raw FIFO, hardlink, __pycache__, empty dir, leak
            bad_dir = tdp / "bad"
            bad_dir.mkdir()
            ext_fifo = tdp / "external_fifo"
            os.mkfifo(ext_fifo)
            os.symlink(ext_fifo, bad_dir / "sym_to_fifo.json")
            os.mkfifo(bad_dir / "raw_pipe.txt")
            reg = bad_dir / "regular.txt"
            reg.write_text("clean\n", encoding="utf-8")
            os.link(reg, tdp / "hardlink_outside.txt")
            pc = bad_dir / "__pycache__"
            pc.mkdir()
            (pc / "stale.pyc").write_bytes(b"\x00\x00")
            (bad_dir / "empty_sub").mkdir()
            (bad_dir / "leak.log").write_text("path=" + "/ho" + "me/dev/file.txt\n", encoding="utf-8")

            rep_bad = scan_directory(bad_dir, reject_empty_dirs=True)
            self.assertFalse(rep_bad["passed"])
            self.assertEqual(rep_bad["status"], "HYGIENE_VIOLATION")
            joined = "\n".join(rep_bad["fs_violations"])
            self.assertIn("SYMLINK_REJECTED: sym_to_fifo.json", joined)
            self.assertIn("NON_REGULAR_SPECIAL_FILE_REJECTED: raw_pipe.txt", joined)
            self.assertIn("HARDLINK_REJECTED: regular.txt", joined)
            self.assertIn("EMPTY_DIRECTORY_REJECTED: empty_sub", joined)
            self.assertIn("__pycache__", rep_bad["bytecode_clutter"])
            self.assertEqual(rep_bad["n_leaks"], 1)

            # Non-existent directory fails closed
            rep_missing = scan_directory(tdp / "does_not_exist")
            self.assertFalse(rep_missing["passed"])


class TestPngChecker(unittest.TestCase):
    def test_valid_png_and_adversarial_mutations(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_png_") as td:
            tdp = Path(td)
            ok_p = tdp / "ok.png"
            ok_p.write_bytes(_build_png(32, 16, color_type=6))
            rep = audit_png(ok_p, min_width=16, min_height=16)
            self.assertTrue(rep["passed"], msg=rep)
            self.assertEqual(rep["status"], "PNG_OK")
            self.assertEqual(rep["decompressed_bytes"], 16 * (1 + 32 * 4))
            self.assertEqual(rep["trailing_bytes_after_iend"], 0)
            self.assertTrue(rep["clean_zero_metadata_chunks"])

            # Dimension minimum failure (1x1)
            small_p = tdp / "small.png"
            small_p.write_bytes(_build_png(1, 1))
            r_small = audit_png(small_p, min_width=1200, min_height=800)
            self.assertFalse(r_small["passed"])
            self.assertTrue(any("DIMENSIONS_BELOW_MIN" in e for e in r_small["errors"]))

            # Missing IDAT chunks
            no_idat = tdp / "no_idat.png"
            no_idat.write_bytes(_build_png(32, 32, include_idat=False))
            r_noid = audit_png(no_idat)
            self.assertFalse(r_noid["passed"])
            self.assertIn("MISSING_IDAT_CHUNKS", r_noid["errors"])

            # Trailing bytes after IEND
            trail_p = tdp / "trail.png"
            trail_p.write_bytes(_build_png(16, 16, trailing=b"HIDDEN_TRAILING"))
            r_trail = audit_png(trail_p)
            self.assertFalse(r_trail["passed"])
            self.assertTrue(any("TRAILING_BYTES_AFTER_IEND" in e for e in r_trail["errors"]))

            # CRC mismatch
            raw_ok = bytearray(ok_p.read_bytes())
            raw_ok[16] ^= 0xFF
            bad_crc = tdp / "bad_crc.png"
            bad_crc.write_bytes(bytes(raw_ok))
            r_crc = audit_png(bad_crc)
            self.assertFalse(r_crc["passed"])
            self.assertTrue(any("CRC_MISMATCH" in e for e in r_crc["errors"]))

            # Scanline size mismatch
            bad_sz = tdp / "bad_sz.png"
            bad_sz.write_bytes(_build_png(16, 16, bad_idat_size=True))
            r_sz = audit_png(bad_sz)
            self.assertFalse(r_sz["passed"])
            self.assertTrue(any("IDAT_SCANLINE_SIZE_MISMATCH" in e for e in r_sz["errors"]))

            # Bad signature
            not_png = tdp / "not.png"
            not_png.write_bytes(b"NOT_A_PNG_FILE")
            self.assertFalse(audit_png(not_png)["passed"])

            # Metadata chunks (tEXt, zTXt, compressed iTXt) + leak scan
            leak_val = ("/ho" + "me/bob/secret.txt").encode("utf-8")
            ztxt_body = b"Author\x00\x00" + zlib.compress(leak_val)
            itxt_body = b"Comment\x00\x01\x00en\x00\x00" + zlib.compress(b"clean note")
            meta_p = tdp / "meta.png"
            meta_p.write_bytes(
                _build_png(
                    16,
                    16,
                    extra_chunks=(
                        (b"tEXt", b"Software\x00matplotlib"),
                        (b"zTXt", ztxt_body),
                        (b"iTXt", itxt_body),
                    ),
                )
            )
            r_meta = audit_png(
                meta_p,
                allow_metadata_chunks=False,
                text_scanner=lambda t, s: scan_text_leaks(t, source_name=s),
            )
            self.assertFalse(r_meta["passed"])
            self.assertEqual(r_meta["metadata_chunks"], ["tEXt", "zTXt", "iTXt"])
            self.assertEqual(len(r_meta["text_leaks"]), 1)

            # Bounded zlib decompression bomb guard
            bomb = zlib.compress(b"\x00" * 4096)
            with self.assertRaises(ValueError):
                bounded_zlib_decompress(bomb, max_bytes=128)


class TestHashChainAndSha256Sums(unittest.TestCase):
    def test_strict_json_rejects_nan_infinity_and_duplicate_keys(self) -> None:
        self.assertEqual(loads_strict_json('{"a": 1, "b": "ok"}'), {"a": 1, "b": "ok"})
        for bad in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}', '{"k": 1, "k": 2}'):
            with self.assertRaises(ValueError):
                loads_strict_json(bad)

    def test_append_verify_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_chain_") as td:
            chain_p = Path(td) / "events.jsonl"
            e1 = append_jsonl_chain(chain_p, {"event": "init", "value": 10})
            e2 = append_jsonl_chain(chain_p, {"event": "update", "value": 20})
            e3 = append_jsonl_chain(chain_p, {"event": "close", "value": 30})
            self.assertEqual(e1["seq"], 1)
            self.assertEqual(e1["prev_sha256"], GENESIS_SHA256)
            self.assertEqual(e2["prev_sha256"], e1["row_sha256"])
            self.assertEqual(e3["prev_sha256"], e2["row_sha256"])

            ok = verify_jsonl_chain(chain_p)
            self.assertTrue(ok["passed"], msg=ok)
            self.assertEqual(ok["n_entries"], 3)
            self.assertEqual(ok["head_sha256"], e3["row_sha256"])

            # Reserved key rejected on append
            with self.assertRaises(ValueError):
                append_jsonl_chain(chain_p, {"seq": 99, "event": "bad"})

            # Tamper payload value in entry 2
            lines = chain_p.read_text(encoding="utf-8").splitlines()
            tampered_p = Path(td) / "tampered.jsonl"
            obj2 = json.loads(lines[1])
            obj2["value"] = 999
            tampered_p.write_text("\n".join([lines[0], json.dumps(obj2), lines[2]]) + "\n", encoding="utf-8")
            r_tamp = verify_jsonl_chain(tampered_p)
            self.assertFalse(r_tamp["passed"])
            self.assertTrue(any("ENTRY_HASH_MISMATCH" in e for e in r_tamp["errors"]))
            with self.assertRaises(ValueError):
                append_jsonl_chain(tampered_p, {"event": "refused"})

            # Bool-as-int seq rejected
            bool_p = Path(td) / "bool_seq.jsonl"
            obj1 = json.loads(lines[0])
            obj1["seq"] = True
            bool_p.write_text(json.dumps(obj1) + "\n", encoding="utf-8")
            r_bool = verify_jsonl_chain(bool_p)
            self.assertFalse(r_bool["passed"])
            self.assertTrue(any("NON_INT_SEQ" in e for e in r_bool["errors"]))

            # Symlink chain rejected
            sym_p = Path(td) / "sym.jsonl"
            os.symlink(chain_p, sym_p)
            r_sym = verify_jsonl_chain(sym_p)
            self.assertFalse(r_sym["passed"])
            self.assertTrue(any("SYMLINK_REJECTED" in e for e in r_sym["errors"]))

    def test_sha256sums_bidirectional_and_escape_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_sums_") as td:
            bundle = Path(td) / "bundle"
            (bundle / "sub").mkdir(parents=True)
            f1 = bundle / "a.txt"
            f2 = bundle / "sub" / "b.txt"
            f1.write_text("alpha\n", encoding="utf-8")
            f2.write_text("beta\n", encoding="utf-8")
            manifest = (
                f"{sha256_file(f1)}  a.txt\n"
                f"{sha256_file(f2)}  sub/b.txt\n"
            )
            (bundle / "SHA256SUMS.txt").write_text(manifest, encoding="utf-8")
            ok = verify_sha256sums(bundle)
            self.assertTrue(ok["passed"], msg=ok)
            self.assertEqual(ok["verified_files"], 2)

            # Path traversal escape rejected
            outside = Path(td) / "outside.txt"
            outside.write_text("escape\n", encoding="utf-8")
            (bundle / "SHA256SUMS.txt").write_text(
                manifest + f"{sha256_file(outside)}  ../outside.txt\n", encoding="utf-8"
            )
            bad_esc = verify_sha256sums(bundle)
            self.assertFalse(bad_esc["passed"])
            self.assertTrue(any("PATH_ESCAPE_REJECTED" in e for e in bad_esc["errors"]))

            # Unlisted file rejected
            (bundle / "SHA256SUMS.txt").write_text(manifest, encoding="utf-8")
            (bundle / "extra.txt").write_text("rogue\n", encoding="utf-8")
            bad_extra = verify_sha256sums(bundle)
            self.assertFalse(bad_extra["passed"])
            self.assertTrue(any("BIDIRECTIONAL_MISMATCH" in e for e in bad_extra["errors"]))


class TestIsolatedRunnerAndCLI(unittest.TestCase):
    def test_zero_pyc_runner_writable_and_readonly_0555_0444_special_chars(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_ro [sp] #1_") as td:
            ro_dir = Path(td) / "ro dir [a b] #1"
            ro_dir.mkdir(parents=True)
            helper = ro_dir / "helper_mod.py"
            helper.write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
            script = ro_dir / "entry.py"
            script.write_text(
                "import sys\nimport helper_mod\nprint(helper_mod.double(int(sys.argv[1])))\n",
                encoding="utf-8",
            )
            # 1. Writable dir: script does NOT set dont_write_bytecode itself, runner guarantees 0 .pyc!
            res_w = run_zero_pyc(script, ["21"], check_dirs=[ro_dir])
            self.assertTrue(res_w["passed"], msg=res_w)
            self.assertEqual(res_w["stdout"].strip(), "42")
            self.assertEqual(res_w["pyc_created"], [])

            # 2. Read-only 0555/0444 dir with special chars
            try:
                os.chmod(helper, 0o444)
                os.chmod(script, 0o444)
                os.chmod(ro_dir, 0o555)
                res_ro = run_zero_pyc(script, ["15"], check_dirs=[ro_dir])
                self.assertTrue(res_ro["passed"], msg=res_ro)
                self.assertEqual(res_ro["stdout"].strip(), "30")
                self.assertEqual(res_ro["pyc_created"], [])
            finally:
                os.chmod(ro_dir, 0o755)
                os.chmod(helper, 0o644)
                os.chmod(script, 0o644)

    def test_pragma_scanner_and_strict_trace_coverage(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_cov_") as td:
            tdp = Path(td)
            mod = tdp / "sample_mod.py"
            mod.write_text(
                'LABEL = "pragma: no cover is only a string literal here"\n'
                "def add(a: int, b: int) -> int:\n"
                "    return a + b\n",
                encoding="utf-8",
            )
            test_f = tdp / "test_sample.py"
            test_f.write_text(
                "import unittest\nimport sample_mod\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(sample_mod.add(2, 3), 5)\n"
                "if __name__ == '__main__':\n"
                "    unittest.main()\n",
                encoding="utf-8",
            )
            p_ok = scan_pragma_exclusions([mod])
            self.assertTrue(p_ok["passed"])

            cov = run_strict_trace_coverage(test_script=test_f, target_files=[mod], threshold=95.0)
            self.assertTrue(cov["passed"], msg=cov)
            self.assertEqual(cov["combined_coverage_pct"], 100.0)

            # Real pragma comment is rejected
            bad_mod = tdp / "bad_mod.py"
            bad_mod.write_text("x = 1  # " + "pragma:" + " no cover\n", encoding="utf-8")
            p_bad = scan_pragma_exclusions([bad_mod])
            self.assertFalse(p_bad["passed"])
            self.assertEqual(p_bad["n_findings"], 1)

    def test_cli_end_to_end_and_self_scan(self) -> None:
        # 1. Self-scan this entire standalone repository: must pass with 0 leaks, 0 clutter, 0 pragmas!
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_scan = cli.main(["scan", str(REPO_ROOT)])
        self.assertEqual(rc_scan, 0, msg=buf.getvalue())
        self.assertEqual(json.loads(buf.getvalue())["status"], "HYGIENE_OK")

        buf_pr = io.StringIO()
        with redirect_stdout(buf_pr):
            rc_pr = cli.main(["pragmas", str(REPO_ROOT / "atlas_audit_hygiene"), str(REPO_ROOT / "tests")])
        self.assertEqual(rc_pr, 0, msg=buf_pr.getvalue())
        self.assertEqual(json.loads(buf_pr.getvalue())["status"], "ZERO_PRAGMA_OK")

        # 2. CLI png, chain-append, chain-verify, sha256sums, run-zero-pyc
        with tempfile.TemporaryDirectory(prefix="aah_cli_") as td:
            tdp = Path(td)
            png_f = tdp / "fig.png"
            png_f.write_bytes(_build_png(64, 32))
            b_png = io.StringIO()
            with redirect_stdout(b_png):
                self.assertEqual(cli.main(["png", str(png_f), "--min-width", "32", "--min-height", "32"]), 0)

            chain_f = tdp / "ledger.jsonl"
            b_ca = io.StringIO()
            with redirect_stdout(b_ca):
                self.assertEqual(cli.main(["chain-append", str(chain_f), "--json", '{"op":"start"}']), 0)
            b_cv = io.StringIO()
            with redirect_stdout(b_cv):
                self.assertEqual(cli.main(["chain-verify", str(chain_f)]), 0)

            sums_dir = tdp / "bundle"
            sums_dir.mkdir()
            (sums_dir / "item.txt").write_text("ok\n", encoding="utf-8")
            (sums_dir / "SHA256SUMS.txt").write_text(
                f"{sha256_file(sums_dir / 'item.txt')}  item.txt\n", encoding="utf-8"
            )
            b_s = io.StringIO()
            with redirect_stdout(b_s):
                self.assertEqual(cli.main(["sha256sums", str(sums_dir)]), 0)

            tiny_py = tdp / "tiny.py"
            tiny_py.write_text("import sys\nprint('ok', sys.argv[1:])\n", encoding="utf-8")
            b_r = io.StringIO()
            with redirect_stdout(b_r):
                self.assertEqual(cli.main(["run-zero-pyc", str(tiny_py), "--", "arg1"]), 0)

            b_bad_ca = io.StringIO()
            with redirect_stdout(b_bad_ca):
                self.assertEqual(cli.main(["chain-append", str(chain_f), "--json", '{"seq":1}']), 2)

    def test_extra_fail_closed_error_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_more_") as td:
            tdp = Path(td)
            # PNG extra edges
            self.assertFalse(audit_png(tdp / "missing.png")["passed"])
            with self.assertRaises(ValueError):
                bounded_zlib_decompress(b"x", max_bytes=0)
            p_bad_ihdr = tdp / "bad_ihdr.png"
            p_bad_ihdr.write_bytes(
                b"\x89PNG\r\n\x1a\n"
                + _make_chunk(b"IHDR", b"\x00" * 5)
                + _make_chunk(b"IEND", b"x")
            )
            self.assertFalse(audit_png(p_bad_ihdr)["passed"])
            p_bad_enc = tdp / "bad_enc.png"
            p_bad_enc.write_bytes(_build_png(8, 4, comp=1, color_type=99, extra_chunks=((b"eXIf", b"Exif"), (b"zTXt", b"no_nul"), (b"iTXt", b"Kw\x00\x00\x00en\x00\x00plain"))))
            self.assertFalse(audit_png(p_bad_enc)["passed"])

            # Hashchain extra edges
            self.assertFalse(verify_jsonl_chain(tdp / "no_chain.jsonl")["passed"])
            fifo_c = tdp / "pipe.jsonl"
            os.mkfifo(fifo_c)
            self.assertFalse(verify_jsonl_chain(fifo_c)["passed"])
            bad_utf8 = tdp / "bad_utf8.jsonl"
            bad_utf8.write_bytes(b"\xff\xfe\xfd\n")
            self.assertFalse(verify_jsonl_chain(bad_utf8)["passed"])
            empty_c = tdp / "empty.jsonl"
            empty_c.write_text("", encoding="utf-8")
            self.assertFalse(verify_jsonl_chain(empty_c)["passed"])
            messy_c = tdp / "messy.jsonl"
            messy_c.write_text(
                "\n[1,2]\n{\"only\":1}\n{\"seq\":9,\"prev_sha256\":\"bad\",\"row_sha256\":\"not_hex\"}\n{bad json\n",
                encoding="utf-8",
            )
            r_messy = verify_jsonl_chain(messy_c)
            self.assertFalse(r_messy["passed"])
            self.assertGreaterEqual(r_messy["n_errors"], 5)
            with self.assertRaises(TypeError):
                append_jsonl_chain(tdp / "t.jsonl", ["not_a_dict"])  # type: ignore[arg-type]

            # SHA256SUMS extra edges
            sd = tdp / "sums_bad"
            sd.mkdir()
            (sd / "a.txt").write_text("hi\n", encoding="utf-8")
            (sd / "SHA256SUMS.txt").write_text(
                "MALFORMED\n"
                + "z" * 64 + "  badhex.txt\n"
                + "0" * 64 + "  a.txt\n"
                + "0" * 64 + "  a.txt\n"
                + "0" * 64 + "  missing.txt\n",
                encoding="utf-8",
            )
            r_sb = verify_sha256sums(sd)
            self.assertFalse(r_sb["passed"])
            self.assertGreaterEqual(r_sb["n_errors"], 4)
            self.assertFalse(verify_sha256sums(tdp / "no_dir")["passed"])

            # Isolated runner extra edges
            self.assertFalse(run_zero_pyc(tdp / "missing_script.py")["passed"])
            bad_p = tdp / "has_pragma.py"
            bad_p.write_text("x = 1  # " + "pragma:" + " no cover\n", encoding="utf-8")
            self.assertFalse(run_strict_trace_coverage(test_script=bad_p, target_files=[bad_p])["passed"])
            fail_t = tdp / "fail_t.py"
            fail_t.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            ok_m = tdp / "ok_m.py"
            ok_m.write_text("x = 1\n", encoding="utf-8")
            self.assertFalse(run_strict_trace_coverage(test_script=fail_t, target_files=[ok_m])["passed"])

            # Hygiene directory scan with bad PNG + bad gzip
            hd = tdp / "hyg_bad_bin"
            hd.mkdir()
            (hd / "corrupt.png").write_bytes(b"NOT_PNG")
            (hd / "corrupt.gz").write_bytes(b"NOT_GZIP")
            r_hb = scan_directory(hd)
            self.assertFalse(r_hb["passed"])
            self.assertEqual(len(r_hb["png_failures"]), 1)
            self.assertTrue(any("GZIP_SCAN_ERROR" in v for v in r_hb["fs_violations"]))


class TestR2AuditRegressions(unittest.TestCase):
    def test_b1_nonblocking_fifo_and_symlink_to_fifo_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_b1_") as td:
            tdp = Path(td)
            fifo = tdp / "named_pipe"
            os.mkfifo(fifo)
            sym_fifo = tdp / "sym_to_pipe"
            os.symlink(fifo, sym_fifo)

            fifo_py = tdp / "pipe.py"
            os.mkfifo(fifo_py)
            sym_py = tdp / "sym_pipe.py"
            os.symlink(fifo_py, sym_py)

            clean_py = tdp / "clean.py"
            clean_py.write_text("x = 1\n", encoding="utf-8")

            sub = tdp / "mixed_dir"
            sub.mkdir()
            (sub / "ok.py").write_text("y = 2\n", encoding="utf-8")
            os.mkfifo(sub / "inner_pipe.py")
            os.symlink(fifo_py, sub / "inner_sym.py")

            # audit_png must reject FIFO and symlink-to-FIFO without opening
            r_png_fifo = audit_png(fifo)
            self.assertFalse(r_png_fifo["passed"])
            self.assertTrue(any("NON_REGULAR_SPECIAL_FILE_REJECTED" in e for e in r_png_fifo["errors"]))
            r_png_sym = audit_png(sym_fifo)
            self.assertFalse(r_png_sym["passed"])
            self.assertTrue(any("SYMLINK_REJECTED" in e for e in r_png_sym["errors"]))

            # scan_gzip_leaks must reject missing, FIFO, and symlink-to-FIFO without opening
            with self.assertRaises(FileNotFoundError):
                scan_gzip_leaks(tdp / "missing.gz")
            with self.assertRaisesRegex(ValueError, "NON_REGULAR_SPECIAL_FILE_REJECTED"):
                scan_gzip_leaks(fifo)
            with self.assertRaisesRegex(ValueError, "SYMLINK_REJECTED"):
                scan_gzip_leaks(sym_fifo)

            # sha256_file must reject missing, FIFO, and symlink-to-FIFO without opening
            with self.assertRaises(FileNotFoundError):
                sha256_file(tdp / "missing.bin")
            with self.assertRaisesRegex(ValueError, "NON_REGULAR_SPECIAL_FILE_REJECTED"):
                sha256_file(fifo)
            with self.assertRaisesRegex(ValueError, "SYMLINK_REJECTED"):
                sha256_file(sym_fifo)

            # scan_pragma_exclusions must reject FIFO, symlink-to-FIFO, and directory entries without opening
            r_pr_fifo = scan_pragma_exclusions([fifo_py])
            self.assertFalse(r_pr_fifo["passed"])
            self.assertTrue(any("NON_REGULAR_SPECIAL_FILE_REJECTED" in e for e in r_pr_fifo["errors"]))
            r_pr_sym = scan_pragma_exclusions([sym_py])
            self.assertFalse(r_pr_sym["passed"])
            self.assertTrue(any("SYMLINK_REJECTED" in e for e in r_pr_sym["errors"]))
            r_pr_dir = scan_pragma_exclusions([sub])
            self.assertFalse(r_pr_dir["passed"])
            joined_dir = "\n".join(r_pr_dir["errors"])
            self.assertIn("NON_REGULAR_SPECIAL_FILE_REJECTED", joined_dir)
            self.assertIn("SYMLINK_REJECTED", joined_dir)

            # run_zero_pyc, run_strict_trace_coverage, and append_jsonl_chain must never open FIFOs
            self.assertFalse(run_zero_pyc(fifo_py)["passed"])
            self.assertFalse(run_zero_pyc(sym_py)["passed"])
            r_cov_fifo = run_strict_trace_coverage(test_script=fifo_py, target_files=[clean_py])
            self.assertFalse(r_cov_fifo["passed"])
            self.assertEqual(r_cov_fifo["status"], "FAIL_INVALID_TEST_SCRIPT")
            with self.assertRaises(ValueError):
                append_jsonl_chain(fifo, {"op": "blocked"})

    def test_b2_extension_agnostic_text_scan_and_binary_skip_separation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_b2_") as td:
            tdp = Path(td)
            samples = {
                "cert.pem": "-----BEG" + "IN RSA PRI" + "VATE KEY-----\n",
                "id_rsa": "-----BEG" + "IN OPENSSH PRI" + "VATE KEY-----\n",
                "app.js": "const tok = '" + "gh" + "p_" + ("B" * 36) + "';\n",
                "main.rs": 'let p = "' + "/ho" + 'me/alice/src/main.rs";\n',
                "notebook.ipynb": json.dumps({"gpu": "GP" + "U-abcdef01-2345-6789-abcd-ef0123456789"}) + "\n",
                "dump.sql": "INSERT INTO u VALUES ('" + "admin" + "@internal-corp.io');\n",
                "index.html": "<p>host=" + "node01." + "ts.net</p>\n",
            }
            for fname, body in samples.items():
                (tdp / fname).write_text(body, encoding="utf-8")

            # Genuine NUL-byte binary file is separated into skipped_binary, not files_scanned
            (tdp / "weights.bin").write_bytes(b"\x00\x01\x02\x03" + ("/ho" + "me/bin_skip").encode("utf-8"))

            rep = scan_directory(tdp)
            self.assertFalse(rep["passed"])
            self.assertEqual(rep["files_scanned"], 7)
            self.assertEqual(rep["n_skipped_binary"], 1)
            self.assertEqual(rep["skipped_binary"], ["weights.bin"])
            self.assertEqual(rep["n_leaks"], 7)
            hit_sources = {h["source"] for h in rep["leaks"]}
            self.assertEqual(hit_sources, set(samples.keys()))

            # Non-binary file exceeding max_text_file_bytes fails closed
            cap_dir = tdp / "cap_check"
            cap_dir.mkdir()
            (cap_dir / "big.txt").write_text("A" * 128, encoding="utf-8")
            rep_cap = scan_directory(cap_dir, max_text_file_bytes=64)
            self.assertFalse(rep_cap["passed"])
            self.assertEqual(rep_cap["files_scanned"], 1)
            self.assertEqual(rep_cap["n_skipped_binary"], 0)
            self.assertTrue(any("TEXT_FILE_EXCEEDS_SCAN_CAP" in v for v in rep_cap["fs_violations"]))

    def test_b3_pragma_scanner_fails_closed_on_missing_empty_or_non_py(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_b3_") as td:
            tdp = Path(td)
            empty_dir = tdp / "empty_sub"
            empty_dir.mkdir()
            txt_file = tdp / "notes.txt"
            txt_file.write_text("not python\n", encoding="utf-8")

            r_none = scan_pragma_exclusions([])
            self.assertFalse(r_none["passed"])
            self.assertIn("NO_INPUT_PATHS_PROVIDED", r_none["errors"])
            self.assertIn("ZERO_PYTHON_FILES_SCANNED", r_none["errors"])

            r_miss = scan_pragma_exclusions([tdp / "does_not_exist.py"])
            self.assertFalse(r_miss["passed"])
            self.assertTrue(any("MISSING_PATH" in e for e in r_miss["errors"]))
            self.assertIn("ZERO_PYTHON_FILES_SCANNED", r_miss["errors"])

            r_empty = scan_pragma_exclusions([empty_dir])
            self.assertFalse(r_empty["passed"])
            self.assertEqual(r_empty["files_scanned"], 0)
            self.assertIn("ZERO_PYTHON_FILES_SCANNED", r_empty["errors"])

            r_nonpy = scan_pragma_exclusions([txt_file])
            self.assertFalse(r_nonpy["passed"])
            self.assertTrue(any("NON_PYTHON_FILE" in e for e in r_nonpy["errors"]))
            self.assertIn("ZERO_PYTHON_FILES_SCANNED", r_nonpy["errors"])

            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                self.assertEqual(cli.main(["pragmas", str(empty_dir)]), 2)
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                self.assertEqual(cli.main(["pragmas", str(tdp / "does_not_exist.py")]), 2)

    def test_b4_hashchain_unicode_line_separators_and_missing_trailing_lf(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_b4_") as td:
            tdp = Path(td)
            # 1. append_jsonl_chain escapes U+2028/U+2029 on disk and verifies cleanly
            c1 = tdp / "escaped.jsonl"
            append_jsonl_chain(c1, {"note": "line1\u2028line2"})
            append_jsonl_chain(c1, {"note": "para1\u2029para2"})
            raw_b = c1.read_bytes()
            self.assertNotIn("\u2028".encode("utf-8"), raw_b)
            self.assertNotIn("\u2029".encode("utf-8"), raw_b)
            r1 = verify_jsonl_chain(c1)
            self.assertTrue(r1["passed"], msg=r1)
            self.assertEqual(r1["n_entries"], 2)

            # 2. Raw unescaped UTF-8 U+2028/U+2029 written externally also verifies cleanly (no splitlines())
            c2 = tdp / "raw_unicode.jsonl"
            rec1: dict[str, object] = {"seq": 1, "prev_sha256": GENESIS_SHA256, "text": "a\u2028b"}
            rec1["row_sha256"] = compute_entry_hash(rec1)
            rec2: dict[str, object] = {"seq": 2, "prev_sha256": rec1["row_sha256"], "text": "c\u2029d"}
            rec2["row_sha256"] = compute_entry_hash(rec2)
            raw_jsonl = (
                json.dumps(rec1, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                + "\n"
                + json.dumps(rec2, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                + "\n"
            )
            c2.write_bytes(raw_jsonl.encode("utf-8"))
            r2 = verify_jsonl_chain(c2)
            self.assertTrue(r2["passed"], msg=r2)
            self.assertEqual(r2["n_entries"], 2)
            self.assertEqual(r2["head_sha256"], rec2["row_sha256"])

            # 3. Existing chain missing trailing LF gets LF inserted cleanly before appending
            c3 = tdp / "no_trailing_lf.jsonl"
            e1 = append_jsonl_chain(c3, {"op": "first"})
            c3.write_bytes(c3.read_bytes().rstrip(b"\n"))
            self.assertFalse(c3.read_bytes().endswith(b"\n"))
            e2 = append_jsonl_chain(c3, {"op": "second"})
            self.assertEqual(e2["prev_sha256"], e1["row_sha256"])
            r3 = verify_jsonl_chain(c3)
            self.assertTrue(r3["passed"], msg=r3)
            self.assertEqual(r3["n_entries"], 2)
            self.assertEqual(r3["head_sha256"], e2["row_sha256"])

    def test_c1_verify_sha256sums_invalid_utf8_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_c1_") as td:
            bundle = Path(td) / "corrupt_sums"
            bundle.mkdir()
            (bundle / "data.txt").write_text("ok\n", encoding="utf-8")
            (bundle / "SHA256SUMS.txt").write_bytes(b"\xff\xfe\xfd\x80\x81")
            rep = verify_sha256sums(bundle)
            self.assertFalse(rep["passed"])
            self.assertEqual(rep["status"], "SHA256SUMS_FAIL")
            self.assertTrue(any("INVALID_UTF8_SHA256SUMS" in e for e in rep["errors"]))
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["sha256sums", str(bundle)]), 2)

    def test_c2_png_unknown_private_chunks_and_adam7_interlaced(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aah_c2_") as td:
            tdp = Path(td)
            # 1. Unknown/private ancillary chunk flagged by default, allowed with opt-in flag
            priv_p = tdp / "priv.png"
            priv_p.write_bytes(_build_png(16, 16, extra_chunks=((b"prIv", b"opaque_payload"),)))
            r_priv = audit_png(priv_p)
            self.assertFalse(r_priv["passed"])
            self.assertEqual(r_priv["unknown_chunks"], ["prIv"])
            self.assertTrue(any("UNKNOWN_OR_PRIVATE_CHUNKS" in e for e in r_priv["errors"]))
            self.assertTrue(audit_png(priv_p, allow_unknown_chunks=True)["passed"])

            b_fail = io.StringIO()
            with redirect_stdout(b_fail):
                self.assertEqual(cli.main(["png", str(priv_p)]), 2)
            b_ok = io.StringIO()
            with redirect_stdout(b_ok):
                self.assertEqual(cli.main(["png", str(priv_p), "--allow-unknown-chunks"]), 0)

            # 2. Adam7 interlaced (interlace=1) exact scanline verification across multiple dimensions
            for w, h, ct, bd in ((13, 9, 2, 8), (1, 1, 6, 8), (3, 5, 0, 1)):
                adam_p = tdp / f"adam7_{w}x{h}.png"
                adam_p.write_bytes(_build_png(w, h, color_type=ct, bit_depth=bd, interlace=1))
                r_adam = audit_png(adam_p)
                self.assertTrue(r_adam["passed"], msg=r_adam)
                self.assertEqual(r_adam["interlace"], 1)

            bad_adam_p = tdp / "bad_adam7.png"
            bad_adam_p.write_bytes(_build_png(13, 9, color_type=2, bit_depth=8, interlace=1, bad_idat_size=True))
            r_bad_adam = audit_png(bad_adam_p)
            self.assertFalse(r_bad_adam["passed"])
            self.assertTrue(any("IDAT_SCANLINE_SIZE_MISMATCH" in e for e in r_bad_adam["errors"]))

            with self.assertRaises(ValueError):
                expected_idat_bytes(8, 8, 3, 8, 2)


if __name__ == "__main__":
    unittest.main()
