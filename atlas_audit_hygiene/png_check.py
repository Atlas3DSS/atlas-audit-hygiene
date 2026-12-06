# SPDX-License-Identifier: MIT
"""Pure-stdlib PNG integrity, scanline decompression, and metadata/ancillary chunk auditor.

Validates:
- Non-blocking os.lstat() regular-file guard (rejects symlinks, FIFOs, sockets, devices)
- PNG 8-byte signature and chunk framing
- Per-chunk CRC-32 verification
- IHDR dimensions, bit depth, color type, and standard compression/filter settings
- Presence of >= 1 IDAT chunk and bounded zlib decompression (blocking zip bombs)
- Exact scanline byte length for both non-interlaced (0) and Adam7 interlaced (1) images
- Zero trailing bytes after IEND
- Detection and bounded text extraction of tEXt, zTXt, iTXt, and eXIf chunks
- Rejection of unknown/private ancillary chunks (e.g., steganographic/private payload chunks)
"""

from __future__ import annotations

import math
import os
import stat
import struct
import zlib
from pathlib import Path
from typing import Any, Callable, Sequence

SCHEMA_PNG = "atlas-audit-png-v1"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
DEFAULT_MAX_DECOMPRESS_BYTES = 64 * 1024 * 1024  # 64 MiB cap
DEFAULT_MAX_TEXT_DECOMPRESS_BYTES = 16 * 1024 * 1024  # 16 MiB cap for zTXt/iTXt
METADATA_CHUNK_TYPES: frozenset[bytes] = frozenset({b"tEXt", b"zTXt", b"iTXt", b"eXIf"})
STANDARD_PNG_CHUNKS: frozenset[bytes] = frozenset({
    b"IHDR", b"PLTE", b"IDAT", b"IEND",
    b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB",
    b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME",
    b"tEXt", b"zTXt", b"iTXt", b"eXIf",
})

# W3C PNG specification: color_type -> (channels, valid_bit_depths)
_COLOR_TYPE_SPEC: dict[int, tuple[int, frozenset[int]]] = {
    0: (1, frozenset({1, 2, 4, 8, 16})),   # Grayscale
    2: (3, frozenset({8, 16})),            # Truecolor RGB
    3: (1, frozenset({1, 2, 4, 8})),       # Indexed-color
    4: (2, frozenset({8, 16})),            # Grayscale + Alpha
    6: (4, frozenset({8, 16})),            # Truecolor RGBA
}

# Adam7 interlace passes: (x_start, y_start, x_step, y_step)
_ADAM7_PASSES: tuple[tuple[int, int, int, int], ...] = (
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
)


def expected_idat_bytes(width: int, height: int, channels: int, bit_depth: int, interlace: int) -> int:
    """Compute exact uncompressed IDAT scanline byte length for interlace 0 or Adam7 (interlace 1)."""
    if interlace == 0:
        row_bytes = math.ceil((width * channels * bit_depth) / 8)
        return height * (1 + row_bytes)
    if interlace != 1:
        raise ValueError(f"Unsupported PNG interlace method: {interlace}")
    total = 0
    for x0, y0, dx, dy in _ADAM7_PASSES:
        pw = ((width - x0 + dx - 1) // dx) if width > x0 else 0
        ph = ((height - y0 + dy - 1) // dy) if height > y0 else 0
        if pw > 0 and ph > 0:
            total += ph * (1 + math.ceil((pw * channels * bit_depth) / 8))
    return total


def bounded_zlib_decompress(raw: bytes, *, max_bytes: int) -> bytes:
    """Decompress a zlib stream with a strict output byte ceiling."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be > 0")
    decomp = zlib.decompressobj()
    out = decomp.decompress(raw, max_bytes + 1)
    if len(out) > max_bytes or decomp.unconsumed_tail:
        raise ValueError(f"Compressed PNG stream exceeds {max_bytes} byte limit")
    tail = decomp.flush()
    if len(out) + len(tail) > max_bytes:
        raise ValueError(f"Compressed PNG stream exceeds {max_bytes} byte limit")
    if not decomp.eof:
        raise ValueError("Truncated or incomplete zlib stream in PNG chunk")
    return out + tail


def _decode_itxt_chunk(body: bytes, *, max_bytes: int) -> str:
    """Decode W3C PNG iTXt chunk (compressed or uncompressed) with bounded zlib."""
    nul1 = body.find(b"\x00")
    if nul1 != -1 and nul1 + 3 <= len(body):
        keyword = body[:nul1].decode("latin-1", errors="replace")
        comp_flag = body[nul1 + 1]
        comp_method = body[nul1 + 2]
        rest = body[nul1 + 3 :]
        nul2 = rest.find(b"\x00")
        if nul2 != -1:
            rest2 = rest[nul2 + 1 :]
            nul3 = rest2.find(b"\x00")
            if nul3 != -1:
                raw_text = rest2[nul3 + 1 :]
                if comp_flag == 1:
                    if comp_method != 0:
                        raise ValueError(f"Unsupported iTXt compression method: {comp_method}")
                    text = bounded_zlib_decompress(raw_text, max_bytes=max_bytes).decode(
                        "utf-8", errors="replace"
                    )
                else:
                    text = raw_text.decode("utf-8", errors="replace")
                return f"{keyword}: {text}"
    return body.decode("utf-8", errors="replace")


def _decode_ztxt_chunk(body: bytes, *, max_bytes: int) -> str:
    """Decode W3C PNG zTXt chunk with bounded zlib decompression."""
    nul = body.find(b"\x00")
    if nul == -1 or nul + 2 > len(body):
        raise ValueError("Malformed PNG zTXt chunk header")
    keyword = body[:nul].decode("latin-1", errors="replace")
    comp_method = body[nul + 1]
    if comp_method != 0:
        raise ValueError(f"Unsupported zTXt compression method: {comp_method}")
    text = bounded_zlib_decompress(body[nul + 2 :], max_bytes=max_bytes).decode(
        "utf-8", errors="replace"
    )
    return f"{keyword}: {text}"


def audit_png(
    path: Path | str,
    *,
    min_width: int = 1,
    min_height: int = 1,
    allow_metadata_chunks: bool = False,
    allow_unknown_chunks: bool = False,
    max_decompress_bytes: int = DEFAULT_MAX_DECOMPRESS_BYTES,
    max_text_decompress_bytes: int = DEFAULT_MAX_TEXT_DECOMPRESS_BYTES,
    text_scanner: Callable[[str, str], Sequence[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Verify structural integrity, IDAT scanlines, zero trailing bytes, and metadata/private chunks of a PNG."""
    png_path = Path(path)
    errors: list[str] = []
    metadata_chunks: list[str] = []
    unknown_chunks: list[str] = []
    extracted_text: list[dict[str, str]] = []
    text_leaks: list[dict[str, Any]] = []
    width = height = bit_depth = color_type = interlace = 0
    n_chunks = 0
    n_idat_chunks = 0
    decompressed_bytes = 0
    trailing_bytes = 0

    # Non-blocking os.lstat() guard before opening (blocks symlink/FIFO hang).
    if not os.path.lexists(png_path):
        return {
            "schema": SCHEMA_PNG,
            "file": png_path.name,
            "passed": False,
            "status": "PNG_FAIL",
            "errors": [f"PNG_MISSING: {png_path.name}"],
        }
    st = os.lstat(png_path)
    if stat.S_ISLNK(st.st_mode):
        return {
            "schema": SCHEMA_PNG,
            "file": png_path.name,
            "passed": False,
            "status": "PNG_FAIL",
            "errors": [f"SYMLINK_REJECTED: {png_path.name}"],
        }
    if not stat.S_ISREG(st.st_mode):
        return {
            "schema": SCHEMA_PNG,
            "file": png_path.name,
            "passed": False,
            "status": "PNG_FAIL",
            "errors": [f"NON_REGULAR_SPECIAL_FILE_REJECTED: {png_path.name} mode={oct(st.st_mode)}"],
        }

    try:
        data = png_path.read_bytes()
    except OSError as exc:
        return {
            "schema": SCHEMA_PNG,
            "file": png_path.name,
            "passed": False,
            "status": "PNG_FAIL",
            "errors": [f"PNG_READ_ERROR: {exc}"],
        }

    if len(data) < 33 or data[:8] != PNG_SIGNATURE:
        return {
            "schema": SCHEMA_PNG,
            "file": png_path.name,
            "passed": False,
            "status": "PNG_FAIL",
            "errors": ["INVALID_PNG_SIGNATURE"],
        }

    pos = 8
    saw_ihdr = False
    saw_iend = False
    idat_parts: list[bytes] = []

    while pos + 12 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4 : pos + 8]
        body_start = pos + 8
        body_end = body_start + length
        crc_end = body_end + 4
        if crc_end > len(data):
            errors.append(f"TRUNCATED_CHUNK: {ctype!r} at offset {pos}")
            break
        body = data[body_start:body_end]
        stored_crc = struct.unpack_from(">I", data, body_end)[0]
        calc_crc = zlib.crc32(ctype + body) & 0xFFFFFFFF
        if stored_crc != calc_crc:
            errors.append(f"CRC_MISMATCH: {ctype.decode('latin-1', errors='replace')}")

        if ctype not in STANDARD_PNG_CHUNKS:
            cname_u = ctype.decode("latin-1", errors="replace")
            unknown_chunks.append(cname_u)

        if ctype == b"IHDR":
            if n_chunks != 0 or saw_ihdr:
                errors.append("INVALID_IHDR_PLACEMENT")
            if length != 13:
                errors.append(f"INVALID_IHDR_LENGTH: {length}")
            else:
                width, height, bit_depth, color_type, comp_m, filt_m, interlace = struct.unpack_from(
                    ">IIBBBBB", body, 0
                )
                if width <= 0 or height <= 0:
                    errors.append(f"INVALID_IHDR_DIMENSIONS: {width}x{height}")
                if comp_m != 0 or filt_m != 0 or interlace not in (0, 1):
                    errors.append(
                        f"UNSUPPORTED_IHDR_ENCODING: comp={comp_m} filt={filt_m} interlace={interlace}"
                    )
                spec = _COLOR_TYPE_SPEC.get(color_type)
                if spec is None or bit_depth not in spec[1]:
                    errors.append(
                        f"INVALID_COLOR_OR_DEPTH: color_type={color_type} bit_depth={bit_depth}"
                    )
                saw_ihdr = True
        elif ctype == b"IDAT":
            idat_parts.append(body)
            n_idat_chunks += 1
        elif ctype in METADATA_CHUNK_TYPES:
            cname = ctype.decode("ascii")
            metadata_chunks.append(cname)
            payload_str: str | None = None
            try:
                if ctype == b"tEXt":
                    payload_str = body.decode("latin-1", errors="replace")
                elif ctype == b"zTXt":
                    payload_str = _decode_ztxt_chunk(body, max_bytes=max_text_decompress_bytes)
                elif ctype == b"iTXt":
                    payload_str = _decode_itxt_chunk(body, max_bytes=max_text_decompress_bytes)
                elif ctype == b"eXIf":
                    payload_str = body.decode("latin-1", errors="replace")
            except ValueError as exc:
                errors.append(f"METADATA_DECODE_ERROR ({cname}): {exc}")
            if payload_str is not None:
                extracted_text.append({"chunk": cname, "text": payload_str})
                if text_scanner is not None:
                    text_leaks.extend(text_scanner(payload_str, f"{png_path.name}:{cname}"))
        elif ctype == b"IEND":
            if length != 0:
                errors.append(f"NON_EMPTY_IEND: length={length}")
            saw_iend = True
            pos = crc_end
            n_chunks += 1
            break

        n_chunks += 1
        pos = crc_end

    if not saw_ihdr:
        errors.append("MISSING_IHDR")
    if not saw_iend:
        errors.append("MISSING_IEND")
    else:
        trailing_bytes = len(data) - pos
        if trailing_bytes != 0:
            errors.append(f"TRAILING_BYTES_AFTER_IEND: {trailing_bytes}")

    if saw_ihdr and (width < min_width or height < min_height):
        errors.append(
            f"DIMENSIONS_BELOW_MIN: got={width}x{height} min={min_width}x{min_height}"
        )

    if n_idat_chunks == 0:
        errors.append("MISSING_IDAT_CHUNKS")
    elif (
        saw_ihdr
        and width > 0
        and height > 0
        and interlace in (0, 1)
        and color_type in _COLOR_TYPE_SPEC
        and bit_depth in _COLOR_TYPE_SPEC[color_type][1]
    ):
        try:
            raw_pixels = bounded_zlib_decompress(b"".join(idat_parts), max_bytes=max_decompress_bytes)
            decompressed_bytes = len(raw_pixels)
            channels = _COLOR_TYPE_SPEC[color_type][0]
            expected_bytes = expected_idat_bytes(width, height, channels, bit_depth, interlace)
            if decompressed_bytes != expected_bytes:
                errors.append(
                    f"IDAT_SCANLINE_SIZE_MISMATCH: got={decompressed_bytes} exp={expected_bytes}"
                )
        except (zlib.error, ValueError) as exc:
            errors.append(f"IDAT_DECOMPRESS_ERROR: {exc}")

    if not allow_metadata_chunks and metadata_chunks:
        errors.append(f"BANNED_METADATA_CHUNKS: {metadata_chunks}")
    if not allow_unknown_chunks and unknown_chunks:
        errors.append(f"UNKNOWN_OR_PRIVATE_CHUNKS: {unknown_chunks}")
    if text_leaks:
        errors.append(f"PNG_METADATA_LEAKS: {len(text_leaks)}")

    passed = len(errors) == 0
    return {
        "schema": SCHEMA_PNG,
        "file": png_path.name,
        "passed": passed,
        "status": "PNG_OK" if passed else "PNG_FAIL",
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "interlace": interlace,
        "n_chunks": n_chunks,
        "n_idat_chunks": n_idat_chunks,
        "decompressed_bytes": decompressed_bytes,
        "trailing_bytes_after_iend": trailing_bytes,
        "metadata_chunks": metadata_chunks,
        "unknown_chunks": unknown_chunks,
        "clean_zero_metadata_chunks": len(metadata_chunks) == 0,
        "extracted_text": extracted_text,
        "text_leaks": text_leaks,
        "errors": errors,
    }
