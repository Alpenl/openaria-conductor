#!/usr/bin/env python3
"""Pure-Python binary delta generator and verifier for Miro-Ego ``MEGO-DELTA-v1``.

Wire format (little-endian, deterministic, strictly bounded, zero external deps):

Header (120 bytes fixed):
  [0..8]     magic         b"MEGODLT1"
  [8..12]    flags         u32 LE (must be 0)
  [12..16]   op_count      u32 LE (0..=MAX_DELTA_OPS)
  [16..24]   base_len      u64 LE
  [24..32]   target_len    u64 LE
  [32..64]   base_sha256   32 raw bytes
  [64..96]   target_sha256 32 raw bytes
  [96..104]  ctrl_len      u64 LE
  [104..112] diff_len      u64 LE
  [112..120] extra_len     u64 LE

Body (exact length == ctrl_len + diff_len + extra_len):
  - ctrl stream: ``op_count`` instructions:
      * 0x01 OP_COPY:  zigzag-LEB128(seek_delta), uLEB128(length)
        Copies ``length`` exact bytes from ``base[base_pos + seek_delta ..]``.
        Advances ``base_pos = base_pos + seek_delta + length``.
      * 0x02 OP_DIFF:  zigzag-LEB128(seek_delta), uLEB128(length)
        Emits ``(base[base_pos + seek_delta + i] + diff[diff_pos + i]) & 0xff``.
        Advances ``base_pos = base_pos + seek_delta + length`` and ``diff_pos += length``.
      * 0x03 OP_EXTRA: uLEB128(length)
        Copies ``length`` literal bytes from ``extra[extra_pos ..]``.
        Advances ``extra_pos += length`` (``base_pos`` unchanged).
  - diff stream: raw bytewise modular deltas ``(target[i] - base[i]) & 0xff``.
  - extra stream: raw literal bytes.

Separating ``ctrl``, ``diff`` (mostly zero bytes for relocated ELF instructions/tables),
and ``extra`` allows standard ``gzip`` (DEFLATE) to achieve bsdiff-class compression ratios
on shifted AArch64 ELF binaries while keeping the Rust applier tiny, streaming, and O(1) RAM.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import struct
import time
from pathlib import Path

DELTA_PATCH_MAGIC = b"MEGODLT1"
DELTA_PATCH_FORMAT = "mego-delta-v1"
DELTA_PATCH_HEADER_LEN = 120
HEADER_STRUCT = struct.Struct("<8sIIQQ32s32sQQQ")

OP_COPY = 1
OP_DIFF = 2
OP_EXTRA = 3

MAX_BINARY_BYTES = 256 * 1024 * 1024
MAX_DELTA_OPS = 4_000_000
MAX_DELTA_PATCH_RAW_BYTES = MAX_BINARY_BYTES + 16 * 1024 * 1024

# Matcher tuning constants (empirically optimized for shifted AArch64/x86_64 ELF binaries).
_ANCHOR_LEN = 12
_INDEX_STRIDE = 8
_MAX_BUCKET_POSTINGS = 8
_MIN_COPY_RUN = 48
_SCAN_STEP = 4
_FUZZY_LOOKAHEAD = 64


def _encode_uleb128(value: int, out: bytearray) -> None:
    if value < 0:
        raise ValueError(f"uLEB128 value must be non-negative: {value}")
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return


def _encode_sleb_zigzag(value: int, out: bytearray) -> None:
    zz = value << 1 if value >= 0 else ((-value) << 1) - 1
    _encode_uleb128(zz, out)


def _decode_uleb128(buf: bytes | memoryview, pos: int, end: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(10):
        if pos >= end:
            raise ValueError("Truncated uLEB128 varint in delta patch ctrl stream")
        b = buf[pos]
        pos += 1
        if shift == 63 and b > 1:
            raise ValueError("uLEB128 varint overflow in delta patch ctrl stream")
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("Oversized uLEB128 varint (>10 bytes) in delta patch ctrl stream")


def _decode_sleb_zigzag(buf: bytes | memoryview, pos: int, end: int) -> tuple[int, int]:
    zz, next_pos = _decode_uleb128(buf, pos, end)
    if zz & 1:
        return -((zz >> 1) + 1), next_pos
    return zz >> 1, next_pos


def compress_deterministic_gzip(data: bytes, *, compresslevel: int = 9) -> bytes:
    """Compress *data* with deterministic gzip framing (``mtime=0``, empty filename)."""
    buf = io.BytesIO()
    with gzip.GzipFile(
        fileobj=buf, mode="wb", mtime=0, filename="", compresslevel=compresslevel
    ) as gz:
        gz.write(data)
    return buf.getvalue()


def _exact_forward_len(base: bytes, bpos: int, target: bytes, tpos: int, limit: int) -> int:
    """Return length of exact matching prefix starting at ``(bpos, tpos)``, up to ``limit``."""
    matched = 0
    for step in (4096, 256, 32, 4, 1):
        while (
            matched + step <= limit
            and base[bpos + matched : bpos + matched + step]
            == target[tpos + matched : tpos + matched + step]
        ):
            matched += step
    return matched


def _exact_backward_len(base: bytes, bpos: int, target: bytes, tpos: int, limit: int) -> int:
    """Return length of exact matching suffix ending at ``(bpos, tpos)``, up to ``limit``."""
    matched = 0
    for step in (4096, 256, 32, 4, 1):
        while (
            matched + step <= limit
            and base[bpos - matched - step : bpos - matched]
            == target[tpos - matched - step : tpos - matched]
        ):
            matched += step
    return matched


def _fuzzy_forward_peak(base: bytes, bpos: int, target: bytes, tpos: int, limit: int) -> int:
    """Return length ``best_len`` maximizing ``(matches - mismatches)`` going forward.

    Uses 32-byte C-speed slice fast-paths for exact blocks and stops early once score drops
    significantly below the peak so scanning stays O(N).
    """
    best_score = 0
    best_len = 0
    score = 0
    i = 0
    drop_limit = _FUZZY_LOOKAHEAD
    while i < limit:
        rem = limit - i
        if rem >= 32 and base[bpos + i : bpos + i + 32] == target[tpos + i : tpos + i + 32]:
            score += 32
            i += 32
            if score >= best_score:
                best_score = score
                best_len = i
            continue
        if rem >= 8 and base[bpos + i : bpos + i + 8] == target[tpos + i : tpos + i + 8]:
            score += 8
            i += 8
            if score >= best_score:
                best_score = score
                best_len = i
            continue
        if base[bpos + i] == target[tpos + i]:
            score += 1
            i += 1
            if score >= best_score:
                best_score = score
                best_len = i
        else:
            score -= 1
            i += 1
            if best_score - score > drop_limit:
                break
    return best_len


def _fuzzy_backward_peak(base: bytes, bpos: int, target: bytes, tpos: int, limit: int) -> int:
    """Return length ``best_len`` maximizing ``(matches - mismatches)`` going backward."""
    best_score = 0
    best_len = 0
    score = 0
    i = 0
    drop_limit = _FUZZY_LOOKAHEAD
    while i < limit:
        rem = limit - i
        if rem >= 32 and base[bpos - i - 32 : bpos - i] == target[tpos - i - 32 : tpos - i]:
            score += 32
            i += 32
            if score >= best_score:
                best_score = score
                best_len = i
            continue
        if rem >= 8 and base[bpos - i - 8 : bpos - i] == target[tpos - i - 8 : tpos - i]:
            score += 8
            i += 8
            if score >= best_score:
                best_score = score
                best_len = i
            continue
        if base[bpos - i - 1] == target[tpos - i - 1]:
            score += 1
            i += 1
            if score >= best_score:
                best_score = score
                best_len = i
        else:
            score -= 1
            i += 1
            if best_score - score > drop_limit:
                break
    return best_len


def _build_anchor_index(base: bytes) -> dict[bytes, list[int]]:
    """Build a bounded anchor hash table mapping ``_ANCHOR_LEN``-byte slices to base offsets."""
    base_len = len(base)
    if base_len < _ANCHOR_LEN:
        return {}
    index: dict[bytes, list[int]] = {}
    blocked: set[bytes] = set()
    limit = base_len - _ANCHOR_LEN + 1
    for pos in range(0, limit, _INDEX_STRIDE):
        key = base[pos : pos + _ANCHOR_LEN]
        if key in blocked:
            continue
        # Skip trivial all-identical-byte anchors (e.g. zero padding, 0xff fill).
        if key.count(key[0]) == _ANCHOR_LEN:
            blocked.add(key)
            continue
        bucket = index.get(key)
        if bucket is None:
            index[key] = [pos]
        elif len(bucket) < _MAX_BUCKET_POSTINGS:
            bucket.append(pos)
        else:
            del index[key]
            blocked.add(key)
    return index


def _emit_aligned_region(
    base: bytes,
    target: bytes,
    b_start: int,
    t_start: int,
    length: int,
    ops: list[tuple[int, int, int]],
    diff_out: bytearray,
) -> None:
    """Split an aligned ``[b_start..+length]`` vs ``[t_start..+length]`` region into
    ``OP_COPY`` (long exact runs >= ``_MIN_COPY_RUN``) and ``OP_DIFF`` (sparse mismatches).
    """
    if length <= 0:
        return
    offset = 0
    diff_run_start = -1

    def _flush_diff(end_off: int) -> None:
        nonlocal diff_run_start
        if diff_run_start < 0 or end_off <= diff_run_start:
            diff_run_start = -1
            return
        span = end_off - diff_run_start
        b0 = b_start + diff_run_start
        t0 = t_start + diff_run_start
        ops.append((OP_DIFF, b0, span))
        b_slice = base[b0 : b0 + span]
        t_slice = target[t0 : t0 + span]
        diff_out.extend((tb - bb) & 0xFF for tb, bb in zip(t_slice, b_slice, strict=True))
        diff_run_start = -1

    while offset < length:
        rem = length - offset
        eq = _exact_forward_len(base, b_start + offset, target, t_start + offset, rem)
        if eq >= _MIN_COPY_RUN or (diff_run_start < 0 and eq == rem):
            _flush_diff(offset)
            ops.append((OP_COPY, b_start + offset, eq))
            offset += eq
            continue
        if eq > 0:
            # Short exact run inside or before a diff region: absorb into DIFF so gzip
            # compresses the zero run without paying per-op control overhead.
            if diff_run_start < 0:
                diff_run_start = offset
            offset += eq
            continue
        # Mismatch byte: advance until next 8-byte exact match or end.
        if diff_run_start < 0:
            diff_run_start = offset
        offset += 1
        while offset < length:
            if (
                length - offset >= 8
                and base[b_start + offset : b_start + offset + 8]
                == target[t_start + offset : t_start + offset + 8]
            ):
                break
            if base[b_start + offset] == target[t_start + offset]:
                break
            offset += 1

    _flush_diff(length)


def _pack_patch(
    base: bytes,
    target: bytes,
    ops: list[tuple[int, int, int]],
    diff_out: bytearray,
    extra_out: bytearray,
) -> bytes:
    """Serialize ``MEGO-DELTA-v1`` header + ctrl + diff + extra streams."""
    if len(ops) > MAX_DELTA_OPS:
        raise ValueError(f"Delta op count {len(ops)} exceeds cap {MAX_DELTA_OPS}")
    ctrl_out = bytearray()
    base_pos = 0
    for op, arg1, length in ops:
        if length <= 0:
            raise ValueError("Delta op length must be > 0")
        if op in (OP_COPY, OP_DIFF):
            seek_delta = arg1 - base_pos
            ctrl_out.append(op)
            _encode_sleb_zigzag(seek_delta, ctrl_out)
            _encode_uleb128(length, ctrl_out)
            base_pos = arg1 + length
        elif op == OP_EXTRA:
            ctrl_out.append(OP_EXTRA)
            _encode_uleb128(length, ctrl_out)
        else:
            raise ValueError(f"Unknown delta op tag: {op}")

    base_sha = hashlib.sha256(base).digest()
    target_sha = hashlib.sha256(target).digest()
    header = HEADER_STRUCT.pack(
        DELTA_PATCH_MAGIC,
        0,
        len(ops),
        len(base),
        len(target),
        base_sha,
        target_sha,
        len(ctrl_out),
        len(diff_out),
        len(extra_out),
    )
    return header + bytes(ctrl_out) + bytes(diff_out) + bytes(extra_out)


def generate_delta_patch(base: bytes, target: bytes) -> bytes:
    """Generate a deterministic ``MEGO-DELTA-v1`` binary delta patch from *base* to *target*."""
    base_len = len(base)
    target_len = len(target)
    if base_len > MAX_BINARY_BYTES or target_len > MAX_BINARY_BYTES:
        raise ValueError("Delta input exceeds MAX_BINARY_BYTES")

    ops: list[tuple[int, int, int]] = []
    diff_out = bytearray()
    extra_out = bytearray()

    if target_len == 0:
        return _pack_patch(base, target, ops, diff_out, extra_out)

    if base_len == 0:
        ops.append((OP_EXTRA, 0, target_len))
        extra_out.extend(target)
        return _pack_patch(base, target, ops, diff_out, extra_out)

    if base == target:
        ops.append((OP_COPY, 0, target_len))
        return _pack_patch(base, target, ops, diff_out, extra_out)

    if base_len < _ANCHOR_LEN or target_len < _ANCHOR_LEN:
        if base_len == target_len:
            _emit_aligned_region(base, target, 0, 0, target_len, ops, diff_out)
        else:
            ops.append((OP_EXTRA, 0, target_len))
            extra_out.extend(target)
        return _pack_patch(base, target, ops, diff_out, extra_out)

    index = _build_anchor_index(base)

    # Track the end of the last emitted aligned region (in target and base coords).
    last_t = 0
    last_b = 0
    have_prev_region = False

    # First, check if target and base share an aligned prefix (common for ELF headers / .text).
    init_limit = min(base_len, target_len)
    init_len = _fuzzy_forward_peak(base, 0, target, 0, init_limit)
    if init_len >= _ANCHOR_LEN:
        _emit_aligned_region(base, target, 0, 0, init_len, ops, diff_out)
        last_t = init_len
        last_b = init_len
        have_prev_region = True

    scan = last_t
    while scan + _ANCHOR_LEN <= target_len:
        # Try continuing at the previous delta first if an exact 8-byte match resumes.
        cand_b = -1
        cand_score = 0
        if have_prev_region:
            pred_b = last_b + (scan - last_t)
            if (
                pred_b >= 0
                and pred_b + _ANCHOR_LEN <= base_len
                and base[pred_b : pred_b + _ANCHOR_LEN] == target[scan : scan + _ANCHOR_LEN]
            ):
                cand_b = pred_b
                cand_score = _ANCHOR_LEN

        if cand_b < 0:
            key = target[scan : scan + _ANCHOR_LEN]
            postings = index.get(key)
            if postings is not None:
                pred_b = last_b + (scan - last_t) if have_prev_region else scan
                best_b = -1
                best_rank = (-1, -1)
                for bpos in postings:
                    fwd_lim = min(base_len - bpos, target_len - scan, 256)
                    ex_f = _exact_forward_len(base, bpos, target, scan, fwd_lim)
                    bwd_lim = min(bpos, scan - last_t, 64)
                    ex_b = _exact_backward_len(base, bpos, target, scan, bwd_lim)
                    # Prefer longer exact matches, breaking ties by proximity to predicted offset.
                    rank = (ex_f + ex_b, -abs(bpos - pred_b))
                    if rank > best_rank:
                        best_rank = rank
                        best_b = bpos
                if best_b >= 0 and best_rank[0] >= _ANCHOR_LEN:
                    cand_b = best_b
                    cand_score = best_rank[0]

        if cand_b < 0 or cand_score < _ANCHOR_LEN:
            scan += _SCAN_STEP
            continue

        # We found an anchor at (cand_b, scan).
        # Extend backward into the pending gap [last_t .. scan] and forward from scan.
        gap = scan - last_t
        len_f = 0
        if have_prev_region and gap > 0 and last_b < base_len:
            len_f = _fuzzy_forward_peak(base, last_b, target, last_t, min(gap, base_len - last_b))

        len_b = 0
        if gap > 0 and cand_b > 0:
            len_b = _fuzzy_backward_peak(base, cand_b, target, scan, min(gap, cand_b))

        # Resolve any overlap between forward extension of previous region and backward extension
        # of the new region (bsdiff overlap split maximizing exact matches).
        if len_f + len_b > gap:
            overlap = (len_f + len_b) - gap
            ov_t_start = last_t + len_f - overlap
            ov_b_prev = last_b + len_f - overlap
            ov_b_new = cand_b - len_b
            best_split = 0
            best_s = 0
            cur_s = 0
            for k in range(overlap):
                if target[ov_t_start + k] == base[ov_b_prev + k]:
                    cur_s += 1
                if target[ov_t_start + k] == base[ov_b_new + k]:
                    cur_s -= 1
                if cur_s > best_s:
                    best_s = cur_s
                    best_split = k + 1
            len_f -= overlap - best_split
            len_b -= best_split

        # 1. Emit forward fuzzy extension of previous region.
        if len_f > 0:
            _emit_aligned_region(base, target, last_b, last_t, len_f, ops, diff_out)
            last_t += len_f
            last_b += len_f

        # 2. Emit unmatched literal bytes as OP_EXTRA.
        new_t_start = scan - len_b
        if new_t_start > last_t:
            extra_len = new_t_start - last_t
            ops.append((OP_EXTRA, 0, extra_len))
            extra_out.extend(target[last_t:new_t_start])
            last_t = new_t_start

        # 3. Extend forward from the anchor (cand_b, scan) using fuzzy +1/-1 peak scoring.
        fwd_limit = min(base_len - cand_b, target_len - scan)
        anchor_fwd = _fuzzy_forward_peak(base, cand_b, target, scan, fwd_limit)
        if anchor_fwd < _ANCHOR_LEN:
            anchor_fwd = _exact_forward_len(base, cand_b, target, scan, fwd_limit)

        region_b_start = cand_b - len_b
        region_t_start = scan - len_b
        region_len = len_b + anchor_fwd
        _emit_aligned_region(
            base, target, region_b_start, region_t_start, region_len, ops, diff_out
        )

        last_t = region_t_start + region_len
        last_b = region_b_start + region_len
        have_prev_region = True
        scan = last_t

    # Handle trailing bytes [last_t .. target_len].
    if last_t < target_len:
        tail_rem = target_len - last_t
        len_f = 0
        if have_prev_region and last_b < base_len:
            len_f = _fuzzy_forward_peak(
                base, last_b, target, last_t, min(tail_rem, base_len - last_b)
            )
            if len_f > 0:
                _emit_aligned_region(base, target, last_b, last_t, len_f, ops, diff_out)
                last_t += len_f
                last_b += len_f
        if last_t < target_len:
            extra_len = target_len - last_t
            ops.append((OP_EXTRA, 0, extra_len))
            extra_out.extend(target[last_t:target_len])

    return _pack_patch(base, target, ops, diff_out, extra_out)


def parse_delta_patch_header(patch: bytes | memoryview) -> dict[str, object]:
    """Parse and strictly validate a ``MEGO-DELTA-v1`` header."""
    if len(patch) < DELTA_PATCH_HEADER_LEN:
        raise ValueError(
            f"Delta patch truncated: {len(patch)} bytes < {DELTA_PATCH_HEADER_LEN} header"
        )
    if len(patch) > MAX_DELTA_PATCH_RAW_BYTES:
        raise ValueError(f"Delta patch exceeds cap {MAX_DELTA_PATCH_RAW_BYTES} bytes")
    (
        magic,
        flags,
        op_count,
        base_len,
        target_len,
        base_sha,
        target_sha,
        ctrl_len,
        diff_len,
        extra_len,
    ) = HEADER_STRUCT.unpack_from(patch, 0)
    if magic != DELTA_PATCH_MAGIC:
        raise ValueError(f"Invalid delta patch magic: {magic!r}")
    if flags != 0:
        raise ValueError(f"Unsupported delta patch flags: {flags}")
    if op_count > MAX_DELTA_OPS:
        raise ValueError(f"Delta patch op_count {op_count} exceeds cap {MAX_DELTA_OPS}")
    if base_len > MAX_BINARY_BYTES or target_len > MAX_BINARY_BYTES:
        raise ValueError("Delta patch base_len or target_len exceeds MAX_BINARY_BYTES")
    expected_total = DELTA_PATCH_HEADER_LEN + ctrl_len + diff_len + extra_len
    if len(patch) != expected_total:
        raise ValueError(
            f"Delta patch length mismatch: actual {len(patch)} != declared {expected_total}"
        )
    return {
        "flags": flags,
        "op_count": op_count,
        "base_len": base_len,
        "target_len": target_len,
        "base_sha256": base_sha.hex(),
        "target_sha256": target_sha.hex(),
        "ctrl_len": ctrl_len,
        "diff_len": diff_len,
        "extra_len": extra_len,
    }


def apply_delta_patch(base: bytes, patch: bytes) -> bytes:
    """Strictly verify and apply a ``MEGO-DELTA-v1`` patch to *base*, returning *target*."""
    hdr = parse_delta_patch_header(patch)
    base_len = int(hdr["base_len"])  # type: ignore[arg-type]
    target_len = int(hdr["target_len"])  # type: ignore[arg-type]
    op_count = int(hdr["op_count"])  # type: ignore[arg-type]
    ctrl_len = int(hdr["ctrl_len"])  # type: ignore[arg-type]
    diff_len = int(hdr["diff_len"])  # type: ignore[arg-type]
    extra_len = int(hdr["extra_len"])  # type: ignore[arg-type]

    if len(base) != base_len:
        raise ValueError(f"Base length mismatch: expected {base_len}, got {len(base)}")
    actual_base_sha = hashlib.sha256(base).hexdigest()
    if actual_base_sha != hdr["base_sha256"]:
        raise ValueError(
            f"Base SHA-256 mismatch: expected {hdr['base_sha256']}, got {actual_base_sha}"
        )

    view = memoryview(patch)
    ctrl_start = DELTA_PATCH_HEADER_LEN
    ctrl_end = ctrl_start + ctrl_len
    diff_start = ctrl_end
    diff_end = diff_start + diff_len
    extra_start = diff_end
    extra_end = extra_start + extra_len

    ctrl_pos = ctrl_start
    diff_pos = diff_start
    extra_pos = extra_start
    base_pos = 0
    out = bytearray()

    for _ in range(op_count):
        if ctrl_pos >= ctrl_end:
            raise ValueError("Unexpected EOF in delta ctrl stream")
        tag = view[ctrl_pos]
        ctrl_pos += 1
        if tag == OP_COPY:
            seek_delta, ctrl_pos = _decode_sleb_zigzag(view, ctrl_pos, ctrl_end)
            length, ctrl_pos = _decode_uleb128(view, ctrl_pos, ctrl_end)
            if length == 0:
                raise ValueError("Zero-length OP_COPY rejected")
            new_base_pos = base_pos + seek_delta
            if new_base_pos < 0 or new_base_pos + length > base_len:
                raise ValueError("OP_COPY base range out of bounds")
            if len(out) + length > target_len:
                raise ValueError("OP_COPY exceeds declared target_len")
            out.extend(base[new_base_pos : new_base_pos + length])
            base_pos = new_base_pos + length
        elif tag == OP_DIFF:
            seek_delta, ctrl_pos = _decode_sleb_zigzag(view, ctrl_pos, ctrl_end)
            length, ctrl_pos = _decode_uleb128(view, ctrl_pos, ctrl_end)
            if length == 0:
                raise ValueError("Zero-length OP_DIFF rejected")
            new_base_pos = base_pos + seek_delta
            if new_base_pos < 0 or new_base_pos + length > base_len:
                raise ValueError("OP_DIFF base range out of bounds")
            if diff_pos + length > diff_end:
                raise ValueError("OP_DIFF exceeds diff stream bounds")
            if len(out) + length > target_len:
                raise ValueError("OP_DIFF exceeds declared target_len")
            b_slice = base[new_base_pos : new_base_pos + length]
            d_slice = view[diff_pos : diff_pos + length]
            out.extend((bb + db) & 0xFF for bb, db in zip(b_slice, d_slice, strict=True))
            base_pos = new_base_pos + length
            diff_pos += length
        elif tag == OP_EXTRA:
            length, ctrl_pos = _decode_uleb128(view, ctrl_pos, ctrl_end)
            if length == 0:
                raise ValueError("Zero-length OP_EXTRA rejected")
            if extra_pos + length > extra_end:
                raise ValueError("OP_EXTRA exceeds extra stream bounds")
            if len(out) + length > target_len:
                raise ValueError("OP_EXTRA exceeds declared target_len")
            out.extend(view[extra_pos : extra_pos + length])
            extra_pos += length
        else:
            raise ValueError(f"Unknown delta opcode: {tag:#x}")

    if ctrl_pos != ctrl_end:
        raise ValueError("Trailing unconsumed bytes in delta ctrl stream")
    if diff_pos != diff_end:
        raise ValueError("Trailing unconsumed bytes in delta diff stream")
    if extra_pos != extra_end:
        raise ValueError("Trailing unconsumed bytes in delta extra stream")
    if len(out) != target_len:
        raise ValueError(f"Reconstructed target length {len(out)} != declared {target_len}")

    result = bytes(out)
    actual_target_sha = hashlib.sha256(result).hexdigest()
    if actual_target_sha != hdr["target_sha256"]:
        raise ValueError(
            f"Target SHA-256 mismatch: expected {hdr['target_sha256']}, got {actual_target_sha}"
        )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Miro-Ego MEGO-DELTA-v1 binary delta tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_diff = sub.add_parser("diff", help="Generate gzipped delta patch")
    p_diff.add_argument("base", type=Path)
    p_diff.add_argument("target", type=Path)
    p_diff.add_argument("output", type=Path)

    p_apply = sub.add_parser("apply", help="Apply gzipped or raw delta patch")
    p_apply.add_argument("base", type=Path)
    p_apply.add_argument("patch", type=Path)
    p_apply.add_argument("output", type=Path)

    p_bench = sub.add_parser("bench", help="Benchmark delta patch size and speed")
    p_bench.add_argument("base", type=Path)
    p_bench.add_argument("target", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "diff":
        base_bytes = args.base.read_bytes()
        target_bytes = args.target.read_bytes()
        raw_patch = generate_delta_patch(base_bytes, target_bytes)
        if apply_delta_patch(base_bytes, raw_patch) != target_bytes:
            raise RuntimeError("Self-verification failed after generating delta patch")
        gz_patch = compress_deterministic_gzip(raw_patch)
        args.output.write_bytes(gz_patch)
        print(
            f"base={len(base_bytes)} target={len(target_bytes)} "
            f"patch_raw={len(raw_patch)} patch_gz={len(gz_patch)}"
        )
        return 0

    if args.cmd == "apply":
        base_bytes = args.base.read_bytes()
        patch_bytes = args.patch.read_bytes()
        if patch_bytes[:2] == b"\x1f\x8b":
            patch_bytes = gzip.decompress(patch_bytes)
        out_bytes = apply_delta_patch(base_bytes, patch_bytes)
        args.output.write_bytes(out_bytes)
        return 0

    if args.cmd == "bench":
        base_bytes = args.base.read_bytes()
        target_bytes = args.target.read_bytes()
        t0 = time.monotonic()
        raw_patch = generate_delta_patch(base_bytes, target_bytes)
        t1 = time.monotonic()
        gz_patch = compress_deterministic_gzip(raw_patch)
        t2 = time.monotonic()
        target_gz = compress_deterministic_gzip(target_bytes)
        rebuilt = apply_delta_patch(base_bytes, raw_patch)
        t3 = time.monotonic()
        assert rebuilt == target_bytes
        hdr = parse_delta_patch_header(raw_patch)
        ratio = (len(gz_patch) / len(target_gz) * 100.0) if target_gz else 0.0
        savings = 100.0 - ratio
        print(
            f"base={len(base_bytes):,} B | target={len(target_bytes):,} B | "
            f"target.gz={len(target_gz):,} B\n"
            f"patch_raw={len(raw_patch):,} B (ops={hdr['op_count']}, "
            f"ctrl={hdr['ctrl_len']}, diff={hdr['diff_len']}, extra={hdr['extra_len']})\n"
            f"patch.gz={len(gz_patch):,} B ({ratio:.1f}% of target.gz, -{savings:.1f}% savings)\n"
            f"gen={t1 - t0:.2f}s gzip={t2 - t1:.2f}s verify_apply={t3 - t2:.2f}s"
        )
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
