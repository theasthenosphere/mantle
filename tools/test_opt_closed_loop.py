#!/usr/bin/env python3
"""Multi-case closed-loop MOM verification suite against the Mantle/Sigil compiler.

For every source program:
  compiler source -> relocatable ELF64 .o and native executable
  native executable -> check independently-derived expected exit status
  .o -> lift back to MOM (elf_lifter) -> execute in MicroopInterpreter
       -> check every function/case against independently-derived expected values
Also reports .text bytes, lifted microop count, and dynamic interpreter steps.

By default uses /tmp/mantle_ms/latest_seed when present (the active partner
seed during the optimization campaign), else the repo seed from CURRENT_SEED.
Override with MANTLE_OPT_COMPILER or UBELOER_TEST_COMPILER.

CLI:
  python3 tools/test_opt_closed_loop.py [--compiler PATH] [--ext .ub|.sigil]
  python3 tools/test_opt_closed_loop.py --compare BASELINE OPT [--ext .ub|.sigil]

`--compare` runs all 25 suites against two compiler binaries, asserts identical
function outputs across every case, and prints a before/after table of .text
bytes, lifted microops, and dynamic MOM interpreter steps.
"""

from __future__ import annotations

import argparse
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from anvil_verify_opt import _elf_text_size  # noqa: E402
from ubeloer_compile import default_compiler  # noqa: E402
from ubeloer_primitives.self_compiler.mom import MicroopInterpreter, lift_elf64_to_mom  # noqa: E402

LATEST_SEED = Path("/tmp/mantle_ms/latest_seed")


def _select_compiler() -> Path:
    override = os.environ.get("MANTLE_OPT_COMPILER") or os.environ.get("UBELOER_TEST_COMPILER")
    if override:
        return Path(override)
    if LATEST_SEED.is_file():
        return LATEST_SEED
    return default_compiler()


def _s64(v: int) -> int:
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >= (1 << 63) else v


def _u64(v: int) -> int:
    return v & ((1 << 64) - 1)


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >= (1 << 31) else v


def _u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _trunc_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


def _trunc_rem(a: int, b: int) -> int:
    return a - _trunc_div(a, b) * b


# ---------------------------------------------------------------------------
# Source programs and independently-derived expectations (Python mirrors).
# ---------------------------------------------------------------------------

PROGRAM_LOOPS = r"""
fn compute_kernel(n: i64, stride: i64) -> i64 {
    let mut acc: i64 = 0;
    let mut i: i64 = 0;
    while i < n {
        let idx = i * 8;
        let scaled = (idx + 0) * 1;
        let mix = (scaled ^ 0) + (i * 16) + stride;
        acc = acc + mix;
        i = i + 1;
    }
    acc
}

fn dot_poly(n: i64) -> i64 {
    let mut s: i64 = 0;
    let mut i: i64 = 0;
    while i < n {
        let a = i * 4 + 1;
        let b = i * 2 + 3;
        s = s + (a * b);
        i = i + 1;
    }
    s
}

fn main() -> i32 {
    ((compute_kernel(10, 3) + dot_poly(5)) & 127) as i32
}
"""

PROGRAM_BRANCH_BITS = r"""
fn classify(a: i64, b: i64) -> i64 {
    let mut r: i64 = 0;
    if a < b { r = r + 1; }
    if a == b { r = r + 4; } else { r = r + 8; }
    if a > 0 {
        if b < 0 { r = r + 16; }
    }
    if (a & 1) != 0 { r = r + 32; }
    if a >= 0 { r = r + 64; } else {
        if b == 0 { r = r + 64; }
    }
    r
}

fn clamp(x: i64, lo: i64, hi: i64) -> i64 {
    if x < lo { return lo; }
    if x > hi { return hi; }
    x
}

fn absdiff(a: i64, b: i64) -> i64 {
    if a >= b { a - b } else { b - a }
}

fn bitmix(x: i64, y: i64) -> i64 {
    let a = (x ^ y) & 0xFFFF;
    let b = (x | y) << 2;
    let c = (b >> 1) ^ a;
    (c ^ (x * 3)) + (y / 3)
}

fn main() -> i32 {
    (classify(3, -2) + clamp(10, 0, 5) + absdiff(2, 9)) as i32
}
"""

PROGRAM_DIVISION = r"""
fn div_s(a: i64, b: i64) -> i64 { a / b }
fn rem_s(a: i64, b: i64) -> i64 { a % b }
fn div_u(a: u64, b: u64) -> u64 { a / b }
fn rem_u(a: u64, b: u64) -> u64 { a % b }

fn main() -> i32 {
    ((div_s(100, 7) + rem_s(100, 7) + (div_u(100, 7) as i64) + (rem_u(100, 7) as i64)) & 127) as i32
}
"""

PROGRAM_STATICS = r"""
static mut ACC: i64 = 0;
static mut COUNT: i64 = 0;

fn step(x: i64) -> i64 {
    ACC = ACC + x;
    COUNT = COUNT + 1;
    ACC
}

fn pair_sum(a: i64, b: i64) -> i64 {
    step(a) + step(b)
}

fn main() -> i32 {
    (step(4) + step(9) + COUNT) as i32
}
"""

PROGRAM_ARRAYS_STRUCTS = r"""
struct Pair { x: i64, y: i64 }
struct Buf { a: [i64; 4], tag: i64 }

fn pair_sum(p: Pair) -> i64 { p.x + p.y }
fn pair_sum_const() -> i64 { pair_sum(Pair { x: 8, y: 9 }) }

fn struct_copy_update(x: i64) -> i64 {
    let p = Pair { x: 1, y: 2 };
    let mut q = Pair { x: p.x, y: p.y };
    q.x = x;
    p.x * 1000 + q.x * 100 + p.y * 10 + q.y
}

fn struct_array_copy(x: i64, idx: i64) -> i64 {
    let mut arr: [Pair; 2] = [Pair { x: 1, y: 2 }, Pair { x: 3, y: 4 }];
    let i = idx & 1;
    let mut c = Pair { x: arr[i].x, y: arr[i].y };
    c.x = x;
    arr[i].y = x + 10;
    arr[i].x * 1000 + c.x * 100 + arr[i].y * 10 + c.y
}

fn array_index_test(idx: i64) -> i64 {
    let a: [i64; 4] = [10, 20, 30, 40];
    a[idx & 3]
}

fn array_mutate_roundtrip(x: i64, idx: i64) -> i64 {
    let mut a: [i64; 4] = [1, 2, 3, 4];
    let i = idx & 3;
    a[i] = x;
    a[0] + a[1] + a[2] + a[3]
}

fn struct_field_update(x: i64, y: i64) -> i64 {
    let mut p = Pair { x: 5, y: 7 };
    p.x = x;
    p.y = y;
    p.x * 100 + p.y
}

fn buf_arr_field(v: i64, idx: i64) -> i64 {
    let mut b = Buf { a: [10, 20, 30, 40], tag: 3 };
    let i = idx & 3;
    b.a[i] = v;
    b.a[0] + b.a[1] + b.a[2] + b.a[3] + b.tag
}

fn main() -> i32 {
    (array_index_test(2)
        + array_mutate_roundtrip(10, 1)
        + struct_copy_update(9)
        + struct_array_copy(5, 1)
        + struct_field_update(4, 6)
        + pair_sum_const()
        + buf_arr_field(50, 2)) as i32
}
"""

PROGRAM_RECURSION = r"""
fn fib(n: i64) -> i64 {
    if n <= 1 { return n; }
    fib(n - 1) + fib(n - 2)
}

fn gcd(a: i64, b: i64) -> i64 {
    if b == 0 { return a; }
    gcd(b, a % b)
}

fn sum_sq(n: i64) -> i64 {
    if n <= 0 { return 0; }
    n * n + sum_sq(n - 1)
}

fn call_chain(a: i64, b: i64) -> i64 {
    fib(a) + gcd(a, b) * 10 + sum_sq(b)
}

fn main() -> i32 {
    ((fib(10) + gcd(1071, 462) + sum_sq(5) + call_chain(7, 12)) & 127) as i32
}
"""

PROGRAM_SHIFTS = r"""
fn shl_s(a: i64, k: i64) -> i64 { a << (k & 63) }
fn shr_s(a: i64, k: i64) -> i64 { a >> (k & 63) }
fn shl_u(a: u64, k: u64) -> u64 { a << (k & 63) }
fn shr_u(a: u64, k: u64) -> u64 { a >> (k & 63) }
fn wrap_add(a: i64, b: i64) -> i64 { a.wrapping_add(b) }
fn wrap_sub(a: i64, b: i64) -> i64 { a.wrapping_sub(b) }
fn wrap_mul(a: i64, b: i64) -> i64 { a.wrapping_mul(b) }
fn rotl_u(a: u64, k: u64) -> u64 {
    let s = k & 63;
    (a << s) | (a >> ((64 - s) & 63))
}
fn wrap_add32(a: i32, b: i32) -> i32 { a.wrapping_add(b) }
fn shr_s32(a: i32, k: i32) -> i32 { a >> (k & 31) }

fn main() -> i32 {
    let a = shr_s(-16, 2) + shl_s(3, 4);
    let b = (shr_u(18446744073709551615, 4) & 127) as i64;
    let c = wrap_add(9223372036854775807, 1);
    let d = wrap_sub(-9223372036854775808, 1);
    let e = wrap_mul(3037000500, 3037000500);
    ((a + b + ((c ^ d) & 15) + ((e >> 16) & 15)) & 127) as i32
}
"""

PROGRAM_TERNARY_DOT = r"""
fn decode2(bits: i64) -> i64 {
    let v = bits & 3;
    if v == 1 { return 1; }
    if v == 2 { return -1; }
    0
}

fn ternary_dot(packed: i64, n: i64, seed: i64) -> i64 {
    let mut acc: i64 = 0;
    let mut j: i64 = 0;
    while j < n {
        let lane = (packed >> ((j & 31) * 2)) & 3;
        let t = decode2(lane);
        let w = ((seed + j * 5) & 7) - 3;
        acc = acc + t * w;
        j = j + 1;
    }
    acc
}

fn main() -> i32 {
    ((ternary_dot(182371, 10, 3) + ternary_dot(-12345, 8, -2)) & 127) as i32
}
"""

PROGRAM_RING_BUFFER = r"""
struct Ring {
    buf: [i64; 8],
    head: i64,
    tail: i64,
    count: i64,
    sum: i64,
}

fn ring_sequence(n: i64, seed: i64) -> i64 {
    let mut r = Ring { buf: [0, 0, 0, 0, 0, 0, 0, 0], head: 0, tail: 0, count: 0, sum: 0 };
    let mut i: i64 = 0;
    let mut popped: i64 = 0;
    let mut checksum: i64 = 0;
    while i < n {
        let x = (seed + i * 3) & 255;
        if r.count == 8 {
            let old = r.buf[r.head];
            r.sum = r.sum - old;
            r.head = (r.head + 1) & 7;
            r.count = r.count - 1;
            popped = popped + old;
        }
        r.buf[r.tail] = x;
        r.tail = (r.tail + 1) & 7;
        r.count = r.count + 1;
        r.sum = r.sum + x;
        if (i & 1) == 1 {
            if r.count > 2 {
                let y = r.buf[r.head];
                r.sum = r.sum - y;
                r.head = (r.head + 1) & 7;
                r.count = r.count - 1;
                popped = popped + y;
            }
        }
        checksum = checksum + r.sum + r.count * 17 + r.head * 3 + r.tail * 5;
        i = i + 1;
    }
    checksum + r.sum * 13 + popped * 7 + r.count * 101 + r.head * 1009 + r.tail * 10007
}

fn main() -> i32 {
    ((ring_sequence(17, 5) + ring_sequence(9, -3)) & 127) as i32
}
"""

PROGRAM_HASH_MIX = r"""
fn fnv1a_mix(n: i64, seed: i64) -> u64 {
    let mut h: u64 = 14695981039346656037u64;
    let mut i: i64 = 0;
    while i < n {
        let b: u64 = ((seed + i * 37) & 255) as u64;
        h = (h ^ b).wrapping_mul(1099511628211u64);
        i = i + 1;
    }
    h
}

fn splitmix64(x: u64) -> u64 {
    let mut z: u64 = x.wrapping_add(11400714819323198485u64);
    z = (z ^ (z >> 30)).wrapping_mul(13787848793156543929u64);
    z = (z ^ (z >> 27)).wrapping_mul(10723151780598845931u64);
    z ^ (z >> 31)
}

fn hash_mix(n: i64, seed: i64) -> u64 {
    let mut h: u64 = fnv1a_mix(n, seed);
    let mut i: i64 = 0;
    while i < n {
        h = splitmix64(h ^ ((seed + i) as u64));
        i = i + 1;
    }
    h
}

fn main() -> i32 {
    let a = fnv1a_mix(12, 7);
    let b = splitmix64(9876543210123456789u64);
    let c = hash_mix(9, 3);
    (((a ^ b ^ c) & 127) as i32)
}
"""

PROGRAM_PAGE_TABLE_WALK = r"""
fn pml4_index(va: i64) -> i64 { (va >> 39) & 511 }
fn pdpt_index(va: i64) -> i64 { (va >> 30) & 511 }
fn pd_index(va: i64) -> i64 { (va >> 21) & 511 }
fn pt_index(va: i64) -> i64 { (va >> 12) & 511 }
fn page_offset(va: i64) -> i64 { va & 4095 }

fn walk_check(va: i64, e4: i64, e3: i64, e2: i64, e1: i64, req_w: i64, req_u: i64, req_x: i64) -> i64 {
    if (e4 & 1) == 0 { return 0; }
    if (e3 & 1) == 0 { return 0; }
    if (e2 & 1) == 0 { return 0; }
    if (e1 & 1) == 0 { return 0; }
    if req_w != 0 {
        if (e4 & 2) == 0 { return 0; }
        if (e3 & 2) == 0 { return 0; }
        if (e2 & 2) == 0 { return 0; }
        if (e1 & 2) == 0 { return 0; }
    }
    if req_u != 0 {
        if (e4 & 4) == 0 { return 0; }
        if (e3 & 4) == 0 { return 0; }
        if (e2 & 4) == 0 { return 0; }
        if (e1 & 4) == 0 { return 0; }
    }
    if req_x != 0 {
        if e1 < 0 { return 0; }
    }
    let idx = pml4_index(va) * 7 + pdpt_index(va) * 13 + pd_index(va) * 29 + pt_index(va) * 41 + page_offset(va);
    idx + (e1 & 255) * 64 + (e2 & 15) * 512 + (e3 & 7) * 4096 + (e4 & 3) * 16384
}

fn main() -> i32 {
    let va: i64 = 4886718345;
    let a = walk_check(va, 7, 7, 7, 7, 1, 1, 1);
    let b = walk_check(va, 7, 5, 7, 7, 1, 1, 0);
    let c = walk_check(va, 7, 7, 7, 7, 0, 0, 0);
    ((a + b + c) & 127) as i32
}
"""

PROGRAM_BLOCK_HEADER_VERIFY = r"""
fn rotl64(x: u64, k: u64) -> u64 {
    let s = k & 63;
    (x << s) | (x >> ((64 - s) & 63))
}

fn merkle_combine(a: u64, b: u64) -> u64 {
    let mut x: u64 = a ^ b.wrapping_mul(1099511628211u64);
    x = rotl64(x, 17) ^ a.wrapping_add(11400714819323198485u64);
    x = x.wrapping_mul(13787848793156543929u64);
    x ^ (x >> 31)
}

fn merkle_root(a: u64, b: u64, c: u64, d: u64) -> u64 {
    merkle_combine(merkle_combine(a, b), merkle_combine(c, d))
}

fn meets_target(hash: u64, target: u64) -> i64 {
    if hash <= target { return 1; }
    0
}

fn mine_nonce(seed: u64, target: u64, start: i64, attempts: i64) -> i64 {
    let mut nonce: i64 = start;
    let mut i: i64 = 0;
    while i < attempts {
        let h = merkle_combine(seed, nonce as u64);
        if h <= target { return nonce; }
        nonce = nonce + 1;
        i = i + 1;
    }
    -1
}

fn main() -> i32 {
    let r = merkle_root(11, 22, 33, 44);
    let n = mine_nonce(r, 9223372036854775808u64, 0, 64);
    let ok = meets_target(merkle_combine(r, 7), 10000000000000000000u64);
    ((n + ok + (((r >> 56) & 255) as i64)) & 127) as i32
}
"""

PROGRAM_Q4_QUANT_DOT = r"""
fn unpack_s4(nib: i64) -> i64 {
    let v = nib & 15;
    if v >= 8 { v - 16 } else { v }
}

fn pack_s4_pair(lo: i64, hi: i64) -> u64 {
    ((lo & 15) as u64) | (((hi & 15) as u64) << 4)
}

fn pack_s4_8(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, h: i64) -> u64 {
    let p0 = (a & 15) as u64;
    let p1 = ((b & 15) as u64) << 4;
    let p2 = ((c & 15) as u64) << 8;
    let p3 = ((d & 15) as u64) << 12;
    let p4 = ((e & 15) as u64) << 16;
    let p5 = ((f & 15) as u64) << 20;
    let p6 = ((g & 15) as u64) << 24;
    let p7 = ((h & 15) as u64) << 28;
    p0 | p1 | p2 | p3 | p4 | p5 | p6 | p7
}

fn q4_dot_sym(ap: u64, wp: u64, lanes: i64) -> i64 {
    let mut acc: i64 = 0;
    let mut x: u64 = ap;
    let mut w: u64 = wp;
    let mut i: i64 = 0;
    while i < lanes {
        let av = unpack_s4((x & 15u64) as i64);
        let wv = unpack_s4((w & 15u64) as i64);
        acc = acc + av * wv;
        x = x >> 4;
        w = w >> 4;
        i = i + 1;
    }
    acc
}

fn q4_dot_affine(ap: u64, wp: u64, lanes: i64, zero_point: i64) -> i64 {
    let mut acc: i64 = 0;
    let mut x: u64 = ap;
    let mut w: u64 = wp;
    let mut i: i64 = 0;
    while i < lanes {
        let aq = ((x & 15u64) as i64) - zero_point;
        let wv = unpack_s4((w & 15u64) as i64);
        acc = acc + aq * wv;
        x = x >> 4;
        w = w >> 4;
        i = i + 1;
    }
    acc
}

fn quant_s4(x: i64, scale: i64) -> i64 {
    if scale <= 0 { return 0; }
    let q = x / scale;
    if q < -8 { -8 } else { if q > 7 { 7 } else { q } }
}

fn main() -> i32 {
    let ap = pack_s4_8(3, 5, 2, 1, 7, 4, 6, 2);
    let wp = pack_s4_8(1, -2, 3, -4, 5, -6, 7, -8);
    let sym = q4_dot_sym(ap, wp, 8);
    let aff = q4_dot_affine(ap, wp, 8, 8);
    let qa = quant_s4(93, 13);
    let qb = quant_s4(-105, 13);
    let qc = quant_s4(7, 0);
    let pair = pack_s4_pair(-1, 7);
    let test = unpack_s4(15) + unpack_s4(7);
    ((sym + aff + qa + qb + qc + (pair as i64) + test) & 127) as i32
}
"""

PROGRAM_CRC32_BITWISE = r"""
fn crc32_byte(crc: u64, byte: u64) -> u64 {
    let mut c: u64 = (crc ^ byte) & 4294967295u64;
    let mut i: i64 = 0;
    while i < 8 {
        if (c & 1u64) != 0u64 {
            c = (c >> 1) ^ 3988292384u64;
        } else {
            c = c >> 1;
        }
        c = c & 4294967295u64;
        i = i + 1;
    }
    c
}

fn crc32_word(crc: u64, word: u64, nbytes: i64) -> u64 {
    let mut c: u64 = crc & 4294967295u64;
    let mut w: u64 = word;
    let mut i: i64 = 0;
    while i < nbytes {
        c = crc32_byte(c, w & 255u64);
        w = w >> 8;
        i = i + 1;
    }
    c
}

fn crc32_bitwise(data: u64, nbytes: i64) -> u64 {
    let mut c: u64 = 4294967295u64;
    c = crc32_word(c, data, nbytes);
    (c ^ 4294967295u64) & 4294967295u64
}

fn crc32_words(w0: u64, w1: u64, n0: i64, n1: i64) -> u64 {
    let mut c: u64 = 4294967295u64;
    c = crc32_word(c, w0, n0);
    c = crc32_word(c, w1, n1);
    (c ^ 4294967295u64) & 4294967295u64
}

fn frame_checksum(seq: u64, payload: u64, nbytes: i64) -> u64 {
    let mut c: u64 = 4294967295u64;
    c = crc32_word(c, seq, 4);
    c = crc32_word(c, payload, nbytes);
    (c ^ 4294967295u64) & 4294967295u64
}

fn main() -> i32 {
    let a = crc32_bitwise(305419896u64, 4);
    let b = crc32_words(4050765991979987505u64, 57u64, 8, 1);
    let d = frame_checksum(7u64, 1311768467463790320u64, 8);
    let e = crc32_word(0u64, 12345678901234567890u64, 8);
    ((a ^ b ^ d ^ e) & 127) as i32
}
"""

PROGRAM_UTF8_VALIDATE = r"""
fn utf8_byte(data: u64, pos: i64) -> i64 {
    if pos < 0 { return 0; }
    if pos >= 8 { return 0; }
    let sh = ((pos & 7) * 8) as u64;
    ((data >> sh) & 255u64) as i64
}

fn utf8_seq_len(lead: i64) -> i64 {
    let b = lead & 255;
    if b < 128 { return 1; }
    if b < 194 { return 0; }
    if b < 224 { return 2; }
    if b < 240 { return 3; }
    if b < 245 { return 4; }
    0
}

fn utf8_decode_at(data: u64, pos: i64, nbytes: i64) -> i64 {
    if pos < 0 { return -1; }
    if pos >= nbytes { return -1; }
    let b0 = utf8_byte(data, pos);
    let n = utf8_seq_len(b0);
    if n == 0 { return -1; }
    if pos + n > nbytes { return -1; }
    if n == 1 { return (b0 << 3) | 1; }
    let b1 = utf8_byte(data, pos + 1);
    if (b1 & 192) != 128 { return -1; }
    if n == 2 {
        let cp = ((b0 & 31) << 6) | (b1 & 63);
        if cp < 128 { return -1; }
        return (cp << 3) | 2;
    }
    let b2 = utf8_byte(data, pos + 2);
    if (b2 & 192) != 128 { return -1; }
    if n == 3 {
        if b0 == 224 { if b1 < 160 { return -1; } }
        if b0 == 237 { if b1 >= 160 { return -1; } }
        let cp = ((b0 & 15) << 12) | ((b1 & 63) << 6) | (b2 & 63);
        if cp < 2048 { return -1; }
        if cp >= 55296 { if cp <= 57343 { return -1; } }
        return (cp << 3) | 3;
    }
    let b3 = utf8_byte(data, pos + 3);
    if (b3 & 192) != 128 { return -1; }
    if b0 == 240 { if b1 < 144 { return -1; } }
    if b0 == 244 { if b1 >= 144 { return -1; } }
    let cp = ((b0 & 7) << 18) | ((b1 & 63) << 12) | ((b2 & 63) << 6) | (b3 & 63);
    if cp < 65536 { return -1; }
    if cp > 1114111 { return -1; }
    (cp << 3) | 4
}

fn utf8_codepoint(data: u64, nbytes: i64) -> i64 {
    let dec = utf8_decode_at(data, 0, nbytes);
    if dec < 0 { -1 } else { dec >> 3 }
}

fn utf8_validate(data: u64, nbytes: i64) -> i64 {
    let mut pos: i64 = 0;
    while pos < nbytes {
        let dec = utf8_decode_at(data, pos, nbytes);
        if dec < 0 { return 0; }
        pos = pos + (dec & 7);
    }
    1
}

fn main() -> i32 {
    let good = utf8_validate(34529625307202369u64, 7);
    let cp = utf8_codepoint(34529625307202369u64, 7);
    let bad = utf8_validate(8429805u64, 3);
    ((good * 13 + cp + bad * 5) & 127) as i32
}
"""

PROGRAM_MOD_ARITH = r"""
fn mul_mod_u64(a: u64, b: u64, m: u64) -> u64 {
    if m == 0u64 { return 0u64; }
    let mut aa: u64 = a % m;
    let mut bb: u64 = b % m;
    let mut res: u64 = 0u64;
    let mut i: i64 = 0;
    while i < 64 {
        if (bb & 1u64) != 0u64 {
            if res >= m - aa { res = res - (m - aa); } else { res = res + aa; }
        }
        bb = bb >> 1;
        if aa >= m - aa { aa = aa - (m - aa); } else { aa = aa + aa; }
        i = i + 1;
    }
    res
}

fn pow_mod_u64(base: u64, exp: u64, m: u64) -> u64 {
    if m == 0u64 { return 0u64; }
    if m == 1u64 { return 0u64; }
    let mut result: u64 = 1u64;
    let mut b: u64 = base % m;
    let mut e: u64 = exp;
    while e != 0u64 {
        if (e & 1u64) != 0u64 {
            result = mul_mod_u64(result, b, m);
        }
        b = mul_mod_u64(b, b, m);
        e = e >> 1;
    }
    result
}

fn mod_add_u64(a: u64, b: u64, m: u64) -> u64 {
    if m == 0u64 { return 0u64; }
    let x: u64 = a % m;
    let y: u64 = b % m;
    if x >= m - y { x - (m - y) } else { x + y }
}

fn mod_arith_sum(a: u64, b: u64, exp: u64, m: u64) -> u64 {
    let p = pow_mod_u64(a, exp, m);
    let q = mul_mod_u64(a, b, m);
    let r = mod_add_u64(p, q, m);
    mod_add_u64(r, b, m)
}

fn main() -> i32 {
    let a = pow_mod_u64(2u64, 65537u64, 1000000007u64);
    let b = mul_mod_u64(18446744073709551615u64, 12345678901234567890u64, 18446744073709551557u64);
    let c = pow_mod_u64(123456789u64, 987654321u64, 18446744073709551557u64);
    let d = mod_arith_sum(7u64, 9u64, 13u64, 1000003u64);
    ((a ^ b ^ c ^ d) & 127u64) as i32
}
"""

PROGRAM_BASE64_CODEC = r"""
fn b64_val(ch: i64) -> i64 {
    let c = ch & 255;
    if c >= 65 { if c <= 90 { return c - 65; } }
    if c >= 97 { if c <= 122 { return c - 97 + 26; } }
    if c >= 48 { if c <= 57 { return c - 48 + 52; } }
    if c == 43 { return 62; }
    if c == 47 { return 63; }
    -1
}

fn b64_char(v: i64) -> i64 {
    let x = v & 63;
    if x < 26 { return 65 + x; }
    if x < 52 { return 97 + (x - 26); }
    if x < 62 { return 48 + (x - 52); }
    if x == 62 { return 43; }
    47
}

fn b64_encode3(b0: i64, b1: i64, b2: i64, nbytes: i64) -> u64 {
    let g = ((b0 & 255) << 16) | ((b1 & 255) << 8) | (b2 & 255);
    let p0 = b64_char((g >> 18) & 63);
    let p1 = b64_char((g >> 12) & 63);
    let mut p2: i64 = 61;
    if nbytes >= 2 { p2 = b64_char((g >> 6) & 63); }
    let mut p3: i64 = 61;
    if nbytes >= 3 { p3 = b64_char(g & 63); }
    (p0 as u64) | ((p1 as u64) << 8) | ((p2 as u64) << 16) | ((p3 as u64) << 24)
}

fn b64_decode_quad(w: u64) -> i64 {
    let c0 = (w & 255u64) as i64;
    let c1 = ((w >> 8) & 255u64) as i64;
    let c2 = ((w >> 16) & 255u64) as i64;
    let c3 = ((w >> 24) & 255u64) as i64;
    if c0 == 61 { return -1; }
    if c1 == 61 { return -1; }
    let v0 = b64_val(c0);
    let v1 = b64_val(c1);
    if v0 < 0 { return -1; }
    if v1 < 0 { return -1; }
    if c2 == 61 {
        if c3 != 61 { return -1; }
        if (v1 & 15) != 0 { return -1; }
        let g0 = (v0 << 18) | (v1 << 12);
        return 16777216 | (g0 >> 16);
    }
    let v2 = b64_val(c2);
    if v2 < 0 { return -1; }
    if c3 == 61 {
        if (v2 & 3) != 0 { return -1; }
        let g1 = (v0 << 18) | (v1 << 12) | (v2 << 6);
        return 33554432 | (g1 >> 8);
    }
    let v3 = b64_val(c3);
    if v3 < 0 { return -1; }
    50331648 | (v0 << 18) | (v1 << 12) | (v2 << 6) | v3
}

fn b64_roundtrip(b0: i64, b1: i64, b2: i64, nbytes: i64) -> i64 {
    let enc = b64_encode3(b0, b1, b2, nbytes);
    b64_decode_quad(enc)
}

fn main() -> i32 {
    let enc = b64_encode3(77, 97, 110, 3);
    let dec = b64_decode_quad(enc);
    let one = b64_encode3(102, 0, 0, 1);
    let bad = b64_decode_quad(1027434586u64);
    let vals = b64_val(90) + b64_val(97) + b64_val(57) + b64_val(43) + b64_val(47) + b64_char(62) + b64_char(63);
    let e0 = (enc & 255u64) as i64;
    let o0 = (one & 255u64) as i64;
    let d0 = dec & 255;
    ((e0 + o0 + d0 + bad * 3 + vals) & 127) as i32
}
"""

PROGRAM_SHA256_ROUND = r"""
fn rotr32(x: u32, n: u32) -> u32 {
    let s = n & 31u32;
    if s == 0u32 { return x; }
    (x >> s) | (x << (32u32 - s))
}

fn small_sigma0(x: u32) -> u32 {
    rotr32(x, 7u32) ^ rotr32(x, 18u32) ^ (x >> 3u32)
}

fn small_sigma1(x: u32) -> u32 {
    rotr32(x, 17u32) ^ rotr32(x, 19u32) ^ (x >> 10u32)
}

fn big_sigma0(x: u32) -> u32 {
    rotr32(x, 2u32) ^ rotr32(x, 13u32) ^ rotr32(x, 22u32)
}

fn big_sigma1(x: u32) -> u32 {
    rotr32(x, 6u32) ^ rotr32(x, 11u32) ^ rotr32(x, 25u32)
}

fn ch32(e: u32, f: u32, g: u32) -> u32 {
    (e & f) ^ ((!e) & g)
}

fn maj32(a: u32, b: u32, c: u32) -> u32 {
    (a & b) ^ (a & c) ^ (b & c)
}

fn sha256_t1(h: u32, e: u32, f: u32, g: u32, k: u32, w: u32) -> u32 {
    h.wrapping_add(big_sigma1(e)).wrapping_add(ch32(e, f, g)).wrapping_add(k).wrapping_add(w)
}

fn sha256_t2(a: u32, b: u32, c: u32) -> u32 {
    big_sigma0(a).wrapping_add(maj32(a, b, c))
}

fn sha256_round_ae(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32, g: u32, h: u32, k: u32, w: u32) -> u64 {
    let t1 = sha256_t1(h, e, f, g, k, w);
    let t2 = sha256_t2(a, b, c);
    let na = t1.wrapping_add(t2);
    let ne = d.wrapping_add(t1);
    ((na as u64) << 32) | (ne as u64)
}

fn main() -> i32 {
    let a: u32 = 0x6a09e667u32;
    let b: u32 = 0xbb67ae85u32;
    let c: u32 = 0x3c6ef372u32;
    let d: u32 = 0xa54ff53au32;
    let e: u32 = 0x510e527fu32;
    let f: u32 = 0x9b05688cu32;
    let g: u32 = 0x1f83d9abu32;
    let h: u32 = 0x5be0cd19u32;
    let r = sha256_round_ae(a, b, c, d, e, f, g, h, 0x428a2f98u32, 0x61626380u32);
    let s0 = small_sigma0(0x61626380u32);
    let s1 = small_sigma1(0x5be0cd19u32);
    let mix = (s0 ^ s1 ^ ch32(e, f, g) ^ maj32(a, b, c)) & 127u32;
    let v = ((r & 127u64) as i64) + (((r >> 32) & 127u64) as i64) + (mix as i64);
    (v & 127) as i32
}
"""

PROGRAM_JSON_NUM_SCAN = r"""
fn json_byte(data: u64, pos: i64) -> i64 {
    if pos < 0 { return 0; }
    if pos >= 8 { return 0; }
    let sh = ((pos & 7) * 8) as u64;
    ((data >> sh) & 255u64) as i64
}

fn json_int_scan(data: u64, pos: i64, nbytes: i64) -> i64 {
    if pos < 0 { return -1; }
    if pos >= nbytes { return -1; }
    let mut p = pos;
    let mut neg: i64 = 0;
    let b = json_byte(data, p);
    if b == 45 {
        neg = 1;
        p = p + 1;
        if p >= nbytes { return -1; }
    }
    let first = json_byte(data, p);
    if first < 48 { return -1; }
    if first > 57 { return -1; }
    if first == 48 {
        p = p + 1;
        if p < nbytes {
            let nx = json_byte(data, p);
            if nx >= 48 { if nx <= 57 { return -1; } }
        }
        let consumed0 = p - pos;
        return consumed0 << 32;
    }
    let mut val: i64 = 0;
    while p < nbytes {
        let d = json_byte(data, p);
        if d < 48 { break; }
        if d > 57 { break; }
        val = val * 10 + (d - 48);
        p = p + 1;
    }
    let consumed = p - pos;
    if consumed <= 0 { return -1; }
    if neg != 0 { val = -val; }
    (consumed << 32) | (val & 4294967295)
}

fn json_hex_val(ch: i64) -> i64 {
    let c = ch & 255;
    if c >= 48 { if c <= 57 { return c - 48; } }
    if c >= 65 { if c <= 70 { return c - 65 + 10; } }
    if c >= 97 { if c <= 102 { return c - 97 + 10; } }
    -1
}

fn json_escape_scan(data: u64, pos: i64, nbytes: i64) -> i64 {
    if pos < 0 { return -1; }
    if pos + 1 >= nbytes { return -1; }
    let b0 = json_byte(data, pos);
    if b0 != 92 { return -1; }
    let b1 = json_byte(data, pos + 1);
    if b1 == 117 {
        if pos + 6 > nbytes { return -1; }
        let h0 = json_hex_val(json_byte(data, pos + 2));
        let h1 = json_hex_val(json_byte(data, pos + 3));
        let h2 = json_hex_val(json_byte(data, pos + 4));
        let h3 = json_hex_val(json_byte(data, pos + 5));
        if h0 < 0 { return -1; }
        if h1 < 0 { return -1; }
        if h2 < 0 { return -1; }
        if h3 < 0 { return -1; }
        return 6;
    }
    if b1 == 34 { return 2; }
    if b1 == 92 { return 2; }
    if b1 == 47 { return 2; }
    if b1 == 98 { return 2; }
    if b1 == 102 { return 2; }
    if b1 == 110 { return 2; }
    if b1 == 114 { return 2; }
    if b1 == 116 { return 2; }
    -1
}

fn main() -> i32 {
    let n = json_int_scan(858927405u64, 0, 4);
    let e1 = json_escape_scan(28252u64, 0, 8);
    let e2 = json_escape_scan(53078836475228u64, 0, 8);
    ((((n >> 32) * 7) + (n & 255) + e1 * 3 + e2 * 5) & 127) as i32
}
"""

PROGRAM_FIXED_SOFTMAX_WEIGHT = r"""
fn q16_exp2_frac(f: i64) -> i64 {
    let x = f & 65535;
    let seg = (x >> 14) & 3;
    let t = x - (seg << 14);
    let mut ylo: i64 = 65536;
    let mut yhi: i64 = 77936;
    if seg == 1 { ylo = 77936; yhi = 92682; }
    if seg == 2 { ylo = 92682; yhi = 110218; }
    if seg == 3 { ylo = 110218; yhi = 131072; }
    ylo + (((yhi - ylo) * t) >> 16)
}

fn q16_exp2(x: i64) -> i64 {
    let mut n = x >> 16;
    if n > 15 { n = 15; }
    if n < -16 { n = -16; }
    let f = x & 65535;
    let mut r = q16_exp2_frac(f);
    if n >= 0 {
        let mut k: i64 = 0;
        while k < n {
            r = r << 1;
            k = k + 1;
        }
    } else {
        let mut k: i64 = 0;
        while k > n {
            r = r >> 1;
            k = k - 1;
        }
    }
    r
}

fn q16_mul(a: i64, b: i64) -> i64 {
    (a * b) >> 16
}

fn softmax_weighted4(s0: i64, s1: i64, s2: i64, s3: i64, v0: i64, v1: i64, v2: i64, v3: i64) -> i64 {
    let mut mx = s0;
    if s1 > mx { mx = s1; }
    if s2 > mx { mx = s2; }
    if s3 > mx { mx = s3; }
    let w0 = q16_exp2(s0 - mx);
    let w1 = q16_exp2(s1 - mx);
    let w2 = q16_exp2(s2 - mx);
    let w3 = q16_exp2(s3 - mx);
    let denom = w0 + w1 + w2 + w3;
    if denom <= 0 { return 0; }
    let num = q16_mul(w0, v0) + q16_mul(w1, v1) + q16_mul(w2, v2) + q16_mul(w3, v3);
    (num << 16) / denom
}

fn main() -> i32 {
    let e = q16_exp2(65536);
    let w = softmax_weighted4(0, 65536, -65536, 32768, 65536, 131072, 262144, 32768);
    let m = q16_mul(98304, 65536);
    ((e + w + m) & 127) as i32
}
"""

PROGRAM_VARINT_LEB128 = r"""
fn leb128_token_byte(lo: u64, hi: u64, idx: i64) -> i64 {
    if idx < 0 { return 0; }
    if idx < 8 {
        let sh = (idx * 8) as u64;
        ((lo >> sh) & 255u64) as i64
    } else {
        if idx >= 16 { return 0; }
        let sh = ((idx - 8) * 8) as u64;
        ((hi >> sh) & 255u64) as i64
    }
}

fn leb128_u_encode_len(v: u64) -> i64 {
    let mut x = v;
    let mut n: i64 = 1;
    while x >= 128u64 {
        x = x >> 7;
        n = n + 1;
    }
    n
}

fn leb128_u_byte(v: u64, idx: i64) -> i64 {
    if idx < 0 { return -1; }
    if idx > 9 { return -1; }
    let sh = (idx * 7) as u64;
    let x = v >> sh;
    if idx > 0 { if x == 0u64 { return -1; } }
    let low = (x & 127u64) as i64;
    if (x >> 7) != 0u64 { return low | 128; }
    low
}

fn leb128_u_valid(lo: u64, hi: u64, nbytes: i64) -> i64 {
    if nbytes < 1 { return 0; }
    if nbytes > 10 { return 0; }
    let mut i: i64 = 0;
    while i < nbytes {
        let b = leb128_token_byte(lo, hi, i);
        if i + 1 < nbytes {
            if (b & 128) == 0 { return 0; }
        } else {
            if (b & 128) != 0 { return 0; }
        }
        if i == 9 { if (b & 127) > 1 { return 0; } }
        i = i + 1;
    }
    1
}

fn leb128_u_decode(lo: u64, hi: u64, nbytes: i64) -> u64 {
    let mut res: u64 = 0u64;
    let mut i: i64 = 0;
    while i < nbytes {
        let b = leb128_token_byte(lo, hi, i) as u64;
        let sh = (i * 7) as u64;
        res = res | ((b & 127u64) << sh);
        i = i + 1;
    }
    res
}

fn leb128_zigzag_encode(v: i64) -> u64 {
    let uv = v as u64;
    if v < 0 { (uv << 1) ^ 18446744073709551615u64 } else { uv << 1 }
}

fn leb128_zigzag_decode(u: u64) -> i64 {
    let x = (u >> 1) as i64;
    let neg = (u & 1u64) as i64;
    if neg != 0 { x ^ -1 } else { x }
}

fn leb128_s_byte(v: i64, idx: i64) -> i64 {
    let z = leb128_zigzag_encode(v);
    leb128_u_byte(z, idx)
}

fn leb128_s_decode(lo: u64, hi: u64, nbytes: i64) -> i64 {
    let raw = leb128_u_decode(lo, hi, nbytes);
    leb128_zigzag_decode(raw)
}

fn main() -> i32 {
    let dec = leb128_u_decode(2526949u64, 0u64, 3);
    let s = leb128_s_decode(501u64, 0u64, 2);
    let eb = leb128_s_byte(-123, 1);
    let z = leb128_zigzag_encode(-123);
    ((((dec & 127u64) as i64) + s + eb + (z as i64)) & 127) as i32
}
"""

PROGRAM_BLOOM_FILTER = r"""
fn bloom_hash1(x: u64) -> u64 {
    let mut z: u64 = x ^ 11400714819323198485u64;
    z = z ^ (z >> 30);
    z = z.wrapping_mul(13787848793156543929u64);
    z = z ^ (z >> 27);
    z
}

fn bloom_hash2(x: u64) -> u64 {
    let mut z: u64 = x.wrapping_add(1099511628211u64);
    z = (z ^ (z >> 33)).wrapping_mul(2558358577u64);
    z = z ^ (z >> 29);
    z
}

fn bloom_insert(bits: u64, x: u64, k: i64) -> u64 {
    let h1 = bloom_hash1(x) & 63u64;
    let h2 = (bloom_hash2(x) | 1u64) & 63u64;
    let mut b = bits;
    let mut i: i64 = 0;
    while i < k {
        let pos = (h1 + ((i as u64) * h2)) & 63u64;
        b = b | (1u64 << pos);
        i = i + 1;
    }
    b
}

fn bloom_query(bits: u64, x: u64, k: i64) -> i64 {
    let h1 = bloom_hash1(x) & 63u64;
    let h2 = (bloom_hash2(x) | 1u64) & 63u64;
    let mut i: i64 = 0;
    while i < k {
        let pos = (h1 + ((i as u64) * h2)) & 63u64;
        if (bits & (1u64 << pos)) == 0u64 { return 0; }
        i = i + 1;
    }
    1
}

fn bloom_build3(a: u64, b: u64, c: u64, k: i64) -> u64 {
    let mut bits: u64 = 0u64;
    bits = bloom_insert(bits, a, k);
    bits = bloom_insert(bits, b, k);
    bits = bloom_insert(bits, c, k);
    bits
}

fn bloom_popcount64(x: u64) -> i64 {
    let mut v = x;
    let mut c: i64 = 0;
    while v != 0u64 {
        v = v & (v - 1u64);
        c = c + 1;
    }
    c
}

fn main() -> i32 {
    let bits = bloom_build3(11u64, 22u64, 33u64, 4);
    let q1 = bloom_query(bits, 22u64, 4);
    let q2 = bloom_query(bits, 44u64, 4);
    let pc = bloom_popcount64(bits);
    (((q1 * 7) + (q2 * 3) + pc + ((bits & 15u64) as i64)) & 127) as i32
}
"""

PROGRAM_RLE_CODEC = r"""
fn rle_byte(data: u64, pos: i64) -> i64 {
    if pos < 0 { return 0; }
    if pos >= 8 { return 0; }
    let sh = ((pos & 7) * 8) as u64;
    ((data >> sh) & 255u64) as i64
}

fn rle_run_count(data: u64, nbytes: i64) -> i64 {
    if nbytes <= 0 { return 0; }
    let mut lim = nbytes;
    if lim > 8 { lim = 8; }
    let mut i: i64 = 0;
    let mut runs: i64 = 0;
    let mut last: i64 = -1;
    while i < lim {
        let b = rle_byte(data, i);
        if i == 0 { runs = 1; } else {
            if b != last { runs = runs + 1; }
        }
        last = b;
        i = i + 1;
    }
    runs
}

fn rle_pack_len(data: u64, nbytes: i64) -> i64 {
    rle_run_count(data, nbytes) * 2
}

fn rle_pack_word(data: u64, nbytes: i64) -> u64 {
    if nbytes <= 0 { return 0u64; }
    let mut lim = nbytes;
    if lim > 8 { lim = 8; }
    let mut out: u64 = 0u64;
    let mut oi: i64 = 0;
    let mut i: i64 = 0;
    while i < lim {
        let b = rle_byte(data, i);
        let mut cnt: i64 = 1;
        let mut j: i64 = i + 1;
        while j < lim {
            if rle_byte(data, j) != b { break; }
            cnt = cnt + 1;
            j = j + 1;
        }
        if oi < 8 {
            out = out | (((cnt & 255) as u64) << ((oi * 8) as u64));
            oi = oi + 1;
        }
        if oi < 8 {
            out = out | (((b & 255) as u64) << ((oi * 8) as u64));
            oi = oi + 1;
        }
        i = i + cnt;
    }
    out
}

fn rle_unpack_word(packed: u64, packed_len: i64) -> u64 {
    let mut lim = packed_len;
    if lim < 0 { lim = 0; }
    if lim > 8 { lim = 8; }
    let mut out: u64 = 0u64;
    let mut oi: i64 = 0;
    let mut i: i64 = 0;
    while i + 1 < lim {
        let sh0 = (i * 8) as u64;
        let sh1 = ((i + 1) * 8) as u64;
        let cnt = ((packed >> sh0) & 255u64) as i64;
        let val = (packed >> sh1) & 255u64;
        let mut k: i64 = 0;
        while k < cnt {
            if oi < 8 {
                out = out | (val << ((oi * 8) as u64));
            }
            oi = oi + 1;
            k = k + 1;
        }
        i = i + 2;
    }
    out
}

fn rle_checksum(data: u64, nbytes: i64) -> u64 {
    if nbytes <= 0 { return 14695981039346656037u64; }
    let mut lim = nbytes;
    if lim > 8 { lim = 8; }
    let mut h: u64 = 14695981039346656037u64;
    let mut i: i64 = 0;
    while i < lim {
        let b = rle_byte(data, i) as u64;
        h = (h ^ b).wrapping_mul(1099511628211u64);
        i = i + 1;
    }
    h
}

fn main() -> i32 {
    let data = 4846791575839260993u64;
    let p = rle_pack_word(data, 8);
    let pl = rle_pack_len(data, 8);
    let u = rle_unpack_word(p, pl);
    let c = rle_checksum(data, 8);
    let rc = rle_run_count(data, 8);
    ((((p & 127u64) as i64) + ((u & 127u64) as i64) + ((c & 127u64) as i64) + rc) & 127) as i32
}
"""

PROGRAM_INT_MAT3_DET = r"""
fn mat_minor2(a: i64, b: i64, c: i64, d: i64) -> i64 {
    a * d - b * c
}

fn mat_trace3(a: i64, b: i64, c: i64) -> i64 {
    a + b + c
}

fn mat_det3(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, h: i64, i: i64) -> i64 {
    a * mat_minor2(e, f, h, i) - b * mat_minor2(d, f, g, i) + c * mat_minor2(d, e, g, h)
}

fn matmul_entry(a0: i64, a1: i64, a2: i64, b0: i64, b1: i64, b2: i64) -> i64 {
    a0 * b0 + a1 * b1 + a2 * b2
}

fn main() -> i32 {
    let d = mat_det3(1, 2, 3, 4, 5, 6, 7, 8, 10);
    let t = mat_trace3(1, 5, 10);
    let e = matmul_entry(1, 2, 3, 4, 5, 6);
    let m = mat_minor2(4, 5, 6, 10);
    ((d * 13 + t * 7 + e * 3 + m + 42) & 127) as i32
}
"""

PROGRAM_WIDTHS = r"""
fn mix16(a: i16, b: i16) -> i32 {
    let c: i16 = a + b;
    let d: i16 = c * 3;
    d as i32
}

fn roundtrip16(a: i16) -> i32 {
    let x: i16 = a;
    x as i32
}

fn mix8(a: u8, b: u8) -> u32 {
    let s: u8 = a + b;
    let x: u8 = a ^ b;
    (s as u32) + (x as u32)
}

fn main() -> i32 {
    (mix16(3, 4) + roundtrip16(-5) + (mix8(10, 20) as i32)) as i32
}
"""


def _expected_classify(a: int, b: int) -> int:
    r = 0
    if a < b:
        r += 1
    if a == b:
        r += 4
    else:
        r += 8
    if a > 0 and b < 0:
        r += 16
    if a & 1:
        r += 32
    if a >= 0 or b == 0:
        r += 64
    return r


def _expected_compute_kernel(n: int, stride: int) -> int:
    return sum(i * 8 + 0 + i * 16 + stride for i in range(max(n, 0)))


def _expected_dot_poly(n: int) -> int:
    return sum((i * 4 + 1) * (i * 2 + 3) for i in range(max(n, 0)))


def _expected_bitmix(x: int, y: int) -> int:
    a = (x ^ y) & 0xFFFF
    b = (x | y) << 2
    c = (b >> 1) ^ a
    return _s64((c ^ ((x * 3) & ((1 << 64) - 1))) + _trunc_div(y, 3))


_ARRAY_BASE = [10, 20, 30, 40]


def _expected_array_index(idx: int) -> int:
    return _ARRAY_BASE[idx & 3]


def _expected_array_mutate_roundtrip(x: int, idx: int) -> int:
    return sum([1, 2, 3, 4]) - [1, 2, 3, 4][idx & 3] + x


def _expected_struct_copy_update(x: int) -> int:
    return 1 * 1000 + x * 100 + 2 * 10 + 2


def _expected_struct_array_copy(x: int, idx: int) -> int:
    i = idx & 1
    base_x, base_y = [1, 3][i], [2, 4][i]
    return base_x * 1000 + x * 100 + (x + 10) * 10 + base_y


def _expected_struct_field_update(x: int, y: int) -> int:
    return x * 100 + y


def _expected_buf_arr_field(v: int, idx: int) -> int:
    return sum(_ARRAY_BASE) - _ARRAY_BASE[idx & 3] + v + 3


def _expected_arrays_main() -> int:
    return (
        _expected_array_index(2)
        + _expected_array_mutate_roundtrip(10, 1)
        + _expected_struct_copy_update(9)
        + _expected_struct_array_copy(5, 1)
        + _expected_struct_field_update(4, 6)
        + 17
        + _expected_buf_arr_field(50, 2)
    )


def _fib(n: int) -> int:
    return n if n <= 1 else _fib(n - 1) + _fib(n - 2)


def _sum_sq(n: int) -> int:
    return sum(i * i for i in range(1, n + 1))


def _call_chain(a: int, b: int) -> int:
    return _fib(a) + math.gcd(a, b) * 10 + _sum_sq(b)


def _rotl_u(a: int, k: int) -> int:
    a = _u64(a)
    s = k & 63
    return a if s == 0 else _u64((a << s) | (a >> (64 - s)))


def _decode2(bits: int) -> int:
    v = bits & 3
    if v == 1:
        return 1
    if v == 2:
        return -1
    return 0


def _field_ternary_dot(packed: int, n: int, seed: int) -> int:
    u = _u64(packed)
    acc = 0
    for j in range(max(n, 0)):
        lane = (u >> ((j & 31) * 2)) & 3
        t = _decode2(lane)
        w = ((seed + j * 5) & 7) - 3
        acc += t * w
    return _s64(acc)


def _expected_ternary_main() -> int:
    return (_field_ternary_dot(182371, 10, 3) + _field_ternary_dot(-12345, 8, -2)) & 127


def _expected_ring_sequence(n: int, seed: int) -> int:
    buf = [0] * 8
    head = tail = count = total = 0
    popped = checksum = 0
    i = 0
    while i < n:
        x = (seed + i * 3) & 255
        if count == 8:
            old = buf[head]
            total -= old
            head = (head + 1) & 7
            count -= 1
            popped += old
        buf[tail] = x
        tail = (tail + 1) & 7
        count += 1
        total += x
        if (i & 1) == 1 and count > 2:
            y = buf[head]
            total -= y
            head = (head + 1) & 7
            count -= 1
            popped += y
        checksum = checksum + total + count * 17 + head * 3 + tail * 5
        i += 1
    return (checksum + total * 13 + popped * 7 + count * 101
            + head * 1009 + tail * 10007)


def _expected_ring_main() -> int:
    return (_expected_ring_sequence(17, 5) + _expected_ring_sequence(9, -3)) & 127


def _fnv1a_mix(n: int, seed: int) -> int:
    h = 14695981039346656037
    for i in range(max(n, 0)):
        b = (seed + i * 37) & 255
        h = _u64((h ^ b) * 1099511628211)
    return h


def _splitmix64(x: int) -> int:
    z = _u64(_u64(x) + 11400714819323198485)
    z = _u64((z ^ (z >> 30)) * 13787848793156543929)
    z = _u64((z ^ (z >> 27)) * 10723151780598845931)
    return _u64(z ^ (z >> 31))


def _expected_hash_mix(n: int, seed: int) -> int:
    h = _fnv1a_mix(n, seed)
    for i in range(max(n, 0)):
        h = _splitmix64(_u64(h ^ _u64(seed + i)))
    return h


def _expected_hash_main() -> int:
    a = _fnv1a_mix(12, 7)
    b = _splitmix64(9876543210123456789)
    c = _expected_hash_mix(9, 3)
    return _u64(a ^ b ^ c) & 127


def _pml4_index(va: int) -> int:
    return (_s64(va) >> 39) & 511


def _pdpt_index(va: int) -> int:
    return (_s64(va) >> 30) & 511


def _pd_index(va: int) -> int:
    return (_s64(va) >> 21) & 511


def _pt_index(va: int) -> int:
    return (_s64(va) >> 12) & 511


def _page_offset(va: int) -> int:
    return _s64(va) & 4095


def _expected_walk_check(
    va: int, e4: int, e3: int, e2: int, e1: int,
    req_w: int, req_u: int, req_x: int,
) -> int:
    e4, e3, e2, e1 = _s64(e4), _s64(e3), _s64(e2), _s64(e1)
    for entry in (e4, e3, e2, e1):
        if (entry & 1) == 0:
            return 0
    if req_w != 0:
        for entry in (e4, e3, e2, e1):
            if (entry & 2) == 0:
                return 0
    if req_u != 0:
        for entry in (e4, e3, e2, e1):
            if (entry & 4) == 0:
                return 0
    if req_x != 0 and e1 < 0:
        return 0
    idx = (
        _pml4_index(va) * 7
        + _pdpt_index(va) * 13
        + _pd_index(va) * 29
        + _pt_index(va) * 41
        + _page_offset(va)
    )
    return _s64(
        idx + (e1 & 255) * 64 + (e2 & 15) * 512 + (e3 & 7) * 4096 + (e4 & 3) * 16384
    )


def _expected_page_table_main() -> int:
    va = 4886718345
    a = _expected_walk_check(va, 7, 7, 7, 7, 1, 1, 1)
    b = _expected_walk_check(va, 7, 5, 7, 7, 1, 1, 0)
    c = _expected_walk_check(va, 7, 7, 7, 7, 0, 0, 0)
    return (a + b + c) & 127


def _rotl64_u(x: int, k: int) -> int:
    x = _u64(x)
    s = k & 63
    return x if s == 0 else _u64((x << s) | (x >> (64 - s)))


def _merkle_combine(a: int, b: int) -> int:
    a, b = _u64(a), _u64(b)
    x = _u64(a ^ _u64(b * 1099511628211))
    x = _u64(_rotl64_u(x, 17) ^ _u64(a + 11400714819323198485))
    x = _u64(x * 13787848793156543929)
    return _u64(x ^ (x >> 31))


def _merkle_root(a: int, b: int, c: int, d: int) -> int:
    return _merkle_combine(_merkle_combine(a, b), _merkle_combine(c, d))


def _meets_target(h: int, target: int) -> int:
    return 1 if _u64(h) <= _u64(target) else 0


def _mine_nonce(seed: int, target: int, start: int, attempts: int) -> int:
    nonce = start
    i = 0
    while i < attempts:
        h = _merkle_combine(seed, _u64(nonce))
        if h <= _u64(target):
            return nonce
        nonce += 1
        i += 1
    return -1


def _expected_block_header_main() -> int:
    r = _merkle_root(11, 22, 33, 44)
    n = _mine_nonce(r, 9223372036854775808, 0, 64)
    ok = _meets_target(_merkle_combine(r, 7), 10000000000000000000)
    return (n + ok + ((r >> 56) & 255)) & 127


def _unpack_s4(nib: int) -> int:
    v = _s64(nib) & 15
    return v - 16 if v >= 8 else v


def _pack_s4_pair(lo: int, hi: int) -> int:
    return _u64((lo & 15) | ((hi & 15) << 4))


def _pack_s4_8(*vals: int) -> int:
    r = 0
    for i, v in enumerate(vals):
        r |= (v & 15) << (4 * i)
    return _u64(r)


def _q4_dot_sym(ap: int, wp: int, lanes: int) -> int:
    x, w = _u64(ap), _u64(wp)
    acc = 0
    for _ in range(max(0, lanes)):
        acc = _s64(acc + _unpack_s4(x & 15) * _unpack_s4(w & 15))
        x = _u64(x >> 4)
        w = _u64(w >> 4)
    return acc


def _q4_dot_affine(ap: int, wp: int, lanes: int, zero_point: int) -> int:
    x, w = _u64(ap), _u64(wp)
    zp = _s64(zero_point)
    acc = 0
    for _ in range(max(0, lanes)):
        aq = (x & 15) - zp
        acc = _s64(acc + aq * _unpack_s4(w & 15))
        x = _u64(x >> 4)
        w = _u64(w >> 4)
    return acc


def _quant_s4(x: int, scale: int) -> int:
    x, scale = _s64(x), _s64(scale)
    if scale <= 0:
        return 0
    q = _trunc_div(x, scale)
    if q < -8:
        return -8
    if q > 7:
        return 7
    return q


def _expected_q4_main() -> int:
    ap = _pack_s4_8(3, 5, 2, 1, 7, 4, 6, 2)
    wp = _pack_s4_8(1, -2, 3, -4, 5, -6, 7, -8)
    sym = _q4_dot_sym(ap, wp, 8)
    aff = _q4_dot_affine(ap, wp, 8, 8)
    qa = _quant_s4(93, 13)
    qb = _quant_s4(-105, 13)
    qc = _quant_s4(7, 0)
    pair = _pack_s4_pair(-1, 7)
    test = _unpack_s4(15) + _unpack_s4(7)
    return (sym + aff + qa + qb + qc + _s64(pair) + test) & 127


def _crc32_byte(crc: int, byte: int) -> int:
    c = (_u64(crc) ^ _u64(byte)) & 0xFFFFFFFF
    for _ in range(8):
        if c & 1:
            c = (c >> 1) ^ 0xEDB88320
        else:
            c >>= 1
        c &= 0xFFFFFFFF
    return c


def _crc32_word(crc: int, word: int, nbytes: int) -> int:
    c = _u64(crc) & 0xFFFFFFFF
    w = _u64(word)
    for _ in range(max(0, nbytes)):
        c = _crc32_byte(c, w & 0xFF)
        w = _u64(w >> 8)
    return c


def _crc32_bitwise(data: int, nbytes: int) -> int:
    c = _crc32_word(0xFFFFFFFF, data, nbytes)
    return _u64(c ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _crc32_words(w0: int, w1: int, n0: int, n1: int) -> int:
    c = _crc32_word(0xFFFFFFFF, w0, n0)
    c = _crc32_word(c, w1, n1)
    return _u64(c ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _frame_checksum(seq: int, payload: int, nbytes: int) -> int:
    c = _crc32_word(0xFFFFFFFF, seq, 4)
    c = _crc32_word(c, payload, nbytes)
    return _u64(c ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _expected_crc_main() -> int:
    a = _crc32_bitwise(305419896, 4)
    b = _crc32_words(4050765991979987505, 57, 8, 1)
    d = _frame_checksum(7, 1311768467463790320, 8)
    e = _crc32_word(0, 12345678901234567890, 8)
    return _u64(a ^ b ^ d ^ e) & 127


def _pack_bytes(bs: List[int]) -> int:
    v = 0
    for i, b in enumerate(bs):
        v |= (b & 255) << (8 * i)
    return _u64(v)


def _utf8_byte(data: int, pos: int) -> int:
    if pos < 0 or pos >= 8:
        return 0
    return (_u64(data) >> ((pos & 7) * 8)) & 255


def _utf8_seq_len(lead: int) -> int:
    b = _s64(lead) & 255
    if b < 128:
        return 1
    if b < 194:
        return 0
    if b < 224:
        return 2
    if b < 240:
        return 3
    if b < 245:
        return 4
    return 0


def _utf8_decode_at(data: int, pos: int, nbytes: int) -> int:
    pos, nbytes = _s64(pos), _s64(nbytes)
    if pos < 0 or pos >= nbytes:
        return -1
    b0 = _utf8_byte(data, pos)
    n = _utf8_seq_len(b0)
    if n == 0 or pos + n > nbytes:
        return -1
    if n == 1:
        return _s64((b0 << 3) | 1)
    b1 = _utf8_byte(data, pos + 1)
    if (b1 & 192) != 128:
        return -1
    if n == 2:
        cp = ((b0 & 31) << 6) | (b1 & 63)
        if cp < 128:
            return -1
        return _s64((cp << 3) | 2)
    b2 = _utf8_byte(data, pos + 2)
    if (b2 & 192) != 128:
        return -1
    if n == 3:
        if b0 == 224 and b1 < 160:
            return -1
        if b0 == 237 and b1 >= 160:
            return -1
        cp = ((b0 & 15) << 12) | ((b1 & 63) << 6) | (b2 & 63)
        if cp < 2048 or 55296 <= cp <= 57343:
            return -1
        return _s64((cp << 3) | 3)
    b3 = _utf8_byte(data, pos + 3)
    if (b3 & 192) != 128:
        return -1
    if b0 == 240 and b1 < 144:
        return -1
    if b0 == 244 and b1 >= 144:
        return -1
    cp = ((b0 & 7) << 18) | ((b1 & 63) << 12) | ((b2 & 63) << 6) | (b3 & 63)
    if cp < 65536 or cp > 1114111:
        return -1
    return _s64((cp << 3) | 4)


def _utf8_codepoint(data: int, nbytes: int) -> int:
    dec = _utf8_decode_at(data, 0, nbytes)
    return -1 if dec < 0 else dec >> 3


def _utf8_validate(data: int, nbytes: int) -> int:
    pos = 0
    while pos < _s64(nbytes):
        dec = _utf8_decode_at(data, pos, nbytes)
        if dec < 0:
            return 0
        pos += dec & 7
    return 1


def _expected_utf8_main() -> int:
    packed = _pack_bytes([0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x7A])
    good = _utf8_validate(packed, 7)
    cp = _utf8_codepoint(packed, 7)
    bad = _utf8_validate(_pack_bytes([0xED, 0xA0, 0x80]), 3)
    return (good * 13 + cp + bad * 5) & 127


_U64_MAX_PRIME = 18446744073709551557


def _mul_mod_u64(a: int, b: int, m: int) -> int:
    a, b, m = _u64(a), _u64(b), _u64(m)
    if m == 0:
        return 0
    aa, bb, res = a % m, b % m, 0
    for _ in range(64):
        if bb & 1:
            if res >= m - aa:
                res = res - (m - aa)
            else:
                res = res + aa
        bb >>= 1
        if aa >= m - aa:
            aa = aa - (m - aa)
        else:
            aa = aa + aa
    return _u64(res)


def _pow_mod_u64(base: int, exp: int, m: int) -> int:
    base, exp, m = _u64(base), _u64(exp), _u64(m)
    if m == 0 or m == 1:
        return 0
    result = 1
    b = base % m
    e = exp
    while e != 0:
        if e & 1:
            result = _mul_mod_u64(result, b, m)
        b = _mul_mod_u64(b, b, m)
        e >>= 1
    return _u64(result)


def _mod_add_u64(a: int, b: int, m: int) -> int:
    a, b, m = _u64(a), _u64(b), _u64(m)
    if m == 0:
        return 0
    x, y = a % m, b % m
    if x >= m - y:
        return _u64(x - (m - y))
    return _u64(x + y)


def _mod_arith_sum(a: int, b: int, exp: int, m: int) -> int:
    p = _pow_mod_u64(a, exp, m)
    q = _mul_mod_u64(a, b, m)
    r = _mod_add_u64(p, q, m)
    return _mod_add_u64(r, b, m)


def _expected_mod_main() -> int:
    a = _pow_mod_u64(2, 65537, 1000000007)
    b = _mul_mod_u64(18446744073709551615, 12345678901234567890, _U64_MAX_PRIME)
    c = _pow_mod_u64(123456789, 987654321, _U64_MAX_PRIME)
    d = _mod_arith_sum(7, 9, 13, 1000003)
    return (a ^ b ^ c ^ d) & 127


def _b64_val(ch: int) -> int:
    c = _s64(ch) & 255
    if 65 <= c <= 90:
        return c - 65
    if 97 <= c <= 122:
        return c - 97 + 26
    if 48 <= c <= 57:
        return c - 48 + 52
    if c == 43:
        return 62
    if c == 47:
        return 63
    return -1


def _b64_char(v: int) -> int:
    x = _s64(v) & 63
    if x < 26:
        return 65 + x
    if x < 52:
        return 97 + (x - 26)
    if x < 62:
        return 48 + (x - 52)
    if x == 62:
        return 43
    return 47


def _b64_encode3(b0: int, b1: int, b2: int, nbytes: int) -> int:
    g = ((_s64(b0) & 255) << 16) | ((_s64(b1) & 255) << 8) | (_s64(b2) & 255)
    p0 = _b64_char((g >> 18) & 63)
    p1 = _b64_char((g >> 12) & 63)
    p2 = _b64_char((g >> 6) & 63) if nbytes >= 2 else 61
    p3 = _b64_char(g & 63) if nbytes >= 3 else 61
    return _u64(p0 | (p1 << 8) | (p2 << 16) | (p3 << 24))


def _b64_decode_quad(w: int) -> int:
    w = _u64(w)
    c0, c1 = w & 255, (w >> 8) & 255
    c2, c3 = (w >> 16) & 255, (w >> 24) & 255
    if c0 == 61 or c1 == 61:
        return -1
    v0, v1 = _b64_val(c0), _b64_val(c1)
    if v0 < 0 or v1 < 0:
        return -1
    if c2 == 61:
        if c3 != 61 or (v1 & 15):
            return -1
        g0 = (v0 << 18) | (v1 << 12)
        return _s64(16777216 | (g0 >> 16))
    v2 = _b64_val(c2)
    if v2 < 0:
        return -1
    if c3 == 61:
        if v2 & 3:
            return -1
        g1 = (v0 << 18) | (v1 << 12) | (v2 << 6)
        return _s64(33554432 | (g1 >> 8))
    v3 = _b64_val(c3)
    if v3 < 0:
        return -1
    return _s64(50331648 | (v0 << 18) | (v1 << 12) | (v2 << 6) | v3)


def _b64_roundtrip(b0: int, b1: int, b2: int, nbytes: int) -> int:
    return _b64_decode_quad(_b64_encode3(b0, b1, b2, nbytes))


def _expected_base64_main() -> int:
    enc = _b64_encode3(77, 97, 110, 3)
    dec = _b64_decode_quad(enc)
    one = _b64_encode3(102, 0, 0, 1)
    bad = _b64_decode_quad(_pack_bytes([0x5A, 0x68, 0x3D, 0x3D]))
    vals = (
        _b64_val(90) + _b64_val(97) + _b64_val(57) + _b64_val(43)
        + _b64_val(47) + _b64_char(62) + _b64_char(63)
    )
    return ((enc & 255) + (one & 255) + (dec & 255) + bad * 3 + vals) & 127


def _rotr32(x: int, n: int) -> int:
    x = _u32(x)
    s = _u32(n) & 31
    if s == 0:
        return x
    return _u32((x >> s) | (x << (32 - s)))


def _small_sigma0(x: int) -> int:
    x = _u32(x)
    return _u32(_rotr32(x, 7) ^ _rotr32(x, 18) ^ (x >> 3))


def _small_sigma1(x: int) -> int:
    x = _u32(x)
    return _u32(_rotr32(x, 17) ^ _rotr32(x, 19) ^ (x >> 10))


def _big_sigma0(x: int) -> int:
    x = _u32(x)
    return _u32(_rotr32(x, 2) ^ _rotr32(x, 13) ^ _rotr32(x, 22))


def _big_sigma1(x: int) -> int:
    x = _u32(x)
    return _u32(_rotr32(x, 6) ^ _rotr32(x, 11) ^ _rotr32(x, 25))


def _ch32(e: int, f: int, g: int) -> int:
    e, f, g = _u32(e), _u32(f), _u32(g)
    return _u32((e & f) ^ ((~e) & g))


def _maj32(a: int, b: int, c: int) -> int:
    a, b, c = _u32(a), _u32(b), _u32(c)
    return _u32((a & b) ^ (a & c) ^ (b & c))


def _sha256_t1(h: int, e: int, f: int, g: int, k: int, w: int) -> int:
    h, e, f, g, k, w = map(_u32, (h, e, f, g, k, w))
    return _u32(h + _big_sigma1(e) + _ch32(e, f, g) + k + w)


def _sha256_t2(a: int, b: int, c: int) -> int:
    a, b, c = _u32(a), _u32(b), _u32(c)
    return _u32(_big_sigma0(a) + _maj32(a, b, c))


def _sha256_round_ae(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int, k: int, w: int) -> int:
    t1 = _sha256_t1(h, e, f, g, k, w)
    t2 = _sha256_t2(a, b, c)
    na = _u32(t1 + t2)
    ne = _u32(_u32(d) + t1)
    return _u64((na << 32) | ne)


def _expected_sha256_main() -> int:
    a, b, c, d = 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A
    e, f, g, h = 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
    r = _sha256_round_ae(a, b, c, d, e, f, g, h, 0x428A2F98, 0x61626380)
    mix = (
        _small_sigma0(0x61626380) ^ _small_sigma1(0x5BE0CD19)
        ^ _ch32(e, f, g) ^ _maj32(a, b, c)
    ) & 127
    return ((r & 127) + ((r >> 32) & 127) + mix) & 127


def _json_byte(data: int, pos: int) -> int:
    pos = _s64(pos)
    if pos < 0 or pos >= 8:
        return 0
    return (_u64(data) >> ((pos & 7) * 8)) & 255


def _json_int_scan(data: int, pos: int, nbytes: int) -> int:
    pos, nbytes = _s64(pos), _s64(nbytes)
    if pos < 0 or pos >= nbytes:
        return -1
    p = pos
    neg = 0
    b = _json_byte(data, p)
    if b == 45:
        neg = 1
        p += 1
        if p >= nbytes:
            return -1
    first = _json_byte(data, p)
    if first < 48 or first > 57:
        return -1
    if first == 48:
        p += 1
        if p < nbytes:
            nx = _json_byte(data, p)
            if 48 <= nx <= 57:
                return -1
        return _s64((p - pos) << 32)
    val = 0
    while p < nbytes:
        d = _json_byte(data, p)
        if d < 48 or d > 57:
            break
        val = _s64(val * 10 + (d - 48))
        p += 1
    consumed = p - pos
    if consumed <= 0:
        return -1
    if neg:
        val = _s64(-val)
    return _s64((consumed << 32) | (val & 0xFFFFFFFF))


def _json_hex_val(ch: int) -> int:
    c = _s64(ch) & 255
    if 48 <= c <= 57:
        return c - 48
    if 65 <= c <= 70:
        return c - 65 + 10
    if 97 <= c <= 102:
        return c - 97 + 10
    return -1


def _json_escape_scan(data: int, pos: int, nbytes: int) -> int:
    pos, nbytes = _s64(pos), _s64(nbytes)
    if pos < 0 or pos + 1 >= nbytes:
        return -1
    if _json_byte(data, pos) != 92:
        return -1
    b1 = _json_byte(data, pos + 1)
    if b1 == 117:
        if pos + 6 > nbytes:
            return -1
        hs = [_json_hex_val(_json_byte(data, pos + 2 + k)) for k in range(4)]
        if any(h < 0 for h in hs):
            return -1
        return 6
    if b1 in (34, 92, 47, 98, 102, 110, 114, 116):
        return 2
    return -1


def _expected_json_main() -> int:
    n = _json_int_scan(858927405, 0, 4)
    e1 = _json_escape_scan(28252, 0, 8)
    e2 = _json_escape_scan(53078836475228, 0, 8)
    return (((n >> 32) * 7) + (n & 255) + e1 * 3 + e2 * 5) & 127


_Q16_Y = (65536, 77936, 92682, 110218, 131072)


def _q16_exp2_frac(f: int) -> int:
    x = _s64(f) & 65535
    seg = (x >> 14) & 3
    t = x - (seg << 14)
    ylo, yhi = _Q16_Y[seg], _Q16_Y[seg + 1]
    return _s64(ylo + (((yhi - ylo) * t) >> 16))


def _q16_exp2(x: int) -> int:
    x = _s64(x)
    n = x >> 16
    if n > 15:
        n = 15
    if n < -16:
        n = -16
    r = _q16_exp2_frac(x & 65535)
    if n >= 0:
        for _ in range(n):
            r = _s64(r << 1)
    else:
        for _ in range(-n):
            r = r >> 1
    return _s64(r)


def _q16_mul(a: int, b: int) -> int:
    return _s64(_s64(_s64(a) * _s64(b)) >> 16)


def _softmax_weighted4(s0: int, s1: int, s2: int, s3: int, v0: int, v1: int, v2: int, v3: int) -> int:
    ss = [_s64(v) for v in (s0, s1, s2, s3)]
    vs = [_s64(v) for v in (v0, v1, v2, v3)]
    mx = max(ss)
    ws = [_q16_exp2(s - mx) for s in ss]
    denom = _s64(sum(ws))
    if denom <= 0:
        return 0
    num = _s64(sum(_q16_mul(w, v) for w, v in zip(ws, vs)))
    return _trunc_div(_s64(num << 16), denom)


def _expected_softmax_main() -> int:
    e = _q16_exp2(65536)
    w = _softmax_weighted4(0, 65536, -65536, 32768, 65536, 131072, 262144, 32768)
    m = _q16_mul(98304, 65536)
    return (e + w + m) & 127


def _leb128_token_byte(lo: int, hi: int, idx: int) -> int:
    idx = _s64(idx)
    if idx < 0:
        return 0
    if idx < 8:
        return (_u64(lo) >> (idx * 8)) & 255
    if idx >= 16:
        return 0
    return (_u64(hi) >> ((idx - 8) * 8)) & 255


def _leb128_u_encode_len(v: int) -> int:
    x = _u64(v)
    n = 1
    while x >= 128:
        x >>= 7
        n += 1
    return n


def _leb128_u_byte(v: int, idx: int) -> int:
    idx = _s64(idx)
    if idx < 0 or idx > 9:
        return -1
    x = _u64(v) >> (idx * 7)
    if idx > 0 and x == 0:
        return -1
    low = x & 127
    return low | 128 if (x >> 7) != 0 else low


def _leb128_u_valid(lo: int, hi: int, nbytes: int) -> int:
    nbytes = _s64(nbytes)
    if nbytes < 1 or nbytes > 10:
        return 0
    for i in range(nbytes):
        b = _leb128_token_byte(lo, hi, i)
        if i + 1 < nbytes:
            if (b & 128) == 0:
                return 0
        else:
            if (b & 128) != 0:
                return 0
        if i == 9 and (b & 127) > 1:
            return 0
    return 1


def _leb128_u_decode(lo: int, hi: int, nbytes: int) -> int:
    res = 0
    for i in range(_s64(nbytes)):
        b = _leb128_token_byte(lo, hi, i)
        res |= (b & 127) << (i * 7)
    return _u64(res)


def _leb128_zigzag_encode(v: int) -> int:
    v = _s64(v)
    uv = _u64(v)
    if v < 0:
        return _u64((uv << 1) ^ 0xFFFFFFFFFFFFFFFF)
    return _u64(uv << 1)


def _leb128_zigzag_decode(u: int) -> int:
    u = _u64(u)
    x = u >> 1
    if u & 1:
        return _s64(x ^ 0xFFFFFFFFFFFFFFFF)
    return _s64(x)


def _leb128_s_byte(v: int, idx: int) -> int:
    return _leb128_u_byte(_leb128_zigzag_encode(v), idx)


def _leb128_s_decode(lo: int, hi: int, nbytes: int) -> int:
    return _leb128_zigzag_decode(_leb128_u_decode(lo, hi, nbytes))


def _expected_varint_main() -> int:
    dec = _leb128_u_decode(2526949, 0, 3)
    s = _leb128_s_decode(501, 0, 2)
    eb = _leb128_s_byte(-123, 1)
    z = _leb128_zigzag_encode(-123)
    return (((dec & 127) + s + eb + _s64(z)) & 127)


def _bloom_hash1(x: int) -> int:
    x = _u64(x)
    z = _u64(x ^ 11400714819323198485)
    z = _u64(z ^ (z >> 30))
    z = _u64(z * 13787848793156543929)
    z = _u64(z ^ (z >> 27))
    return z


def _bloom_hash2(x: int) -> int:
    x = _u64(x)
    z = _u64(x + 1099511628211)
    z = _u64((z ^ (z >> 33)) * 2558358577)
    z = _u64(z ^ (z >> 29))
    return z


def _bloom_insert(bits: int, x: int, k: int) -> int:
    bits = _u64(bits)
    h1 = _bloom_hash1(x) & 63
    h2 = (_bloom_hash2(x) | 1) & 63
    b = bits
    for i in range(max(0, k)):
        pos = (h1 + i * h2) & 63
        b = _u64(b | (1 << pos))
    return b


def _bloom_query(bits: int, x: int, k: int) -> int:
    bits = _u64(bits)
    h1 = _bloom_hash1(x) & 63
    h2 = (_bloom_hash2(x) | 1) & 63
    for i in range(max(0, k)):
        pos = (h1 + i * h2) & 63
        if (bits & (1 << pos)) == 0:
            return 0
    return 1


def _bloom_build3(a: int, b: int, c: int, k: int) -> int:
    bits = 0
    bits = _bloom_insert(bits, a, k)
    bits = _bloom_insert(bits, b, k)
    bits = _bloom_insert(bits, c, k)
    return bits


def _bloom_popcount64(x: int) -> int:
    return bin(_u64(x)).count("1")


def _expected_bloom_main() -> int:
    bits = _bloom_build3(11, 22, 33, 4)
    q1 = _bloom_query(bits, 22, 4)
    q2 = _bloom_query(bits, 44, 4)
    pc = _bloom_popcount64(bits)
    return ((q1 * 7) + (q2 * 3) + pc + (bits & 15)) & 127


def _rle_byte(data: int, pos: int) -> int:
    pos = _s64(pos)
    if pos < 0 or pos >= 8:
        return 0
    return (_u64(data) >> ((pos & 7) * 8)) & 255


def _rle_run_count(data: int, nbytes: int) -> int:
    nbytes = _s64(nbytes)
    if nbytes <= 0:
        return 0
    lim = min(nbytes, 8)
    runs = 0
    last = -1
    for i in range(lim):
        b = _rle_byte(data, i)
        if i == 0:
            runs = 1
        elif b != last:
            runs += 1
        last = b
    return runs


def _rle_pack_len(data: int, nbytes: int) -> int:
    return _rle_run_count(data, nbytes) * 2


def _rle_pack_word(data: int, nbytes: int) -> int:
    nbytes = _s64(nbytes)
    if nbytes <= 0:
        return 0
    lim = min(nbytes, 8)
    out = []
    i = 0
    while i < lim:
        b = _rle_byte(data, i)
        cnt = 1
        j = i + 1
        while j < lim and _rle_byte(data, j) == b:
            cnt += 1
            j += 1
        out += [cnt & 255, b & 255]
        i += cnt
    v = 0
    for k, b in enumerate(out[:8]):
        v |= b << (8 * k)
    return _u64(v)


def _rle_unpack_word(packed: int, packed_len: int) -> int:
    lim = max(0, min(_s64(packed_len), 8))
    p = _u64(packed)
    out = 0
    oi = 0
    i = 0
    while i + 1 < lim:
        cnt = (p >> (i * 8)) & 255
        val = (p >> ((i + 1) * 8)) & 255
        for _ in range(cnt):
            if oi < 8:
                out |= val << (oi * 8)
            oi += 1
        i += 2
    return _u64(out)


def _rle_checksum(data: int, nbytes: int) -> int:
    h = 14695981039346656037
    nbytes = _s64(nbytes)
    if nbytes <= 0:
        return _u64(h)
    for i in range(min(nbytes, 8)):
        h = _u64((h ^ _rle_byte(data, i)) * 1099511628211)
    return _u64(h)


def _expected_rle_main() -> int:
    data = 4846791575839260993
    p = _rle_pack_word(data, 8)
    pl = _rle_pack_len(data, 8)
    u = _rle_unpack_word(p, pl)
    c = _rle_checksum(data, 8)
    rc = _rle_run_count(data, 8)
    return (((p & 127) + (u & 127) + (c & 127) + rc) & 127)


def _mat_minor2(a: int, b: int, c: int, d: int) -> int:
    return _s64(_s64(_s64(a) * _s64(d)) - _s64(_s64(b) * _s64(c)))


def _mat_trace3(a: int, b: int, c: int) -> int:
    return _s64(_s64(a) + _s64(b) + _s64(c))


def _mat_det3(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int, i: int) -> int:
    return _s64(
        _s64(_s64(a) * _mat_minor2(e, f, h, i))
        - _s64(_s64(b) * _mat_minor2(d, f, g, i))
        + _s64(_s64(c) * _mat_minor2(d, e, g, h))
    )


def _matmul_entry(a0: int, a1: int, a2: int, b0: int, b1: int, b2: int) -> int:
    return _s64(
        _s64(_s64(a0) * _s64(b0))
        + _s64(_s64(a1) * _s64(b1))
        + _s64(_s64(a2) * _s64(b2))
    )


def _expected_mat_main() -> int:
    d = _mat_det3(1, 2, 3, 4, 5, 6, 7, 8, 10)
    t = _mat_trace3(1, 5, 10)
    e = _matmul_entry(1, 2, 3, 4, 5, 6)
    m = _mat_minor2(4, 5, 6, 10)
    return _s64(d * 13 + t * 7 + e * 3 + m + 42) & 127


def _expected_shifts_main() -> int:
    a = -4 + 48  # shr_s(-16, 2) + shl_s(3, 4)
    b = _u64((1 << 64) - 1) >> 4 & 127
    c = _s64((1 << 63) - 1 + 1)
    d = _s64(-(1 << 63) - 1)
    e = _s64(3037000500 * 3037000500)
    return (a + b + ((c ^ d) & 15) + ((e >> 16) & 15)) & 127


def _programs() -> List[Dict[str, Any]]:
    return [
        {
            "name": "loops",
            "source": PROGRAM_LOOPS,
            "main_exit": (_expected_compute_kernel(10, 3) + _expected_dot_poly(5)) & 127,
            "functions": {
                "compute_kernel": (
                    "i64",
                    [
                        ([0, 3], 0),
                        ([1, 0], 0),
                        ([10, 3], _expected_compute_kernel(10, 3)),
                        ([25, -7], _expected_compute_kernel(25, -7)),
                    ],
                ),
                "dot_poly": (
                    "i64",
                    [
                        ([0], 0),
                        ([1], 3),
                        ([5], _expected_dot_poly(5)),
                        ([12], _expected_dot_poly(12)),
                    ],
                ),
                "main": ("i32", [([], (_expected_compute_kernel(10, 3) + _expected_dot_poly(5)) & 127)]),
            },
        },
        {
            "name": "branch_bits",
            "source": PROGRAM_BRANCH_BITS,
            "main_exit": _expected_classify(3, -2) + 5 + 7,
            "functions": {
                "classify": (
                    "i64",
                    [
                        ([a, b], _expected_classify(a, b))
                        for a, b in ((3, -2), (-3, -3), (0, 0), (4, 9), (-7, 0), (100, 50))
                    ],
                ),
                "clamp": (
                    "i64",
                    [
                        ([10, 0, 5], 5),
                        ([-4, 0, 5], 0),
                        ([3, 0, 5], 3),
                        ([-9, -10, -1], -9),
                    ],
                ),
                "absdiff": (
                    "i64",
                    [([10, 3], 7), ([3, 10], 7), ([7, 7], 0), ([-5, 4], 9)],
                ),
                "bitmix": (
                    "i64",
                    [
                        ([x, y], _expected_bitmix(x, y))
                        for x, y in ((0, 0), (0x1234, 0x5678), (-12345, 678), (255, -170))
                    ],
                ),
                "main": ("i32", [([], _expected_classify(3, -2) + 5 + 7)]),
            },
        },
        {
            "name": "division",
            "source": PROGRAM_DIVISION,
            "main_exit": (14 + 2 + 14 + 2) & 127,
            "functions": {
                "div_s": (
                    "i64",
                    [
                        ([100, 7], _trunc_div(100, 7)),
                        ([-100, 7], _trunc_div(-100, 7)),
                        ([100, -7], _trunc_div(100, -7)),
                        ([-100, -7], _trunc_div(-100, -7)),
                        ([0, 5], 0),
                    ],
                ),
                "rem_s": (
                    "i64",
                    [
                        ([100, 7], _trunc_rem(100, 7)),
                        ([-100, 7], _trunc_rem(-100, 7)),
                        ([100, -7], _trunc_rem(100, -7)),
                        ([-100, -7], _trunc_rem(-100, -7)),
                        ([0, 5], 0),
                    ],
                ),
                "div_u": (
                    "u64",
                    [
                        ([100, 7], 100 // 7),
                        ([(1 << 64) - 1, 3], ((1 << 64) - 1) // 3),
                        ([(1 << 63) + 12345, 0xFFFF], ((1 << 63) + 12345) // 0xFFFF),
                        ([0, 9], 0),
                    ],
                ),
                "rem_u": (
                    "u64",
                    [
                        ([100, 7], 100 % 7),
                        ([(1 << 64) - 1, 3], ((1 << 64) - 1) % 3),
                        ([(1 << 63) + 12345, 0xFFFF], ((1 << 63) + 12345) % 0xFFFF),
                        ([0, 9], 0),
                    ],
                ),
                "main": ("i32", [([], (14 + 2 + 14 + 2) & 127)]),
            },
        },
        {
            "name": "statics",
            "source": PROGRAM_STATICS,
            "main_exit": (4 + 13 + 2) & 127,
            "functions": {
                "step": ("i64", [([4], 4), ([-5], -5), ([0], 0)]),
                "pair_sum": ("i64", [([3, 4], 10), ([-2, 5], 1), ([0, 0], 0)]),
                "main": ("i32", [([], (4 + 13 + 2) & 127)]),
            },
        },
        {
            "name": "widths",
            "source": PROGRAM_WIDTHS,
            "main_exit": 21 - 5 + 60,
            "functions": {
                "mix16": (
                    "i32",
                    [
                        ([3, 4], 21),
                        ([-100, -50], _s32(-150 * 3)),
                        ([1000, -500], _s32(500 * 3)),
                    ],
                ),
                "roundtrip16": (
                    "i32",
                    [([-5], -5), ([0], 0), ([32767], 32767), ([-32768], -32768)],
                ),
                "mix8": (
                    "u32",
                    [
                        ([10, 20], (10 + 20) + (10 ^ 20)),
                        ([5, 7], (5 + 7) + (5 ^ 7)),
                        ([0, 1], 1 + 1),
                        ([100, 50], (100 + 50) + (100 ^ 50)),
                    ],
                ),
                "main": ("i32", [([], 21 - 5 + 60)]),
            },
        },
        {
            "name": "arrays_structs",
            "source": PROGRAM_ARRAYS_STRUCTS,
            "main_exit": _expected_arrays_main(),
            "functions": {
                "pair_sum_const": ("i64", [([], 17)]),
                "struct_copy_update": (
                    "i64",
                    [([x], _expected_struct_copy_update(x)) for x in (9, 0, -5)],
                ),
                "struct_array_copy": (
                    "i64",
                    [
                        ([x, i], _expected_struct_array_copy(x, i))
                        for x, i in ((5, 1), (-3, 0), (7, 2), (11, -1))
                    ],
                ),
                "array_index_test": (
                    "i64",
                    [([i], _expected_array_index(i)) for i in (0, 1, 2, 3, 4, -1)],
                ),
                "array_mutate_roundtrip": (
                    "i64",
                    [
                        ([x, i], _expected_array_mutate_roundtrip(x, i))
                        for x, i in ((10, 1), (-5, 3), (0, 0), (123, 7))
                    ],
                ),
                "struct_field_update": (
                    "i64",
                    [
                        ([x, y], _expected_struct_field_update(x, y))
                        for x, y in ((4, 6), (-7, 9), (0, 0), (100, -25))
                    ],
                ),
                "buf_arr_field": (
                    "i64",
                    [
                        ([v, i], _expected_buf_arr_field(v, i))
                        for v, i in ((50, 2), (0, 0), (100, 3), (-7, 5))
                    ],
                ),
                "main": ("i32", [([], _expected_arrays_main())]),
            },
        },
        {
            "name": "recursion_calls",
            "source": PROGRAM_RECURSION,
            "main_exit": (_fib(10) + math.gcd(1071, 462) + _sum_sq(5) + _call_chain(7, 12)) & 127,
            "functions": {
                "fib": ("i64", [([n], _fib(n)) for n in (0, 1, 2, 7, 10, 12)]),
                "gcd": (
                    "i64",
                    [
                        ([a, b], math.gcd(a, b))
                        for a, b in ((1071, 462), (48, 18), (17, 5), (0, 5))
                    ],
                ),
                "sum_sq": ("i64", [([n], _sum_sq(n)) for n in (0, 1, 5, 12, 20)]),
                "call_chain": (
                    "i64",
                    [
                        ([a, b], _call_chain(a, b))
                        for a, b in ((7, 12), (1, 1), (5, 5), (0, 3))
                    ],
                ),
                "main": (
                    "i32",
                    [([], (_fib(10) + math.gcd(1071, 462) + _sum_sq(5) + _call_chain(7, 12)) & 127)],
                ),
            },
        },
        {
            "name": "shift_overflow",
            "source": PROGRAM_SHIFTS,
            "main_exit": _expected_shifts_main(),
            "functions": {
                "shl_s": (
                    "i64",
                    [
                        ([a, k], _s64(a << (k & 63)))
                        for a, k in ((3, 4), (-1, 1), (1, 63), (0x1234, 8), (-255, 4))
                    ],
                ),
                "shr_s": (
                    "i64",
                    [
                        ([a, k], _s64(a) >> (k & 63))
                        for a, k in ((-16, 2), (-9, 1), (1024, 3), (-1, 63))
                    ],
                ),
                "shl_u": (
                    "u64",
                    [
                        ([a, k], _u64(_u64(a) << (k & 63)))
                        for a, k in (((1 << 63) + 1, 1), ((1 << 64) - 1, 4), (1, 63))
                    ],
                ),
                "shr_u": (
                    "u64",
                    [
                        ([a, k], _u64(a) >> (k & 63))
                        for a, k in (((1 << 64) - 1, 4), ((1 << 63) + 8, 3), (0, 5))
                    ],
                ),
                "wrap_add": (
                    "i64",
                    [
                        ([a, b], _s64(a + b))
                        for a, b in (((1 << 63) - 1, 1), (5, 7), ((1 << 63) - 1, (1 << 63) - 1))
                    ],
                ),
                "wrap_sub": (
                    "i64",
                    [
                        ([a, b], _s64(a - b))
                        for a, b in ((-(1 << 63), 1), (0, 1), ((1 << 63) - 1, -(1 << 63)))
                    ],
                ),
                "wrap_mul": (
                    "i64",
                    [
                        ([a, b], _s64(a * b))
                        for a, b in ((3037000500, 3037000500), (1234567, 7654321), (-2, 3))
                    ],
                ),
                "rotl_u": (
                    "u64",
                    [
                        ([a, k], _rotl_u(a, k))
                        for a, k in ((0x8000000000000001, 1), (0x123456789ABCDEF0, 0),
                                     (1, 63), (0x0123456789ABCDEF, 8))
                    ],
                ),
                "wrap_add32": (
                    "i32",
                    [
                        ([a, b], _s32(a + b))
                        for a, b in (((1 << 31) - 1, 1), (-5, 3), (100, 200))
                    ],
                ),
                "shr_s32": (
                    "i32",
                    [
                        ([a, k], _s32(_s32(a) >> (k & 31)))
                        for a, k in ((-(1 << 31), 31), (-16, 2), (1024, 2))
                    ],
                ),
                "main": ("i32", [([], _expected_shifts_main())]),
            },
        },
        {
            "name": "ternary_dot",
            "source": PROGRAM_TERNARY_DOT,
            "main_exit": _expected_ternary_main(),
            "functions": {
                "decode2": (
                    "i64",
                    [([v], _decode2(v)) for v in (0, 1, 2, 3, 4, -1, 182371)],
                ),
                "ternary_dot": (
                    "i64",
                    [
                        ([packed, n, seed], _field_ternary_dot(packed, n, seed))
                        for packed, n, seed in (
                            (0, 0, 3),
                            (0b01_10_00_01, 4, 0),
                            (182371, 10, 3),
                            (-12345, 8, -2),
                            (0x123456789ABCDEF, 12, 7),
                            (0x5555555555555555, 32, 5),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_ternary_main())]),
            },
        },
        {
            "name": "ring_buffer",
            "source": PROGRAM_RING_BUFFER,
            "main_exit": _expected_ring_main(),
            "functions": {
                "ring_sequence": (
                    "i64",
                    [
                        ([n, seed], _expected_ring_sequence(n, seed))
                        for n, seed in (
                            (0, 5), (1, 5), (2, 0), (3, -3), (8, 5),
                            (9, -3), (17, 5), (25, 11),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_ring_main())]),
            },
        },
        {
            "name": "hash_mix",
            "source": PROGRAM_HASH_MIX,
            "main_exit": _expected_hash_main(),
            "functions": {
                "fnv1a_mix": (
                    "u64",
                    [
                        ([n, seed], _fnv1a_mix(n, seed))
                        for n, seed in ((0, 0), (1, 7), (3, -3), (12, 7), (32, 0))
                    ],
                ),
                "splitmix64": (
                    "u64",
                    [
                        ([x], _splitmix64(x))
                        for x in (0, 1, 9876543210123456789, (1 << 64) - 1)
                    ],
                ),
                "hash_mix": (
                    "u64",
                    [
                        ([n, seed], _expected_hash_mix(n, seed))
                        for n, seed in ((0, 0), (1, 0), (3, 7), (9, 3), (16, 1))
                    ],
                ),
                "main": ("i32", [([], _expected_hash_main())]),
            },
        },
        {
            "name": "page_table_walk",
            "source": PROGRAM_PAGE_TABLE_WALK,
            "main_exit": _expected_page_table_main(),
            "functions": {
                "pml4_index": (
                    "i64",
                    [
                        ([va], _pml4_index(va))
                        for va in (0, 4886718345, (1 << 47) - 1, 0xFFFF800012345678, -1)
                    ],
                ),
                "pdpt_index": (
                    "i64",
                    [
                        ([va], _pdpt_index(va))
                        for va in (0, 4886718345, (1 << 47) - 1, 0xFFFF800012345678)
                    ],
                ),
                "pd_index": (
                    "i64",
                    [
                        ([va], _pd_index(va))
                        for va in (0, 4886718345, (1 << 47) - 1, -1)
                    ],
                ),
                "pt_index": (
                    "i64",
                    [
                        ([va], _pt_index(va))
                        for va in (0, 4886718345, 0x7FFFFFFFEFFF, -1)
                    ],
                ),
                "page_offset": (
                    "i64",
                    [
                        ([va], _page_offset(va))
                        for va in (0, 4886718345, 0x7FFFFFFFEFFF, -1)
                    ],
                ),
                "walk_check": (
                    "i64",
                    [
                        (
                            [va, e4, e3, e2, e1, rw, ru, rx],
                            _expected_walk_check(va, e4, e3, e2, e1, rw, ru, rx),
                        )
                        for va, e4, e3, e2, e1, rw, ru, rx in (
                            (4886718345, 7, 7, 7, 7, 1, 1, 1),
                            (4886718345, 7, 5, 7, 7, 1, 1, 0),
                            (4886718345, 7, 7, 7, 7, 0, 0, 0),
                            (4886718345, 6, 7, 7, 7, 0, 0, 0),
                            (4886718345, 7, 7, 7, -9223372036854775801, 0, 0, 1),
                            (4886718345, 7, 7, 7, -9223372036854775801, 0, 0, 0),
                            (0xFFFF800012345678, 0x67, 0x67, 0x67, 0x67, 1, 1, 1),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_page_table_main())]),
            },
        },
        {
            "name": "block_header_verify",
            "source": PROGRAM_BLOCK_HEADER_VERIFY,
            "main_exit": _expected_block_header_main(),
            "functions": {
                "rotl64": (
                    "u64",
                    [
                        ([x, k], _rotl64_u(x, k))
                        for x, k in (
                            (0, 0), (1, 1), (0x8000000000000001, 1),
                            (0x0123456789ABCDEF, 17), (0xDEADBEEFCAFEBABE, 63),
                        )
                    ],
                ),
                "merkle_combine": (
                    "u64",
                    [
                        ([a, b], _merkle_combine(a, b))
                        for a, b in (
                            (0, 0), (1, 2), (11, 22),
                            ((1 << 64) - 1, (1 << 64) - 1),
                            (0x0123456789ABCDEF, 0xFEDCBA9876543210),
                        )
                    ],
                ),
                "merkle_root": (
                    "u64",
                    [
                        ([a, b, c, d], _merkle_root(a, b, c, d))
                        for a, b, c, d in (
                            (11, 22, 33, 44),
                            (0, 0, 0, 0),
                            ((1 << 64) - 1, 1, 2, (1 << 63)),
                        )
                    ],
                ),
                "meets_target": (
                    "i64",
                    [
                        ([h, t], _meets_target(h, t))
                        for h, t in (
                            (5, 10), (10, 10), (11, 10),
                            ((1 << 64) - 1, (1 << 64) - 1), (0, (1 << 63)),
                        )
                    ],
                ),
                "mine_nonce": (
                    "i64",
                    [
                        (
                            [seed, target, start, attempts],
                            _mine_nonce(seed, target, start, attempts),
                        )
                        for seed, target, start, attempts in (
                            (_merkle_root(11, 22, 33, 44), 9223372036854775808, 0, 64),
                            (_merkle_root(11, 22, 33, 44), (1 << 64) - 1, 7, 3),
                            (_merkle_root(1, 2, 3, 4), 0, 0, 8),
                            (_merkle_root(1, 2, 3, 4), 18446744073709551615, -3, 2),
                            (0, 1 << 63, 4, 10),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_block_header_main())]),
            },
        },
        {
            "name": "q4_quant_dot",
            "source": PROGRAM_Q4_QUANT_DOT,
            "main_exit": _expected_q4_main(),
            "functions": {
                "unpack_s4": (
                    "i64",
                    [([v], _unpack_s4(v)) for v in (0, 1, 7, 8, 9, 15, -1, 23)],
                ),
                "pack_s4_pair": (
                    "u64",
                    [
                        ([lo, hi], _pack_s4_pair(lo, hi))
                        for lo, hi in (
                            (0, 0), (-1, 7), (7, -8), (15, 15), (-8, -8), (3, 5)
                        )
                    ],
                ),
                "pack_s4_8": (
                    "u64",
                    [
                        (list(vals), _pack_s4_8(*vals))
                        for vals in (
                            (1, 2, 3, 4, 5, 6, 7, 8),
                            (0, 1, 2, 3, 4, 5, 6, 7),
                            (-8, -7, -6, -5, -4, -3, -2, -1),
                            (15, 15, 15, 15, 15, 15, 15, 15),
                            (3, 5, 2, 1, 7, 4, 6, 2),
                        )
                    ],
                ),
                "q4_dot_sym": (
                    "i64",
                    [
                        ([ap, wp, lanes], _q4_dot_sym(ap, wp, lanes))
                        for ap, wp, lanes in (
                            (_pack_s4_8(3, 5, 2, 1, 7, 4, 6, 2),
                             _pack_s4_8(1, -2, 3, -4, 5, -6, 7, -8), 8),
                            (_pack_s4_8(3, 5, 2, 1, 7, 4, 6, 2),
                             _pack_s4_8(1, -2, 3, -4, 5, -6, 7, -8), 4),
                            (_pack_s4_8(-1, -2, -3, -4, 5, 6, 7, 0),
                             _pack_s4_8(7, -8, 6, -7, 5, -6, 4, -5), 8),
                            (_pack_s4_8(-8, -8, -8, -8, -8, -8, -8, -8),
                             _pack_s4_8(-8, -8, -8, -8, -8, -8, -8, -8), 8),
                            (_pack_s4_8(1, 1, 1, 1, 1, 1, 1, 1),
                             _pack_s4_8(1, 1, 1, 1, 1, 1, 1, 1), 0),
                            (_pack_s4_pair(-1, 7), _pack_s4_pair(-8, 7), 2),
                        )
                    ],
                ),
                "q4_dot_affine": (
                    "i64",
                    [
                        ([ap, wp, lanes, zp], _q4_dot_affine(ap, wp, lanes, zp))
                        for ap, wp, lanes, zp in (
                            (_pack_s4_8(3, 5, 2, 1, 7, 4, 6, 2),
                             _pack_s4_8(1, -2, 3, -4, 5, -6, 7, -8), 8, 8),
                            (_pack_s4_8(15, 0, 15, 0, 7, 8, 1, 2),
                             _pack_s4_8(-8, 7, -6, 5, -4, 3, -2, 1), 8, 0),
                            (_pack_s4_8(15, 0, 15, 0, 7, 8, 1, 2),
                             _pack_s4_8(-8, 7, -6, 5, -4, 3, -2, 1), 4, 15),
                            (_pack_s4_8(8, 8, 8, 8, 8, 8, 8, 8),
                             _pack_s4_8(7, 7, 7, 7, 7, 7, 7, 7), 8, 7),
                            (_pack_s4_8(1, 2, 3, 4, 5, 6, 7, 8),
                             _pack_s4_8(-1, -2, -3, -4, -5, -6, -7, -8), 8, 4),
                            (_pack_s4_pair(2, 13), _pack_s4_pair(-3, 5), 2, 8),
                        )
                    ],
                ),
                "quant_s4": (
                    "i64",
                    [
                        ([x, scale], _quant_s4(x, scale))
                        for x, scale in (
                            (93, 13), (-105, 13), (7, 0), (200, 5), (-200, 7),
                            (0, 5), (8, 1), (-8, 1), (100, -3), (-1, 1),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_q4_main())]),
            },
        },
        {
            "name": "crc32_bitwise",
            "source": PROGRAM_CRC32_BITWISE,
            "main_exit": _expected_crc_main(),
            "functions": {
                "crc32_byte": (
                    "u64",
                    [
                        ([crc, byte], _crc32_byte(crc, byte))
                        for crc, byte in (
                            (0, 0), (0xFFFFFFFF, 0), (0x12345678, 0xAB),
                            (0xDEADBEEF, 0), (0x80000000, 0xFF),
                            (0xFFFFFFFF, 0xFF), (1, 0x80),
                        )
                    ],
                ),
                "crc32_word": (
                    "u64",
                    [
                        ([crc, word, nbytes], _crc32_word(crc, word, nbytes))
                        for crc, word, nbytes in (
                            (0, 0, 0), (0xFFFFFFFF, 0x12345678, 4),
                            (0x12345678, 0xFEDCBA9876543210, 8),
                            (0, 0xAB, 1), (0xFFFFFFFF, 0x1122334455667788, 5),
                            (0xCAFEBABE, 0, 0),
                        )
                    ],
                ),
                "crc32_bitwise": (
                    "u64",
                    [
                        ([data, nbytes], _crc32_bitwise(data, nbytes))
                        for data, nbytes in (
                            (0, 0), (0x12345678, 4),
                            (0xFEDCBA9876543210, 8), (0xDEADBEEF, 3),
                            (0x0102030405060708, 7),
                            (0xFFFFFFFFFFFFFFFF, 8),
                        )
                    ],
                ),
                "crc32_words": (
                    "u64",
                    [
                        ([w0, w1, n0, n1], _crc32_words(w0, w1, n0, n1))
                        for w0, w1, n0, n1 in (
                            (4050765991979987505, 57, 8, 1),
                            (0, 0, 0, 0),
                            (0x1111111111111111, 0x2222222222222222, 8, 8),
                            (0xAB, 0xCD, 1, 1),
                            (4050765991979987505, 57, 8, 0),
                            (0x123456789ABCDEF0, 0x0FEDCBA987654321, 8, 4),
                        )
                    ],
                ),
                "frame_checksum": (
                    "u64",
                    [
                        ([seq, payload, nbytes], _frame_checksum(seq, payload, nbytes))
                        for seq, payload, nbytes in (
                            (0, 0, 0),
                            (7, 1311768467463790320, 8),
                            (0xFFFFFFFF, 0xDEADBEEF, 4),
                            (1, 0xAA, 1),
                            (42, 0x123456789ABCDEF0, 0),
                            (0x7FFFFFFF, 0xFFFFFFFFFFFFFFFF, 8),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_crc_main())]),
            },
        },
        {
            "name": "utf8_validate",
            "source": PROGRAM_UTF8_VALIDATE,
            "main_exit": _expected_utf8_main(),
            "functions": {
                "utf8_seq_len": (
                    "i64",
                    [
                        ([lead], _utf8_seq_len(lead))
                        for lead in (0, 65, 127, 128, 193, 194, 223, 224, 239, 240, 244, 245, 255)
                    ],
                ),
                "utf8_validate": (
                    "i64",
                    [
                        ([_pack_bytes(bs), nbytes], _utf8_validate(_pack_bytes(bs), nbytes))
                        for bs, nbytes in (
                            ([0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x7A], 7),
                            ([0xC2, 0x80], 2), ([0xDF, 0xBF], 2),
                            ([0xC0, 0x80], 2), ([0xC1, 0xBF], 2),
                            ([0xC2, 0x7F], 2), ([0xC2], 1),
                            ([0x80], 1), ([0xFF], 1),
                            ([0xE0, 0xA0, 0x80], 3), ([0xE0, 0x9F, 0xBF], 3),
                            ([0xE2, 0x82, 0xAC], 3), ([0xED, 0x9F, 0xBF], 3),
                            ([0xED, 0xA0, 0x80], 3), ([0xE2, 0x82], 2),
                            ([0xF0, 0x90, 0x80, 0x80], 4), ([0xF0, 0x8F, 0xBF, 0xBF], 4),
                            ([0xF3, 0xBF, 0xBF, 0xBF], 4), ([0xF4, 0x8F, 0xBF, 0xBF], 4),
                            ([0xF4, 0x90, 0x80, 0x80], 4), ([0xF5, 0x80, 0x80, 0x80], 4),
                            ([0xF0, 0x90, 0x80], 3),
                            ([0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x7A], 6),
                            ([0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x41], 6),
                        )
                    ],
                ),
                "utf8_codepoint": (
                    "i64",
                    [
                        ([_pack_bytes(bs), nbytes], _utf8_codepoint(_pack_bytes(bs), nbytes))
                        for bs, nbytes in (
                            ([0x41], 1), ([0xC3, 0xA9], 2), ([0xE2, 0x82, 0xAC], 3),
                            ([0xF0, 0x9F, 0x98, 0x80], 4), ([0xF4, 0x8F, 0xBF, 0xBF], 4),
                            ([0xED, 0xA0, 0x80], 3), ([0xC0, 0x80], 2), ([0xF0, 0x9F, 0x98], 3),
                        )
                    ],
                ),
                "utf8_decode_at": (
                    "i64",
                    [
                        ([_pack_bytes(bs), pos, nbytes], _utf8_decode_at(_pack_bytes(bs), pos, nbytes))
                        for bs, pos, nbytes in (
                            ([0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x7A], 0, 7),
                            ([0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x7A], 1, 7),
                            ([0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x7A], 3, 7),
                            ([0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x7A], 6, 7),
                            ([0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x7A], 7, 7),
                            ([0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0x7A], -1, 7),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_utf8_main())]),
            },
        },
        {
            "name": "mod_arith",
            "source": PROGRAM_MOD_ARITH,
            "main_exit": _expected_mod_main(),
            "functions": {
                "mul_mod_u64": (
                    "u64",
                    [
                        ([a, b, m], _mul_mod_u64(a, b, m))
                        for a, b, m in (
                            (0, 0, 0), (1, 1, 1), (2, 3, 5),
                            (123456789, 987654321, 1000000007),
                            (_U64_MAX_PRIME - 1, _U64_MAX_PRIME - 1, _U64_MAX_PRIME),
                            (_U64_MAX_PRIME - 1, 2, _U64_MAX_PRIME),
                            (18446744073709551615, 12345678901234567890, _U64_MAX_PRIME),
                            (12345678901234567890, 9876543210987654321, _U64_MAX_PRIME),
                            (0, 5, _U64_MAX_PRIME), (5, 0, _U64_MAX_PRIME),
                            (5, 7, 0), (5, 7, 2),
                        )
                    ],
                ),
                "pow_mod_u64": (
                    "u64",
                    [
                        ([base, exp, m], _pow_mod_u64(base, exp, m))
                        for base, exp, m in (
                            (2, 10, 1000), (2, 0, 1000), (0, 0, 7),
                            (3, 200, 1000000007), (2, 65537, 1000000007),
                            (2, 64, _U64_MAX_PRIME),
                            (123456789, 987654321, _U64_MAX_PRIME),
                            (3, 5, 0), (2, 5, 1),
                        )
                    ],
                ),
                "mod_add_u64": (
                    "u64",
                    [
                        ([a, b, m], _mod_add_u64(a, b, m))
                        for a, b, m in (
                            (0, 0, 7), (3, 4, 7),
                            (18446744073709551615, 18446744073709551615, _U64_MAX_PRIME),
                            (_U64_MAX_PRIME - 1, _U64_MAX_PRIME - 1, _U64_MAX_PRIME),
                            (5, 7, 0), (5, 7, 1),
                        )
                    ],
                ),
                "mod_arith_sum": (
                    "u64",
                    [
                        ([a, b, exp, m], _mod_arith_sum(a, b, exp, m))
                        for a, b, exp, m in (
                            (7, 9, 13, 1000003), (2, 3, 10, 1000),
                            (123456789, 987654321, 12, _U64_MAX_PRIME),
                            (0, 0, 0, 7), (5, 5, 5, 0),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_mod_main())]),
            },
        },
        {
            "name": "base64_codec",
            "source": PROGRAM_BASE64_CODEC,
            "main_exit": _expected_base64_main(),
            "functions": {
                "b64_val": (
                    "i64",
                    [([c], _b64_val(c)) for c in (65, 90, 97, 122, 48, 57, 43, 47, 61, 32, 0, 255)],
                ),
                "b64_char": (
                    "i64",
                    [([v], _b64_char(v)) for v in (0, 25, 26, 51, 52, 61, 62, 63, 64, 127, -1)],
                ),
                "b64_encode3": (
                    "u64",
                    [
                        ([b0, b1, b2, nbytes], _b64_encode3(b0, b1, b2, nbytes))
                        for b0, b1, b2, nbytes in (
                            (77, 97, 110, 3), (102, 0, 0, 1), (102, 111, 0, 2),
                            (0, 255, 128, 3), (255, 254, 253, 3), (1, 2, 3, 2), (1, 2, 3, 1),
                        )
                    ],
                ),
                "b64_decode_quad": (
                    "i64",
                    [
                        ([_pack_bytes(bs)], _b64_decode_quad(_pack_bytes(bs)))
                        for bs in (
                            [0x54, 0x57, 0x46, 0x75],  # TWFu
                            [0x5A, 0x67, 0x3D, 0x3D],  # Zg==
                            [0x5A, 0x6D, 0x38, 0x3D],  # Zm8=
                            [0x5A, 0x6D, 0x39, 0x76],  # Zm9v
                            [0x41, 0x41, 0x45, 0x43],  # AAEC
                            [0x2F, 0x2F, 0x37, 0x39],  # //79
                            [0x5A, 0x68, 0x3D, 0x3D],  # Zh== (bad pad bits)
                            [0x5A, 0x67, 0x3D, 0x41],  # Zg=A
                            [0x5A, 0x3D, 0x3D, 0x3D],  # Z===
                            [0x3D, 0x3D, 0x3D, 0x3D],  # ====
                            [0x5A, 0x6D, 0x39, 0x3D],  # Zm9=
                            [0x54, 0x51, 0x3D, 0x3D],  # TQ==
                            [0x54, 0x57, 0x45, 0x3D],  # TWE=
                        )
                    ],
                ),
                "b64_roundtrip": (
                    "i64",
                    [
                        ([b0, b1, b2, nbytes], _b64_roundtrip(b0, b1, b2, nbytes))
                        for b0, b1, b2, nbytes in (
                            (77, 97, 110, 3), (102, 0, 0, 1), (102, 111, 0, 2),
                            (0, 255, 128, 3), (255, 254, 253, 3),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_base64_main())]),
            },
        },
        {
            "name": "sha256_round",
            "source": PROGRAM_SHA256_ROUND,
            "main_exit": _expected_sha256_main(),
            "functions": {
                "rotr32": (
                    "u32",
                    [
                        ([x, n], _rotr32(x, n))
                        for x in (0, 1, 0x80000000, 0xFFFFFFFF, 0x12345678)
                        for n in (0, 1, 7, 13, 31)
                    ],
                ),
                "small_sigma0": (
                    "u32",
                    [
                        ([x], _small_sigma0(x))
                        for x in (0, 1, 0x80000000, 0xFFFFFFFF, 0x61626380, 0x5BE0CD19)
                    ],
                ),
                "small_sigma1": (
                    "u32",
                    [
                        ([x], _small_sigma1(x))
                        for x in (0, 1, 0x80000000, 0xFFFFFFFF, 0x61626380, 0x5BE0CD19)
                    ],
                ),
                "big_sigma0": (
                    "u32",
                    [([x], _big_sigma0(x)) for x in (0, 1, 0x80000000, 0xFFFFFFFF, 0x6A09E667)],
                ),
                "big_sigma1": (
                    "u32",
                    [([x], _big_sigma1(x)) for x in (0, 1, 0x80000000, 0xFFFFFFFF, 0x510E527F)],
                ),
                "ch32": (
                    "u32",
                    [
                        ([e, f, g], _ch32(e, f, g))
                        for e, f, g in (
                            (0, 0, 0), (0xFFFFFFFF, 0, 0xFFFFFFFF),
                            (0x12345678, 0x9ABCDEF0, 0x0FEDCBA9),
                            (0xAAAAAAAA, 0x55555555, 0xFFFFFFFF),
                        )
                    ],
                ),
                "maj32": (
                    "u32",
                    [
                        ([a, b, c], _maj32(a, b, c))
                        for a, b, c in (
                            (0, 0, 0), (0xFFFFFFFF, 0xFFFFFFFF, 0),
                            (0x12345678, 0x9ABCDEF0, 0x0FEDCBA9),
                            (0xAAAAAAAA, 0x55555555, 0xFFFFFFFF),
                        )
                    ],
                ),
                "sha256_t1": (
                    "u32",
                    [
                        ([h, e, f, g, k, w], _sha256_t1(h, e, f, g, k, w))
                        for h, e, f, g, k, w in (
                            (0x5BE0CD19, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x428A2F98, 0x61626380),
                            (0, 0, 0, 0, 0, 0),
                            (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
                            (1, 2, 3, 4, 5, 6),
                        )
                    ],
                ),
                "sha256_t2": (
                    "u32",
                    [
                        ([a, b, c], _sha256_t2(a, b, c))
                        for a, b, c in (
                            (0x6A09E667, 0xBB67AE85, 0x3C6EF372),
                            (0, 0, 0), (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF), (1, 2, 3),
                        )
                    ],
                ),
                "sha256_round_ae": (
                    "u64",
                    [
                        ([a, b, c, d, e, f, g, h, k, w], _sha256_round_ae(a, b, c, d, e, f, g, h, k, w))
                        for a, b, c, d, e, f, g, h, k, w in (
                            (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                             0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19, 0x428A2F98, 0x61626380),
                            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                            (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
                             0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
                            (1, 2, 3, 4, 5, 6, 7, 8, 9, 10),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_sha256_main())]),
            },
        },
        {
            "name": "json_num_scan",
            "source": PROGRAM_JSON_NUM_SCAN,
            "main_exit": _expected_json_main(),
            "functions": {
                "json_byte": (
                    "i64",
                    [
                        ([d, p], _json_byte(d, p))
                        for d, p in (
                            (_pack_bytes([65, 66, 67]), 0),
                            (_pack_bytes([65, 66, 67]), 2),
                            (0, 7), (0, -1), (0, 8),
                        )
                    ],
                ),
                "json_int_scan": (
                    "i64",
                    [
                        ([_pack_bytes(bs), pos, nbytes], _json_int_scan(_pack_bytes(bs), pos, nbytes))
                        for bs, pos, nbytes in (
                            ([49, 50, 51], 0, 3), ([45, 52, 50], 0, 3), ([48], 0, 1),
                            ([45, 48], 0, 2), ([48, 49], 0, 2), ([45, 48, 49], 0, 3),
                            ([49, 50, 51, 97, 98, 99], 0, 6), ([32, 49, 50], 0, 3),
                            ([43, 49, 50], 0, 3), ([45, 45, 49], 0, 3), ([45], 1, 1),
                            ([48, 120, 49, 48], 0, 4), ([57, 57, 57, 57, 57, 57, 57], 0, 7),
                            ([49, 50], 1, 2), ([49, 50], 2, 2),
                            ([57, 56, 55, 54, 53, 52, 51], 2, 7),
                            ([45, 49, 50, 51], 1, 4),
                        )
                    ],
                ),
                "json_hex_val": (
                    "i64",
                    [([c], _json_hex_val(c)) for c in (48, 57, 65, 70, 97, 102, 47, 58, 71, 103, 0, 255)],
                ),
                "json_escape_scan": (
                    "i64",
                    [
                        ([_pack_bytes(bs), pos, nbytes], _json_escape_scan(_pack_bytes(bs), pos, nbytes))
                        for bs, pos, nbytes in (
                            ([0x5C, 0x6E], 0, 2), ([0x5C, 0x22], 0, 2), ([0x5C, 0x5C], 0, 2),
                            ([0x5C, 0x2F], 0, 2), ([0x5C, 0x62], 0, 2), ([0x5C, 0x66], 0, 2),
                            ([0x5C, 0x72], 0, 2), ([0x5C, 0x74], 0, 2),
                            ([0x5C, 0x75, 0x31, 0x61, 0x46, 0x30], 0, 6),
                            ([0x5C, 0x75, 0x30, 0x30, 0x30, 0x30], 0, 6),
                            ([0x5C, 0x75, 0x46, 0x46, 0x46, 0x46], 0, 6),
                            ([0x5C, 0x75, 0x31, 0x32, 0x47, 0x34], 0, 6),
                            ([0x5C, 0x75, 0x31, 0x32], 0, 6),
                            ([0x5C, 0x78], 0, 2), ([0x78], 0, 1), ([0x5C], 0, 1),
                            ([0x61, 0x5C, 0x6E, 0x62], 0, 4),
                            ([0x61, 0x5C, 0x6E, 0x62], 1, 4),
                            ([0x61, 0x5C, 0x6E, 0x62], 2, 4),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_json_main())]),
            },
        },
        {
            "name": "fixed_softmax_weight",
            "source": PROGRAM_FIXED_SOFTMAX_WEIGHT,
            "main_exit": _expected_softmax_main(),
            "functions": {
                "q16_exp2_frac": (
                    "i64",
                    [
                        ([f], _q16_exp2_frac(f))
                        for f in (0, 1, 16383, 16384, 32767, 32768, 49151, 49152, 65535, 65536, -1)
                    ],
                ),
                "q16_exp2": (
                    "i64",
                    [
                        ([x], _q16_exp2(x))
                        for x in (
                            0, 65536, -65536, 32768, -32768, 16384, 49152, 98304,
                            -98304, 131072, -131072, 2 * 65536, -3 * 65536 + 8192,
                            15 * 65536, -16 * 65536, 20 * 65536,
                        )
                    ],
                ),
                "q16_mul": (
                    "i64",
                    [
                        ([a, b], _q16_mul(a, b))
                        for a, b in (
                            (65536, 65536), (32768, 32768), (-98304, 65536),
                            (98304, -32768), (1, 65536), (65535, 65535),
                            (0, 12345), (-1, 65536), (123456, 654321), (65536 * 3, 65536 * 4),
                        )
                    ],
                ),
                "softmax_weighted4": (
                    "i64",
                    [
                        ([s0, s1, s2, s3, v0, v1, v2, v3],
                         _softmax_weighted4(s0, s1, s2, s3, v0, v1, v2, v3))
                        for s0, s1, s2, s3, v0, v1, v2, v3 in (
                            (0, 65536, -65536, 32768, 65536, 131072, 262144, 32768),
                            (0, 0, 0, 0, 65536, 65536, 65536, 65536),
                            (65536, 65536, 65536, 65536, 65536, -65536, 131072, 0),
                            (0, 131072, -131072, 196608, -98304, 65536, 0, -65536),
                            (-65536, -32768, 0, 32768, 65536, 32767, -16384, 98304),
                            (262144, 0, -262144, 131072, 100000, 200000, 300000, 400000),
                            (0, 1, 2, 3, 65536, 65536, 65536, 65536),
                            (196608, 196608, -196608, -196608, 0, 65536, 131072, 196608),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_softmax_main())]),
            },
        },
        {
            "name": "varint_leb128",
            "source": PROGRAM_VARINT_LEB128,
            "main_exit": _expected_varint_main(),
            "functions": {
                "leb128_token_byte": (
                    "i64",
                    [
                        ([lo, hi, idx], _leb128_token_byte(lo, hi, idx))
                        for lo, hi, idx in (
                            [(0x268EE5, 0, i) for i in (0, 1, 2, 3)]
                            + [(0, 0x0102030405060708, i) for i in (8, 9, 15)]
                        )
                    ],
                ),
                "leb128_u_encode_len": (
                    "i64",
                    [
                        ([v], _leb128_u_encode_len(v))
                        for v in (
                            0, 1, 127, 128, 255, 16383, 16384, 624485,
                            2**32, 2**56, 2**63 - 1, 2**63, 2**64 - 1,
                        )
                    ],
                ),
                "leb128_u_byte": (
                    "i64",
                    [
                        ([v, idx], _leb128_u_byte(v, idx))
                        for v in (0, 1, 127, 128, 300, 624485, 2**64 - 1)
                        for idx in (0, 1, 2, 9, 10, -1)
                    ],
                ),
                "leb128_u_valid": (
                    "i64",
                    [
                        ([lo, hi, nbytes], _leb128_u_valid(lo, hi, nbytes))
                        for lo, hi, nbytes in (
                            (0, 0, 1), (127, 0, 1), (128, 0, 1), (0x80, 0, 1),
                            (0x268EE5, 0, 3), (0x268EE5, 0, 2), (0, 0, 0), (0, 0, 11),
                            (0x8000000000000000, 0x01, 10),
                            (0x8000000000000000, 0x02, 10),
                            (_pack_bytes([0xFF] * 8), _pack_bytes([0xFF, 0x01]), 10),
                            (_pack_bytes([0xFF] * 8), _pack_bytes([0xFF, 0x03]), 10),
                            (_pack_bytes([0x80] * 8), _pack_bytes([0x01]), 9),
                        )
                    ],
                ),
                "leb128_u_decode": (
                    "u64",
                    [
                        ([lo, hi, nbytes], _leb128_u_decode(lo, hi, nbytes))
                        for lo, hi, nbytes in (
                            (_pack_bytes([0x00]), 0, 1),
                            (_pack_bytes([0x7F]), 0, 1),
                            (_pack_bytes([0x80, 0x01]), 0, 2),
                            (_pack_bytes([0xE5, 0x8E, 0x26]), 0, 3),
                            (_pack_bytes([0xFF] * 8), _pack_bytes([0xFF, 0x01]), 10),
                            (_pack_bytes([0x80] * 8), _pack_bytes([0x01]), 9),
                            (_pack_bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]), 0, 8),
                        )
                    ],
                ),
                "leb128_zigzag_encode": (
                    "u64",
                    [
                        ([v], _leb128_zigzag_encode(v))
                        for v in (0, -1, 1, -2, 2, -64, 63, 64, -65, 2**63 - 1, -(2**63))
                    ],
                ),
                "leb128_zigzag_decode": (
                    "i64",
                    [
                        ([u], _leb128_zigzag_decode(u))
                        for u in (0, 1, 2, 3, 4, 126, 127, 128, 129, 2**64 - 1, 2**64 - 2, 2**63)
                    ],
                ),
                "leb128_s_byte": (
                    "i64",
                    [
                        ([v, idx], _leb128_s_byte(v, idx))
                        for v in (0, -1, 1, -2, 2, -64, 63, 64, -65, -123, 2**63 - 1, -(2**63))
                        for idx in (0, 1, 2, 9)
                    ],
                ),
                "leb128_s_decode": (
                    "i64",
                    [
                        ([lo, hi, nbytes], _leb128_s_decode(lo, hi, nbytes))
                        for lo, hi, nbytes in (
                            (_pack_bytes([0x00]), 0, 1),
                            (_pack_bytes([0x01]), 0, 1),
                            (_pack_bytes([0x02]), 0, 1),
                            (_pack_bytes([0x7F]), 0, 1),
                            (_pack_bytes([0x80, 0x01]), 0, 2),
                            (_pack_bytes([0xF5, 0x01]), 0, 2),
                            (_pack_bytes([0xE5, 0x8E, 0x26]), 0, 3),
                            (_pack_bytes([0xFF] * 8), _pack_bytes([0xFF, 0x01]), 10),
                            (_pack_bytes([0xFE] * 8), _pack_bytes([0xFF, 0x01]), 10),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_varint_main())]),
            },
        },
        {
            "name": "bloom_filter",
            "source": PROGRAM_BLOOM_FILTER,
            "main_exit": _expected_bloom_main(),
            "functions": {
                "bloom_hash1": (
                    "u64",
                    [
                        ([x], _bloom_hash1(x))
                        for x in (0, 1, 11, 22, 33, 2**64 - 1, 0x123456789ABCDEF0)
                    ],
                ),
                "bloom_hash2": (
                    "u64",
                    [
                        ([x], _bloom_hash2(x))
                        for x in (0, 1, 11, 22, 33, 2**64 - 1, 0x123456789ABCDEF0)
                    ],
                ),
                "bloom_insert": (
                    "u64",
                    [
                        ([bits, x, k], _bloom_insert(bits, x, k))
                        for bits in (0, 2**64 - 1, 0xAAAAAAAAAAAAAAAA)
                        for x in (0, 11, 22, 33, 2**64 - 1)
                        for k in (0, 1, 4, 8)
                    ],
                ),
                "bloom_query": (
                    "i64",
                    [
                        ([bits, x, k], _bloom_query(bits, x, k))
                        for bits, x, k in (
                            [(_bloom_build3(11, 22, 33, 4), x, 4) for x in (0, 11, 22, 33, 44, 2**64 - 1)]
                            + [
                                (0, 11, 4), (2**64 - 1, 11, 4),
                                (_bloom_insert(0, 7, 3), 7, 3),
                                (_bloom_insert(0, 7, 3), 7, 4),
                                (_bloom_insert(0, 7, 1), 7, 3),
                            ]
                        )
                    ],
                ),
                "bloom_build3": (
                    "u64",
                    [
                        ([a, b, c, k], _bloom_build3(a, b, c, k))
                        for a, b, c, k in (
                            (11, 22, 33, 4), (0, 0, 0, 1),
                            (2**64 - 1, 0, 42, 8), (1, 2, 3, 0), (12345, 67890, 24680, 6),
                        )
                    ],
                ),
                "bloom_popcount64": (
                    "i64",
                    [
                        ([x], _bloom_popcount64(x))
                        for x in (0, 1, 2, 3, 0xFF, 0xAAAAAAAAAAAAAAAA, 2**64 - 1, 0x123456789ABCDEF0)
                    ],
                ),
                "main": ("i32", [([], _expected_bloom_main())]),
            },
        },
        {
            "name": "rle_codec",
            "source": PROGRAM_RLE_CODEC,
            "main_exit": _expected_rle_main(),
            "functions": {
                "rle_byte": (
                    "i64",
                    [
                        ([d, p], _rle_byte(d, p))
                        for d, p in (
                            [(_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), i) for i in (0, 1, 2, 7, 8, -1)]
                            + [(0, 0)]
                        )
                    ],
                ),
                "rle_run_count": (
                    "i64",
                    [
                        ([d, n], _rle_run_count(d, n))
                        for d, n in (
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 8),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 0),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 3),
                            (_pack_bytes([1, 2, 3, 4, 5, 6, 7, 8]), 8),
                            (_pack_bytes([9, 9, 8, 8, 7]), 5),
                            (0, 8), (2**64 - 1, 8),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 9),
                        )
                    ],
                ),
                "rle_pack_len": (
                    "i64",
                    [
                        ([d, n], _rle_pack_len(d, n))
                        for d, n in (
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 8),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 0),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 3),
                            (_pack_bytes([1, 2, 3, 4, 5, 6, 7, 8]), 8),
                            (_pack_bytes([9, 9, 8, 8, 7]), 5),
                            (0, 8), (2**64 - 1, 8),
                        )
                    ],
                ),
                "rle_pack_word": (
                    "u64",
                    [
                        ([d, n], _rle_pack_word(d, n))
                        for d, n in (
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 8),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 0),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 3),
                            (_pack_bytes([1, 2, 3, 4, 5, 6, 7, 8]), 8),
                            (_pack_bytes([9, 9, 8, 8, 7]), 5),
                            (0, 8), (2**64 - 1, 8),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 9),
                        )
                    ],
                ),
                "rle_unpack_word": (
                    "u64",
                    [
                        ([p, plen], _rle_unpack_word(p, plen))
                        for p, plen in (
                            [(_rle_pack_word(d, n), _rle_pack_len(d, n))
                             for d, n in (
                                 (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 8),
                                 (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 0),
                                 (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 3),
                                 (_pack_bytes([1, 2, 3, 4, 5, 6, 7, 8]), 8),
                                 (_pack_bytes([9, 9, 8, 8, 7]), 5),
                                 (0, 8), (2**64 - 1, 8),
                             )]
                            + [
                                (0, 0), (0, 1), (_pack_bytes([2, 65, 3, 66]), 4),
                                (_pack_bytes([0, 65]), 2), (_pack_bytes([9, 65]), 2),
                            ]
                        )
                    ],
                ),
                "rle_checksum": (
                    "u64",
                    [
                        ([d, n], _rle_checksum(d, n))
                        for d, n in (
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 8),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 0),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 3),
                            (_pack_bytes([1, 2, 3, 4, 5, 6, 7, 8]), 8),
                            (_pack_bytes([9, 9, 8, 8, 7]), 5),
                            (0, 8), (2**64 - 1, 8),
                            (_pack_bytes([65, 65, 65, 66, 66, 67, 67, 67]), 9),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_rle_main())]),
            },
        },
        {
            "name": "int_mat3_det",
            "source": PROGRAM_INT_MAT3_DET,
            "main_exit": _expected_mat_main(),
            "functions": {
                "mat_minor2": (
                    "i64",
                    [
                        ([a, b, c, d], _mat_minor2(a, b, c, d))
                        for a, b, c, d in (
                            (1, 2, 3, 4), (0, 0, 0, 0), (-3, 5, 7, -2),
                            (100, 200, 300, 400), (-1, -2, -3, -4),
                        )
                    ],
                ),
                "mat_trace3": (
                    "i64",
                    [
                        ([a, b, c], _mat_trace3(a, b, c))
                        for a, b, c in (
                            (1, 2, 3), (0, 0, 0), (-5, 7, 3),
                            (1000000, -1000000, 42), (2**63 - 1, 1, -1),
                        )
                    ],
                ),
                "mat_det3": (
                    "i64",
                    [
                        ([a, b, c, d, e, f, g, h, i], _mat_det3(a, b, c, d, e, f, g, h, i))
                        for a, b, c, d, e, f, g, h, i in (
                            (1, 0, 0, 0, 1, 0, 0, 0, 1),
                            (2, 0, 0, 0, 3, 0, 0, 0, 4),
                            (1, 2, 3, 4, 5, 6, 7, 8, 10),
                            (1, 2, 3, 4, 5, 6, 7, 8, 9),
                            (0, 1, 2, -1, 0, 3, -2, -3, 0),
                            (-1, -2, -3, -4, -5, -6, -7, -8, -10),
                        )
                    ],
                ),
                "matmul_entry": (
                    "i64",
                    [
                        ([a0, a1, a2, b0, b1, b2], _matmul_entry(a0, a1, a2, b0, b1, b2))
                        for a0, a1, a2, b0, b1, b2 in (
                            (1, 2, 3, 4, 5, 6), (0, 0, 0, 1, 2, 3),
                            (-1, 2, -3, 4, -5, 6), (10, 20, 30, 1, 0, 1),
                            (2**63 - 1, 1, 0, 1, 0, 0),
                        )
                    ],
                ),
                "main": ("i32", [([], _expected_mat_main())]),
            },
        },
    ]


def _normalize(kind: str, value: int) -> int:
    if kind == "i64":
        return _s64(value)
    if kind == "u64":
        return _u64(value)
    if kind == "i32":
        return _s32(value)
    if kind == "u32":
        return _u32(value)
    raise ValueError(f"unknown result kind {kind}")


def _normalize_ext(ext: str) -> str:
    ext = ext.strip()
    if not ext:
        return ".ub"
    return ext if ext.startswith(".") else "." + ext


def run_closed_loop_suite(
    compiler: Path, source_ext: str = ".ub",
) -> Tuple[List[Dict[str, Any]], bool]:
    """Compile/lift/verify every program; return (per-program reports, all_ok)."""
    reports: List[Dict[str, Any]] = []
    all_ok = True
    source_ext = _normalize_ext(source_ext)

    with tempfile.TemporaryDirectory(prefix="mantle-opt-closed-loop-") as td:
        root = Path(td)
        for prog in _programs():
            src = root / f"{prog['name']}{source_ext}"
            obj_path = root / f"{prog['name']}.o"
            exe_path = root / f"{prog['name']}.bin"
            src.write_text(prog["source"])

            report: Dict[str, Any] = {
                "name": prog["name"],
                "ok": True,
                "mismatches": [],
                "cases_checked": 0,
                "outputs": [],
            }

            r_obj = subprocess.run([str(compiler), str(src), str(obj_path)], capture_output=True, text=True, timeout=60)
            if r_obj.returncode != 0 or not obj_path.is_file():
                raise RuntimeError(
                    f"[{prog['name']}] .o compile failed rc={r_obj.returncode}: {r_obj.stderr.strip()}"
                )
            r_exe = subprocess.run([str(compiler), str(src), str(exe_path)], capture_output=True, text=True, timeout=60)
            if r_exe.returncode != 0 or not exe_path.is_file():
                raise RuntimeError(
                    f"[{prog['name']}] exe compile failed rc={r_exe.returncode}: {r_exe.stderr.strip()}"
                )

            native = subprocess.run([str(exe_path)], capture_output=True, timeout=30)
            expected_exit = prog["main_exit"] & 0xFF
            if native.returncode != expected_exit:
                report["ok"] = False
                report["mismatches"].append(
                    {"kind": "native_exit", "expected": expected_exit, "actual": native.returncode}
                )

            obj_bytes = obj_path.read_bytes()
            crate = lift_elf64_to_mom(obj_bytes, module_name=prog["name"])
            report["obj_bytes"] = len(obj_bytes)
            report["text_bytes"] = _elf_text_size(obj_bytes)

            total_steps = 0
            lifted_microops = 0
            for fn_name, (kind, cases) in prog["functions"].items():
                target_fn = None
                for mod in crate.modules:
                    for fn in mod.functions:
                        if fn.name == fn_name:
                            target_fn = fn
                            break
                if target_fn is None:
                    raise RuntimeError(
                        f"[{prog['name']}] function {fn_name!r} not found in lifted MOM"
                    )
                lifted_microops += len(target_fn.microops)
                for args, expected in cases:
                    interp = MicroopInterpreter()
                    try:
                        raw = interp.run(crate, fn_name, list(args))
                    except Exception as exc:  # pragma: no cover - failure reporting path
                        report["ok"] = False
                        report["mismatches"].append(
                            {"fn": fn_name, "args": args, "expected": expected, "error": str(exc)}
                        )
                        report["outputs"].append(
                            {"fn": fn_name, "args": list(args), "kind": kind, "error": str(exc)}
                        )
                        continue
                    total_steps += interp._steps
                    got = _normalize(kind, raw)
                    exp = _normalize(kind, expected)
                    report["cases_checked"] += 1
                    report["outputs"].append(
                        {"fn": fn_name, "args": list(args), "kind": kind, "value": got}
                    )
                    if got != exp:
                        report["ok"] = False
                        report["mismatches"].append(
                            {"fn": fn_name, "args": args, "expected": exp, "actual": got}
                        )
                    if fn_name == "main" and not args:
                        # Direct native-executable vs lifted-MOM check (Linux exit status low 8 bits).
                        lifted_exit = _u32(raw) & 0xFF if kind in ("i32", "u32") else raw & 0xFF
                        if lifted_exit != native.returncode:
                            report["ok"] = False
                            report["mismatches"].append(
                                {
                                    "kind": "native_vs_lifted_main",
                                    "expected": native.returncode,
                                    "actual": lifted_exit,
                                }
                            )

            report["lifted_microops"] = lifted_microops
            report["total_dynamic_steps"] = total_steps
            report["native_exit"] = native.returncode
            if not report["ok"]:
                all_ok = False
            reports.append(report)
    return reports, all_ok


def _output_key(program: str, entry: Dict[str, Any]) -> Tuple[Any, ...]:
    value = entry["value"] if "value" in entry else ("ERROR", entry.get("error"))
    return (program, entry["fn"], tuple(entry["args"]), entry["kind"])


def compare_suite_outputs(
    baseline_reports: List[Dict[str, Any]],
    opt_reports: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Return output differences between two closed-loop suite runs."""
    base: Dict[Tuple[Any, ...], Any] = {}
    opt: Dict[Tuple[Any, ...], Any] = {}
    for r in baseline_reports:
        for entry in r["outputs"]:
            base[_output_key(r["name"], entry)] = entry.get("value", ("ERROR", entry.get("error")))
    for r in opt_reports:
        for entry in r["outputs"]:
            opt[_output_key(r["name"], entry)] = entry.get("value", ("ERROR", entry.get("error")))
    diffs: List[Dict[str, Any]] = []
    for key in sorted(set(base) | set(opt), key=repr):
        if key not in base:
            diffs.append({"key": key, "baseline": "<missing>", "opt": opt[key]})
        elif key not in opt:
            diffs.append({"key": key, "baseline": base[key], "opt": "<missing>"})
        elif base[key] != opt[key]:
            diffs.append({"key": key, "baseline": base[key], "opt": opt[key]})
    return diffs


def _print_compare_table(
    baseline_reports: List[Dict[str, Any]],
    opt_reports: List[Dict[str, Any]],
    diffs: List[Dict[str, Any]],
) -> None:
    diff_programs = {d["key"][0] for d in diffs}
    header = (
        f"{'program':<12} {'cases':>5}  {'text(B) base->opt (Δ)':<26} "
        f"{'microops base->opt (Δ)':<26} {'steps base->opt (Δ)':<28} status"
    )
    print(header)
    print("-" * len(header))
    tot_cases = tot_bt = tot_ot = tot_bm = tot_om = tot_bs = tot_os = 0
    opt_by_name = {r["name"]: r for r in opt_reports}
    for br in baseline_reports:
        orr = opt_by_name.get(br["name"])
        if orr is None:
            print(f"{br['name']:<12} {br['cases_checked']:>5}  (missing in opt run)")
            continue
        status = "IDENTICAL"
        if not br["ok"] or not orr["ok"]:
            status = "FAIL"
        if br["name"] in diff_programs:
            status = "DIFF"
        print(
            f"{br['name']:<12} {br['cases_checked']:>5}  "
            f"{br['text_bytes']:>5} -> {orr['text_bytes']:<5} ({orr['text_bytes'] - br['text_bytes']:+d})       "
            f"{br['lifted_microops']:>4} -> {orr['lifted_microops']:<4} ({orr['lifted_microops'] - br['lifted_microops']:+d})       "
            f"{br['total_dynamic_steps']:>6} -> {orr['total_dynamic_steps']:<6} ({orr['total_dynamic_steps'] - br['total_dynamic_steps']:+d})      "
            f"{status}"
        )
        tot_cases += br["cases_checked"]
        tot_bt += br["text_bytes"]
        tot_ot += orr["text_bytes"]
        tot_bm += br["lifted_microops"]
        tot_om += orr["lifted_microops"]
        tot_bs += br["total_dynamic_steps"]
        tot_os += orr["total_dynamic_steps"]
    print("-" * len(header))
    total_status = "IDENTICAL" if not diffs else "DIFF"
    print(
        f"{'TOTAL':<12} {tot_cases:>5}  "
        f"{tot_bt:>5} -> {tot_ot:<5} ({tot_ot - tot_bt:+d})       "
        f"{tot_bm:>4} -> {tot_om:<4} ({tot_om - tot_bm:+d})       "
        f"{tot_bs:>6} -> {tot_os:<6} ({tot_os - tot_bs:+d})      "
        f"{total_status}"
    )


class OptClosedLoopTests(unittest.TestCase):
    def test_normalize_ext(self) -> None:
        self.assertEqual(_normalize_ext(".ub"), ".ub")
        self.assertEqual(_normalize_ext(".sigil"), ".sigil")
        self.assertEqual(_normalize_ext("sigil"), ".sigil")
        self.assertEqual(_normalize_ext(""), ".ub")

    def test_compare_suite_outputs_detects_mismatch(self) -> None:
        base = [{"name": "p", "outputs": [
            {"fn": "f", "args": [1], "kind": "i64", "value": 7},
            {"fn": "g", "args": [], "kind": "i32", "value": 3},
        ]}]
        same = [{"name": "p", "outputs": [
            {"fn": "f", "args": [1], "kind": "i64", "value": 7},
            {"fn": "g", "args": [], "kind": "i32", "value": 3},
        ]}]
        self.assertEqual(compare_suite_outputs(base, same), [])
        changed = [{"name": "p", "outputs": [
            {"fn": "f", "args": [1], "kind": "i64", "value": 8},
            {"fn": "g", "args": [], "kind": "i32", "value": 3},
        ]}]
        diffs = compare_suite_outputs(base, changed)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["baseline"], 7)
        self.assertEqual(diffs[0]["opt"], 8)

    def test_multi_case_closed_loop_against_active_seed(self) -> None:
        compiler = _select_compiler()
        self.assertTrue(compiler.is_file(), f"compiler not found: {compiler}")
        reports, all_ok = run_closed_loop_suite(compiler)
        lines = []
        for r in reports:
            status = "PASS" if r["ok"] else "FAIL"
            lines.append(
                f"  [{status}] {r['name']}: cases={r['cases_checked']} "
                f"text={r['text_bytes']}B microops={r['lifted_microops']} "
                f"steps={r['total_dynamic_steps']} native_exit={r['native_exit']}"
            )
            for mm in r["mismatches"]:
                lines.append(f"    MISMATCH {mm}")
        print(f"OPT closed-loop suite compiler={compiler}")
        print("\n".join(lines))
        self.assertTrue(all_ok, "closed-loop mismatches:\n" + "\n".join(lines))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=None, help="Compiler path for a single-suite run")
    parser.add_argument(
        "--ext",
        default=".ub",
        help="Source file extension for generated programs (default: .ub; e.g. .sigil)",
    )
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASELINE", "OPT"),
        type=Path,
        default=None,
        help="Run the full suite against BASELINE and OPT, assert identical outputs, print before/after table",
    )
    args = parser.parse_args(argv)
    source_ext = _normalize_ext(args.ext)

    if args.compare is not None:
        baseline, opt = args.compare
        for label, path in (("baseline", baseline), ("opt", opt)):
            if not path.is_file():
                print(f"ERROR: {label} compiler not found: {path}", file=sys.stderr)
                return 2
        base_reports, base_ok = run_closed_loop_suite(baseline, source_ext)
        opt_reports, opt_ok = run_closed_loop_suite(opt, source_ext)
        diffs = compare_suite_outputs(base_reports, opt_reports)
        print("OPT closed-loop COMPARE")
        print(f"  baseline = {baseline}")
        print(f"  opt      = {opt}")
        _print_compare_table(base_reports, opt_reports, diffs)
        for r in base_reports + opt_reports:
            for mm in r["mismatches"]:
                print(f"  MISMATCH [{r['name']}] {mm}", file=sys.stderr)
        for d in diffs:
            print(f"  OUTPUT DIFF {d}", file=sys.stderr)
        if not base_ok or not opt_ok:
            print("COMPARE FAIL: one or both suite runs had mismatches", file=sys.stderr)
            return 1
        if diffs:
            print(f"COMPARE FAIL: {len(diffs)} output difference(s) across baseline/opt", file=sys.stderr)
            return 1
        total_cases = sum(r["cases_checked"] for r in base_reports)
        print(f"COMPARE PASS: outputs identical across all {total_cases} cases")
        return 0

    compiler = args.compiler if args.compiler is not None else _select_compiler()
    if not compiler.is_file():
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 2
    reports, all_ok = run_closed_loop_suite(compiler, source_ext)
    print(f"OPT closed-loop suite compiler={compiler} ext={source_ext}")
    for r in reports:
        status = "PASS" if r["ok"] else "FAIL"
        print(
            f"  [{status}] {r['name']}: cases={r['cases_checked']} "
            f"text={r['text_bytes']}B microops={r['lifted_microops']} "
            f"steps={r['total_dynamic_steps']} native_exit={r['native_exit']}"
        )
        for mm in r["mismatches"]:
            print(f"    MISMATCH {mm}", file=sys.stderr)
    total_cases = sum(r["cases_checked"] for r in reports)
    total_text = sum(r["text_bytes"] for r in reports)
    total_mops = sum(r["lifted_microops"] for r in reports)
    total_steps = sum(r["total_dynamic_steps"] for r in reports)
    print(
        f"SUMMARY: programs={len(reports)} cases={total_cases} text={total_text}B "
        f"microops={total_mops} steps={total_steps} status={'PASS' if all_ok else 'FAIL'}"
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
