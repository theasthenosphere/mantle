"""Differential oracle & adversarial fail-closed tests for x86-64 ELF64 -> MOM lifter."""
from __future__ import annotations

import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from mantle_primitives.self_compiler.mom import (
    ElfLiftError,
    MicroopInterpreter,
    lift_elf64_to_mom,
    lift_function_bytes,
    parse_elf64,
)

C_LIB_SOURCE = r"""
#include <stdint.h>

int64_t add_mul(int64_t a, int64_t b, int64_t c) {
    return (a + b) * c + (a - b);
}

int64_t abs_diff(int64_t a, int64_t b) {
    if (a >= b) {
        return a - b;
    } else {
        return b - a;
    }
}

int64_t sum_to(int64_t n) {
    int64_t acc = 0;
    int64_t i = 1;
    while (i <= n) {
        acc += i;
        i += 1;
    }
    return acc;
}

int64_t fib_iter(int64_t n) {
    if (n <= 1) return n;
    int64_t a = 0;
    int64_t b = 1;
    int64_t i = 2;
    while (i <= n) {
        int64_t t = a + b;
        a = b;
        b = t;
        i += 1;
    }
    return b;
}

int64_t bit_mix(int64_t x, int64_t y) {
    int64_t a = (x ^ y) & 0xFFFF;
    int64_t b = (x | y) << 2;
    int64_t c = (b >> 1) ^ a;
    return c;
}

int64_t fact_rec(int64_t n) {
    if (n <= 1) return 1;
    return n * fact_rec(n - 1);
}

int64_t caller_chain(int64_t a, int64_t b) {
    int64_t d = abs_diff(a, b);
    int64_t s = sum_to(d);
    return add_mul(s, d, 3);
}
"""

C_HARNESS_SOURCE = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int64_t add_mul(int64_t, int64_t, int64_t);
extern int64_t abs_diff(int64_t, int64_t);
extern int64_t sum_to(int64_t);
extern int64_t fib_iter(int64_t);
extern int64_t bit_mix(int64_t, int64_t);
extern int64_t fact_rec(int64_t);
extern int64_t caller_chain(int64_t, int64_t);

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *fn = argv[1];
    int64_t a = argc > 2 ? strtoll(argv[2], NULL, 10) : 0;
    int64_t b = argc > 3 ? strtoll(argv[3], NULL, 10) : 0;
    int64_t c = argc > 4 ? strtoll(argv[4], NULL, 10) : 0;
    int64_t out = 0;
    if (strcmp(fn, "add_mul") == 0) out = add_mul(a, b, c);
    else if (strcmp(fn, "abs_diff") == 0) out = abs_diff(a, b);
    else if (strcmp(fn, "sum_to") == 0) out = sum_to(a);
    else if (strcmp(fn, "fib_iter") == 0) out = fib_iter(a);
    else if (strcmp(fn, "bit_mix") == 0) out = bit_mix(a, b);
    else if (strcmp(fn, "fact_rec") == 0) out = fact_rec(a);
    else if (strcmp(fn, "caller_chain") == 0) out = caller_chain(a, b);
    else return 3;
    printf("%lld\n", (long long)out);
    return 0;
}
"""

TEST_CASES = [
    ("add_mul", [3, 5, 7]),
    ("add_mul", [-4, 10, 2]),
    ("add_mul", [0, 0, 99]),
    ("add_mul", [100, -25, -3]),
    ("abs_diff", [10, 3]),
    ("abs_diff", [3, 10]),
    ("abs_diff", [7, 7]),
    ("abs_diff", [-5, 4]),
    ("abs_diff", [-12, -2]),
    ("sum_to", [0]),
    ("sum_to", [1]),
    ("sum_to", [10]),
    ("sum_to", [50]),
    ("sum_to", [-3]),
    ("fib_iter", [0]),
    ("fib_iter", [1]),
    ("fib_iter", [2]),
    ("fib_iter", [10]),
    ("fib_iter", [20]),
    ("bit_mix", [0x1234, 0x5678]),
    ("bit_mix", [0, 0]),
    ("bit_mix", [255, 170]),
    ("bit_mix", [1024, 33]),
    ("fact_rec", [0]),
    ("fact_rec", [1]),
    ("fact_rec", [5]),
    ("fact_rec", [10]),
    ("caller_chain", [2, 8]),
    ("caller_chain", [12, 4]),
    ("caller_chain", [5, 5]),
    ("caller_chain", [-2, 3]),
]


def _run_differential_for_opt(opt_flag: str) -> int:
    with tempfile.TemporaryDirectory(prefix="ubeloer-mom-elf-") as td:
        tmp = pathlib.Path(td)
        lib_c = tmp / "lib.c"
        main_c = tmp / "main.c"
        lib_o = tmp / "lib.o"
        native_bin = tmp / "native_oracle"
        lib_c.write_text(C_LIB_SOURCE)
        main_c.write_text(C_HARNESS_SOURCE)

        subprocess.check_call([
            "gcc", opt_flag, "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
            "-fno-pic", "-c", str(lib_c), "-o", str(lib_o),
        ])
        subprocess.check_call([
            "gcc", opt_flag, "-no-pie", str(lib_o), str(main_c), "-o", str(native_bin),
        ])

        crate = lift_elf64_to_mom(lib_o.read_bytes(), module_name=f"c_{opt_flag}")
        interp = MicroopInterpreter()

        checked = 0
        for fn_name, args in TEST_CASES:
            native_out = int(subprocess.check_output(
                [str(native_bin), fn_name] + [str(a) for a in args], text=True
            ).strip())
            mom_out = interp.run(crate, fn_name, args)
            assert mom_out == native_out, (
                f"[{opt_flag}] MISMATCH in {fn_name}{tuple(args)}: "
                f"MOM={mom_out} != native={native_out}"
            )
            checked += 1
        return checked


def test_differential_native_vs_mom() -> None:
    total = 0
    for opt in ("-O0", "-O1", "-O2"):
        total += _run_differential_for_opt(opt)
    print(f"differential_native_vs_mom: PASS ({total} checks across -O0, -O1, -O2)")


def test_adversarial_fail_closed() -> None:
    def _must_fail(label: str, fn):
        try:
            fn()
        except ElfLiftError:
            return
        raise AssertionError(f"Expected ElfLiftError for {label}, but succeeded!")

    # 1. Truncated header
    _must_fail("truncated_elf", lambda: parse_elf64(b"\x7fELF\x02\x01"))
    # 2. Bad magic
    _must_fail("bad_magic", lambda: parse_elf64(b"NOPE" + b"\x00" * 64))
    # 3. 32-bit ELF class
    bad32 = bytearray(64)
    bad32[0:4] = b"\x7fELF"
    bad32[4] = 1  # ELFCLASS32
    bad32[5] = 1
    bad32[6] = 1
    _must_fail("elf32_class", lambda: parse_elf64(bytes(bad32)))
    # 4. Wrong machine (ARM64 = 183)
    bad_arch = bytearray(64)
    bad_arch[0:4] = b"\x7fELF"
    bad_arch[4:7] = b"\x02\x01\x01"
    struct.pack_into("<HHI", bad_arch, 16, 1, 183, 1)
    _must_fail("arm64_machine", lambda: parse_elf64(bytes(bad_arch)))
    # 5. Out-of-bounds section header table
    bad_sh = bytearray(64)
    bad_sh[0:4] = b"\x7fELF"
    bad_sh[4:7] = b"\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", bad_sh, 16, 1, 62, 1, 0, 0, 4096, 0, 64, 0, 0, 64, 3, 1)
    _must_fail("oob_shoff", lambda: parse_elf64(bytes(bad_sh)))
    # 6. Unsupported opcode: HLT (0xF4)
    _must_fail("unsupported_hlt", lambda: lift_function_bytes("bad_hlt", b"\xf4\xc3", 0, {}, {}, {}))
    # 7. Unsupported two-byte opcode: UD2 (0x0F 0x0B); SYSCALL (0F 05) is now lifted.
    _must_fail("unsupported_ud2", lambda: lift_function_bytes("bad_ud2", b"\x0f\x0b\xc3", 0, {}, {}, {}))
    # 8. Branch landing mid-instruction (jmp +1 into middle of 5-byte mov eax, 1)
    _must_fail("mid_insn_branch", lambda: lift_function_bytes("bad_br", b"\xeb\x01\xb8\x01\x00\x00\x00\xc3", 0, {}, {}, {}))
    # 9. Branch out of function bounds
    _must_fail("oob_branch", lambda: lift_function_bytes("bad_oob_br", b"\xeb\x40\xc3", 0, {}, {}, {}))
    print("adversarial_fail_closed: PASS (9/9 fail-closed rejections)")


def test_cqo_idiv_udiv_parity() -> None:
    """Verify CQO/CDQ (0x99) + signed IDIV (0xF7 /7, reg & mem) + unsigned DIV (0xF7 /6) at -O0/-O1/-O2."""
    import ctypes
    from pathlib import Path
    c_src = r"""
#include <stdint.h>
int64_t diag_index(int64_t bid, int64_t gx, int64_t gy) {
    int64_t y = bid % gy;
    int64_t x = ((bid / gy) + y) % gx;
    return y * gx + x;
}
int64_t sdiv_rem(int64_t a, int64_t b) {
    return (a / b) * 1000 + (a % b);
}
uint64_t udiv_rem(uint64_t a, uint64_t b) {
    return (a / b) * 1000ULL + (a % b);
}
"""
    with tempfile.TemporaryDirectory(prefix="mom_cqo_") as td:
        root = Path(td)
        c_path = root / "geom.c"
        so_path = root / "geom.so"
        c_path.write_text(c_src)
        subprocess.run(["gcc", "-O2", "-shared", "-fPIC", str(c_path), "-o", str(so_path)], check=True)
        lib = ctypes.CDLL(str(so_path))
        lib.diag_index.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
        lib.diag_index.restype = ctypes.c_int64
        lib.sdiv_rem.argtypes = [ctypes.c_int64, ctypes.c_int64]
        lib.sdiv_rem.restype = ctypes.c_int64
        lib.udiv_rem.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        lib.udiv_rem.restype = ctypes.c_uint64

        diag_cases = [(bid, gx, gy) for gx, gy in [(1, 1), (1, 4), (3, 2), (2, 5), (4, 4), (24, 4)] for bid in range(gx * gy)]
        sdiv_cases = [(7, 2), (-7, 2), (7, -2), (-7, -2), (0, 5), (-100, 7), (123456, -97)]
        udiv_cases = [(100, 7), (0, 3), (1000000, 997), ((1 << 63) + 123, 17)]

        for opt in ("-O0", "-O1", "-O2"):
            obj_path = root / f"geom_{opt[1:]}.o"
            subprocess.run(["gcc", opt, "-c", str(c_path), "-o", str(obj_path)], check=True)
            mod = lift_elf64_to_mom(obj_path.read_bytes(), module_name=f"geom_{opt[1:]}")
            interp = MicroopInterpreter()
            for bid, gx, gy in diag_cases:
                assert interp.run(mod, "diag_index", [bid, gx, gy]) == lib.diag_index(bid, gx, gy)
            for a, b in sdiv_cases:
                assert interp.run(mod, "sdiv_rem", [a, b]) == lib.sdiv_rem(a, b)
            for a, b in udiv_cases:
                got = interp.run(mod, "udiv_rem", [a, b]) & 0xFFFFFFFFFFFFFFFF
                assert got == lib.udiv_rem(a, b)
    print("cqo_idiv_udiv_parity: PASS (-O0/-O1/-O2, 133 diag + signed neg + unsigned u64)")


def test_wide_div_idiv_and_de_traps() -> None:
    """Verify full two-limb RDX:RAX (128-bit) and EDX:EAX (64-bit) DIV/IDIV parity + #DE traps."""
    import ctypes
    from pathlib import Path
    from mantle_primitives.self_compiler.mom.interpreter import MicroopRuntimeError

    asm_src = r"""
.text
.globl wide_uquot64
.type wide_uquot64,@function
wide_uquot64:
    mov %rdi, %rax
    mov %rdx, %rcx
    mov %rsi, %rdx
    div %rcx
    ret
.size wide_uquot64,.-wide_uquot64

.globl wide_urem64
.type wide_urem64,@function
wide_urem64:
    mov %rdi, %rax
    mov %rdx, %rcx
    mov %rsi, %rdx
    div %rcx
    mov %rdx, %rax
    ret
.size wide_urem64,.-wide_urem64

.globl wide_squot64
.type wide_squot64,@function
wide_squot64:
    mov %rdi, %rax
    mov %rdx, %rcx
    mov %rsi, %rdx
    idiv %rcx
    ret
.size wide_squot64,.-wide_squot64

.globl wide_srem64
.type wide_srem64,@function
wide_srem64:
    mov %rdi, %rax
    mov %rdx, %rcx
    mov %rsi, %rdx
    idiv %rcx
    mov %rdx, %rax
    ret
.size wide_srem64,.-wide_srem64

.globl wide_uquot32
.type wide_uquot32,@function
wide_uquot32:
    mov %edi, %eax
    mov %edx, %ecx
    mov %esi, %edx
    div %ecx
    ret
.size wide_uquot32,.-wide_uquot32

.globl wide_urem32
.type wide_urem32,@function
wide_urem32:
    mov %edi, %eax
    mov %edx, %ecx
    mov %esi, %edx
    div %ecx
    mov %edx, %eax
    ret
.size wide_urem32,.-wide_urem32

.globl wide_squot32
.type wide_squot32,@function
wide_squot32:
    mov %edi, %eax
    mov %edx, %ecx
    mov %esi, %edx
    idiv %ecx
    ret
.size wide_squot32,.-wide_squot32

.globl wide_srem32
.type wide_srem32,@function
wide_srem32:
    mov %edi, %eax
    mov %edx, %ecx
    mov %esi, %edx
    idiv %ecx
    mov %edx, %eax
    ret
.size wide_srem32,.-wide_srem32
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_widediv_") as td:
        root = Path(td)
        s_path = root / "wide_div.S"
        o_path = root / "wide_div.o"
        so_path = root / "wide_div.so"
        s_path.write_text(asm_src)
        subprocess.run(["gcc", "-O1", "-fno-pic", "-c", str(s_path), "-o", str(o_path)], check=True)
        subprocess.run(["gcc", "-shared", "-fPIC", str(s_path), "-o", str(so_path)], check=True)

        crate = lift_elf64_to_mom(o_path.read_bytes(), module_name="wide_div")
        lib = ctypes.CDLL(str(so_path))
        interp = MicroopInterpreter()

        # 1. Full 128-bit unsigned RDX:RAX / divisor
        u64_cases = [
            (0, 1, 3),
            (13, 1, 7),
            (0, 0, 13),
            ((1 << 64) - 1, 2, 19),
            ((1 << 64) - 1, (1 << 64) - 2, (1 << 64) - 1),
        ]
        for fn_name in ("wide_uquot64", "wide_urem64"):
            fn = getattr(lib, fn_name)
            fn.argtypes = [ctypes.c_uint64] * 3
            fn.restype = ctypes.c_uint64
            for lo, hi, div in u64_cases:
                got = interp.run(crate, fn_name, [lo, hi, div]) & 0xFFFFFFFFFFFFFFFF
                assert got == fn(lo, hi, div), f"{fn_name}({lo}, {hi}, {div}): {got} != {fn(lo, hi, div)}"

        # 2. Full 128-bit signed RDX:RAX / divisor (positive and negative high limbs & divisors)
        s64_cases = [
            (0, 1, 3),
            (13, 1, -7),
            ((1 << 64) - 13, -2, 7),
            ((1 << 64) - 13, -2, -7),
            (0, -1, 3),
            (0, 0, -13),
            (1 << 63, -1, 2),  # INT64_MIN / 2
        ]
        for fn_name in ("wide_squot64", "wide_srem64"):
            fn = getattr(lib, fn_name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_int64, ctypes.c_int64]
            fn.restype = ctypes.c_int64
            for lo, hi, div in s64_cases:
                got = interp.run(crate, fn_name, [lo, hi, div])
                assert got == fn(lo, hi, div), f"{fn_name}({lo}, {hi}, {div}): {got} != {fn(lo, hi, div)}"

        # 3. Full 64-bit EDX:EAX 32-bit unsigned and signed division
        u32_cases = [
            (0, 1, 3),
            (13, 2, 7),
            (0xFFFFFFFF, 1, 5),
            (0, 0, 11),
        ]
        for fn_name in ("wide_uquot32", "wide_urem32"):
            fn = getattr(lib, fn_name)
            fn.argtypes = [ctypes.c_uint32] * 3
            fn.restype = ctypes.c_uint32
            for lo, hi, div in u32_cases:
                got = interp.run(crate, fn_name, [lo, hi, div]) & 0xFFFFFFFF
                assert got == fn(lo, hi, div), f"{fn_name}({lo}, {hi}, {div}): {got} != {fn(lo, hi, div)}"

        s32_cases = [
            (0, 1, 5),
            (7, 1, -5),
            (0xFFFFFFF0, -2, 5),
            (0xFFFFFFF0, -2, -5),
            (0x80000000, -1, 2),  # INT32_MIN / 2
        ]
        for fn_name in ("wide_squot32", "wide_srem32"):
            fn = getattr(lib, fn_name)
            fn.argtypes = [ctypes.c_uint32, ctypes.c_int32, ctypes.c_int32]
            fn.restype = ctypes.c_int32
            for lo, hi, div in s32_cases:
                got = interp.run(crate, fn_name, [lo, hi, div])
                assert 0 <= got <= 0xFFFFFFFF, f"{fn_name}({lo}, {hi}, {div}): not zero-extended to 64-bit: {got}"
                assert ctypes.c_int32(got).value == fn(lo, hi, div), (
                    f"{fn_name}({lo}, {hi}, {div}): {ctypes.c_int32(got).value} != {fn(lo, hi, div)}"
                )

        # 4. #DE fail-closed traps: divide-by-zero and quotient overflow
        de_traps = [
            ("wide_uquot64", [1, 0, 0]),               # div by zero
            ("wide_squot64", [1, 0, 0]),               # div by zero
            ("wide_uquot64", [0, 3, 3]),               # quot = 2^64 (overflow)
            ("wide_squot64", [1 << 63, -1, -1]),       # INT64_MIN / -1 (overflow)
            ("wide_squot64", [0, 1, 2]),               # quot = 2^63 (overflow)
            ("wide_uquot32", [0, 3, 3]),               # quot = 2^32 (overflow)
            ("wide_squot32", [0x80000000, -1, -1]),    # INT32_MIN / -1 (overflow)
        ]
        for fn_name, args in de_traps:
            try:
                interp.run(crate, fn_name, args)
            except MicroopRuntimeError:
                continue
            raise AssertionError(f"Expected MicroopRuntimeError (#DE) for {fn_name}({args})")

    print("wide_div_idiv_and_de_traps: PASS (128-bit & 64-bit DIV/IDIV + 7 #DE traps)")


def test_32bit_width_and_movsxd_parity() -> None:
    """Verify 32-bit zero-extension (LEA/MOV/ALU/shifts) and 32->64 sign-extension (MOVSXD/CDQE)."""
    import ctypes
    from pathlib import Path

    c_src = r"""
#include <stdint.h>
uint64_t wrap32(uint64_t x) { return (uint32_t)(x + 1); }
uint64_t mov32(uint64_t x) { return (uint32_t)x; }
int64_t sx32(uint64_t x) { return (int32_t)x; }
uint64_t alu32_mix(uint64_t a, uint64_t b) {
    uint32_t x = (uint32_t)a + (uint32_t)b;
    uint32_t y = (x << 3) ^ (x >> 5);
    return (uint64_t)(uint32_t)(-y);
}
int64_t sdiv32_widen(int32_t a, int32_t b) {
    return (int64_t)(a / b);
}
"""
    with tempfile.TemporaryDirectory(prefix="mom_width32_") as td:
        root = Path(td)
        c_path = root / "width.c"
        so_path = root / "width.so"
        c_path.write_text(c_src)
        subprocess.run(["gcc", "-O1", "-shared", "-fPIC", str(c_path), "-o", str(so_path)], check=True)
        lib = ctypes.CDLL(str(so_path))

        vals = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000, 0x123456789)
        for opt in ("-O0", "-O1", "-O2"):
            obj_path = root / f"width_{opt[1:]}.o"
            subprocess.run(
                ["gcc", opt, "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-fno-pic", "-c", str(c_path), "-o", str(obj_path)],
                check=True,
            )
            crate = lift_elf64_to_mom(obj_path.read_bytes(), module_name=f"width_{opt[1:]}")
            interp = MicroopInterpreter()

            for name in ("wrap32", "mov32", "sx32"):
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_uint64]
                fn.restype = ctypes.c_int64 if name == "sx32" else ctypes.c_uint64
                for v in vals:
                    got = interp.run(crate, name, [v])
                    assert got == fn(v), f"{opt} {name}({hex(v)}): {got} != {fn(v)}"

            lib.alu32_mix.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            lib.alu32_mix.restype = ctypes.c_uint64
            for a in (0, 0xFFFFFFFF, 0x123456789):
                for b in (1, 0x80000000, 0xFEDCBA987):
                    got = interp.run(crate, "alu32_mix", [a, b])
                    assert got == lib.alu32_mix(a, b), f"{opt} alu32_mix({hex(a)}, {hex(b)})"

            lib.sdiv32_widen.argtypes = [ctypes.c_int32, ctypes.c_int32]
            lib.sdiv32_widen.restype = ctypes.c_int64
            for a, b in ((7, 2), (-7, 2), (7, -2), (-7, -2), (-2147483648, 2)):
                got = interp.run(crate, "sdiv32_widen", [a, b])
                assert got == lib.sdiv32_widen(a, b), f"{opt} sdiv32_widen({a}, {b}): {got} != {lib.sdiv32_widen(a, b)}"

    print("32bit_width_and_movsxd_parity: PASS (-O0/-O1/-O2, wrap32/mov32/sx32/alu32/sdiv32_widen)")


def test_32bit_mem_cmp_and_unsigned_flags() -> None:
    """Verify 32-bit memory LOAD_R isolation (no neighbor bleed) and signed vs unsigned CMP flags."""
    import ctypes
    from pathlib import Path

    asm_src = r"""
.text
.globl cmp32_mem_jb
.type cmp32_mem_jb,@function
cmp32_mem_jb:
    cmp (%rdi), %esi
    jb .Ljb_yes
    mov $0, %eax
    ret
.Ljb_yes:
    mov $1, %eax
    ret
.size cmp32_mem_jb,.-cmp32_mem_jb

.globl cmp32_mem_jl
.type cmp32_mem_jl,@function
cmp32_mem_jl:
    cmp (%rdi), %esi
    jl .Ljl_yes
    mov $0, %eax
    ret
.Ljl_yes:
    mov $1, %eax
    ret
.size cmp32_mem_jl,.-cmp32_mem_jl
.section .note.GNU-stack,"",@progbits
"""
    c_scan = r"""
#include <stdint.h>
void scan_excl_u32(uint32_t *dst, const uint32_t *src, uint32_t batch, uint32_t len) {
    for (uint32_t i = 0; i < batch; i++, src += len, dst += len) {
        dst[0] = 0;
        for (uint32_t j = 1; j < len; j++) {
            dst[j] = src[j - 1] + dst[j - 1];
        }
    }
}
"""
    with tempfile.TemporaryDirectory(prefix="mom_cmp32mem_") as td:
        root = Path(td)
        s_path = root / "cmp32.S"
        o_path = root / "cmp32.o"
        so_path = root / "cmp32.so"
        s_path.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_path)], check=True)
        subprocess.run(["gcc", "-shared", "-fPIC", str(s_path), "-o", str(so_path)], check=True)
        crate = lift_elf64_to_mom(o_path.read_bytes(), module_name="cmp32")
        lib = ctypes.CDLL(str(so_path))

        class _MemInterp(MicroopInterpreter):
            def __init__(self, first: int, neighbor: int) -> None:
                super().__init__()
                self._payload = struct.pack("<II", first, neighbor)

            def _reset(self) -> None:
                super()._reset()
                self._stack[4096:4104] = self._payload

        for fn_name in ("cmp32_mem_jb", "cmp32_mem_jl"):
            fn = getattr(lib, fn_name)
            fn.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
            fn.restype = ctypes.c_uint32
            for first in (1, 4, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
                for neighbor in (0, 1, 0xFFFFFFFF):
                    for operand in (0, 1, 4, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
                        exp = fn((ctypes.c_uint32 * 2)(first, neighbor), operand)
                        got = _MemInterp(first, neighbor).run(crate, fn_name, [4096, operand])
                        assert got == exp, f"{fn_name}(first={first}, nb={neighbor}, op={operand}): {got} != {exp}"

        # Real -O0 batched exclusive u32 prefix-scan buffer parity + guard bytes
        c_path = root / "scan.c"
        so_scan = root / "scan.so"
        o_scan = root / "scan_O0.o"
        c_path.write_text(c_scan)
        subprocess.run(["gcc", "-O2", "-shared", "-fPIC", str(c_path), "-o", str(so_scan)], check=True)
        subprocess.run(
            ["gcc", "-O0", "-fno-pic", "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-c", str(c_path), "-o", str(o_scan)],
            check=True,
        )
        scan_crate = lift_elf64_to_mom(o_scan.read_bytes(), module_name="scan_O0")
        scan_fn = ctypes.CDLL(str(so_scan)).scan_excl_u32
        scan_fn.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_uint32]
        scan_fn.restype = None

        SRC, DEST, G = 0x1000, 0x3000, 16

        class _ScanInterp(MicroopInterpreter):
            MAX_STEPS = 20000

            def __init__(self, src_bytes: bytes) -> None:
                super().__init__()
                self._src = src_bytes

            def _reset(self) -> None:
                super()._reset()
                self._stack[SRC - G:SRC + len(self._src) + G] = b"\x93" * G + self._src + b"\x93" * G
                self._stack[DEST - G:DEST + len(self._src) + G] = b"\xa7" * (len(self._src) + 2 * G)

        for n in (4, 8, 16):
            for b in (1, 2, 3):
                k = n * b
                vals = [((i * 2654435761 + 12345) & 0xFFFFFFFF) for i in range(k)]
                srcb = struct.pack(f"<{k}I", *vals)
                inp = (ctypes.c_uint32 * k)(*vals)
                out = (ctypes.c_uint32 * k)()
                scan_fn(out, inp, b, n)
                expected = struct.pack(f"<{k}I", *out)
                interp = _ScanInterp(srcb)
                interp.run(scan_crate, "scan_excl_u32", [DEST, SRC, b, n])
                assert bytes(interp._stack[DEST:DEST + len(srcb)]) == expected
                assert interp._stack[DEST - G:DEST] == b"\xa7" * G
                assert interp._stack[DEST + len(srcb):DEST + len(srcb) + G] == b"\xa7" * G
                assert interp._stack[SRC - G:SRC + len(srcb) + G] == b"\x93" * G + srcb + b"\x93" * G

    print("32bit_mem_cmp_and_unsigned_flags: PASS (180 cmp32_mem jb/jl + 9 -O0 scan_excl_u32 buffers)")


def test_o1_o2_sib_nop_and_inc_dec() -> None:
    """Verify -O1/-O2 SIB indexed memory, 66/2E 0F 1F alignment NOPs, live R10/R11, and 0xFF INC/DEC."""
    import ctypes
    import struct
    scan_c = r"""
#include <stdint.h>
void scan_excl_u32(uint32_t *dst, const uint32_t *src, uint32_t batch, uint32_t size) {
    for (uint32_t i = 0; i < batch; i++) {
        dst[i * size] = 0;
        for (uint32_t j = 1; j < size; j++) {
            dst[i * size + j] = dst[i * size + j - 1] + src[i * size + j - 1];
        }
    }
}
"""
    inc_dec_asm = r"""
.text
.globl test_inc_dec_ops
.type test_inc_dec_ops,@function
test_inc_dec_ops:
    // Emit 66 66 2e 0f 1f 84 00 00 00 00 00 (data16 cs nopw)
    .byte 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
    mov %rdi, %r10
    mov %rsi, %r11
    incl %edi
    decl %esi
    mov %edi, %eax
    add %esi, %eax
    add %r10d, %eax
    add %r11d, %eax
    ret
.size test_inc_dec_ops,.-test_inc_dec_ops
"""
    with tempfile.TemporaryDirectory(prefix="ubeloer-mom-o1o2-") as td:
        tmp = pathlib.Path(td)
        c_path = tmp / "scan.c"
        so_scan = tmp / "scan.so"
        c_path.write_text(scan_c)
        subprocess.run(["gcc", "-O2", "-shared", "-fPIC", str(c_path), "-o", str(so_scan)], check=True)
        scan_fn = ctypes.CDLL(str(so_scan)).scan_excl_u32
        scan_fn.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_uint32]
        scan_fn.restype = None

        SRC, DEST, G = 0x1000, 0x3000, 16

        class _ScanInterp(MicroopInterpreter):
            MAX_STEPS = 40000

            def __init__(self, src_bytes: bytes) -> None:
                super().__init__()
                self._src = src_bytes

            def _reset(self) -> None:
                super()._reset()
                self._stack[SRC - G:SRC + len(self._src) + G] = b"\x93" * G + self._src + b"\x93" * G
                self._stack[DEST - G:DEST + len(self._src) + G] = b"\xa7" * (len(self._src) + 2 * G)

        for opt in ("-O1", "-O2"):
            o_scan = tmp / f"scan_{opt}.o"
            subprocess.run(
                ["gcc", opt, "-fno-pic", "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-c", str(c_path), "-o", str(o_scan)],
                check=True,
            )
            scan_crate = lift_elf64_to_mom(o_scan.read_bytes(), module_name=f"scan_{opt}")
            for n in (4, 8, 16):
                for b in (1, 2, 3):
                    k = n * b
                    vals = [((i * 2654435761 + 12345) & 0xFFFFFFFF) for i in range(k)]
                    srcb = struct.pack(f"<{k}I", *vals)
                    inp = (ctypes.c_uint32 * k)(*vals)
                    out = (ctypes.c_uint32 * k)()
                    scan_fn(out, inp, b, n)
                    expected = struct.pack(f"<{k}I", *out)
                    interp = _ScanInterp(srcb)
                    interp.run(scan_crate, "scan_excl_u32", [DEST, SRC, b, n])
                    assert bytes(interp._stack[DEST:DEST + len(srcb)]) == expected, f"{opt} mismatch n={n} b={b}"
                    assert interp._stack[DEST - G:DEST] == b"\xa7" * G
                    assert interp._stack[DEST + len(srcb):DEST + len(srcb) + G] == b"\xa7" * G
                    assert interp._stack[SRC - G:SRC + len(srcb) + G] == b"\x93" * G + srcb + b"\x93" * G

        s_path = tmp / "incdec.S"
        o_inc = tmp / "incdec.o"
        s_path.write_text(inc_dec_asm)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_inc)], check=True)
        inc_crate = lift_elf64_to_mom(o_inc.read_bytes(), module_name="incdec")
        interp = MicroopInterpreter()
        for a, b in ((0, 0), (10, 5), (0xFFFFFFFF, 1), (42, 100)):
            got = interp.run(inc_crate, "test_inc_dec_ops", [a, b])
            exp = (((a + 1) & 0xFFFFFFFF) + ((b - 1) & 0xFFFFFFFF) + (a & 0xFFFFFFFF) + (b & 0xFFFFFFFF)) & 0xFFFFFFFF
            assert got == exp, f"incdec({a}, {b}): got {got} != exp {exp}"

    print("o1_o2_sib_nop_and_inc_dec: PASS (-O1/-O2 scan_excl_u32 + 66/2E 0F 1F + 0xFF INC/DEC)")


def test_o2_bool_movsx_bswap_and_cmov_parity() -> None:
    """Verify -O1/-O2 SETcc, MOVSX, CMOVS, and BSWAP parity against native."""
    import ctypes

    c_src = r"""
#include <stdint.h>
#include <stdbool.h>

bool cmp_eq(int64_t a, int64_t b) { return a == b; }
bool cmp_lt_u(uint64_t a, uint64_t b) { return a < b; }
bool cmp_ge_s(int64_t a, int64_t b) { return a >= b; }
bool cmp_ne8(uint8_t a, uint8_t b) { return a != b; }
int64_t sext8(int8_t x) { return (int64_t)x; }
int64_t sext16(int16_t x) { return (int64_t)x; }
uint64_t zext8(uint8_t x) { return (uint64_t)x; }
uint32_t zext16(uint16_t x) { return (uint32_t)x; }
int64_t mix_sx(uint32_t x) { return (int64_t)(int32_t)x + (int64_t)(int8_t)x; }
int32_t bswap32(int32_t x) { return __builtin_bswap32(x); }
int64_t bswap64(int64_t x) { return __builtin_bswap64(x); }
int64_t abs64(int64_t x) { return x < 0 ? -x : x; }
int64_t minmax(int64_t a, int64_t b) { return a < b ? a : b; }
int64_t cond_set(int64_t a, int64_t b) { return a < b ? 100 : 200; }
"""

    i64, u64 = ctypes.c_int64, ctypes.c_uint64
    i32, u32 = ctypes.c_int32, ctypes.c_uint32
    i16, u16 = ctypes.c_int16, ctypes.c_uint16
    i8, u8 = ctypes.c_int8, ctypes.c_uint8
    bool_t = ctypes.c_bool
    specs = [
        ("cmp_eq", [i64, i64], bool_t, [(1, 1), (1, 2), (-1, -1), (0, 0), (-1, 1)]),
        ("cmp_lt_u", [u64, u64], bool_t, [(1, 2), (2, 1), (0, 0), ((1 << 64) - 1, 0), (1 << 63, (1 << 63) - 1)]),
        ("cmp_ge_s", [i64, i64], bool_t, [(1, 2), (2, 1), (0, 0), (-5, -2), (-2, -5)]),
        ("cmp_ne8", [u8, u8], bool_t, [(1, 2), (2, 2), (0, 255), (127, 128)]),
        ("sext8", [i8], i64, [(-128,), (-1,), (0,), (127,)]),
        ("sext16", [i16], i64, [(-32768,), (-1,), (0,), (32767,)]),
        ("zext8", [u8], u64, [(0,), (128,), (255,)]),
        ("zext16", [u16], u32, [(0,), (32768,), (65535,)]),
        ("mix_sx", [u32], i64, [(0,), (1,), (0xFFFFFFFF,), (0x80000000,), (0x12345678,)]),
        ("bswap32", [i32], i32, [(0,), (1,), (0x01020304,), (-1,), (0x12345678,)]),
        ("bswap64", [i64], i64, [(0,), (1,), (0x0102030405060708,), (-1,), (0x7F01020304050607,)]),
        ("abs64", [i64], i64, [(0,), (1,), (-1,), (-12345,), (12345,)]),
        ("minmax", [i64, i64], i64, [(1, 2), (2, 1), (-1, 1), (-2, -5)]),
        ("cond_set", [i64, i64], i64, [(1, 2), (2, 1), (0, 0), (-1, 1)]),
    ]

    def _norm_result(got: int, rtype) -> int:
        bits = ctypes.sizeof(rtype) * 8
        mask = (1 << bits) - 1
        val = int(got) & mask
        if rtype is ctypes.c_bool:
            return val & 0xFF
        if rtype in (i8, i16, i32, i64):
            sign = 1 << (bits - 1)
            if val >= sign:
                val -= 1 << bits
        return val

    with tempfile.TemporaryDirectory(prefix="mom_o2_ops_") as td:
        root = pathlib.Path(td)
        c_path = root / "ops.c"
        so_path = root / "ops.so"
        c_path.write_text(c_src)
        subprocess.run(["gcc", "-O2", "-shared", "-fPIC", str(c_path), "-o", str(so_path)], check=True)
        lib = ctypes.CDLL(str(so_path))

        for opt in ("-O1", "-O2"):
            obj_path = root / f"ops_{opt[1:]}.o"
            subprocess.run(
                ["gcc", opt, "-fno-pic", "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-c", str(c_path), "-o", str(obj_path)],
                check=True,
            )
            crate = lift_elf64_to_mom(obj_path.read_bytes(), module_name=f"ops_{opt[1:]}")
            interp = MicroopInterpreter()
            for name, argtypes, rtype, cases in specs:
                fn = getattr(lib, name)
                fn.argtypes = argtypes
                fn.restype = rtype
                for args in cases:
                    native = fn(*args)
                    if isinstance(native, bool):
                        native = int(native)
                    got = interp.run(crate, name, list(args))
                    got_norm = _norm_result(got, rtype)
                    assert got_norm == native, (
                        f"{opt} {name}{args}: MOM={got_norm} != native={native}"
                    )

    print("o2_bool_movsx_bswap_and_cmov_parity: PASS (-O1/-O2, 14 functions)")


def test_byte_memory_setcc_and_byte_alu_parity() -> None:
    """Verify byte MOV/ALU/TEST/SETcc, MOVSX/MOVZX memory and BSWAP via direct asm."""
    import ctypes

    asm_src = r"""
.text
.globl byte_store_imm
.type byte_store_imm,@function
byte_store_imm:
    movb $0x5A, (%rdi)
    ret
.size byte_store_imm,.-byte_store_imm

.globl byte_store_reg
.type byte_store_reg,@function
byte_store_reg:
    movb %sil, (%rdi)
    ret
.size byte_store_reg,.-byte_store_reg

.globl byte_load_zext
.type byte_load_zext,@function
byte_load_zext:
    movzbl (%rdi), %eax
    ret
.size byte_load_zext,.-byte_load_zext

.globl byte_load_sx
.type byte_load_sx,@function
byte_load_sx:
    movsbl (%rdi), %eax
    ret
.size byte_load_sx,.-byte_load_sx

.globl byte_index_zext
.type byte_index_zext,@function
byte_index_zext:
    movzbl (%rdi,%rsi), %eax
    ret
.size byte_index_zext,.-byte_index_zext

.globl byte_index_sx
.type byte_index_sx,@function
byte_index_sx:
    movsbl (%rdi,%rsi), %eax
    ret
.size byte_index_sx,.-byte_index_sx

.globl word_index_zext
.type word_index_zext,@function
word_index_zext:
    movzwl (%rdi,%rsi,2), %eax
    ret
.size word_index_zext,.-word_index_zext

.globl word_load_sx
.type word_load_sx,@function
word_load_sx:
    movswl (%rdi), %eax
    ret
.size word_load_sx,.-word_load_sx

.globl byte_alu_mem
.type byte_alu_mem,@function
byte_alu_mem:
    addb $1, (%rdi)
    subb %sil, (%rdi)
    xorb $0xAA, (%rdi)
    ret
.size byte_alu_mem,.-byte_alu_mem

.globl byte_cmp_setcc_mem
.type byte_cmp_setcc_mem,@function
byte_cmp_setcc_mem:
    cmpb %sil, (%rdi)
    sete (%rdi)
    ret
.size byte_cmp_setcc_mem,.-byte_cmp_setcc_mem

.globl setcc_upper_preserve
.type setcc_upper_preserve,@function
setcc_upper_preserve:
    movabs $0x1122334455667700, %rax
    cmpb %sil, %dil
    sete %al
    ret
.size setcc_upper_preserve,.-setcc_upper_preserve

.globl mov_byte_imm_upper
.type mov_byte_imm_upper,@function
mov_byte_imm_upper:
    movabs $0x1122334455667700, %rax
    movb $0x7F, %al
    ret
.size mov_byte_imm_upper,.-mov_byte_imm_upper

.globl test_mem_byte
.type test_mem_byte,@function
test_mem_byte:
    testb $0x0F, (%rdi)
    setne %al
    ret
.size test_mem_byte,.-test_mem_byte

.globl neg_byte_mem
.type neg_byte_mem,@function
neg_byte_mem:
    negb (%rdi)
    setl %al
    ret
.size neg_byte_mem,.-neg_byte_mem

.globl not_byte_mem
.type not_byte_mem,@function
not_byte_mem:
    notb (%rdi)
    ret
.size not_byte_mem,.-not_byte_mem

.globl mov_byte_imm_mem
.type mov_byte_imm_mem,@function
mov_byte_imm_mem:
    movb $0x33, (%rdi)
    ret
.size mov_byte_imm_mem,.-mov_byte_imm_mem

.globl cmovs_mem_index
.type cmovs_mem_index,@function
cmovs_mem_index:
    movq %rdx, %rax
    testq %rsi, %rsi
    cmovs (%rdi,%rcx,8), %rax
    ret
.size cmovs_mem_index,.-cmovs_mem_index

.globl tzcnt64_raw
.type tzcnt64_raw,@function
tzcnt64_raw:
    .byte 0xf3, 0x48, 0x0f, 0xbc, 0xc7
    ret
.size tzcnt64_raw,.-tzcnt64_raw

.globl lzcnt64_raw
.type lzcnt64_raw,@function
lzcnt64_raw:
    .byte 0xf3, 0x48, 0x0f, 0xbd, 0xc7
    ret
.size lzcnt64_raw,.-lzcnt64_raw

.globl bsf64_raw
.type bsf64_raw,@function
bsf64_raw:
    .byte 0x48, 0x0f, 0xbc, 0xc7
    ret
.size bsf64_raw,.-bsf64_raw

.globl bsr64_raw
.type bsr64_raw,@function
bsr64_raw:
    .byte 0x48, 0x0f, 0xbd, 0xc7
    ret
.size bsr64_raw,.-bsr64_raw
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_byteasm_") as td:
        root = pathlib.Path(td)
        s_path = root / "byte.S"
        o_path = root / "byte.o"
        so_path = root / "byte.so"
        s_path.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_path)], check=True)
        subprocess.run(["gcc", "-shared", "-fPIC", str(s_path), "-o", str(so_path)], check=True)
        crate = lift_elf64_to_mom(o_path.read_bytes(), module_name="byteasm")
        lib = ctypes.CDLL(str(so_path))
        b = ctypes.c_uint8
        u32 = ctypes.c_uint32
        i32 = ctypes.c_int32
        u64 = ctypes.c_uint64

        class _BufInterp(MicroopInterpreter):
            def __init__(self, buf: bytes) -> None:
                super().__init__()
                self._buf = buf

            def _reset(self) -> None:
                super()._reset()
                self._stack[4096:4096 + len(self._buf)] = self._buf

        def native_buf(buf: bytes):
            arr = (ctypes.c_uint8 * max(len(buf), 1))(*buf)
            return arr

        # store imm / store reg
        fn = lib.byte_store_imm
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = None
        arr = native_buf(b"\x00\x00")
        fn(arr)
        assert bytes(arr[:2]) == b"\x5a\x00"
        interp = _BufInterp(b"\x00\x00")
        interp.run(crate, "byte_store_imm", [4096])
        assert bytes(interp._stack[4096:4098]) == b"\x5a\x00"

        fn = lib.byte_store_reg
        fn.argtypes = [ctypes.c_void_p, b]
        fn.restype = None
        arr = native_buf(b"\x00\x00")
        fn(arr, 0xAB)
        assert bytes(arr[:2]) == b"\xab\x00"
        interp = _BufInterp(b"\x00\x00")
        interp.run(crate, "byte_store_reg", [4096, 0xAB])
        assert bytes(interp._stack[4096:4098]) == b"\xab\x00"

        # byte/word loads with/without SIB
        fn = lib.byte_load_zext
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = u32
        arr = native_buf(b"\x80\x7f")
        assert fn(arr) == 0x80
        interp = _BufInterp(b"\x80\x7f")
        assert interp.run(crate, "byte_load_zext", [4096]) == 0x80

        fn = lib.byte_load_sx
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = i32
        assert fn(arr) == -128
        interp = _BufInterp(b"\x80\x7f")
        got = interp.run(crate, "byte_load_sx", [4096]) & 0xFFFFFFFF
        assert (got - (1 << 32) if got >= (1 << 31) else got) == -128

        fn = lib.byte_index_zext
        fn.argtypes = [ctypes.c_void_p, ctypes.c_int64]
        fn.restype = u32
        buf = b"\x11\x22\xff"
        arr = native_buf(buf)
        for idx, exp in ((0, 0x11), (2, 0xFF)):
            assert fn(arr, idx) == exp
            interp = _BufInterp(buf)
            assert interp.run(crate, "byte_index_zext", [4096, idx]) == exp

        fn = lib.byte_index_sx
        fn.argtypes = [ctypes.c_void_p, ctypes.c_int64]
        fn.restype = i32
        for idx, exp in ((0, 0x11), (2, -1)):
            assert fn(arr, idx) == exp
            interp = _BufInterp(buf)
            got = interp.run(crate, "byte_index_sx", [4096, idx]) & 0xFFFFFFFF
            assert (got - (1 << 32) if got >= (1 << 31) else got) == exp

        fn = lib.word_index_zext
        fn.argtypes = [ctypes.c_void_p, ctypes.c_int64]
        fn.restype = u32
        bufw = b"\x01\x02\x03\x80"
        arrw = native_buf(bufw)
        for idx, exp in ((0, 0x0201), (1, 0x8003)):
            assert fn(arrw, idx) == exp
            interp = _BufInterp(bufw)
            assert interp.run(crate, "word_index_zext", [4096, idx]) == exp

        fn = lib.word_load_sx
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = i32
        arrw2 = native_buf(b"\x00\x80")
        assert fn(arrw2) == -32768
        interp = _BufInterp(b"\x00\x80")
        got = interp.run(crate, "word_load_sx", [4096]) & 0xFFFFFFFF
        assert (got - (1 << 32) if got >= (1 << 31) else got) == -32768

        # byte ALU memory
        fn = lib.byte_alu_mem
        fn.argtypes = [ctypes.c_void_p, b]
        fn.restype = None
        arr = native_buf(b"\x0a\x55")
        fn(arr, 3)
        assert bytes(arr[:2]) == bytes([((10 + 1 - 3) & 0xFF) ^ 0xAA, 0x55])
        interp = _BufInterp(b"\x0a\x55")
        interp.run(crate, "byte_alu_mem", [4096, 3])
        assert bytes(interp._stack[4096:4098]) == bytes(arr[:2])

        # CMP mem, r8 + SETE mem
        fn = lib.byte_cmp_setcc_mem
        fn.argtypes = [ctypes.c_void_p, b]
        fn.restype = None
        for val in (0, 5, 7):
            arr = native_buf(bytes([val]))
            fn(arr, 5)
            exp = bytes(arr[:1])
            interp = _BufInterp(bytes([val]))
            interp.run(crate, "byte_cmp_setcc_mem", [4096, 5])
            assert bytes(interp._stack[4096:4097]) == exp

        # SETcc reg preserves upper 56 bits
        fn = lib.setcc_upper_preserve
        fn.argtypes = [ctypes.c_uint8, ctypes.c_uint8]
        fn.restype = u64
        for a, bb in ((1, 1), (1, 2), (0x80, 0x80)):
            exp = fn(a, bb)
            got = interp.run(crate, "setcc_upper_preserve", [a, bb])
            assert got == exp, f"setcc_upper_preserve({a},{bb}): {hex(got)} != {hex(exp)}"

        fn = lib.mov_byte_imm_upper
        fn.argtypes = []
        fn.restype = u64
        assert fn() == 0x112233445566777F
        got = interp.run(crate, "mov_byte_imm_upper", [])
        assert got == 0x112233445566777F

        # TEST mem byte / NEG mem byte / NOT mem byte
        fn = lib.test_mem_byte
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = b
        for val in (0x00, 0x10, 0x01, 0xFF):
            arr = native_buf(bytes([val]))
            exp = fn(arr)
            interp = _BufInterp(bytes([val]))
            got = interp.run(crate, "test_mem_byte", [4096]) & 0xFF
            assert got == exp, f"test_mem_byte({val:#x}): {got} != {exp}"

        fn = lib.not_byte_mem
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = None
        arr = native_buf(bytes([0x0F]))
        fn(arr)
        assert bytes(arr[:1]) == b"\xf0"
        interp = _BufInterp(bytes([0x0F]))
        interp.run(crate, "not_byte_mem", [4096])
        assert bytes(interp._stack[4096:4097]) == b"\xf0"

        fn = lib.neg_byte_mem
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = b
        for val in (0x01, 0xFF):
            arr = native_buf(bytes([val]))
            exp = fn(arr)
            exp_mem = bytes(arr[:1])
            interp = _BufInterp(bytes([val]))
            got = interp.run(crate, "neg_byte_mem", [4096]) & 0xFF
            assert got == exp, f"neg_byte_mem flag({val:#x}): {got} != {exp}"
            assert bytes(interp._stack[4096:4097]) == exp_mem

        fn = lib.mov_byte_imm_mem
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = None
        arr = native_buf(b"\x00")
        fn(arr)
        assert bytes(arr[:1]) == b"\x33"
        interp = _BufInterp(b"\x00")
        interp.run(crate, "mov_byte_imm_mem", [4096])
        assert bytes(interp._stack[4096:4097]) == b"\x33"

        # Conditional move with an indexed memory operand + SIGN condition.
        fn = lib.cmovs_mem_index
        fn.argtypes = [ctypes.c_void_p, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
        fn.restype = ctypes.c_int64
        vals = (-7, 0, 42, -99)
        arrq = (ctypes.c_int64 * len(vals))(*vals)
        for flag, idx, exp in ((-1, 0, -7), (-1, 3, -99), (0, 0, 777), (1, 2, 777)):
            assert fn(arrq, flag, 777, idx) == exp
            raw = b"".join(int(v).to_bytes(8, "little", signed=True) for v in vals)

            class _QInterp(MicroopInterpreter):
                def __init__(self) -> None:
                    super().__init__()
                    self._raw = raw

                def _reset(self) -> None:
                    super()._reset()
                    self._stack[4096:4096 + len(self._raw)] = self._raw

            interp = _QInterp()
            got = interp.run(crate, "cmovs_mem_index", [4096, flag, 777, idx])
            assert got == exp, f"cmovs_mem_index(flag={flag}, idx={idx}): {got} != {exp}"

        # TZCNT/LZCNT/BSF/BSR 64-bit bit scans (raw encodings exercise F3 prefix).
        scan_vals = (1, 2, 0x80, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF)
        for name, fn_name in (("tzcnt64_raw", "tzcnt64_raw"), ("lzcnt64_raw", "lzcnt64_raw"),
                              ("bsf64_raw", "bsf64_raw"), ("bsr64_raw", "bsr64_raw")):
            fn = getattr(lib, fn_name)
            fn.argtypes = [ctypes.c_uint64]
            fn.restype = ctypes.c_int64
            for val in scan_vals:
                exp = fn(val)
                got = interp.run(crate, name, [val])
                assert got == exp, f"{name}({val:#x}): {got} != {exp}"
        # TZCNT/LZCNT define zero -> 64; interpreter matches.
        for name in ("tzcnt64_raw", "lzcnt64_raw"):
            got = interp.run(crate, name, [0])
            assert got == 64, f"{name}(0) = {got}, expected 64"

    print("byte_memory_setcc_and_byte_alu_parity: PASS (byte ALU/MOV/TEST/SETcc/MOVSX/MOVZX + CMOVS indexed memory + bit scans)")


def test_rip_relative_globals_data_rodata_bss_parity() -> None:
    """Verify RIP-relative + absolute disp32 globals (.data/.bss/.rodata) across -O0/-O1/-O2."""
    import ctypes

    c_src = r"""
#include <stdint.h>
int64_t g_data = 0x1122334455667788LL;
int64_t g_bss;
int16_t g_short;
const char g_msg[] = "mantle-rodata";
const char *g_ptr = g_msg;

int64_t get_data(void) { return g_data; }
int64_t set_data(int64_t v) { g_data = v; return g_data; }
int64_t data_add(int64_t v) { g_data += v; return g_data; }
int64_t roundtrip_bss(int64_t v) { g_bss = v; return g_bss; }
int64_t bss_rmw(int64_t start, int64_t delta) { g_bss = start; g_bss += delta; return g_bss; }
const char *get_ptr(void) { return g_ptr; }
int ptr_first(void) { return (unsigned char)g_ptr[0]; }
int msg_byte(int i) { return (unsigned char)g_msg[i]; }
int byte_at(int i) { return ((unsigned char *)&g_data)[i]; }
int64_t byte_roundtrip(uint8_t v) {
    *(volatile uint8_t *)&g_data = v;
    return *(volatile uint8_t *)&g_data;
}
int32_t short_rmw(int32_t start, int16_t delta) {
    g_short = (int16_t)start;
    g_short = (int16_t)(g_short + delta);
    return (int32_t)g_short;
}
"""
    INIT = 0x1122334455667788

    def _signed64(v: int) -> int:
        v &= 0xFFFFFFFFFFFFFFFF
        return v - (1 << 64) if v >= (1 << 63) else v

    def _signed32(v: int) -> int:
        v &= 0xFFFFFFFF
        return v - (1 << 32) if v >= (1 << 31) else v

    with tempfile.TemporaryDirectory(prefix="mom_rip_globals_") as td:
        root = pathlib.Path(td)
        c_path = root / "globals.c"
        so_path = root / "globals.so"
        c_path.write_text(c_src)
        subprocess.run(["gcc", "-O2", "-shared", "-fPIC", str(c_path), "-o", str(so_path)], check=True)
        lib = ctypes.CDLL(str(so_path))
        i64, i32, i16 = ctypes.c_int64, ctypes.c_int32, ctypes.c_int16
        lib.get_data.restype = i64
        lib.set_data.argtypes = [i64]
        lib.set_data.restype = i64
        lib.data_add.argtypes = [i64]
        lib.data_add.restype = i64
        lib.roundtrip_bss.argtypes = [i64]
        lib.roundtrip_bss.restype = i64
        lib.bss_rmw.argtypes = [i64, i64]
        lib.bss_rmw.restype = i64
        lib.get_ptr.restype = ctypes.c_void_p
        lib.ptr_first.restype = ctypes.c_int
        lib.msg_byte.argtypes = [ctypes.c_int]
        lib.msg_byte.restype = ctypes.c_int
        lib.byte_at.argtypes = [ctypes.c_int]
        lib.byte_at.restype = ctypes.c_int
        lib.byte_roundtrip.argtypes = [ctypes.c_uint8]
        lib.byte_roundtrip.restype = i64
        lib.short_rmw.argtypes = [i32, i16]
        lib.short_rmw.restype = i32

        for opt in ("-O0", "-O1", "-O2"):
            obj_path = root / f"globals_{opt[1:]}.o"
            subprocess.run(
                ["gcc", opt, "-fno-pic", "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-c", str(c_path), "-o", str(obj_path)],
                check=True,
            )
            crate = lift_elf64_to_mom(obj_path.read_bytes(), module_name=f"globals_{opt[1:]}")
            interp = MicroopInterpreter()

            # .data load / store / RIP-relative RMW
            lib.set_data(INIT)
            assert interp.run(crate, "get_data", []) == lib.get_data()
            for v in (0, 5, -1, 0x123456789):
                assert interp.run(crate, "set_data", [v]) == lib.set_data(v) == v
            for v in (1, -5, 0x100, 0x8000000000000000 - INIT):
                lib.set_data(INIT)
                exp = lib.data_add(v)
                got = _signed64(interp.run(crate, "data_add", [v]))
                assert got == exp, f"{opt} data_add({v}): {got} != {exp}"

            # .bss zero + store/round-trip/RMW
            assert interp.run(crate, "roundtrip_bss", [0]) == lib.roundtrip_bss(0) == 0
            for v in (0, 5, -1, 0x123456789):
                exp = lib.roundtrip_bss(v)
                got = interp.run(crate, "roundtrip_bss", [v])
                assert got == exp, f"{opt} roundtrip_bss({v}): {got} != {exp}"
            for start, delta in ((0, 5), (100, -30), (-7, 7)):
                exp = lib.bss_rmw(start, delta)
                got = interp.run(crate, "bss_rmw", [start, delta])
                assert got == exp, f"{opt} bss_rmw({start},{delta}): {got} != {exp}"

            # .rodata string via .data pointer initializer (R_X86_64_64 data reloc)
            msg = b"mantle-rodata"
            native_ptr = lib.get_ptr()
            assert native_ptr
            ptr = interp.run(crate, "get_ptr", [])
            assert ptr != 0, f"{opt} get_ptr returned NULL"
            for i, ch in enumerate(msg):
                assert interp._read_mem_byte(ptr + i) == ch, f"{opt} data pointer byte {i}"
            assert interp.run(crate, "ptr_first", []) == lib.ptr_first() == msg[0]
            for i in range(len(msg)):
                assert interp.run(crate, "msg_byte", [i]) == lib.msg_byte(i), f"{opt} msg_byte({i})"

            # byte access to global .data (absolute disp32 relocation at -O0, RIP at -O2)
            lib.set_data(INIT)
            for i in range(8):
                exp = lib.byte_at(i)
                got = interp.run(crate, "byte_at", [i])
                assert got == exp, f"{opt} byte_at({i}): {got} != {exp}"
            for v in (0, 0x42, 0xAB, 0xFF):
                assert interp.run(crate, "byte_roundtrip", [v]) == lib.byte_roundtrip(v) == v

            # 16-bit global store/add path (0x66 word prefix where emitted)
            for start, delta in ((0, 1), (32000, 1000), (-32768, -1), (123, -200)):
                exp = lib.short_rmw(start, delta)
                got = _signed32(interp.run(crate, "short_rmw", [start, delta]))
                assert got == exp, f"{opt} short_rmw({start},{delta}): {got} != {exp}"

    print("rip_relative_globals_data_rodata_bss_parity: PASS (-O0/-O1/-O2)")


def test_0x66_word_prefix_parity() -> None:
    """Verify 0x66 16-bit word MOV/ALU/TEST/INC/DEC/NOT/NEG with upper-bit preservation."""
    import ctypes

    asm_src = r"""
.text
.globl w_add_mem
.type w_add_mem,@function
w_add_mem:
    addw %si, (%rdi)
    ret
.size w_add_mem,.-w_add_mem
.globl w_sub_mem
.type w_sub_mem,@function
w_sub_mem:
    subw %si, (%rdi)
    ret
.size w_sub_mem,.-w_sub_mem
.globl w_and_mem
.type w_and_mem,@function
w_and_mem:
    andw %si, (%rdi)
    ret
.size w_and_mem,.-w_and_mem
.globl w_or_mem
.type w_or_mem,@function
w_or_mem:
    orw %si, (%rdi)
    ret
.size w_or_mem,.-w_or_mem
.globl w_xor_mem
.type w_xor_mem,@function
w_xor_mem:
    xorw %si, (%rdi)
    ret
.size w_xor_mem,.-w_xor_mem
.globl w_inc_mem
.type w_inc_mem,@function
w_inc_mem:
    incw (%rdi)
    ret
.size w_inc_mem,.-w_inc_mem
.globl w_dec_mem
.type w_dec_mem,@function
w_dec_mem:
    decw (%rdi)
    ret
.size w_dec_mem,.-w_dec_mem
.globl w_not_mem
.type w_not_mem,@function
w_not_mem:
    notw (%rdi)
    ret
.size w_not_mem,.-w_not_mem
.globl w_neg_mem
.type w_neg_mem,@function
w_neg_mem:
    negw (%rdi)
    ret
.size w_neg_mem,.-w_neg_mem
.globl w_add_imm_mem
.type w_add_imm_mem,@function
w_add_imm_mem:
    addw $0x1234, (%rdi)
    ret
.size w_add_imm_mem,.-w_add_imm_mem
.globl w_cmp_lt
.type w_cmp_lt,@function
w_cmp_lt:
    xorl %eax, %eax
    cmpw %si, (%rdi)
    setl %al
    ret
.size w_cmp_lt,.-w_cmp_lt
.globl w_test_nonzero
.type w_test_nonzero,@function
w_test_nonzero:
    xorl %eax, %eax
    testw $0x00FF, (%rdi)
    setne %al
    ret
.size w_test_nonzero,.-w_test_nonzero
.globl w_mov_preserve
.type w_mov_preserve,@function
w_mov_preserve:
    movabsq $0x1122334455667788, %rax
    movw %di, %ax
    ret
.size w_mov_preserve,.-w_mov_preserve
.globl w_mov_imm_preserve
.type w_mov_imm_preserve,@function
w_mov_imm_preserve:
    movabsq $0x1122334455667788, %rax
    movw $0xABCD, %ax
    ret
.size w_mov_imm_preserve,.-w_mov_imm_preserve
.globl w_store_mem
.type w_store_mem,@function
w_store_mem:
    movw $0x1234, (%rdi)
    ret
.size w_store_mem,.-w_store_mem
.globl w_load_preserve
.type w_load_preserve,@function
w_load_preserve:
    movabsq $0x1122334455667788, %rax
    movw (%rdi), %ax
    ret
.size w_load_preserve,.-w_load_preserve
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_word16_") as td:
        root = pathlib.Path(td)
        s_path = root / "w16.S"
        o_path = root / "w16.o"
        so_path = root / "w16.so"
        s_path.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_path)], check=True)
        subprocess.run(["gcc", "-shared", "-fPIC", str(s_path), "-o", str(so_path)], check=True)
        crate = lift_elf64_to_mom(o_path.read_bytes(), module_name="w16")
        lib = ctypes.CDLL(str(so_path))

        class _BufInterp(MicroopInterpreter):
            def __init__(self, buf: bytes) -> None:
                super().__init__()
                self._buf = buf

            def _reset(self) -> None:
                super()._reset()
                self._stack[4096:4096 + len(self._buf)] = self._buf

        def _check_mem(name: str, initial: int, arg: int) -> None:
            fn = getattr(lib, name)
            fn.argtypes = [ctypes.POINTER(ctypes.c_uint16), ctypes.c_uint16]
            fn.restype = None
            arr = (ctypes.c_uint16 * 2)(initial, 0x2211)
            fn(arr, arg)
            exp = bytes(arr)
            interp = _BufInterp(initial.to_bytes(2, "little") + b"\x11\x22")
            interp.run(crate, name, [4096, arg])
            got = bytes(interp._stack[4096:4100])
            assert got == exp, f"{name}({initial:#x},{arg:#x}): {got.hex()} != {exp.hex()}"
            assert got[2:4] == b"\x11\x22", f"{name} clobbered neighbor"

        for name, initial, arg in (
            ("w_add_mem", 0x7FFF, 2),
            ("w_sub_mem", 0x0001, 2),
            ("w_and_mem", 0x1234, 0x0FF0),
            ("w_or_mem", 0x1200, 0x0034),
            ("w_xor_mem", 0xFFFF, 0x00FF),
            ("w_inc_mem", 0xFFFF, 0),
            ("w_dec_mem", 0x0000, 0),
            ("w_not_mem", 0x1234, 0),
            ("w_neg_mem", 0x0001, 0),
            ("w_add_imm_mem", 0x1000, 0),
            ("w_store_mem", 0, 0),
        ):
            _check_mem(name, initial, arg)

        # cmpw signed flags
        fn = lib.w_cmp_lt
        fn.argtypes = [ctypes.POINTER(ctypes.c_uint16), ctypes.c_uint16]
        fn.restype = ctypes.c_int32
        for pv, sv in ((0xFFFF, 0), (0, 0xFFFF), (5, 7), (7, 5), (0x8000, 0x7FFF), (0x7FFF, 0x8000)):
            arr = (ctypes.c_uint16 * 1)(pv)
            exp = fn(arr, sv)
            got = _BufInterp(pv.to_bytes(2, "little")).run(crate, "w_cmp_lt", [4096, sv])
            assert got == exp, f"w_cmp_lt({pv:#x},{sv:#x}): {got} != {exp}"

        # testw imm16 flags
        fn = lib.w_test_nonzero
        fn.argtypes = [ctypes.POINTER(ctypes.c_uint16)]
        fn.restype = ctypes.c_int32
        for pv in (0, 1, 0x00FF, 0x0100, 0xFF00, 0xFFFF):
            arr = (ctypes.c_uint16 * 1)(pv)
            exp = fn(arr)
            got = _BufInterp(pv.to_bytes(2, "little")).run(crate, "w_test_nonzero", [4096])
            assert got == exp, f"w_test_nonzero({pv:#x}): {got} != {exp}"

        # 16-bit register writes preserve upper 48 bits (unlike 32-bit writes)
        upper = 0x1122334455660000
        fn = lib.w_mov_preserve
        fn.argtypes = [ctypes.c_uint16]
        fn.restype = ctypes.c_uint64
        for v in (0, 1, 0xABCD, 0xFFFF):
            exp = fn(v)
            got = MicroopInterpreter().run(crate, "w_mov_preserve", [v])
            assert got == exp, f"w_mov_preserve({v:#x}): {got:#x} != {exp:#x}"
        fn = lib.w_mov_imm_preserve
        fn.argtypes = []
        fn.restype = ctypes.c_uint64
        exp = fn()
        got = MicroopInterpreter().run(crate, "w_mov_imm_preserve", [])
        assert got == exp == upper | 0xABCD, f"w_mov_imm_preserve: {got:#x} != {exp:#x}"

        fn = lib.w_load_preserve
        fn.argtypes = [ctypes.POINTER(ctypes.c_uint16)]
        fn.restype = ctypes.c_uint64
        arr = (ctypes.c_uint16 * 1)(0xABCD)
        exp = fn(arr)
        got = _BufInterp(b"\xcd\xab").run(crate, "w_load_preserve", [4096])
        assert got == exp == upper | 0xABCD, f"w_load_preserve: {got:#x} != {exp:#x}"

        interp = _BufInterp(b"\x00\x00\x11\x22")
        interp.run(crate, "w_store_mem", [4096])
        assert bytes(interp._stack[4096:4100]) == b"\x34\x12\x11\x22"

    print("0x66_word_prefix_parity: PASS (16-bit MOV/ALU/TEST/INC/DEC/NOT/NEG)")


def test_runtime_shim_calls_and_unknown_symbol_fail_closed() -> None:
    """Verify __ubeloer_alloc/__panic_oob shims lift+run; unknown CALL still rejects."""
    from mantle_primitives.self_compiler.mom.interpreter import MicroopRuntimeError

    asm_shim = r"""
.text
.globl shim_alloc_roundtrip
.type shim_alloc_roundtrip,@function
shim_alloc_roundtrip:
    pushq %rbp
    movq %rsp, %rbp
    pushq %rbx
    movq %rdi, %rbx
    movl $24, %edi
    movl $8, %esi
    call __ubeloer_alloc
    movq %rbx, (%rax)
    movq 8(%rax), %rcx
    addq %rcx, (%rax)
    movq (%rax), %rax
    popq %rbx
    popq %rbp
    ret
.size shim_alloc_roundtrip,.-shim_alloc_roundtrip

.globl shim_oob_panic
.type shim_oob_panic,@function
shim_oob_panic:
    pushq %rbp
    movq %rsp, %rbp
    call __panic_oob
    xorl %eax, %eax
    popq %rbp
    ret
.size shim_oob_panic,.-shim_oob_panic
.section .note.GNU-stack,"",@progbits
"""
    asm_unknown = r"""
.text
.globl shim_unknown_call
.type shim_unknown_call,@function
shim_unknown_call:
    call __definitely_not_a_runtime_symbol
    ret
.size shim_unknown_call,.-shim_unknown_call
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_shim_") as td:
        root = pathlib.Path(td)
        s_path = root / "shim.S"
        o_path = root / "shim.o"
        s_path.write_text(asm_shim)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_path)], check=True)
        crate = lift_elf64_to_mom(o_path.read_bytes(), module_name="shim")
        interp = MicroopInterpreter()
        for value in (0, 42, -7, 0x1122334455667788):
            got = interp.run(crate, "shim_alloc_roundtrip", [value])
            assert got == value, f"shim_alloc_roundtrip({value}): {got} != {value}"
        # __ubeloer_alloc returns zeroed heap memory, so the second qword adds 0;
        # verify the allocation is writable and independent across runs.
        got = interp.run(crate, "shim_alloc_roundtrip", [123])
        assert got == 123
        try:
            interp.run(crate, "shim_oob_panic", [])
        except MicroopRuntimeError as exc:
            assert "__panic_oob" in str(exc)
        else:
            raise AssertionError("__panic_oob shim did not trap")

        bad_s = root / "bad.S"
        bad_o = root / "bad.o"
        bad_s.write_text(asm_unknown)
        subprocess.run(["gcc", "-c", str(bad_s), "-o", str(bad_o)], check=True)
        try:
            lift_elf64_to_mom(bad_o.read_bytes(), module_name="badshim")
        except ElfLiftError as exc:
            assert "__definitely_not_a_runtime_symbol" in str(exc)
        else:
            raise AssertionError("unknown unresolved CALL must still fail closed")

    print("runtime_shim_calls_and_unknown_symbol_fail_closed: PASS")


def test_rodata_abs64_text_relocation() -> None:
    """Verify movabs imm64 R_X86_64_64 data relocations (Mantle __data_segment refs)."""
    asm_src = r"""
.section .rodata
.Lstrconst:
    .asciz "mantle-const"
.text
.globl load_const_ptr
.type load_const_ptr,@function
load_const_ptr:
    movabsq $.Lstrconst, %rax
    ret
.size load_const_ptr,.-load_const_ptr
.globl load_const_first
.type load_const_first,@function
load_const_first:
    movabsq $.Lstrconst, %rax
    movzbl (%rax), %eax
    ret
.size load_const_first,.-load_const_first
.globl load_const_at
.type load_const_at,@function
load_const_at:
    movabsq $.Lstrconst, %rax
    addq %rdi, %rax
    movzbl (%rax), %eax
    ret
.size load_const_at,.-load_const_at
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_rodata64_") as td:
        root = pathlib.Path(td)
        s_path = root / "ro64.S"
        o_path = root / "ro64.o"
        s_path.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_path)], check=True)
        crate = lift_elf64_to_mom(o_path.read_bytes(), module_name="ro64")
        interp = MicroopInterpreter()
        text = b"mantle-const"
        ptr = interp.run(crate, "load_const_ptr", [])
        assert ptr >= 0x20000000, f"expected synthetic data pointer, got {ptr:#x}"
        for i, ch in enumerate(text):
            assert interp.run(crate, "load_const_at", [i]) == ch
        assert interp.run(crate, "load_const_first", []) == ord("m")
        for i, ch in enumerate(text):
            assert interp._read_mem_byte(ptr + i) == ch
        assert interp._read_mem_byte(ptr + len(text)) == 0

    print("rodata_abs64_text_relocation: PASS")


def test_compact_load_imm_encodings() -> None:
    """Verify compact x86-64 LoadImm encodings lift to exact 64-bit LOAD_IMM on all GPRs."""
    asm_src = r"""
.text
.globl mov_r32_small
.type mov_r32_small,@function
mov_r32_small:
    .byte 0xB8, 0x78, 0x56, 0x34, 0x12
    ret
.size mov_r32_small,.-mov_r32_small

.globl mov_r32_hi_bit
.type mov_r32_hi_bit,@function
mov_r32_hi_bit:
    .byte 0xB8, 0x00, 0x00, 0x00, 0x80
    ret
.size mov_r32_hi_bit,.-mov_r32_hi_bit

.globl mov_r8d_allones
.type mov_r8d_allones,@function
mov_r8d_allones:
    .byte 0x41, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF
    movq %r8, %rax
    ret
.size mov_r8d_allones,.-mov_r8d_allones

.globl mov_r12d_hi
.type mov_r12d_hi,@function
mov_r12d_hi:
    .byte 0x41, 0xBC, 0x00, 0x00, 0x00, 0x80
    movq %r12, %rax
    ret
.size mov_r12d_hi,.-mov_r12d_hi

.globl mov_r13d_small
.type mov_r13d_small,@function
mov_r13d_small:
    .byte 0x41, 0xBD, 0x2A, 0x00, 0x00, 0x00
    movq %r13, %rax
    ret
.size mov_r13d_small,.-mov_r13d_small

.globl mov_r15d_imm
.type mov_r15d_imm,@function
mov_r15d_imm:
    .byte 0x41, 0xBF, 0x01, 0x02, 0x03, 0x04
    movq %r15, %rax
    ret
.size mov_r15d_imm,.-mov_r15d_imm

.globl mov_c7_neg
.type mov_c7_neg,@function
mov_c7_neg:
    .byte 0x48, 0xC7, 0xC0, 0xF9, 0xFF, 0xFF, 0xFF
    ret
.size mov_c7_neg,.-mov_c7_neg

.globl mov_c7_pos
.type mov_c7_pos,@function
mov_c7_pos:
    .byte 0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0x7F
    ret
.size mov_c7_pos,.-mov_c7_pos

.globl mov_c7_min
.type mov_c7_min,@function
mov_c7_min:
    .byte 0x49, 0xC7, 0xC0, 0x00, 0x00, 0x00, 0x80
    movq %r8, %rax
    ret
.size mov_c7_min,.-mov_c7_min

.globl mov_c7_r9_neg
.type mov_c7_r9_neg,@function
mov_c7_r9_neg:
    .byte 0x49, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF
    movq %r9, %rax
    ret
.size mov_c7_r9_neg,.-mov_c7_r9_neg

.globl mov_c7_r15_neg1
.type mov_c7_r15_neg1,@function
mov_c7_r15_neg1:
    .byte 0x49, 0xC7, 0xC7, 0xFF, 0xFF, 0xFF, 0xFF
    movq %r15, %rax
    ret
.size mov_c7_r15_neg1,.-mov_c7_r15_neg1
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_compact_imm_") as td:
        root = pathlib.Path(td)
        s_path = root / "compact_imm.S"
        o_path = root / "compact_imm.o"
        s_path.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_path)], check=True)
        crate = lift_elf64_to_mom(o_path.read_bytes(), module_name="compact_imm")
        fn_map = {fn.name: fn for mod in crate.modules for fn in mod.functions}
        # (function, low GPR hardware index, expected 64-bit LOAD_IMM, expected return)
        cases = (
            ("mov_r32_small", 0, 0x12345678, 0x12345678),
            ("mov_r32_hi_bit", 0, 0x80000000, 0x80000000),
            ("mov_r8d_allones", 8, 0xFFFFFFFF, 0xFFFFFFFF),
            ("mov_r12d_hi", 12, 0x80000000, 0x80000000),
            ("mov_r13d_small", 13, 42, 42),
            ("mov_r15d_imm", 15, 0x04030201, 0x04030201),
            ("mov_c7_neg", 0, -7, -7),
            ("mov_c7_pos", 0, 0x7FFFFFFF, 0x7FFFFFFF),
            ("mov_c7_min", 8, -2147483648, -2147483648),
            ("mov_c7_r9_neg", 9, -1, -1),
            ("mov_c7_r15_neg1", 15, -1, -1),
        )
        for fn_name, reg_idx, expected_imm, expected_ret in cases:
            fn = fn_map[fn_name]
            load_imms = [m for m in fn.microops if m.kind.name == "LOAD_IMM"]
            assert len(load_imms) == 1, f"{fn_name}: expected one LOAD_IMM, got {len(load_imms)}"
            opreg = load_imms[0].operands[0]
            opimm = load_imms[0].operands[1]
            assert opreg.tag == "reg" and opreg.value.idx == reg_idx, (
                f"{fn_name}: dest reg {opreg.value.idx} != {reg_idx}"
            )
            assert opimm.tag == "imm" and opimm.value == expected_imm, (
                f"{fn_name}: imm {opimm.value!r} != {expected_imm!r}"
            )
            got = MicroopInterpreter().run(crate, fn_name, [])
            assert got == expected_ret, f"{fn_name}: ret {got!r} != {expected_ret!r}"

    print("compact_load_imm_encodings: PASS (mov r32 imm32 zero-extend + C7 /0 imm32 sign-extend)")


def test_compact_alu_imm8_encodings() -> None:
    """Verify REX.W 0x83 /ext imm8 ALU/CMP lift with signed -128..127 on low/high GPRs."""
    asm_src = r"""
.text
.globl add_rax_m128
.type add_rax_m128,@function
add_rax_m128:
    mov $1000, %rax
    .byte 0x48, 0x83, 0xC0, 0x80
    ret
.size add_rax_m128,.-add_rax_m128

.globl add_r8_p127
.type add_r8_p127,@function
add_r8_p127:
    mov $100, %r8
    .byte 0x49, 0x83, 0xC0, 0x7F
    movq %r8, %rax
    ret
.size add_r8_p127,.-add_r8_p127

.globl add_r15_m1
.type add_r15_m1,@function
add_r15_m1:
    mov $0, %r15
    .byte 0x49, 0x83, 0xC7, 0xFF
    movq %r15, %rax
    ret
.size add_r15_m1,.-add_r15_m1

.globl or_rax_p127
.type or_rax_p127,@function
or_rax_p127:
    mov $0, %rax
    .byte 0x48, 0x83, 0xC8, 0x7F
    ret
.size or_rax_p127,.-or_rax_p127

.globl or_r12_m128
.type or_r12_m128,@function
or_r12_m128:
    mov $0, %r12
    .byte 0x49, 0x83, 0xCC, 0x80
    movq %r12, %rax
    ret
.size or_r12_m128,.-or_r12_m128

.globl and_r8_p127
.type and_r8_p127,@function
and_r8_p127:
    mov $-1, %r8
    .byte 0x49, 0x83, 0xE0, 0x7F
    movq %r8, %rax
    ret
.size and_r8_p127,.-and_r8_p127

.globl and_r15_m128
.type and_r15_m128,@function
and_r15_m128:
    mov $-1, %r15
    .byte 0x49, 0x83, 0xE7, 0x80
    movq %r15, %rax
    ret
.size and_r15_m128,.-and_r15_m128

.globl sub_rax_m128
.type sub_rax_m128,@function
sub_rax_m128:
    mov $100, %rax
    .byte 0x48, 0x83, 0xE8, 0x80
    ret
.size sub_rax_m128,.-sub_rax_m128

.globl sub_r9_p1
.type sub_r9_p1,@function
sub_r9_p1:
    mov $0, %r9
    .byte 0x49, 0x83, 0xE9, 0x01
    movq %r9, %rax
    ret
.size sub_r9_p1,.-sub_r9_p1

.globl sub_r15_m128
.type sub_r15_m128,@function
sub_r15_m128:
    mov $0, %r15
    .byte 0x49, 0x83, 0xEF, 0x80
    movq %r15, %rax
    ret
.size sub_r15_m128,.-sub_r15_m128

.globl xor_rax_m1
.type xor_rax_m1,@function
xor_rax_m1:
    mov $0, %rax
    .byte 0x48, 0x83, 0xF0, 0xFF
    ret
.size xor_rax_m1,.-xor_rax_m1

.globl xor_r13_p127
.type xor_r13_p127,@function
xor_r13_p127:
    mov $-1, %r13
    .byte 0x49, 0x83, 0xF5, 0x7F
    movq %r13, %rax
    ret
.size xor_r13_p127,.-xor_r13_p127

.globl cmp_rax_m128_eq
.type cmp_rax_m128_eq,@function
cmp_rax_m128_eq:
    mov $-128, %rax
    .byte 0x48, 0x83, 0xF8, 0x80
    jne .Lcmp_rax_m128_fail
    mov $1, %eax
    ret
.Lcmp_rax_m128_fail:
    mov $0, %eax
    ret
.size cmp_rax_m128_eq,.-cmp_rax_m128_eq

.globl cmp_r8_m100_lt
.type cmp_r8_m100_lt,@function
cmp_r8_m100_lt:
    mov $-101, %r8
    .byte 0x49, 0x83, 0xF8, 0x9C
    jl .Lcmp_r8_m100_true
    mov $0, %eax
    ret
.Lcmp_r8_m100_true:
    mov $1, %eax
    ret
.size cmp_r8_m100_lt,.-cmp_r8_m100_lt

.globl cmp_r15_p127_eq
.type cmp_r15_p127_eq,@function
cmp_r15_p127_eq:
    mov $127, %r15
    .byte 0x49, 0x83, 0xFF, 0x7F
    jne .Lcmp_r15_p127_fail
    mov $1, %eax
    ret
.Lcmp_r15_p127_fail:
    mov $0, %eax
    ret
.size cmp_r15_p127_eq,.-cmp_r15_p127_eq
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_compact_alu8_") as td:
        root = pathlib.Path(td)
        s_path = root / "compact_alu8.S"
        o_path = root / "compact_alu8.o"
        s_path.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_path)], check=True)
        crate = lift_elf64_to_mom(o_path.read_bytes(), module_name="compact_alu8")
        fn_map = {fn.name: fn for mod in crate.modules for fn in mod.functions}
        # (function, expected MicroopKind, dst GPR index, signed imm8, expected return)
        cases = (
            ("add_rax_m128", "ADD_R", 0, -128, 872),
            ("add_r8_p127", "ADD_R", 8, 127, 227),
            ("add_r15_m1", "ADD_R", 15, -1, -1),
            ("or_rax_p127", "OR_R", 0, 127, 127),
            ("or_r12_m128", "OR_R", 12, -128, -128),
            ("and_r8_p127", "AND_R", 8, 127, 127),
            ("and_r15_m128", "AND_R", 15, -128, -128),
            ("sub_rax_m128", "SUB_R", 0, -128, 228),
            ("sub_r9_p1", "SUB_R", 9, 1, -1),
            ("sub_r15_m128", "SUB_R", 15, -128, 128),
            ("xor_rax_m1", "XOR_R", 0, -1, -1),
            ("xor_r13_p127", "XOR_R", 13, 127, -128),
            ("cmp_rax_m128_eq", "CMP_R", 0, -128, 1),
            ("cmp_r8_m100_lt", "CMP_R", 8, -100, 1),
            ("cmp_r15_p127_eq", "CMP_R", 15, 127, 1),
        )
        for fn_name, kind_name, dst_idx, imm8, expected_ret in cases:
            fn = fn_map[fn_name]
            matches = [m for m in fn.microops if m.kind.name == kind_name]
            assert len(matches) == 1, f"{fn_name}: expected one {kind_name}, got {len(matches)}"
            mop = matches[0]
            op_reg, op_imm = mop.operands[0], mop.operands[1]
            assert op_reg.tag == "reg" and op_reg.value.idx == dst_idx, (
                f"{fn_name}: {kind_name} dst {op_reg.value.idx} != {dst_idx}"
            )
            assert op_imm.tag == "imm" and op_imm.value == imm8, (
                f"{fn_name}: {kind_name} imm {op_imm.value!r} != {imm8!r}"
            )
            if kind_name == "CMP_R":
                assert len(mop.operands) >= 3 and mop.operands[2].value == 64
            got = MicroopInterpreter().run(crate, fn_name, [])
            assert got == expected_ret, f"{fn_name}: ret {got!r} != {expected_ret!r}"

    print("compact_alu_imm8_encodings: PASS (REX.W 0x83 /0/1/4/5/6/7 signed imm8, RAX..R15)")


def test_relocatable_o_static_mut_data_initializers() -> None:
    """Verify relocatable .o non-zero static mut initializers land in .data and lift cleanly (MAT-7)."""
    src = (
        "static mut SEED: i64 = 12345;\n"
        "static mut NEG: i64 = -7;\n"
        "static mut ZERO: i64 = 0;\n"
        "fn get_seed() -> i64 { SEED }\n"
        "fn sum_statics() -> i64 { SEED + NEG + ZERO }\n"
        "fn bump_seed(delta: i64) -> i64 { SEED = SEED + delta; SEED }\n"
        "fn main() -> i32 { (get_seed() + sum_statics() + bump_seed(5)) as i32 }\n"
    )
    override = os.environ.get("MANTLE_OPT_COMPILER") or os.environ.get("UBELOER_TEST_COMPILER")
    latest = pathlib.Path("/tmp/mantle_ms/latest_seed")
    active_compiler = True
    if override:
        compiler = pathlib.Path(override)
    elif latest.is_file():
        compiler = latest
    else:
        active_compiler = False
        rel = (_REPO_ROOT / "ubeloer_primitives/self_compiler/tools/CURRENT_SEED").read_text().strip()
        compiler = (_REPO_ROOT / "ubeloer_primitives/self_compiler" / rel).resolve()

    with tempfile.TemporaryDirectory(prefix="mom_static_data_") as td:
        root = pathlib.Path(td)
        src_path = root / "static_data.ub"
        obj_path = root / "static_data.o"
        src_path.write_text(src)
        r = subprocess.run(
            [str(compiler), str(src_path), str(obj_path)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, f"compiler failed ({r.returncode}): {r.stderr}\n{r.stdout}"
        raw = obj_path.read_bytes()
        obj = parse_elf64(raw)
        data_sec = obj.sections_by_name.get(".data")
        bss_sec = obj.sections_by_name.get(".bss")
        if data_sec is None:
            if not active_compiler:
                raise unittest.SkipTest(
                    "fallback repo seed predates MAT-7 .data emission; "
                    "active /tmp/mantle_ms/latest_seed does live verification"
                )
            raise AssertionError("compiler did not emit .data for non-zero static mut initializers")
        syms = {s.name: s for s in obj.symbols if s.name}
        for name, value in (("SEED", 12345), ("NEG", -7)):
            sym = syms[name]
            assert sym.st_shndx == data_sec.index, (
                f"{name} symbol not in .data (shndx={sym.st_shndx}, data={data_sec.index})"
            )
            off = sym.st_value
            assert data_sec.data[off:off + 8] == struct.pack("<q", value), (
                f"{name} .data bytes {data_sec.data[off:off + 8]!r} != {struct.pack('<q', value)!r}"
            )
        assert bss_sec is not None, "expected zero static mut ZERO to stay in .bss"
        zero = syms["ZERO"]
        assert zero.st_shndx == bss_sec.index, (
            f"ZERO should be in .bss (shndx={zero.st_shndx}, bss={bss_sec.index})"
        )
        assert bss_sec.sh_size >= 8

        crate = lift_elf64_to_mom(raw, module_name="static_mut_data")
        blob = crate.modules[0].data_segment.data
        assert struct.pack("<q", 12345) in blob
        assert struct.pack("<q", -7) in blob
        interp = MicroopInterpreter()
        assert interp.run(crate, "get_seed", []) == 12345
        assert interp.run(crate, "sum_statics", []) == 12345 - 7
        assert interp.run(crate, "bump_seed", [5]) == 12350
        assert interp.run(crate, "main", []) == 37033

    print("relocatable_o_static_mut_data_initializers: PASS (MAT-7 .data/.bss split + lift)")


def test_atomic_xchg_xadd_cmpxchg_parity() -> None:
    """Lift xchg/xadd/cmpxchg to Atomic* microops and match native at -O0/-O1/-O2."""
    import ctypes
    from mantle_primitives.self_compiler.mom.microop import MicroopKind

    # Unsupported atomic forms must stay fail-closed rather than mis-lift.
    for label, raw in (
        ("lock_add", bytes.fromhex("f0 48 01 07 c3")),
        ("lock_xadd8", bytes.fromhex("f0 0f c0 07 c3")),
        ("reg_xadd", bytes.fromhex("48 0f c1 c0 c3")),
        ("reg_cmpxchg", bytes.fromhex("48 0f b1 c0 c3")),
        ("lock_reg_xchg", bytes.fromhex("f0 48 87 ca c3")),
        ("word_cmpxchg", bytes.fromhex("66 0f b1 07 c3")),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")

    c_src = r"""
#include <stdint.h>
uint64_t xchg64(uint64_t *p, uint64_t v) { return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST); }
uint64_t xchg64_off(uint64_t *p, uint64_t v) { return __atomic_exchange_n(p + 1, v, __ATOMIC_SEQ_CST); }
uint64_t fadd64(uint64_t *p, uint64_t v) { return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST); }
uint64_t afadd64(uint64_t *p, uint64_t v) { return __atomic_add_fetch(p, v, __ATOMIC_SEQ_CST); }
int xadd_zero64(uint64_t *p, uint64_t v) {
    unsigned char zf;
    __asm__ volatile("lock xaddq %1,(%2); sete %0" : "=q"(zf), "+r"(v) : "r"(p) : "memory", "cc");
    return zf;
}
int cas64(uint64_t *p, uint64_t *exp, uint64_t des) {
    return __atomic_compare_exchange_n(p, exp, des, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}
uint32_t xchg32(uint32_t *p, uint32_t v) { return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST); }
uint32_t fadd32(uint32_t *p, uint32_t v) { return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST); }
uint32_t afadd32(uint32_t *p, uint32_t v) { return __atomic_add_fetch(p, v, __ATOMIC_SEQ_CST); }
int xadd_zero32(uint32_t *p, uint32_t v) {
    unsigned char zf;
    __asm__ volatile("lock xaddl %1,(%2); sete %0" : "=q"(zf), "+r"(v) : "r"(p) : "memory", "cc");
    return zf;
}
int xadd_carry32(uint32_t *p, uint32_t v) {
    unsigned char cf;
    __asm__ volatile("lock xaddl %1,(%2); setb %0" : "=q"(cf), "+r"(v) : "r"(p) : "memory", "cc");
    return cf;
}
int xadd_signed_less32(uint32_t *p, uint32_t v) {
    unsigned char lt;
    __asm__ volatile("lock xaddl %1,(%2); setl %0" : "=q"(lt), "+r"(v) : "r"(p) : "memory", "cc");
    return lt;
}
int cas32(uint32_t *p, uint32_t *exp, uint32_t des) {
    return __atomic_compare_exchange_n(p, exp, des, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}
"""
    with tempfile.TemporaryDirectory(prefix="mom_atomic_") as td:
        root = pathlib.Path(td)
        c_path = root / "atom.c"
        c_path.write_text(c_src)

        class _BufInterp(MicroopInterpreter):
            def __init__(self, buf: bytes) -> None:
                super().__init__()
                self._buf = buf

            def _reset(self) -> None:
                super()._reset()
                self._stack[4096:4096 + len(self._buf)] = self._buf

        for opt in ("-O0", "-O1", "-O2"):
            o_path = root / ("atom%s.o" % opt)
            so_path = root / ("atom%s.so" % opt)
            subprocess.run([
                "gcc", opt, "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
                "-fno-pic", "-c", str(c_path), "-o", str(o_path),
            ], check=True)
            subprocess.run([
                "gcc", opt, "-shared", "-fPIC", str(c_path), "-o", str(so_path),
            ], check=True)
            crate = lift_elf64_to_mom(o_path.read_bytes(), module_name=f"atom_{opt}")
            kinds = {m.kind for mod in crate.modules for fn in mod.functions for m in fn.microops}
            for kind in (MicroopKind.ATOMIC_STORE, MicroopKind.ATOMIC_FADD, MicroopKind.ATOMIC_CAS):
                assert kind in kinds, f"{opt}: missing lifted {kind.name}"
            lib = ctypes.CDLL(str(so_path))

            # 64-bit exchange/fetch-add (base and base+8 addressing, wrapping adds).
            for name, init, arg in (
                ("xchg64", 0x1111222233334444, 0xAABBCCDDEEFF0011),
                ("xchg64_off", 0x0123456789ABCDEF, 0xFFFFFFFFFFFFFFFF),
                ("fadd64", 0xFFFFFFFFFFFFFFFE, 5),
                ("fadd64", 0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
                ("afadd64", 0xFFFFFFFFFFFFFFFE, 5),
            ):
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
                fn.restype = ctypes.c_uint64
                arr = (ctypes.c_uint64 * 3)(init, 0x2222333344445555, 0x7777888899990000)
                exp = fn(ctypes.addressof(arr), arg)
                buf = struct.pack("<3Q", init, 0x2222333344445555, 0x7777888899990000)
                it = _BufInterp(buf)
                got = it.run(crate, name, [4096, arg])
                assert (got & 0xFFFFFFFFFFFFFFFF) == exp, (
                    f"{opt} {name} ret {got:#x} != {exp:#x}"
                )
                assert bytes(it._stack[4096:4096 + 24]) == bytes(arr), (
                    f"{opt} {name} memory mismatch"
                )

            # 32-bit exchange/fetch-add (32-bit writes zero-extend return values).
            for name, init, arg in (
                ("xchg32", 0x11223344, 0xAABBCCDD),
                ("fadd32", 0xFFFFFFFE, 5),
                ("fadd32", 0x80000000, 0x7FFFFFFF),
                ("afadd32", 0xFFFFFFFE, 5),
            ):
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
                fn.restype = ctypes.c_uint32
                arr = (ctypes.c_uint32 * 3)(init, 0x55667788, 0x99AABBCC)
                exp = fn(ctypes.addressof(arr), arg)
                buf = struct.pack("<3I", init, 0x55667788, 0x99AABBCC)
                it = _BufInterp(buf)
                got = it.run(crate, name, [4096, arg])
                assert (got & 0xFFFFFFFF) == exp, f"{opt} {name} ret {got:#x} != {exp:#x}"
                assert bytes(it._stack[4096:4096 + 12]) == bytes(arr), (
                    f"{opt} {name} memory mismatch"
                )

            # XADD updates arithmetic flags too: zero, carry, and signed-less
            # must match native even when signed overflow flips SF vs OF.
            for name, init, arg in (
                ("xadd_zero32", 1, 0xFFFFFFFF),
                ("xadd_carry32", 0xFFFFFFFF, 1),
                ("xadd_signed_less32", 0x80000000, 0xFFFFFFFF),
                ("xadd_zero64", 1, 0xFFFFFFFFFFFFFFFF),
            ):
                fn = getattr(lib, name)
                cty = ctypes.c_uint64 if name.endswith("64") else ctypes.c_uint32
                fn.argtypes = [ctypes.c_void_p, cty]
                fn.restype = ctypes.c_int
                arr = (cty * 1)(init)
                exp = fn(ctypes.addressof(arr), arg)
                fmt = "<Q" if name.endswith("64") else "<I"
                buf = struct.pack(fmt, init)
                it = _BufInterp(buf)
                got = it.run(crate, name, [4096, arg])
                assert got == exp, f"{opt} {name} flags {got} != {exp}"
                assert bytes(it._stack[4096:4096 + ctypes.sizeof(cty)]) == bytes(arr), (
                    f"{opt} {name} memory mismatch"
                )

            # Compare-exchange: success stores desired; failure loads memory into
            # RAX and writes it back through the expected pointer.
            for name, width, memval, expected in (
                ("cas64", 64, 10, 10),
                ("cas64", 64, 10, 11),
                ("cas64", 64, 0xFFFFFFFFFFFFFFFF, 0),
                ("cas64", 64, 0, 0x8000000000000000),
                ("cas32", 32, 10, 10),
                ("cas32", 32, 10, 11),
                ("cas32", 32, 0xFFFFFFFF, 0),
                ("cas32", 32, 0x80000000, 0),
            ):
                cty = ctypes.c_uint64 if width == 64 else ctypes.c_uint32
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, cty]
                fn.restype = ctypes.c_int
                arr = (cty * 1)(memval)
                expv = (cty * 1)(expected)
                des = 0x5A5A5A5A5A5A5A5A & ((1 << width) - 1)
                exp = fn(ctypes.addressof(arr), ctypes.addressof(expv), des)
                expmem = bytes(arr) + bytes(expv)
                nbytes = width // 8
                fmt = "<Q" if width == 64 else "<I"
                buf = struct.pack(fmt, memval) + struct.pack(fmt, expected)
                it = _BufInterp(buf)
                got = it.run(crate, name, [4096, 4096 + nbytes, des])
                gotmem = bytes(it._stack[4096:4096 + 2 * nbytes])
                assert got == exp, f"{opt} {name} ret {got} != {exp}"
                assert gotmem == expmem, (
                    f"{opt} {name}({memval:#x},{expected:#x}) mem {gotmem.hex()} != {expmem.hex()}"
                )

    print("atomic_xchg_xadd_cmpxchg_parity: PASS (-O0/-O1/-O2 64/32-bit + fail-closed)")


def test_shld_shrd_parity() -> None:
    """Lift SHLD/SHRD (imm8 and CL, 32/64-bit) and match native GCC flags/results."""
    import ctypes
    from mantle_primitives.self_compiler.mom.microop import MicroopKind

    # Unsupported double-shift forms must stay fail-closed.
    for label, raw in (
        ("shld_mem", bytes.fromhex("48 0f a4 07 03 c3")),
        ("shrd_mem", bytes.fromhex("48 0f ac 07 03 c3")),
        ("shld_word", bytes.fromhex("66 0f a4 c2 03 c3")),
        ("shrd_word", bytes.fromhex("66 0f ac c2 03 c3")),
        ("shld_lock", bytes.fromhex("f0 48 0f a4 c2 03 c3")),
        ("shld_f3", bytes.fromhex("f3 48 0f a4 c2 03 c3")),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")

    c_src = r"""
#include <stdint.h>
uint64_t shl128_hi(uint64_t hi, uint64_t lo, unsigned n) {
    __uint128_t x = ((__uint128_t)hi << 64) | lo;
    x <<= (n & 127u);
    return (uint64_t)(x >> 64);
}
uint64_t shl128_hi13(uint64_t hi, uint64_t lo) {
    __uint128_t x = ((__uint128_t)hi << 64) | lo;
    x <<= 13;
    return (uint64_t)(x >> 64);
}
uint64_t shr128_lo(uint64_t hi, uint64_t lo, unsigned n) {
    __uint128_t x = ((__uint128_t)hi << 64) | lo;
    x >>= (n & 127u);
    return (uint64_t)x;
}
uint64_t shr128_lo13(uint64_t hi, uint64_t lo) {
    __uint128_t x = ((__uint128_t)hi << 64) | lo;
    x >>= 13;
    return (uint64_t)x;
}
uint32_t shld32(uint32_t d, uint32_t s, uint32_t n) {
    uint32_t r = d;
    __asm__("movl %2, %%ecx\n\tshldl %%cl, %1, %0" : "+r"(r) : "r"(s), "r"(n) : "ecx", "cc");
    return r;
}
uint32_t shrd32(uint32_t d, uint32_t s, uint32_t n) {
    uint32_t r = d;
    __asm__("movl %2, %%ecx\n\tshrdl %%cl, %1, %0" : "+r"(r) : "r"(s), "r"(n) : "ecx", "cc");
    return r;
}
"""
    asm_src = r"""
.text
.globl shld_flags
.type shld_flags, @function
shld_flags:
  mov %rdi, %rax
  shld $1, %rsi, %rax
  mov %rax, (%rdx)
  setc %al
  movzbl %al, %eax
  mov %rax, 8(%rdx)
  setz %al
  movzbl %al, %eax
  mov %rax, 16(%rdx)
  sets %al
  movzbl %al, %eax
  mov %rax, 24(%rdx)
  setl %al
  movzbl %al, %eax
  mov %rax, 32(%rdx)
  ret
.size shld_flags, .-shld_flags
.globl shrd_flags
.type shrd_flags, @function
shrd_flags:
  mov %rdi, %rax
  shrd $1, %rsi, %rax
  mov %rax, (%rdx)
  setc %al
  movzbl %al, %eax
  mov %rax, 8(%rdx)
  setz %al
  movzbl %al, %eax
  mov %rax, 16(%rdx)
  sets %al
  movzbl %al, %eax
  mov %rax, 24(%rdx)
  setl %al
  movzbl %al, %eax
  mov %rax, 32(%rdx)
  ret
.size shrd_flags, .-shrd_flags
.globl shld_cl_flags
.type shld_cl_flags, @function
shld_cl_flags:
  mov %rdi, %rax
  cmp %rsi, %rdi
  shld %cl, %rsi, %rax
  mov %rax, (%rdx)
  setc %al
  movzbl %al, %eax
  mov %rax, 8(%rdx)
  setz %al
  movzbl %al, %eax
  mov %rax, 16(%rdx)
  sets %al
  movzbl %al, %eax
  mov %rax, 24(%rdx)
  setl %al
  movzbl %al, %eax
  mov %rax, 32(%rdx)
  ret
.size shld_cl_flags, .-shld_cl_flags
.globl shrd_cl_flags
.type shrd_cl_flags, @function
shrd_cl_flags:
  mov %rdi, %rax
  cmp %rsi, %rdi
  shrd %cl, %rsi, %rax
  mov %rax, (%rdx)
  setc %al
  movzbl %al, %eax
  mov %rax, 8(%rdx)
  setz %al
  movzbl %al, %eax
  mov %rax, 16(%rdx)
  sets %al
  movzbl %al, %eax
  mov %rax, 24(%rdx)
  setl %al
  movzbl %al, %eax
  mov %rax, 32(%rdx)
  ret
.size shrd_cl_flags, .-shrd_cl_flags
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_shld_") as td:
        root = pathlib.Path(td)
        c_path = root / "shld.c"
        c_path.write_text(c_src)
        for opt in ("-O0", "-O1", "-O2"):
            o_path = root / ("shld%s.o" % opt)
            so_path = root / ("shld%s.so" % opt)
            subprocess.run([
                "gcc", opt, "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
                "-fno-pic", "-c", str(c_path), "-o", str(o_path),
            ], check=True)
            subprocess.run([
                "gcc", opt, "-shared", "-fPIC", str(c_path), "-o", str(so_path),
            ], check=True)
            crate = lift_elf64_to_mom(o_path.read_bytes(), module_name=f"shld_{opt}")
            kinds = {m.kind for mod in crate.modules for fn in mod.functions for m in fn.microops}
            for kind in (MicroopKind.SHLD_R, MicroopKind.SHRD_R):
                assert kind in kinds, f"{opt}: missing lifted {kind.name}"
            lib = ctypes.CDLL(str(so_path))
            for name in ("shl128_hi", "shr128_lo"):
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32]
                fn.restype = ctypes.c_uint64
                for hi, lo, n in (
                    (0x0123456789ABCDEF, 0xFEDCBA9876543210, 0),
                    (0x0123456789ABCDEF, 0xFEDCBA9876543210, 1),
                    (0x8000000000000000, 1, 31),
                    (0x8000000000000000, 1, 32),
                    (0x8000000000000000, 1, 63),
                    (0x8000000000000000, 1, 64),
                    (0x8000000000000000, 1, 65),
                    (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 127),
                ):
                    exp = fn(hi, lo, n)
                    got = MicroopInterpreter().run(crate, name, [hi, lo, n]) & 0xFFFFFFFFFFFFFFFF
                    assert got == exp, f"{opt} {name}({hi:#x},{lo:#x},{n}) {got:#x} != {exp:#x}"
            for name in ("shl128_hi13", "shr128_lo13"):
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                fn.restype = ctypes.c_uint64
                for hi, lo in (
                    (0x0123456789ABCDEF, 0xFEDCBA9876543210),
                    (0x8000000000000000, 1),
                    (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
                ):
                    exp = fn(hi, lo)
                    got = MicroopInterpreter().run(crate, name, [hi, lo]) & 0xFFFFFFFFFFFFFFFF
                    assert got == exp, f"{opt} {name}({hi:#x},{lo:#x}) {got:#x} != {exp:#x}"
            for name in ("shld32", "shrd32"):
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
                fn.restype = ctypes.c_uint32
                for d, s, n in (
                    (0x80000001, 0x12345678, 0),
                    (0x80000001, 0x12345678, 1),
                    (0x80000001, 0xFFFFFFFF, 15),
                    (0x80000001, 0x12345678, 31),
                    (0x80000001, 0x12345678, 32),
                    (0x80000001, 0x12345678, 33),
                ):
                    exp = fn(d, s, n)
                    got = MicroopInterpreter().run(crate, name, [d, s, n])
                    assert got == exp, f"{opt} {name}({d:#x},{s:#x},{n}) {got:#x} != {exp:#x}"

        asm_path = root / "flags.s"
        asm_path.write_text(asm_src)
        flags_o = root / "flags.o"
        flags_so = root / "flags.so"
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(flags_o)], check=True)
        subprocess.run(["gcc", "-shared", str(flags_o), "-o", str(flags_so)], check=True)
        flags_crate = lift_elf64_to_mom(flags_o.read_bytes(), module_name="shld_flags")
        flags_lib = ctypes.CDLL(str(flags_so))
        for name in ("shld_flags", "shrd_flags"):
            fn = getattr(flags_lib, name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p]
            for d, s in (
                (0x8000000000000001, 0x123456789ABCDEF0),
                (0xFFFFFFFFFFFFFFFF, 0),
                (1, 2),
                (0x8000000000000000, 0),
            ):
                out = (ctypes.c_uint64 * 5)()
                fn(d, s, ctypes.addressof(out))
                it = MicroopInterpreter()
                it.run(flags_crate, name, [d, s, 8192])
                got = struct.unpack("<5Q", bytes(it._stack[8192:8192 + 40]))
                exp = tuple(out[i] for i in range(5))
                assert got == exp, f"{name} d={d:#x} s={s:#x}: {got} != {exp}"
        for name in ("shld_cl_flags", "shrd_cl_flags"):
            fn = getattr(flags_lib, name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
            for d, s in (
                (0x8000000000000001, 0x123456789ABCDEF0),
                (0xFFFFFFFFFFFFFFFF, 0),
            ):
                for n in (0, 1, 2, 64):
                    out = (ctypes.c_uint64 * 5)()
                    fn(d, s, ctypes.addressof(out), n)
                    it = MicroopInterpreter()
                    it.run(flags_crate, name, [d, s, 8192, n])
                    got = struct.unpack("<5Q", bytes(it._stack[8192:8192 + 40]))
                    exp = tuple(out[i] for i in range(5))
                    # SLT (SF^OF) is architecturally defined only for masked count 0/1;
                    # OF is undefined for count > 1, so compare defined flags only there.
                    if (n & 0x3F) > 1:
                        assert got[:4] == exp[:4], f"{name} d={d:#x} s={s:#x} n={n}: {got} != {exp}"
                    else:
                        assert got == exp, f"{name} d={d:#x} s={s:#x} n={n}: {got} != {exp}"

    print("shld_shrd_parity: PASS (-O0/-O1/-O2 64/32-bit + flags + fail-closed)")


def test_0x90_prefix_contract() -> None:
    """The single 66 and F3 forms are NOPs; unsupported combinations reject."""
    from mantle_primitives.self_compiler.mom.microop import MicroopKind

    for label, raw in (
        ("nop", "90 c3"),
        ("word_nop", "66 90 c3"),
        ("pause", "f3 90 c3"),
    ):
        fn = lift_function_bytes(label, bytes.fromhex(raw), 0, {}, {}, {})
        assert [m.kind for m in fn.microops] == [MicroopKind.NOP, MicroopKind.RET], label

    for label, raw in (
        ("word_pause", "66 f3 90 c3"),
        ("word_repne", "66 f2 90 c3"),
        ("word_rex", "66 48 90 c3"),
        ("word_lock", "66 f0 90 c3"),
        ("word_cs", "66 2e 90 c3"),
        ("cs", "2e 90 c3"),
        ("lock", "f0 90 c3"),
        ("repne", "f2 90 c3"),
    ):
        try:
            lift_function_bytes(label, bytes.fromhex(raw), 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")


def test_string_ops_rep_parity() -> None:
    """Lift/interpret MOVS/STOS/CMPS/SCAS/LODS (REP/REPNE/non-REP, 1/2/4/8 bytes)."""
    import ctypes
    from mantle_primitives.self_compiler.mom.microop import MicroopKind

    # Unsupported string forms stay fail-closed.
    for label, raw in (
        ("repne_movsb", bytes.fromhex("f2 a4 c3")),
        ("repne_stosq", bytes.fromhex("f2 48 ab c3")),
        ("repne_lodsq", bytes.fromhex("f2 48 ad c3")),
        ("lock_movsb", bytes.fromhex("f0 a4 c3")),
        ("f2_nop", bytes.fromhex("f2 90 c3")),
        ("f3_f2_movsb", bytes.fromhex("f3 f2 a4 c3")),
        ("movsw_rexw", bytes.fromhex("66 48 a5 c3")),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")

    suffix = {1: "b", 2: "w", 4: "l", 8: "q"}
    mask_for = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: 0xFFFFFFFFFFFFFFFF}

    def _pack(vals, width):
        fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[width]
        return b"".join(struct.pack(fmt, v & mask_for[width]) for v in vals)

    def _asm():
        lines = [".text"]

        def emit(name, body):
            lines.extend([
                f".globl {name}", f".type {name},@function", f"{name}:",
            ])
            lines.extend("  " + line for line in body)
            lines.extend(["  ret", f".size {name},.-{name}"])

        def flag_store(base):
            return [
                "setb %al", "movzbl %al, %eax", f"mov %rax, {base}(%r8)",
                "sete %al", "movzbl %al, %eax", f"mov %rax, {base + 8}(%r8)",
                "sets %al", "movzbl %al, %eax", f"mov %rax, {base + 16}(%r8)",
                "setl %al", "movzbl %al, %eax", f"mov %rax, {base + 24}(%r8)",
            ]

        for w, sfx in suffix.items():
            for prefix, fn_prefix in (("rep ", "rep_"), ("", "")):
                emit(f"{fn_prefix}movs_{sfx}", [
                    "mov %rdx, %r8", "cmp %r8, %r8", f"{prefix}movs{sfx}",
                    "mov %rsi, 0(%r8)", "mov %rdi, 8(%r8)", "mov %rcx, 16(%r8)",
                ] + flag_store(24))
                emit(f"{fn_prefix}stos_{sfx}", [
                    "mov %rdx, %r8", "mov %rsi, %rax", "cmp %r8, %r8",
                    f"{prefix}stos{sfx}", "mov %rdi, 0(%r8)", "mov %rcx, 8(%r8)",
                ] + flag_store(16))
                emit(f"{fn_prefix}lods_{sfx}", [
                    "mov %rdx, %r8", "mov %rdi, %rax", "cmp %r8, %r8",
                    f"{prefix}lods{sfx}", "mov %rax, 0(%r8)", "mov %rsi, 8(%r8)",
                    "mov %rcx, 16(%r8)",
                ] + flag_store(24))
                emit(f"{fn_prefix}cmps_{sfx}", [
                    "mov %rdx, %r8", "cmp %r8, %r8", f"{prefix}cmps{sfx}",
                    "mov %rsi, 0(%r8)", "mov %rdi, 8(%r8)", "mov %rcx, 16(%r8)",
                ] + flag_store(24))
                emit(f"{fn_prefix}scas_{sfx}", [
                    "mov %rdx, %r8", "mov %rdi, %rax", "mov %rsi, %rdi",
                    "cmp %r8, %r8", f"{prefix}scas{sfx}", "mov %rdi, 0(%r8)",
                    "mov %rcx, 8(%r8)",
                ] + flag_store(16))
                # REPNE (F2) is valid only for CMPS/SCAS.
                if fn_prefix == "":
                    emit(f"repne_cmps_{sfx}", [
                        "mov %rdx, %r8", "cmp %r8, %r8", f"repne cmps{sfx}",
                        "mov %rsi, 0(%r8)", "mov %rdi, 8(%r8)", "mov %rcx, 16(%r8)",
                    ] + flag_store(24))
                    emit(f"repne_scas_{sfx}", [
                        "mov %rdx, %r8", "mov %rdi, %rax", "mov %rsi, %rdi",
                        "cmp %r8, %r8", f"repne scas{sfx}", "mov %rdi, 0(%r8)",
                        "mov %rcx, 8(%r8)",
                    ] + flag_store(16))
        lines.extend([".section .note.GNU-stack,\"\",@progbits", ""])
        return "\n".join(lines)

    c_src = r"""
#include <stdint.h>
void copy_bytes(void *d, const void *s, unsigned long n) { __builtin_memcpy(d, s, n); }
void fill_bytes(void *d, int v, unsigned long n) { __builtin_memset(d, v, n); }
"""

    SRC, DST, OUT, SRC_B = 4096, 4096 + 256, 4096 + 512, 4096 + 768
    BUFSZ = 8192

    class _BufInterp(MicroopInterpreter):
        def __init__(self, buf: bytes) -> None:
            super().__init__()
            self._buf = buf

        def _reset(self) -> None:
            super()._reset()
            self._stack[0:len(self._buf)] = self._buf

    with tempfile.TemporaryDirectory(prefix="mom_string_") as td:
        root = pathlib.Path(td)
        asm_path = root / "strings.s"
        asm_path.write_text(_asm())
        asm_o = root / "strings.o"
        asm_so = root / "strings.so"
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(asm_o)], check=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="strings")
        kinds = {m.kind for mod in crate.modules for fn in mod.functions for m in fn.microops}
        for kind in (
            MicroopKind.STRING_MOVS, MicroopKind.STRING_STOS, MicroopKind.STRING_CMPS,
            MicroopKind.STRING_SCAS, MicroopKind.STRING_LODS,
        ):
            assert kind in kinds, f"missing lifted {kind.name}"
        lib = ctypes.CDLL(str(asm_so))

        for w, sfx in suffix.items():
            src_vals = [0x11 + i * 3 for i in range(12)]
            src_data = _pack(src_vals, w)
            # --- MOVS (REP + non-REP) ---
            for fn_name, reps in ((f"rep_movs_{sfx}", True), (f"movs_{sfx}", False)):
                for n in (0, 1, 3):
                    dst_init = bytes([0x5A]) * 96
                    buf = bytearray(BUFSZ)
                    buf[SRC:SRC + len(src_data)] = src_data
                    buf[DST:DST + len(dst_init)] = dst_init
                    src_arr = (ctypes.c_ubyte * 128)()
                    dst_arr = (ctypes.c_ubyte * 128)()
                    ctypes.memmove(ctypes.addressof(src_arr), src_data, len(src_data))
                    ctypes.memmove(ctypes.addressof(dst_arr), dst_init, len(dst_init))
                    out = (ctypes.c_uint64 * 7)()
                    fn = getattr(lib, fn_name)
                    fn.argtypes = [ctypes.c_uint64] * 4
                    fn.restype = None
                    fn(ctypes.addressof(dst_arr), ctypes.addressof(src_arr), ctypes.addressof(out), n)
                    exp_out = tuple(out[i] for i in range(7))
                    it = _BufInterp(bytes(buf))
                    it.run(crate, fn_name, [DST, SRC, OUT, n])
                    got = struct.unpack("<7Q", bytes(it._stack[OUT:OUT + 56]))
                    assert bytes(it._stack[DST:DST + len(dst_init)]) == bytes(dst_arr)[:len(dst_init)], (
                        f"{fn_name} w={w} n={n} dst mismatch"
                    )
                    assert got[2] == exp_out[2], f"{fn_name} n={n} rcx {got} {exp_out}"
                    assert got[3:] == exp_out[3:], f"{fn_name} n={n} flags {got} {exp_out}"
                    assert (got[0] - SRC) == (exp_out[0] - ctypes.addressof(src_arr))
                    assert (got[1] - DST) == (exp_out[1] - ctypes.addressof(dst_arr))
                    if not reps:
                        assert got[2] == n, f"{fn_name} non-rep must preserve RCX"
                        assert bytes(dst_arr)[:w] == _pack([src_vals[0]], w)
            # --- STOS ---
            for fn_name, reps in ((f"rep_stos_{sfx}", True), (f"stos_{sfx}", False)):
                for n in (0, 1, 4):
                    fill = 0x1122334455667788 ^ (w * 0x0101010101010101)
                    dst_init = bytes([0x5A]) * 96
                    dst_arr = (ctypes.c_ubyte * 128)()
                    ctypes.memmove(ctypes.addressof(dst_arr), dst_init, len(dst_init))
                    out = (ctypes.c_uint64 * 6)()
                    fn = getattr(lib, fn_name)
                    fn.argtypes = [ctypes.c_uint64] * 4
                    fn.restype = None
                    fn(ctypes.addressof(dst_arr), fill, ctypes.addressof(out), n)
                    buf = bytearray(BUFSZ)
                    buf[DST:DST + len(dst_init)] = dst_init
                    it = _BufInterp(bytes(buf))
                    it.run(crate, fn_name, [DST, fill, OUT, n])
                    got = struct.unpack("<6Q", bytes(it._stack[OUT:OUT + 48]))
                    exp = tuple(out[i] for i in range(6))
                    assert bytes(it._stack[DST:DST + len(dst_init)]) == bytes(dst_arr)[:len(dst_init)], (
                        f"{fn_name} w={w} n={n} dst mismatch"
                    )
                    assert got[1] == exp[1], f"{fn_name} n={n} rcx {got} {exp}"
                    assert got[2:] == exp[2:], f"{fn_name} n={n} flags {got} {exp}"
                    assert (got[0] - DST) == (exp[0] - ctypes.addressof(dst_arr))
                    if not reps:
                        assert got[1] == n
            # --- LODS ---
            for fn_name, reps in ((f"rep_lods_{sfx}", True), (f"lods_{sfx}", False)):
                for n in (0, 1, 3):
                    init_rax = 0x1122334455667788
                    src_arr = (ctypes.c_ubyte * 128)()
                    ctypes.memmove(ctypes.addressof(src_arr), src_data, len(src_data))
                    out = (ctypes.c_uint64 * 7)()
                    fn = getattr(lib, fn_name)
                    fn.argtypes = [ctypes.c_uint64] * 4
                    fn.restype = None
                    fn(init_rax, ctypes.addressof(src_arr), ctypes.addressof(out), n)
                    buf = bytearray(BUFSZ)
                    buf[SRC:SRC + len(src_data)] = src_data
                    it = _BufInterp(bytes(buf))
                    it.run(crate, fn_name, [init_rax, SRC, OUT, n])
                    got = struct.unpack("<7Q", bytes(it._stack[OUT:OUT + 56]))
                    exp = tuple(out[i] for i in range(7))
                    exp = (exp[0] & 0xFFFFFFFFFFFFFFFF,) + exp[1:]
                    got = (got[0] & 0xFFFFFFFFFFFFFFFF,) + got[1:]
                    assert got[0] == exp[0], f"{fn_name} w={w} n={n} rax {got[0]:#x} {exp[0]:#x}"
                    assert got[2] == exp[2] and got[3:] == exp[3:], f"{fn_name} {got} {exp}"
                    assert (got[1] - SRC) == (exp[1] - ctypes.addressof(src_arr))
                    if not reps:
                        assert got[2] == n
            # --- CMPS / SCAS ---
            a_vals = [10 + i for i in range(5)]
            for tricky in (
                (a_vals, list(a_vals), 5, "all_equal"),
                ([10, 11, 12, 13], [10, 11, 99, 13], 4, "diff_mid"),
                ([10, 11, 12, 13], [99, 11, 12, 13], 4, "diff_first"),
            ):
                a_vals_t, b_vals_t, n, tag = tricky
                a_bytes = _pack(a_vals_t, w)
                b_bytes = _pack(b_vals_t, w)
                for fn_name in (f"rep_cmps_{sfx}", f"repne_cmps_{sfx}", f"cmps_{sfx}"):
                    a_arr = (ctypes.c_ubyte * 128)()
                    b_arr = (ctypes.c_ubyte * 128)()
                    ctypes.memmove(ctypes.addressof(a_arr), a_bytes, len(a_bytes))
                    ctypes.memmove(ctypes.addressof(b_arr), b_bytes, len(b_bytes))
                    out = (ctypes.c_uint64 * 7)()
                    fn = getattr(lib, fn_name)
                    fn.argtypes = [ctypes.c_uint64] * 4
                    fn.restype = None
                    fn(ctypes.addressof(b_arr), ctypes.addressof(a_arr), ctypes.addressof(out), n)
                    buf = bytearray(BUFSZ)
                    buf[SRC:SRC + len(a_bytes)] = a_bytes
                    buf[SRC_B:SRC_B + len(b_bytes)] = b_bytes
                    it = _BufInterp(bytes(buf))
                    it.run(crate, fn_name, [SRC_B, SRC, OUT, n])
                    got = struct.unpack("<7Q", bytes(it._stack[OUT:OUT + 56]))
                    exp = tuple(out[i] for i in range(7))
                    assert got[2] == exp[2], f"{fn_name} w={w} {tag} rcx {got} {exp}"
                    assert got[3:] == exp[3:], f"{fn_name} w={w} {tag} flags {got} {exp}"
                    assert (got[0] - SRC) == (exp[0] - ctypes.addressof(a_arr))
                    assert (got[1] - SRC_B) == (exp[1] - ctypes.addressof(b_arr))
            scas_cases = (
                ([10, 11, 12, 13], 10, 4, "match_first"),
                ([10, 11, 12, 13], 12, 4, "match_mid"),
                ([10, 11, 12, 13], 99, 4, "match_none"),
            )
            for vals, accum, n, tag in scas_cases:
                data = _pack(vals, w)
                for fn_name in (f"rep_scas_{sfx}", f"repne_scas_{sfx}", f"scas_{sfx}"):
                    arr = (ctypes.c_ubyte * 128)()
                    ctypes.memmove(ctypes.addressof(arr), data, len(data))
                    out = (ctypes.c_uint64 * 6)()
                    fn = getattr(lib, fn_name)
                    fn.argtypes = [ctypes.c_uint64] * 4
                    fn.restype = None
                    fn(accum, ctypes.addressof(arr), ctypes.addressof(out), n)
                    buf = bytearray(BUFSZ)
                    buf[SRC:SRC + len(data)] = data
                    it = _BufInterp(bytes(buf))
                    it.run(crate, fn_name, [accum, SRC, OUT, n])
                    got = struct.unpack("<6Q", bytes(it._stack[OUT:OUT + 48]))
                    exp = tuple(out[i] for i in range(6))
                    assert got[1] == exp[1], f"{fn_name} w={w} {tag} rcx {got} {exp}"
                    assert got[2:] == exp[2:], f"{fn_name} w={w} {tag} flags {got} {exp}"
                    assert (got[0] - SRC) == (exp[0] - ctypes.addressof(arr))

        # GCC -O0/-O1/-O2 rep_byte differential for REP MOVS/STOS.
        c_path = root / "repmin.c"
        c_path.write_text(c_src)
        for opt in ("-O0", "-O1", "-O2"):
            o_path = root / ("repmin%s.o" % opt)
            so_path = root / ("repmin%s.so" % opt)
            subprocess.run([
                "gcc", opt, "-mstringop-strategy=rep_byte",
                "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
                "-fno-pic", "-c", str(c_path), "-o", str(o_path),
            ], check=True)
            subprocess.run([
                "gcc", opt, "-mstringop-strategy=rep_byte",
                "-shared", "-fPIC", str(c_path), "-o", str(so_path),
            ], check=True)
            crate_c = lift_elf64_to_mom(o_path.read_bytes(), module_name=f"repmin_{opt}")
            kinds_c = {m.kind for mod in crate_c.modules for fn in mod.functions for m in fn.microops}
            for kind in (MicroopKind.STRING_MOVS, MicroopKind.STRING_STOS):
                assert kind in kinds_c, f"{opt}: missing lifted {kind.name}"
            libc = ctypes.CDLL(str(so_path))
            libc.copy_bytes.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64]
            libc.fill_bytes.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint64]
            for n in (0, 1, 7, 64):
                pat = bytes((i * 37 + 5) & 0xFF for i in range(64))
                dst_native = (ctypes.c_ubyte * 64)()
                src_native = (ctypes.c_ubyte * 64).from_buffer_copy(pat)
                libc.copy_bytes(ctypes.addressof(dst_native), ctypes.addressof(src_native), n)
                buf = bytearray(BUFSZ)
                buf[SRC:SRC + 64] = pat
                it = _BufInterp(bytes(buf))
                it.run(crate_c, "copy_bytes", [DST, SRC, n])
                assert bytes(dst_native) == bytes(it._stack[DST:DST + 64]), f"{opt} copy n={n}"
                fill_native = (ctypes.c_ubyte * 64)()
                libc.fill_bytes(ctypes.addressof(fill_native), 0xAB, n)
                it = _BufInterp(bytes(BUFSZ))
                it.run(crate_c, "fill_bytes", [DST, 0xAB, n])
                assert bytes(fill_native) == bytes(it._stack[DST:DST + 64]), f"{opt} fill n={n}"

    print("string_ops_rep_parity: PASS (MOVS/STOS/CMPS/SCAS/LODS x 1/2/4/8 + REP/REPNE/non-REP)")


def test_elf_exec_and_static_pie_ingest() -> None:
    """Lift linked Linux ET_EXEC/ET_DYN binaries (RIP-relative data + syscall exit)."""
    from mantle_primitives.self_compiler.mom.microop import MicroopKind

    # SYSCALL itself is lifted to the interpreter's SYSCALL microop.
    sys_fn = lift_function_bytes("sys_exit", b"\x0f\x05\xc3", 0, {}, {}, {})
    assert any(m.kind == MicroopKind.SYSCALL for m in sys_fn.microops)

    # Unrelocated immediate literals that happen to equal a mapped data vaddr must
    # stay raw (not silently rewritten as synthetic pointers); address operands
    # (RIP-relative/absolute memory) are the only linked vaddr resolution path.
    literal_fn = lift_function_bytes(
        "literal", b"\xb8\x00\x20\x40\x00\xc3", 0, {}, {}, {},
        code_vaddr_base=0x401000,
        vaddr_resolver=lambda addr: 0x20000000 if addr == 0x402000 else None,
    )
    assert literal_fn.microops[0].operands[1].value == 0x402000
    rip_fn = lift_function_bytes(
        "rip_load", bytes.fromhex("48 8b 05 f9 0f 00 00 c3"), 0, {}, {}, {},
        code_vaddr_base=0x401000,
        vaddr_resolver=lambda addr: 0x20000000 if addr == 0x402000 else None,
    )
    assert any(
        op.tag == "imm" and op.value == 0x20000000
        for m in rip_fn.microops for op in m.operands
    )

    c_src = r"""
#include <stdint.h>
volatile long g_val = 35;
const long g_const = 5;
volatile long g_bss;
long helper(long x) { return x + g_val + g_const; }
long bss_roundtrip(long x) { g_bss = x + g_const; return g_bss; }
void _start(void) {
    long v = helper(7);
    register long rax __asm__("rax") = 60;
    register long rdi __asm__("rdi") = v;
    __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi) : "rcx", "r11", "memory");
}
"""
    with tempfile.TemporaryDirectory(prefix="mom_exec_") as td:
        root = pathlib.Path(td)
        c_path = root / "tiny.c"
        c_path.write_text(c_src)
        for opt in ("-O0", "-O1", "-O2"):
            for mode, expected_type in (("-no-pie", 2), ("-static-pie", 3)):
                exe = root / f"tiny{opt}{mode}"
                subprocess.run([
                    "gcc", opt, "-nostdlib", "-ffreestanding", "-fno-stack-protector",
                    "-fno-asynchronous-unwind-tables", mode, "-Wl,-e,_start",
                    str(c_path), "-o", str(exe),
                ], check=True)
                raw = exe.read_bytes()
                obj = parse_elf64(raw)
                assert obj.e_type == expected_type, f"{opt} {mode}: e_type {obj.e_type}"
                crate = lift_elf64_to_mom(raw, module_name=f"tiny_{opt}_{mode}")
                fns = {fn.name for mod in crate.modules for fn in mod.functions}
                assert {"_start", "helper", "bss_roundtrip"} <= fns
                native = subprocess.run([str(exe)], capture_output=True)
                assert native.returncode == 47, f"{opt} {mode}: native exit {native.returncode}"
                assert MicroopInterpreter().run(crate, "_start", []) == 47
                for arg, expected in ((0, 40), (7, 47), (-5, 35)):
                    got = MicroopInterpreter().run(crate, "helper", [arg])
                    assert got == expected, f"{opt} {mode} helper({arg})={got} != {expected}"
                for arg in (0, 7, -3, 0x12345678):
                    got = MicroopInterpreter().run(crate, "bss_roundtrip", [arg])
                    assert got == arg + 5, f"{opt} {mode} bss_roundtrip({arg})={got}"

        # Stripped executables are lifted through entrypoint + call-target discovery.
        stripped = root / "stripped"
        stripped.write_bytes((root / "tiny-O2-static-pie").read_bytes())
        subprocess.run(["strip", "-s", str(stripped)], check=True)
        crate_stripped = lift_elf64_to_mom(stripped.read_bytes(), module_name="stripped")
        stripped_names = {fn.name for mod in crate_stripped.modules for fn in mod.functions}
        assert "_start" in stripped_names
        assert MicroopInterpreter().run(crate_stripped, "_start", []) == 47

    print("elf_exec_and_static_pie_ingest: PASS (ET_EXEC/ET_DYN x -O0/-O1/-O2 + stripped discovery)")


def test_stripped_entrypoint_discovery() -> None:
    """Stripped ET_EXEC/ET_DYN binaries lift via e_entry and direct CALL target discovery."""
    asm_src = r"""
.text
.globl _start
.type _start,@function
_start:
  mov $7, %rdi
  call helper
  mov %rax, %rdi
  mov $60, %rax
  syscall
.size _start,.-_start
.globl helper
.type helper,@function
helper:
  lea g_val(%rip), %rax
  mov (%rax), %rax
  add %rdi, %rax
  ret
.size helper,.-helper
.data
.globl g_val
.type g_val,@object
.size g_val,8
g_val: .quad 40
"""
    with tempfile.TemporaryDirectory(prefix="mom_stripped_") as td:
        root = pathlib.Path(td)
        asm_path = root / "strip.s"
        asm_path.write_text(asm_src)
        for mode, expected_type in (("-no-pie", 2), ("-static-pie", 3)):
            exe = root / f"prog{mode}"
            subprocess.run([
                "gcc", "-nostdlib", mode, "-Wl,-e,_start",
                str(asm_path), "-o", str(exe),
            ], check=True)
            subprocess.run(["strip", "-s", str(exe)], check=True)
            raw = exe.read_bytes()
            obj = parse_elf64(raw)
            assert obj.e_type == expected_type
            assert obj.sections_by_name.get(".symtab") is None
            crate = lift_elf64_to_mom(raw, module_name=f"stripped_{mode}")
            fns = [fn.name for mod in crate.modules for fn in mod.functions]
            assert "_start" in fns and len(fns) == 2, f"{mode}: {fns}"
            assert MicroopInterpreter().run(crate, "_start", []) == 47
            helper_name = next(name for name in fns if name != "_start")
            assert MicroopInterpreter().run(crate, helper_name, [7]) == 47
            assert MicroopInterpreter().run(crate, helper_name, [0]) == 40

    print("stripped_entrypoint_discovery: PASS (ET_EXEC/ET_DYN stripped + CALL target discovery)")


def test_linked_data_pointers_and_dynamic_relocs() -> None:
    """ET_EXEC original-vaddr data mapping + ET_DYN R_X86_64_RELATIVE pointers."""
    asm_src = r"""
.text
.globl _start
.type _start,@function
_start:
  lea g_ptr(%rip), %rax
  mov (%rax), %rax
  movzbl (%rax), %edi
  mov $60, %eax
  syscall
.size _start,.-_start
.globl ptr_first
.type ptr_first,@function
ptr_first:
  lea g_ptr(%rip), %rax
  mov (%rax), %rax
  movzbl (%rax), %eax
  ret
.size ptr_first,.-ptr_first
.section .rodata
g_msg: .asciz "mantle"
.section .data.rel.ro,"aw"
.align 8
g_ptr: .quad g_msg
"""
    with tempfile.TemporaryDirectory(prefix="mom_ptr_") as td:
        root = pathlib.Path(td)
        asm_path = root / "ptr.s"
        asm_path.write_text(asm_src)

        # ET_EXEC (-no-pie): data is mapped at link-time vaddrs, so the pointer
        # initializer already in .data.rel.ro works without rewriting.
        exe = root / "ptr_nopie"
        subprocess.run([
            "gcc", "-nostdlib", "-no-pie", "-Wl,-e,_start",
            str(asm_path), "-o", str(exe),
        ], check=True)
        native = subprocess.run([str(exe)], capture_output=True)
        assert native.returncode == 109
        crate_exe = lift_elf64_to_mom(exe.read_bytes(), module_name="ptr_exe")
        assert crate_exe.modules[0].data_segment.data_base is not None
        assert MicroopInterpreter().run(crate_exe, "ptr_first", []) == 109
        assert MicroopInterpreter().run(crate_exe, "_start", []) == 109

        # ET_DYN (static-pie): R_X86_64_RELATIVE rewrites the pointer into the
        # synthetic data blob mapped at the interpreter's default DATA_BASE.
        pie = root / "ptr_pie"
        subprocess.run([
            "gcc", "-nostdlib", "-static-pie", "-Wl,-e,_start",
            str(asm_path), "-o", str(pie),
        ], check=True)
        obj = parse_elf64(pie.read_bytes())
        assert obj.e_type == 3
        rela_dyn = obj.sections_by_name.get(".rela.dyn")
        assert rela_dyn is not None and len(rela_dyn.data) >= 24
        crate_pie = lift_elf64_to_mom(pie.read_bytes(), module_name="ptr_pie")
        assert crate_pie.modules[0].data_segment.data_base is None
        assert MicroopInterpreter().run(crate_pie, "ptr_first", []) == 109
        assert MicroopInterpreter().run(crate_pie, "_start", []) == 109

        # Imported/dynamic relocations (JUMP_SLOT/GLOB_DAT/PLT) fail closed.
        c_path = root / "dynlib.c"
        c_path.write_text("extern int ext_fn(void); int call_ext(void) { return ext_fn(); }\n")
        so_path = root / "libdyn.so"
        subprocess.run([
            "gcc", "-O2", "-shared", "-fPIC", "-nostdlib",
            str(c_path), "-o", str(so_path),
        ], check=True)
        try:
            lift_elf64_to_mom(so_path.read_bytes(), module_name="dynlib")
        except ElfLiftError as exc:
            msg = str(exc)
            assert "ext_fn" in msg and ("PLT" in msg or "GOT" in msg), msg
        else:
            raise AssertionError("expected imported dynamic relocation to fail closed")

    print("linked_data_pointers_and_dynamic_relocs: PASS (ET_EXEC vaddr map + ET_DYN RELATIVE + import fail-closed)")


def test_segment_override_and_stack_canary() -> None:
    """Lift FS:/GS: segment overrides and stack-protector canary paths."""
    from mantle_primitives.self_compiler.mom.interpreter import MicroopRuntimeError

    for label, raw in (
        ("fs_rip_relative", bytes.fromhex("64 48 8b 05 00 00 00 00 c3")),
        ("fs_gs_combined", bytes.fromhex("64 65 48 8b 00 c3")),
        ("fs_rep_movsb", bytes.fromhex("64 f3 a4 c3")),
        ("gs_rep_lodsd", bytes.fromhex("65 f3 ad c3")),
        ("fs_rep_cmpsb", bytes.fromhex("64 f3 a6 c3")),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")

    asm_src = r"""
.text
.globl fs_roundtrip
.type fs_roundtrip,@function
fs_roundtrip:
  mov %rdi, %rax
  mov %rax, %fs:0x28
  mov %fs:0x28, %rax
  ret
.size fs_roundtrip,.-fs_roundtrip
.globl gs_roundtrip
.type gs_roundtrip,@function
gs_roundtrip:
  mov %rdi, %rax
  mov %rax, %gs:0x10
  mov %gs:0x10, %rax
  ret
.size gs_roundtrip,.-gs_roundtrip
"""
    sp_obj_c = r"""
long sp_obj(long x) { volatile char b[8]; b[0] = (char)x; return (long)b[0] + 40; }
"""
    sp_fail_asm = r"""
.text
.globl trigger
.type trigger,@function
trigger:
  call __stack_chk_fail
  ret
.size trigger,.-trigger
"""
    sp_exec_c = r"""
#include <stdint.h>
__attribute__((noreturn)) void __stack_chk_fail(void) { for (;;) { } }
long helper(long x) { return x + 40; }
void _start(void) {
    long v = helper(7);
    register long rax __asm__("rax") = 60;
    register long rdi __asm__("rdi") = v;
    __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi) : "rcx", "r11", "memory");
    __builtin_unreachable();
}
"""
    with tempfile.TemporaryDirectory(prefix="mom_tls_") as td:
        root = pathlib.Path(td)
        asm_path = root / "tls.s"
        asm_path.write_text(asm_src)
        asm_o = root / "tls.o"
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(asm_o)], check=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="tls")
        assert MicroopInterpreter().run(crate, "fs_roundtrip", [0x1234]) == 0x1234
        assert MicroopInterpreter().run(crate, "gs_roundtrip", [0x5678]) == 0x5678

        obj_c = root / "sp_obj.c"
        obj_c.write_text(sp_obj_c)
        obj_o = root / "sp_obj.o"
        subprocess.run([
            "gcc", "-O2", "-fstack-protector-all", "-fno-asynchronous-unwind-tables",
            "-c", str(obj_c), "-o", str(obj_o),
        ], check=True)
        crate_obj = lift_elf64_to_mom(obj_o.read_bytes(), module_name="sp_obj")
        for x, expected in ((7, 47), (-3, 37), (127, 167), (0, 40)):
            assert MicroopInterpreter().run(crate_obj, "sp_obj", [x]) == expected

        fail_s = root / "sp_fail.s"
        fail_s.write_text(sp_fail_asm)
        fail_o = root / "sp_fail.o"
        subprocess.run([
            "gcc", "-c", str(fail_s), "-o", str(fail_o),
        ], check=True)
        crate_fail = lift_elf64_to_mom(fail_o.read_bytes(), module_name="sp_fail")
        try:
            MicroopInterpreter().run(crate_fail, "trigger", [])
        except MicroopRuntimeError as exc:
            assert "__stack_chk_fail" in str(exc)
        else:
            raise AssertionError("expected __stack_chk_fail shim to raise")

        exec_c = root / "sp_exec.c"
        exec_c.write_text(sp_exec_c)
        for mode in ("-no-pie", "-static-pie"):
            exe = root / f"sp_exec{mode}"
            subprocess.run([
                "gcc", "-O2", "-fstack-protector-all", "-nostdlib", "-ffreestanding",
                "-fno-asynchronous-unwind-tables", mode, "-Wl,-e,_start",
                str(exec_c), "-o", str(exe),
            ], check=True)
            # Native execution has no libc TLS setup for FS.base, so only the
            # lifted/interpreter path is asserted here.
            crate_exec = lift_elf64_to_mom(exe.read_bytes(), module_name=f"sp_{mode}")
            assert MicroopInterpreter().run(crate_exec, "_start", []) == 47
            assert MicroopInterpreter().run(crate_exec, "helper", [7]) == 47

    print("segment_override_and_stack_canary: PASS (FS:/GS: roundtrip + stack-protector + shim + fail-closed)")


def test_import_plt_got_call_diagnostics() -> None:
    """Unsupported indirect/PLT/GOT calls fail closed with concrete symbol diagnostics."""
    for label, raw, needle in (
        ("call_rax", bytes.fromhex("ff d0 c3"), "indirect register call"),
        ("jmp_rax", bytes.fromhex("ff e0 c3"), "indirect register jmp"),
        ("call_mem_rax", bytes.fromhex("ff 10 c3"), "indirect memory call"),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError as exc:
            assert needle in str(exc), str(exc)
        else:
            raise AssertionError(f"expected ElfLiftError for {label}")

    implib_c = r"""
extern int ext_fn(int);
int local_fn(int x) { return x + 1; }
int call_ext(int x) { int v = ext_fn(x); return v + 1; }
int tail_ext(int x) { return ext_fn(x); }
"""
    dynmain_c = r"""
#include <stdio.h>
int main(void) { puts("hi"); return 0; }
"""
    with tempfile.TemporaryDirectory(prefix="mom_imports_") as td:
        root = pathlib.Path(td)
        c_path = root / "implib.c"
        c_path.write_text(implib_c)
        for tag, extra in (("plt", []), ("noplt", ["-fno-plt"])):
            so_path = root / f"libimplib_{tag}.so"
            subprocess.run([
                "gcc", "-O2", *extra, "-shared", "-fPIC", "-nostdlib",
                str(c_path), "-o", str(so_path),
            ], check=True)
            raw = so_path.read_bytes()
            # Independent local function still lifts even when the file has imports.
            crate_local = lift_elf64_to_mom(raw, module_name=f"implib_{tag}", fn_filter=["local_fn"])
            assert MicroopInterpreter().run(crate_local, "local_fn", [7]) == 8
            for filt, mnemonic in ((["call_ext"], "call"), (["tail_ext"], "jmp")):
                try:
                    lift_elf64_to_mom(raw, module_name=f"implib_{tag}", fn_filter=filt)
                except ElfLiftError as exc:
                    msg = str(exc)
                    assert "ext_fn" in msg, msg
                    assert (tag == "plt" and "PLT" in msg) or (tag == "noplt" and "GOT" in msg), msg
                    assert mnemonic in msg.lower() or "import" in msg.lower(), msg
                else:
                    raise AssertionError(f"expected {tag} import call to fail closed")

        main_c = root / "dynmain.c"
        main_c.write_text(dynmain_c)
        exe = root / "dynmain"
        subprocess.run(["gcc", "-O2", "-no-pie", str(main_c), "-o", str(exe)], check=True)
        try:
            lift_elf64_to_mom(exe.read_bytes(), module_name="dynmain", fn_filter=["main"])
        except ElfLiftError as exc:
            msg = str(exc)
            assert "puts" in msg and "PLT" in msg, msg
        else:
            raise AssertionError("expected imported puts PLT call to fail closed")

    print("import_plt_got_call_diagnostics: PASS (register/memory indirect + PLT/GOT symbol diagnostics)")


def test_subword_shift_parity() -> None:
    """Lift byte (C0/D0/D2) and 0x66 word (C1/D1/D3) shifts with upper-bit preservation."""
    import ctypes

    for label, raw in (
        ("byte_shift_mem", bytes.fromhex("c0 27 03 c3")),
        ("word_shift_mem", bytes.fromhex("66 c1 27 03 c3")),
        ("byte_shift_bad_subop", bytes.fromhex("c0 f0 03 c3")),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")

    def _asm():
        lines = [".text"]

        def emit(name, body):
            lines.extend([f".globl {name}", f".type {name},@function", f"{name}:"])
            lines.extend("  " + line for line in body)
            lines.extend(["  ret", f".size {name},.-{name}"])

        for bits, sfx, reg in ((8, "b", "%al"), (16, "w", "%ax")):
            for op in ("shl", "shr", "sar"):
                for cnt in (0, 1, 3, 7, 15, 31):
                    emit(f"{op}{sfx}_imm_{cnt}", [
                        "mov %rdi, %rax", f"{op}{sfx} ${cnt}, {reg}",
                    ])
                emit(f"{op}{sfx}_cl", [
                    "mov %rdi, %rax", "mov %rsi, %rcx", f"{op}{sfx} %cl, {reg}",
                ])
        # REX-prefixed rm=4..7 are low-byte SPL/BPL/SIL/DIL, not AH/CH/DH/BH.
        emit("shl_dil_imm", ["shlb $3, %dil", "mov %rdi, %rax"])
        emit("shr_dil_imm", ["shrb $3, %dil", "mov %rdi, %rax"])
        emit("sar_dil_imm", ["sarb $3, %dil", "mov %rdi, %rax"])
        emit("shl_r12b_imm", [
            "push %r12", "mov %rdi, %r12", "shlb $3, %r12b",
            "mov %r12, %rax", "pop %r12",
        ])
        lines.extend([".section .note.GNU-stack,\"\",@progbits", ""])
        return "\n".join(lines)

    bitfield_c = r"""
struct BF { unsigned a:1; unsigned b:3; unsigned c:12; unsigned d:16; };
unsigned bf_get(struct BF *p, int i) {
    switch(i){case 0:return p->a;case 1:return p->b;case 2:return p->c;default:return p->d;}
}
void bf_set(struct BF *p, int i, unsigned v) {
    if(i==0)p->a=v; else if(i==1)p->b=v; else if(i==2)p->c=v; else p->d=v;
}
"""
    with tempfile.TemporaryDirectory(prefix="mom_subword_") as td:
        root = pathlib.Path(td)
        asm_path = root / "shifts.s"
        asm_path.write_text(_asm())
        asm_o = root / "shifts.o"
        asm_so = root / "shifts.so"
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(asm_o)], check=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="subword")
        lib = ctypes.CDLL(str(asm_so))
        vals = (0x1122334455667788, 0xDEADBEEFCAFEBABE, 1, 0x80, 0xFF,
                0xFFFF, 0x8000, 0x123456789ABC80FF)
        for bits, sfx in ((8, "b"), (16, "w")):
            for op in ("shl", "shr", "sar"):
                for cnt in (0, 1, 3, 7, 15, 31):
                    name = f"{op}{sfx}_imm_{cnt}"
                    fn = getattr(lib, name)
                    fn.argtypes = [ctypes.c_uint64]
                    fn.restype = ctypes.c_uint64
                    for val in vals:
                        exp = fn(val) & 0xFFFFFFFFFFFFFFFF
                        got = MicroopInterpreter().run(crate, name, [val]) & 0xFFFFFFFFFFFFFFFF
                        assert got == exp, f"{name}({val:#x}) {got:#x} != {exp:#x}"
                name = f"{op}{sfx}_cl"
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                fn.restype = ctypes.c_uint64
                for cnt in (0, 1, 3, 7, 15, 16, 31, 32, 33):
                    for val in vals:
                        exp = fn(val, cnt) & 0xFFFFFFFFFFFFFFFF
                        got = MicroopInterpreter().run(crate, name, [val, cnt]) & 0xFFFFFFFFFFFFFFFF
                        assert got == exp, f"{name}({val:#x},{cnt}) {got:#x} != {exp:#x}"
        for name in ("shl_dil_imm", "shr_dil_imm", "sar_dil_imm", "shl_r12b_imm"):
            fn = getattr(lib, name)
            fn.argtypes = [ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
            for val in vals:
                exp = fn(val) & 0xFFFFFFFFFFFFFFFF
                got = MicroopInterpreter().run(crate, name, [val]) & 0xFFFFFFFFFFFFFFFF
                assert got == exp, f"{name}({val:#x}) {got:#x} != {exp:#x}"

        bf_path = root / "bf.c"
        bf_path.write_text(bitfield_c)
        bf_o = root / "bf.o"
        bf_so = root / "bf.so"
        subprocess.run([
            "gcc", "-O2", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
            "-fno-pic", "-c", str(bf_path), "-o", str(bf_o),
        ], check=True)
        subprocess.run(["gcc", "-O2", "-shared", "-fPIC", str(bf_path), "-o", str(bf_so)], check=True)
        crate_bf = lift_elf64_to_mom(bf_o.read_bytes(), module_name="bf")
        libbf = ctypes.CDLL(str(bf_so))
        libbf.bf_get.argtypes = [ctypes.c_void_p, ctypes.c_int]
        libbf.bf_get.restype = ctypes.c_uint
        libbf.bf_set.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint]

        class _Buf(MicroopInterpreter):
            def __init__(self, b):
                super().__init__()
                self.b = b

            def _reset(self):
                super()._reset()
                self._stack[4096:4096 + len(self.b)] = self.b

        for i in range(4):
            for raw_byte in (0x00, 0x5A, 0xFF):
                buf = bytes([raw_byte]) * 8
                nbuf = (ctypes.c_ubyte * 8).from_buffer_copy(buf)
                exp = libbf.bf_get(ctypes.addressof(nbuf), i)
                got = _Buf(buf).run(crate_bf, "bf_get", [4096, i])
                assert got == exp, f"bf_get i={i} byte={raw_byte:#x} {got} != {exp}"
        for i, v in ((0, 1), (1, 5), (2, 0xAB5), (3, 0xBEEF)):
            nbuf = (ctypes.c_ubyte * 8)()
            libbf.bf_set(ctypes.addressof(nbuf), i, v)
            it = _Buf(bytes(8))
            it.run(crate_bf, "bf_set", [4096, i, v])
            assert bytes(it._stack[4096:4104]) == bytes(nbuf), f"bf_set i={i} v={v:#x}"

    print("subword_shift_parity: PASS (byte/word SHL/SHR/SAR imm/CL + bitfield parity + fail-closed)")



def test_wide_mul_parity() -> None:
    """Lift/interpret one-operand MUL/IMUL (F7 /4,/5) 32/64-bit register/memory forms."""
    import ctypes
    from mantle_primitives.self_compiler.mom.microop import MicroopKind

    for label, raw in (
        ("mul8", bytes.fromhex("f6 e0 c3")),
        ("imul8", bytes.fromhex("f6 e8 c3")),
        ("mul16", bytes.fromhex("66 f7 e0 c3")),
        ("imul16", bytes.fromhex("66 f7 e8 c3")),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")

    asm_lines = [".text"]

    def _emit_asm(name, body):
        asm_lines.extend([f".globl {name}", f".type {name},@function", f"{name}:"])
        asm_lines.extend("  " + line for line in body)
        asm_lines.extend(["  ret", f".size {name},.-{name}"])

    _emit_asm("mul64_lo", ["mov %rdi, %rax", "mulq %rsi"])
    _emit_asm("mul64_hi", ["mov %rdi, %rax", "mulq %rsi", "mov %rdx, %rax"])
    _emit_asm("imul64_lo", ["mov %rdi, %rax", "imulq %rsi"])
    _emit_asm("imul64_hi", ["mov %rdi, %rax", "imulq %rsi", "mov %rdx, %rax"])
    _emit_asm("mul64_mem_hi", ["mov %rdi, %rax", "mulq (%rsi)", "mov %rdx, %rax"])
    _emit_asm("imul64_mem_hi", ["mov %rdi, %rax", "imulq (%rsi)", "mov %rdx, %rax"])
    _emit_asm("mul32_lo", ["mov %edi, %eax", "mull %esi"])
    _emit_asm("mul32_hi", ["mov %edi, %eax", "mull %esi", "mov %edx, %eax"])
    _emit_asm("imul32_lo", ["mov %edi, %eax", "imull %esi"])
    _emit_asm("imul32_hi", ["mov %edi, %eax", "imull %esi", "mov %edx, %eax"])
    asm_lines.append("")
    asm = "\n".join(asm_lines)
    mulhi_c = r"""
#include <stdint.h>
uint64_t mulhi(uint64_t a, uint64_t b) {
    return (uint64_t)(((__uint128_t)a * b) >> 64);
}
"""
    with tempfile.TemporaryDirectory(prefix="mom_wide_mul_") as td:
        root = pathlib.Path(td)
        asm_path = root / "mul.s"
        asm_path.write_text(asm)
        asm_o = root / "mul.o"
        asm_so = root / "mul.so"
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(asm_o)], check=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="wide_mul")
        kinds = {m.kind for mod in crate.modules for fn in mod.functions for m in fn.microops}
        assert MicroopKind.MUL_WIDE in kinds and MicroopKind.IMUL_WIDE in kinds
        lib = ctypes.CDLL(str(asm_so))

        vals64 = (
            0, 1, 2, 3, 0xFFFFFFFF, 0x100000000,
            0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
            0xFFFFFFFFFFFFFFFF, 0x123456789ABCDEF0,
            0xFEDCBA9876543210,
        )
        for name in ("mul64_lo", "mul64_hi", "imul64_lo", "imul64_hi"):
            fn = getattr(lib, name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
            pairs = ((a, b) for a in vals64 for b in vals64) if name.startswith("mul64_lo") else [
                (a, b) for a in vals64[:8] for b in vals64[:8]
            ]
            for a, b in pairs:
                exp = fn(a, b) & 0xFFFFFFFFFFFFFFFF
                got = MicroopInterpreter().run(crate, name, [a, b]) & 0xFFFFFFFFFFFFFFFF
                assert got == exp, f"{name}({a:#x},{b:#x}) {got:#x} != {exp:#x}"

        class _Buf(MicroopInterpreter):
            def __init__(self, b):
                super().__init__()
                self.b = b

            def _reset(self):
                super()._reset()
                self._stack[4096:4096 + len(self.b)] = self.b

        for name in ("mul64_mem_hi", "imul64_mem_hi"):
            fn = getattr(lib, name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
            for a in vals64:
                for b in (0, 1, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 0x123456789ABCDEF0):
                    arr = (ctypes.c_uint64 * 1)(b)
                    exp = fn(a, ctypes.addressof(arr)) & 0xFFFFFFFFFFFFFFFF
                    it = _Buf(struct.pack("<Q", b))
                    got = it.run(crate, name, [a, 4096]) & 0xFFFFFFFFFFFFFFFF
                    assert got == exp, f"{name}({a:#x},{b:#x}) {got:#x} != {exp:#x}"

        vals32 = (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x12345678, 0x9ABCDEF0)
        for name in ("mul32_lo", "mul32_hi", "imul32_lo", "imul32_hi"):
            fn = getattr(lib, name)
            fn.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
            fn.restype = ctypes.c_uint32
            for a in vals32:
                for b in vals32:
                    exp = fn(a, b) & 0xFFFFFFFF
                    got = MicroopInterpreter().run(crate, name, [a, b]) & 0xFFFFFFFF
                    assert got == exp, f"{name}({a:#x},{b:#x}) {got:#x} != {exp:#x}"

        c_path = root / "mulhi.c"
        c_path.write_text(mulhi_c)
        c_o = root / "mulhi.o"
        subprocess.run([
            "gcc", "-O2", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
            "-fno-pic", "-c", str(c_path), "-o", str(c_o),
        ], check=True)
        crate_c = lift_elf64_to_mom(c_o.read_bytes(), module_name="mulhi")
        kinds_c = {m.kind for mod in crate_c.modules for fn in mod.functions for m in fn.microops}
        assert MicroopKind.MUL_WIDE in kinds_c
        for a in vals64:
            for b in (0, 1, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000):
                exp = ((a * b) >> 64) & 0xFFFFFFFFFFFFFFFF
                got = MicroopInterpreter().run(crate_c, "mulhi", [a, b]) & 0xFFFFFFFFFFFFFFFF
                assert got == exp, f"mulhi({a:#x},{b:#x}) {got:#x} != {exp:#x}"

    print("wide_mul_parity: PASS (F7 /4,/5 32/64 reg/mem + GCC mulhi + fail-closed)")


def test_rotate_parity() -> None:
    """Lift/interpret ROL/ROR (group 2 /0,/1) across 8/16/32/64-bit widths and counts."""
    import ctypes
    from mantle_primitives.self_compiler.mom.microop import MicroopKind

    for label, raw in (
        ("rcl_byte", bytes.fromhex("d0 d0 c3")),
        ("rcr_word", bytes.fromhex("66 d1 d8 c3")),
        ("rotate_mem", bytes.fromhex("d1 07 c3")),
        ("rotate_ah_no_rex", bytes.fromhex("d0 c4 c3")),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")

    asm_lines = [".text"]

    def emit(name, body):
        asm_lines.extend([f".globl {name}", f".type {name},@function", f"{name}:"])
        asm_lines.extend("  " + line for line in body)
        asm_lines.extend(["  ret", f".size {name},.-{name}"])

    for bits, sfx, reg in ((8, "b", "%al"), (16, "w", "%ax"), (32, "l", "%eax"), (64, "q", "%rax")):
        for op in ("rol", "ror"):
            for cnt in (0, 1, 7, 31, 63):
                emit(f"{op}{sfx}_imm_{cnt}", [
                    "mov %rdi, %rax", f"{op}{sfx} ${cnt}, {reg}",
                ])
            emit(f"{op}{sfx}_cl", [
                "mov %rdi, %rax", "mov %rsi, %rcx", f"{op}{sfx} %cl, {reg}",
            ])
    asm_lines.append("")
    asm = "\n".join(asm_lines)

    rot_c = r"""
#include <stdint.h>
uint64_t rotl64(uint64_t x, unsigned n) { n &= 63; return (x << n) | (x >> ((64 - n) & 63)); }
uint64_t rotr64(uint64_t x, unsigned n) { n &= 63; return (x >> n) | (x << ((64 - n) & 63)); }
uint32_t rotl32(uint32_t x, unsigned n) { n &= 31; return (x << n) | (x >> ((32 - n) & 31)); }
uint16_t rotl16(uint16_t x, unsigned n) { n &= 15; return (uint16_t)((x << n) | (x >> ((16 - n) & 15))); }
uint8_t rotr8(uint8_t x, unsigned n) { n &= 7; return (uint8_t)((x >> n) | (x << ((8 - n) & 7))); }
"""

    def _rol(v: int, bits: int, n: int) -> int:
        mask = (1 << bits) - 1
        c = n % bits
        v &= mask
        return ((v << c) | (v >> (bits - c))) & mask if c else v

    def _ror(v: int, bits: int, n: int) -> int:
        mask = (1 << bits) - 1
        c = n % bits
        v &= mask
        return ((v >> c) | (v << (bits - c))) & mask if c else v

    with tempfile.TemporaryDirectory(prefix="mom_rotates_") as td:
        root = pathlib.Path(td)
        asm_path = root / "rot.s"
        asm_path.write_text(asm)
        asm_o = root / "rot.o"
        asm_so = root / "rot.so"
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(asm_o)], check=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="rot")
        kinds = {m.kind for mod in crate.modules for fn in mod.functions for m in fn.microops}
        assert MicroopKind.ROL_R in kinds and MicroopKind.ROR_R in kinds
        lib = ctypes.CDLL(str(asm_so))
        vals = (
            0, 1, 0x80, 0xFF, 0x8000, 0xFFFF, 0x80000000, 0xFFFFFFFF,
            0x1122334455667788, 0xDEADBEEFCAFEBABE, 0x8000000000000000,
        )
        for bits, sfx in ((8, "b"), (16, "w"), (32, "l"), (64, "q")):
            for op in ("rol", "ror"):
                for cnt in (0, 1, 7, 31, 63):
                    name = f"{op}{sfx}_imm_{cnt}"
                    fn = getattr(lib, name)
                    fn.argtypes = [ctypes.c_uint64]
                    fn.restype = ctypes.c_uint64
                    for val in vals:
                        exp = fn(val) & 0xFFFFFFFFFFFFFFFF
                        got = MicroopInterpreter().run(crate, name, [val]) & 0xFFFFFFFFFFFFFFFF
                        assert got == exp, f"{name}({val:#x}) {got:#x} != {exp:#x}"
                name = f"{op}{sfx}_cl"
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                fn.restype = ctypes.c_uint64
                for cnt in (0, 1, 3, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65):
                    for val in vals:
                        exp = fn(val, cnt) & 0xFFFFFFFFFFFFFFFF
                        got = MicroopInterpreter().run(crate, name, [val, cnt]) & 0xFFFFFFFFFFFFFFFF
                        assert got == exp, f"{name}({val:#x},{cnt}) {got:#x} != {exp:#x}"

        c_path = root / "rot.c"
        c_path.write_text(rot_c)
        c_o = root / "rot_c.o"
        subprocess.run([
            "gcc", "-O2", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
            "-fno-pic", "-c", str(c_path), "-o", str(c_o),
        ], check=True)
        crate_c = lift_elf64_to_mom(c_o.read_bytes(), module_name="rot_c")
        kinds_c = {m.kind for mod in crate_c.modules for fn in mod.functions for m in fn.microops}
        assert MicroopKind.ROL_R in kinds_c and MicroopKind.ROR_R in kinds_c
        for val in vals:
            for cnt in (0, 1, 7, 15, 31, 32, 63, 64, 65):
                assert MicroopInterpreter().run(crate_c, "rotl64", [val, cnt]) & 0xFFFFFFFFFFFFFFFF == _rol(val, 64, cnt)
                assert MicroopInterpreter().run(crate_c, "rotr64", [val, cnt]) & 0xFFFFFFFFFFFFFFFF == _ror(val, 64, cnt)
                assert MicroopInterpreter().run(crate_c, "rotl32", [val, cnt]) & 0xFFFFFFFF == _rol(val, 32, cnt)
                assert MicroopInterpreter().run(crate_c, "rotl16", [val, cnt]) & 0xFFFF == _rol(val, 16, cnt)
                assert MicroopInterpreter().run(crate_c, "rotr8", [val, cnt]) & 0xFF == _ror(val, 8, cnt)

    print("rotate_parity: PASS (ROL/ROR x 8/16/32/64 imm/CL + GCC rotates + fail-closed)")


def test_bitops_parity() -> None:
    """Lift/interpret BT/BTS/BTR/BTC register and imm8 forms at 32/64-bit."""
    import ctypes
    from mantle_primitives.self_compiler.mom.microop import MicroopKind

    for label, raw in (
        ("bt_mem", bytes.fromhex("0f a3 07 c3")),
        ("bt_imm_mem", bytes.fromhex("0f ba 27 01 c3")),
        ("bt_imm_bad_subop", bytes.fromhex("0f ba c0 01 c3")),
        ("bt_word_66", bytes.fromhex("66 0f a3 f8 c3")),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")

    asm_lines = [".text"]

    def emit(name, body):
        asm_lines.extend([f".globl {name}", f".type {name},@function", f"{name}:"])
        asm_lines.extend("  " + line for line in body)
        asm_lines.extend(["  ret", f".size {name},.-{name}"])

    for bits, sfx, reg, bit_reg in (
        (32, "l", "%eax", "%esi"),
        (64, "q", "%rax", "%rsi"),
    ):
        for op in ("bt", "bts", "btr", "btc"):
            if bits == 64:
                emit(f"{op}64_reg_cf", [f"{op}{sfx} %rsi, %rdi", "setc %al", "movzbl %al, %eax"])
                emit(f"{op}64_reg_val", ["mov %rdi, %rax", f"{op}{sfx} %rsi, %rax"])
                emit(f"{op}64_imm_cf", [f"{op}{sfx} $13, %rdi", "setc %al", "movzbl %al, %eax"])
                emit(f"{op}64_imm_val", ["mov %rdi, %rax", f"{op}{sfx} $13, %rax"])
            else:
                emit(f"{op}32_reg_cf", [f"{op}{sfx} %esi, %edi", "setc %al", "movzbl %al, %eax"])
                emit(f"{op}32_reg_val", ["mov %edi, %eax", f"{op}{sfx} %esi, %eax"])
                emit(f"{op}32_imm_cf", [f"{op}{sfx} $7, %edi", "setc %al", "movzbl %al, %eax"])
                emit(f"{op}32_imm_val", ["mov %edi, %eax", f"{op}{sfx} $7, %eax"])
    asm_lines.append("")
    asm = "\n".join(asm_lines)

    bit_c = r"""
#include <stdint.h>
int bitops(uint64_t x, int i) {
    uint64_t t = x & (1ULL << i);
    return t != 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="mom_bitops_") as td:
        root = pathlib.Path(td)
        asm_path = root / "bits.s"
        asm_path.write_text(asm)
        asm_o = root / "bits.o"
        asm_so = root / "bits.so"
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(asm_o)], check=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="bits")
        kinds = {m.kind for mod in crate.modules for fn in mod.functions for m in fn.microops}
        for kind in (MicroopKind.BT_R, MicroopKind.BTS_R, MicroopKind.BTR_R, MicroopKind.BTC_R):
            assert kind in kinds
        lib = ctypes.CDLL(str(asm_so))
        vals = (0, 1, 0x80, 0xFF, 0x123456789ABCDEF0, 0xFFFFFFFFFFFFFFFF,
                0x80000000, 0x7FFFFFFF, 0x8000000000000000)
        for bits in (32, 64):
            mask = (1 << bits) - 1
            for op in ("bt", "bts", "btr", "btc"):
                for suffix, use_cl in (("reg_cf", True), ("reg_val", True),
                                       ("imm_cf", False), ("imm_val", False)):
                    name = f"{op}{bits}_{suffix}"
                    fn = getattr(lib, name)
                    fn.argtypes = [ctypes.c_uint64] * (2 if use_cl else 1)
                    fn.restype = ctypes.c_uint64
                    bit_indices = (0, 1, 7, 13, 31, 32, 63, 64, 65) if use_cl else (0,)
                    for val in vals:
                        for idx in bit_indices:
                            args_native = (val, idx) if use_cl else (val,)
                            exp = fn(*args_native) & mask
                            got = MicroopInterpreter().run(crate, name, list(args_native)) & mask
                            assert got == exp, f"{name}({val:#x},{idx}) {got:#x} != {exp:#x}"

        c_path = root / "bit.c"
        c_path.write_text(bit_c)
        c_o = root / "bit_c.o"
        subprocess.run([
            "gcc", "-O2", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
            "-fno-pic", "-c", str(c_path), "-o", str(c_o),
        ], check=True)
        crate_c = lift_elf64_to_mom(c_o.read_bytes(), module_name="bit_c")
        kinds_c = {m.kind for mod in crate_c.modules for fn in mod.functions for m in fn.microops}
        assert MicroopKind.BT_R in kinds_c
        for val in vals:
            for idx in (0, 1, 7, 13, 31, 32, 63, 64, 65):
                exp = (val >> (idx & 63)) & 1
                got = MicroopInterpreter().run(crate_c, "bitops", [val, idx])
                assert got == exp, f"bitops({val:#x},{idx}) {got} != {exp}"

    print("bitops_parity: PASS (BT/BTS/BTR/BTC 32/64 reg/imm + GCC bitops + fail-closed)")


def test_popcnt_parity() -> None:
    """Lift/interpret POPCNT (F3 0F B8) 32/64 register/memory forms and flags."""
    import ctypes
    from mantle_primitives.self_compiler.mom import (
        MicroopCrate, MicroopModule, Target,
    )
    from mantle_primitives.self_compiler.mom.interpreter import MicroopRuntimeError
    from mantle_primitives.self_compiler.mom.microop import (
        DataSegment, Microop, MicroopFn, MicroopKind, Operand, PhysReg, RegClass,
    )

    for label, raw in (
        ("popcnt_unprefixed", bytes.fromhex("0f b8 c7 c3")),
        ("popcnt_word_66", bytes.fromhex("66 f3 0f b8 c7 c3")),
        ("popcnt_f2", bytes.fromhex("f2 0f b8 c7 c3")),
        ("popcnt_truncated", bytes.fromhex("f3 0f b8")),
    ):
        try:
            lift_function_bytes(label, raw, 0, {}, {}, {})
        except ElfLiftError:
            continue
        raise AssertionError(f"expected ElfLiftError for {label}")

    vals = (0, 1, 0x80, 0xFF, 0x0123456789ABCDEF, 0x8000000000000000,
            0xFFFFFFFFFFFFFFFF, 0xA5A5A5A5A5A5A5A5)
    for width, raw in (
        (8, bytes.fromhex("f3 48 0f b8 c7 c3")),  # popcntq %rdi,%rax
        (4, bytes.fromhex("f3 0f b8 c7 c3")),     # popcntl %edi,%eax
    ):
        fn = lift_function_bytes(f"pc_raw_{width}", raw, 0, {}, {}, {})
        assert any(m.kind == MicroopKind.POPCNT_R for m in fn.microops)
        crate = MicroopCrate(
            name="pc", target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
        )
        mask = (1 << (width * 8)) - 1
        for val in vals:
            exp = (val & mask).bit_count()
            got = MicroopInterpreter().run(crate, fn.name, [val])
            assert got == exp, f"popcnt width={width} val={val:#x}: {got} != {exp}"

    class _Buf(MicroopInterpreter):
        def __init__(self, b):
            super().__init__()
            self.b = b

        def _reset(self):
            super()._reset()
            self._stack[4096:4096 + len(self.b)] = self.b

    for width, raw in (
        (8, bytes.fromhex("f3 48 0f b8 07 c3")),  # popcntq (%rdi),%rax
        (4, bytes.fromhex("f3 0f b8 07 c3")),     # popcntl (%rdi),%eax
    ):
        fn = lift_function_bytes(f"pc_mem_{width}", raw, 0, {}, {}, {})
        crate = MicroopCrate(
            name="pcm", target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
        )
        mask = (1 << (width * 8)) - 1
        for val in vals:
            buf = struct.pack("<Q", val)[:width] + bytes(8 - width)
            got = _Buf(buf).run(crate, fn.name, [4096])
            exp = (val & mask).bit_count()
            assert got == exp, f"popcnt_mem width={width} val={val:#x}: {got} != {exp}"

    # All 16 GPRs at 32/64-bit via generated raw functions.
    for dst in range(16):
        for width in (4, 8):
            code = bytearray()
            code.extend((0x48 | (dst >> 3), 0x89, 0xF8 | (dst & 7)))  # mov dst, rdi
            if width == 8:
                rex = 0x48 | ((dst >> 3) << 2) | (dst >> 3)
                code.extend((0xF3, rex, 0x0F, 0xB8,
                             0xC0 | ((dst & 7) << 3) | (dst & 7)))
            else:
                code.append(0xF3)
                if dst >= 8:
                    code.append(0x40 | ((dst >> 3) << 2) | (dst >> 3))
                code.extend((0x0F, 0xB8, 0xC0 | ((dst & 7) << 3) | (dst & 7)))
            code.extend((0x48 | ((dst >> 3) << 2), 0x89, 0xC0 | ((dst & 7) << 3), 0xC3))
            fn = lift_function_bytes(f"pc_gpr_{dst}_{width}", bytes(code), 0, {}, {}, {})
            crate = MicroopCrate(
                name="pcg", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            mask = (1 << (width * 8)) - 1
            for val in vals:
                got = MicroopInterpreter().run(crate, fn.name, [val])
                exp = (val & mask).bit_count()
                assert got == exp, f"popcnt gpr={dst} width={width} val={val:#x}: {got} != {exp}"

    # Native differential for POPCNT result + ZF/CF/SF flags and GCC -mpopcnt fixture.
    asm_lines = [".text"]

    def emit(name, body):
        asm_lines.extend([f".globl {name}", f".type {name},@function", f"{name}:"])
        asm_lines.extend("  " + line for line in body)
        asm_lines.extend(["  ret", f".size {name},.-{name}"])

    emit("pc64", ["popcntq %rdi, %rax"])
    emit("pc32", ["popcntl %edi, %eax"])
    emit("pc64_zf", ["popcntq %rdi, %rax", "setz %cl", "movzbl %cl, %eax"])
    emit("pc64_cf", ["popcntq %rdi, %rax", "setc %cl", "movzbl %cl, %eax"])
    emit("pc64_sf", ["popcntq %rdi, %rax", "sets %cl", "movzbl %cl, %eax"])
    asm_lines.append("")
    pop_c = r"""
#include <stdint.h>
int pc64_c(uint64_t x) { return __builtin_popcountll(x); }
int pc32_c(uint32_t x) { return __builtin_popcount(x); }
"""
    with tempfile.TemporaryDirectory(prefix="mom_popcnt_") as td:
        root = pathlib.Path(td)
        asm_path = root / "pop.s"
        asm_path.write_text("\n".join(asm_lines))
        asm_o = root / "pop.o"
        asm_so = root / "pop.so"
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(asm_o)], check=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="pop")
        lib = ctypes.CDLL(str(asm_so))
        for name in ("pc64", "pc32", "pc64_zf", "pc64_cf", "pc64_sf"):
            fn = getattr(lib, name)
            fn.argtypes = [ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
            for val in vals:
                exp = fn(val) & 0xFFFFFFFFFFFFFFFF
                got = MicroopInterpreter().run(crate, name, [val]) & 0xFFFFFFFFFFFFFFFF
                assert got == exp, f"{name}({val:#x}) {got:#x} != {exp:#x}"

        c_path = root / "pop.c"
        c_path.write_text(pop_c)
        c_o = root / "pop_c.o"
        subprocess.run([
            "gcc", "-O2", "-mpopcnt", "-fno-asynchronous-unwind-tables",
            "-fno-stack-protector", "-fno-pic", "-c", str(c_path), "-o", str(c_o),
        ], check=True)
        crate_c = lift_elf64_to_mom(c_o.read_bytes(), module_name="pop_c")
        kinds_c = {m.kind for mod in crate_c.modules for fn in mod.functions for m in fn.microops}
        assert MicroopKind.POPCNT_R in kinds_c
        for val in vals:
            assert MicroopInterpreter().run(crate_c, "pc64_c", [val]) == val.bit_count()
            assert MicroopInterpreter().run(crate_c, "pc32_c", [val]) == (val & 0xFFFFFFFF).bit_count()

    # POPCNT must overwrite all represented flag state, including stale PF/unord.
    class _StaleFlags(MicroopInterpreter):
        def _reset(self):
            super()._reset()
            self._flags_sign = True
            self._flags_less = True
            self._flags_below = True
            self._flags_unord = True

    flag_fn = lift_function_bytes("pc_flags_clear", bytes.fromhex("f3 48 0f b8 c7 c3"), 0, {}, {}, {})
    flag_crate = MicroopCrate(
        name="pcf", target=Target.X86_64Linux,
        modules=[MicroopModule(name="m", functions=[flag_fn], data_segment=DataSegment(data=b""))],
    )
    it = _StaleFlags()
    assert it.run(flag_crate, "pc_flags_clear", [3]) == 2
    assert it._flags_zero is False
    assert it._flags_sign is False
    assert it._flags_less is False
    assert it._flags_below is False
    assert it._flags_unord is False
    it = _StaleFlags()
    assert it.run(flag_crate, "pc_flags_clear", [0]) == 0
    assert it._flags_zero is True
    assert it._flags_sign is False and it._flags_less is False
    assert it._flags_below is False and it._flags_unord is False

    # Interpreter rejects unsupported widths fail-closed.
    bad_fn = MicroopFn(
        name="bad_pc_width",
        microops=[
            Microop(MicroopKind.POPCNT_R, [
                Operand.reg(PhysReg(RegClass.GPR, 0)),
                Operand.reg(PhysReg(RegClass.GPR, 7)),
                Operand.imm(2),
            ]),
            Microop(MicroopKind.RET, []),
        ],
    )
    bad_crate = MicroopCrate(
        name="bad", target=Target.X86_64Linux,
        modules=[MicroopModule(name="m", functions=[bad_fn], data_segment=DataSegment(data=b""))],
    )
    try:
        MicroopInterpreter().run(bad_crate, "bad_pc_width", [1])
    except MicroopRuntimeError as exc:
        assert "POPCNT_R" in str(exc)
    else:
        raise AssertionError("expected MicroopRuntimeError for POPCNT_R width 2")

    print("popcnt_parity: PASS (POPCNT 32/64 reg/mem + all GPRs + flags + GCC -mpopcnt + fail-closed)")


def test_tail_call_e9_parity() -> None:
    """GCC -O2 inter-function 0xE9 tail calls lift to CALL_DIRECT+RET on ELF64 and PE32+."""
    from mantle_primitives.self_compiler.mom.elf_lifter import (
        ElfReloc,
        R_X86_64_PLT32,
    )
    from mantle_primitives.self_compiler.mom.microop import (
        MicroopCrate,
        MicroopKind,
        MicroopModule,
    )
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )
    from mantle_primitives.self_compiler.mom.pe_lifter import (
        lift_pe32plus_to_mom,
        run_lifted_pe_function,
    )
    from mantle_primitives.self_compiler.mom.tests.test_pe_lifter import (
        _compile_win64_c_to_pe,
    )

    c_src = r"""
#include <stdint.h>
__attribute__((noinline)) int64_t tail_target(int64_t x);
int64_t tail_entry(int64_t x) { return tail_target(x + 1); }
__attribute__((noinline)) int64_t tail_target(int64_t x) {
    int64_t a = x * 3 + 7;
    int64_t b = (x ^ 0x1234) * 5 - 11;
    int64_t c = (a << 2) ^ (b >> 1);
    int64_t d = (c + a) * 7 ^ (b - c);
    int64_t e = (d + b) * 3 - (a ^ c);
    int64_t f = (e << 1) + (d >> 2) - (a * 9);
    return (a + b + c + d + e + f) ^ (x * 13);
}
"""
    mask64 = (1 << 64) - 1

    def expected(x: int) -> int:
        x += 1
        a = x * 3 + 7
        b = (x ^ 0x1234) * 5 - 11
        c = (a << 2) ^ (b >> 1)
        d = ((c + a) * 7) ^ (b - c)
        e = (d + b) * 3 - (a ^ c)
        f = (e << 1) + (d >> 2) - (a * 9)
        return ((a + b + c + d + e + f) ^ (x * 13)) & mask64

    def run_materialized(crate, args: int) -> int:
        elf = materialize_crate_to_elf64(crate, "tail_entry", [args])
        with tempfile.TemporaryDirectory(prefix="mom_tail_native_") as td:
            p = pathlib.Path(td) / "tail_native"
            p.write_bytes(elf)
            p.chmod(0o755)
            proc = subprocess.run([str(p)], capture_output=True, timeout=10)
            assert proc.returncode == 0, proc.stderr
            assert len(proc.stdout) == 8
            return struct.unpack("<Q", proc.stdout)[0]

    args_cases = [0, 1, 7, 42, 123456, 1 << 31]
    with tempfile.TemporaryDirectory(prefix="mom_tail_e9_") as td:
        root = pathlib.Path(td)
        src = root / "tail.c"
        obj = root / "tail.o"
        src.write_text(c_src)
        subprocess.run(
            [
                "gcc", "-O2", "-fno-asynchronous-unwind-tables",
                "-fno-stack-protector", "-fno-pic", "-mno-sse",
                "-c", str(src), "-o", str(obj),
            ],
            check=True,
        )
        elf_crate = lift_elf64_to_mom(obj.read_bytes(), module_name="tail_elf")
        elf_entry = next(fn for fn in elf_crate.modules[0].functions if fn.name == "tail_entry")
        elf_kinds = [m.kind for m in elf_entry.microops]
        assert MicroopKind.CALL_DIRECT in elf_kinds and elf_kinds[-1] == MicroopKind.RET, (
            f"ELF tail call not lowered to CALL_DIRECT+RET: {elf_entry.microops}"
        )
        interp = MicroopInterpreter()
        for x in args_cases:
            got = interp.run(elf_crate, "tail_entry", [x]) & mask64
            assert got == expected(x), f"ELF tail call mismatch x={x}: {got} != {expected(x)}"
        assert run_materialized(elf_crate, 42) == expected(42)

        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        pe_crate = lift_pe32plus_to_mom(pe_bytes, module_name="tail_pe")
        pe_entry = next(fn for fn in pe_crate.modules[0].functions if fn.name == "tail_entry")
        pe_kinds = [m.kind for m in pe_entry.microops]
        assert MicroopKind.CALL_DIRECT in pe_kinds and pe_kinds[-1] == MicroopKind.RET, (
            f"PE tail call not lowered to CALL_DIRECT+RET: {pe_entry.microops}"
        )
        for x in args_cases:
            got = run_lifted_pe_function(pe_crate, "tail_entry", [x]) & mask64
            assert got == expected(x), f"PE tail call mismatch x={x}: {got} != {expected(x)}"
        assert run_materialized(pe_crate, 42) == expected(42)

        # Forward direct E9 target and relocation-resolved E9 target lower identically.
        direct = lift_function_bytes(
            "direct_tail", bytes.fromhex("e9 0b 00 00 00"), 0, {}, {0x10: 9}, {},
        )
        assert [m.kind for m in direct.microops] == [MicroopKind.CALL_DIRECT, MicroopKind.RET]
        assert direct.microops[0].operands[0].tag == "fn"
        assert direct.microops[0].operands[0].value == 9
        reloc = ElfReloc(
            r_offset=1, r_sym=0, r_type=R_X86_64_PLT32, r_addend=-4, sym_name="tail_target",
        )
        reloc_tail = lift_function_bytes(
            "reloc_tail", bytes.fromhex("e9 00 00 00 00"), 0, {"tail_target": 7}, {}, {1: reloc},
        )
        assert [m.kind for m in reloc_tail.microops] == [MicroopKind.CALL_DIRECT, MicroopKind.RET]
        assert reloc_tail.microops[0].operands[0].value == 7

        # Relocation-resolved self tail jump (including same-entry alias) must
        # stay a BR loop to entry offset 0, not recursively CALL_DIRECT+RET.
        self_reloc = ElfReloc(
            r_offset=1, r_sym=0, r_type=R_X86_64_PLT32, r_addend=-4, sym_name="self_tail",
        )
        self_alias_reloc = ElfReloc(
            r_offset=1, r_sym=0, r_type=R_X86_64_PLT32, r_addend=-4, sym_name="self_tail_alias",
        )
        self_tail = lift_function_bytes(
            "self_tail",
            bytes.fromhex("e9 00 00 00 00"),
            0,
            {"self_tail": 0, "self_tail_alias": 0},
            {0: 0},
            {1: self_reloc},
        )
        assert [m.kind for m in self_tail.microops] == [MicroopKind.BR]
        assert self_tail.microops[0].operands[0].tag == "label"
        assert self_tail.microops[0].operands[0].value == 0
        alias_tail = lift_function_bytes(
            "self_tail_alias",
            bytes.fromhex("e9 00 00 00 00"),
            0,
            {"self_tail": 0, "self_tail_alias": 0},
            {0: 0},
            {1: self_alias_reloc},
        )
        assert [m.kind for m in alias_tail.microops] == [MicroopKind.BR]
        assert alias_tail.microops[0].operands[0].value == 0

        # Bounded relocation-resolved self-tail loop executes with loop BR
        # semantics (constant interpreter call stack; first BR targets entry 0).
        loop_code = bytes.fromhex("48 85 ff 74 08 48 ff cf e9 00 00 00 00 48 89 f8 c3")
        loop_reloc = ElfReloc(
            r_offset=9, r_sym=0, r_type=R_X86_64_PLT32, r_addend=-4, sym_name="self_loop_tail",
        )
        loop_fn = lift_function_bytes(
            "self_loop_tail",
            loop_code,
            0,
            {"self_loop_tail": 0},
            {0: 0},
            {9: loop_reloc},
        )
        assert MicroopKind.CALL_DIRECT not in [m.kind for m in loop_fn.microops]
        assert any(
            m.kind == MicroopKind.BR and m.operands[0].tag == "label" and m.operands[0].value == 0
            for m in loop_fn.microops
        )
        loop_crate = MicroopCrate(
            name="tail_self_loop",
            modules=[MicroopModule(name="tail_self_loop", functions=[loop_fn])],
        )
        for n in (0, 1, 5, 1000):
            assert MicroopInterpreter().run(loop_crate, "self_loop_tail", [n]) == 0

        # Intra-function E9 branches/loops remain BR (including self-entry target).
        jmp_next = lift_function_bytes("jmp_next", bytes.fromhex("e9 00 00 00 00 c3"), 0, {}, {}, {})
        assert [m.kind for m in jmp_next.microops] == [MicroopKind.BR, MicroopKind.RET]
        self_loop = lift_function_bytes(
            "self_loop", bytes.fromhex("e9 fb ff ff ff"), 0, {}, {0: 0}, {},
        )
        assert [m.kind for m in self_loop.microops] == [MicroopKind.BR]

        # Malformed, unresolved direct, and unresolved relocated tail jumps fail closed.
        try:
            lift_function_bytes("trunc_tail", bytes.fromhex("e9 01 02 03"), 0, {}, {}, {})
        except ElfLiftError as exc:
            assert "truncated jmp rel32" in str(exc)
        else:
            raise AssertionError("truncated jmp rel32 did not fail closed")
        try:
            lift_function_bytes("unresolved_tail", bytes.fromhex("e9 10 00 00 00"), 0, {}, {}, {})
        except ElfLiftError:
            pass
        else:
            raise AssertionError("unresolved direct tail JMP did not fail closed")

        asm_missing = r"""
.text
.globl bad_tail_jmp
.type bad_tail_jmp,@function
bad_tail_jmp:
    jmp __definitely_missing_tail_target
.size bad_tail_jmp,.-bad_tail_jmp
.section .note.GNU-stack,"",@progbits
"""
        s_path = root / "missing.S"
        o_path = root / "missing.o"
        s_path.write_text(asm_missing)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_path)], check=True)
        try:
            lift_elf64_to_mom(o_path.read_bytes(), module_name="missing_tail")
        except ElfLiftError as exc:
            assert "unresolved tail JMP target symbol" in str(exc)
        else:
            raise AssertionError("unresolved relocated tail JMP did not fail closed")

    print("tail_call_e9_parity: PASS (ELF64+PE32+ GCC -O2 tail calls + materializer + fail-closed)")


def test_dead_alu_flag_cmp_pruning() -> None:
    """Dead synthetic ALU flag CMPs are pruned; live ones stay and branch correctly."""
    from mantle_primitives.self_compiler.mom.elf_lifter import _SYNTH_FLAGS_COMMENT
    from mantle_primitives.self_compiler.mom.microop import (
        MicroopCrate,
        MicroopModule,
    )

    # add rsi,rdi ; mov rax,rdi ; cmp rax,0 ; ret -- flags overwritten.
    dead = lift_function_bytes(
        "dead_flags",
        bytes.fromhex("48 01 f7 48 89 f8 48 83 f8 00 c3"),
        0, {}, {}, {},
    )
    assert [m.kind.name for m in dead.microops] == ["ADD_R", "MOV_R", "CMP_R", "RET"], (
        f"dead flag CMP not pruned: {dead.microops}"
    )

    # add rsi,rdi ; je +6 ; mov eax,1 ; ret ; xor eax,eax ; ret
    live = lift_function_bytes(
        "live_flags",
        bytes.fromhex("48 01 f7 74 06 b8 01 00 00 00 c3 31 c0 c3"),
        0, {}, {}, {},
    )
    synth = [m for m in live.microops if m.comment == _SYNTH_FLAGS_COMMENT]
    assert synth and synth[0].kind.name == "CMP_R", (
        f"live ALU flag CMP must remain: {live.microops}"
    )
    crate = MicroopCrate(
        name="prune_flags",
        modules=[MicroopModule(name="prune_flags", functions=[dead, live])],
    )
    interp = MicroopInterpreter()
    assert interp.run(crate, "dead_flags", [0, 0]) == 0
    assert interp.run(crate, "live_flags", [0, 0]) == 0
    assert interp.run(crate, "live_flags", [1, 0]) == 1
    # Flags remain observable across a call in the MOM interpreter.
    caller = lift_function_bytes(
        "caller", bytes.fromhex("e8 5f 00 00 00 74 06 b8 01 00 00 00 c3 31 c0 c3"),
        0, {}, {100: 1}, {},
    )
    callee = lift_function_bytes(
        "callee", bytes.fromhex("48 01 f7 c3"), 100, {}, {}, {},
    )
    calls = MicroopCrate(
        name="call_flags",
        modules=[MicroopModule(name="call_flags", functions=[caller, callee])],
    )
    assert MicroopInterpreter().run(calls, "caller", [0, 0]) == 0
    assert MicroopInterpreter().run(calls, "caller", [1, 0]) == 1
    print("dead_alu_flag_cmp_pruning: PASS (dead pruned, live preserved)")


def test_no_rex_high_byte_register_parity() -> None:
    """No-REX AH/CH/DH/BH encodings must decode as high-byte registers (never SPL/BPL/SIL/DIL)."""
    import ctypes
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    asm_text = r"""
.text
.globl zx_ah, zx_ch, zx_dh, zx_bh, sx_ah, sx_ch, sx_dh, sx_bh
.globl rex_dil, rex_sil
.globl mov_imm_ah, raw_c6_ah, raw_80_ah, raw_f6_test_ah, raw_f6_not_ah, raw_f6_neg_ah
.globl mov_imm_bh, mov_ah_to_al, mov_al_to_ah, mov_ah_to_bh
.globl mov_ah_to_mem, mov_mem_to_ah, add_high_to_mem, add_mem_to_ah
.globl add_ah_ch, sub_ah_ch, and_ah_ch, or_ah_ch, xor_ah_ch, xor_ah_self
.globl cmp_ah_ch_setz, test_ah_setz, neg_ah_setz, setcc_ah
.globl test_mem_al_setz, test_mem_ah_setz

zx_ah:
    movl %edi,%eax
    movzbl %ah,%eax
    ret
zx_ch:
    movl %edi,%ecx
    movzbl %ch,%eax
    ret
zx_dh:
    movl %edi,%edx
    movzbl %dh,%eax
    ret
zx_bh:
    pushq %rbx
    movl %edi,%ebx
    movzbl %bh,%eax
    popq %rbx
    ret
sx_ah:
    movl %edi,%eax
    movsbl %ah,%eax
    ret
sx_ch:
    movl %edi,%ecx
    movsbl %ch,%eax
    ret
sx_dh:
    movl %edi,%edx
    movsbl %dh,%eax
    ret
sx_bh:
    pushq %rbx
    movl %edi,%ebx
    movsbl %bh,%eax
    popq %rbx
    ret
rex_dil:
    movl %edi,%edi
    movzbl %dil,%eax
    ret
rex_sil:
    movl %edi,%esi
    movzbl %sil,%eax
    ret
mov_imm_ah:
    movl $0x12345678,%eax
    movb $0xab,%ah
    ret
raw_c6_ah:
    movl $0x12345678,%eax
    .byte 0xc6, 0xc4, 0x7f
    ret
raw_80_ah:
    movl $0x12345678,%eax
    .byte 0x80, 0xc4, 0x13
    ret
raw_f6_test_ah:
    movl %edi,%eax
    testb $0x80,%ah
    setz %dl
    movzbl %dl,%eax
    ret
raw_f6_not_ah:
    movl $0x12345678,%eax
    notb %ah
    ret
raw_f6_neg_ah:
    movl $0x12345678,%eax
    negb %ah
    ret
mov_imm_bh:
    pushq %rbx
    movl $0x11223344,%ebx
    movb $0x99,%bh
    movl %ebx,%eax
    popq %rbx
    ret
mov_ah_to_al:
    movl %edi,%eax
    movb %ah,%al
    ret
mov_al_to_ah:
    movl %edi,%eax
    movb %al,%ah
    ret
mov_ah_to_bh:
    pushq %rbx
    movl %edi,%eax
    movl %esi,%ebx
    movb %ah,%bh
    movl %ebx,%eax
    popq %rbx
    ret
mov_ah_to_mem:
    subq $16,%rsp
    movl %edi,%eax
    movb %ah,(%rsp)
    movzbl (%rsp),%eax
    addq $16,%rsp
    ret
mov_mem_to_ah:
    subq $16,%rsp
    movl %edi,%ecx
    movb %cl,(%rsp)
    movl $0x12345678,%eax
    movb (%rsp),%ah
    addq $16,%rsp
    ret
add_high_to_mem:
    subq $16,%rsp
    movl %edi,%ecx
    movb %cl,(%rsp)
    movl %esi,%eax
    movb %al,%ah
    addb %ah,(%rsp)
    movzbl (%rsp),%eax
    addq $16,%rsp
    ret
add_mem_to_ah:
    subq $16,%rsp
    movl %esi,%ecx
    movb %cl,(%rsp)
    movl $0x11223344,%eax
    addb (%rsp),%ah
    addq $16,%rsp
    ret
add_ah_ch:
    movl %edi,%eax
    movl %esi,%ecx
    addb %ah,%ch
    movl %ecx,%eax
    ret
sub_ah_ch:
    movl %edi,%eax
    movl %esi,%ecx
    subb %ah,%ch
    movl %ecx,%eax
    ret
and_ah_ch:
    movl %edi,%eax
    movl %esi,%ecx
    andb %ah,%ch
    movl %ecx,%eax
    ret
or_ah_ch:
    movl %edi,%eax
    movl %esi,%ecx
    orb %ah,%ch
    movl %ecx,%eax
    ret
xor_ah_ch:
    movl %edi,%eax
    movl %esi,%ecx
    xorb %ah,%ch
    movl %ecx,%eax
    ret
xor_ah_self:
    movl %edi,%eax
    xorb %ah,%ah
    ret
cmp_ah_ch_setz:
    movl %edi,%eax
    movl %esi,%ecx
    cmpb %ah,%ch
    setz %dl
    movzbl %dl,%eax
    ret
test_ah_setz:
    movl %edi,%eax
    testb %ah,%ah
    setz %dl
    movzbl %dl,%eax
    ret
neg_ah_setz:
    movl %edi,%eax
    movl $0x12345678,%ecx
    negb %ah
    setz %cl
    movl %ecx,%eax
    ret
setcc_ah:
    movl $0x12345678,%eax
    testl %edi,%edi
    setz %ah
    ret
test_mem_al_setz:
    subq $16,%rsp
    movl %edi,%ecx
    movb %cl,(%rsp)
    movl %esi,%eax
    testb %al,(%rsp)
    setz %dl
    movzbl %dl,%eax
    addq $16,%rsp
    ret
test_mem_ah_setz:
    subq $16,%rsp
    movl %edi,%ecx
    movb %cl,(%rsp)
    movl %esi,%eax
    testb %ah,(%rsp)
    setz %dl
    movzbl %dl,%eax
    addq $16,%rsp
    ret
.section .note.GNU-stack,"",@progbits
"""
    funcs = [
        "zx_ah", "zx_ch", "zx_dh", "zx_bh",
        "sx_ah", "sx_ch", "sx_dh", "sx_bh",
        "rex_dil", "rex_sil",
        "mov_imm_ah", "raw_c6_ah", "raw_80_ah",
        "raw_f6_test_ah", "raw_f6_not_ah", "raw_f6_neg_ah",
        "mov_imm_bh", "mov_ah_to_al", "mov_al_to_ah", "mov_ah_to_bh",
        "mov_ah_to_mem", "mov_mem_to_ah", "add_high_to_mem", "add_mem_to_ah",
        "add_ah_ch", "sub_ah_ch", "and_ah_ch", "or_ah_ch", "xor_ah_ch", "xor_ah_self",
        "cmp_ah_ch_setz", "test_ah_setz", "neg_ah_setz", "setcc_ah",
        "test_mem_al_setz", "test_mem_ah_setz",
    ]
    vals = (0, 1, 0x00000100, 0x00007f00, 0x00008000, 0x0000ff00,
            0x12345678, 0xffffffff, 0x80000000)
    with tempfile.TemporaryDirectory(prefix="mom_highbyte_") as td:
        root = pathlib.Path(td)
        asm_path = root / "highbyte.s"
        obj_path = root / "highbyte.o"
        so_path = root / "highbyte.so"
        typed_lines = []
        cur_fn = None
        for line in asm_text.splitlines():
            stripped = line.strip()
            if stripped.endswith(":") and stripped[:-1] in funcs:
                cur_fn = stripped[:-1]
                typed_lines.append(f".type {cur_fn},@function")
                typed_lines.append(line)
                continue
            typed_lines.append(line)
            if cur_fn is not None and stripped == "ret":
                typed_lines.append(f".size {cur_fn},.-{cur_fn}")
                cur_fn = None
        asm_path.write_text("\n".join(typed_lines) + "\n")
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(obj_path)], check=True)
        subprocess.run(["gcc", "-shared", str(obj_path), "-o", str(so_path)], check=True)
        crate = lift_elf64_to_mom(obj_path.read_bytes(), module_name="highbyte")
        lib = ctypes.CDLL(str(so_path))
        for fname in funcs:
            nf = getattr(lib, fname)
            nf.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
            nf.restype = ctypes.c_uint32
            for x in vals:
                for y in (0x00000000, 0x00000001, 0x00000100, 0x00007f00, 0x12345678, 0xffffffff):
                    args = [x, y]
                    want = nf(x, y) & 0xffffffff
                    got = MicroopInterpreter().run(crate, fname, args) & 0xffffffff
                    assert got == want, f"{fname}({x:#x},{y:#x}) MOM={got:#x} native={want:#x}"
            # Native Linux materialization parity for one representative input tuple.
            nat_args = [0x12345678, 0x0000ab00] if fname in (
                "add_high_to_mem", "add_mem_to_ah", "add_ah_ch", "sub_ah_ch",
                "and_ah_ch", "or_ah_ch", "xor_ah_ch", "cmp_ah_ch_setz",
                "mov_ah_to_bh",
            ) else [0x00000100, 0x0000ab00]
            want = nf(nat_args[0], nat_args[1]) & 0xffffffff
            elf_bytes = materialize_crate_to_elf64(crate, fname, nat_args)
            exe = root / f"run_{fname}"
            exe.write_bytes(elf_bytes)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, proc.stderr)
            got = struct.unpack("<q", proc.stdout)[0] & 0xffffffff
            assert got == want, f"{fname} native-materialized MOM={got:#x} cpu={want:#x}"

        # High-byte rotates remain fail-closed. Shifts have separate differential coverage.
        for raw in (bytes.fromhex("d0 c4 c3"), bytes.fromhex("d2 cc c3")):
            try:
                lift_function_bytes("high_shift", raw, 0, {}, {}, {})
            except ElfLiftError as exc:
                assert "high-byte shift/rotate" in str(exc), str(exc)
            else:
                raise AssertionError(f"expected fail-closed high-byte shift {raw.hex()}")

    print("no_rex_high_byte_register_parity: PASS (AH/CH/DH/BH + native materialization + rotate fail-closed)")


def test_dead_flag_pruning_shared_tail_is_linear() -> None:
    from mantle_primitives.self_compiler.mom.elf_lifter import (
        _SYNTH_FLAGS_COMMENT, _prune_dead_alu_flag_cmps,
    )
    from mantle_primitives.self_compiler.mom.microop import Microop, MicroopKind, Operand

    class CountedOps(list):
        reads = 0

        def __getitem__(self, index):
            self.reads += 1
            return super().__getitem__(index)

    n = 1000
    ops = CountedOps()
    for _ in range(n):
        ops.append(Microop(MicroopKind.CMP_R, [], _SYNTH_FLAGS_COMMENT))
        ops.append(Microop(MicroopKind.BR, [Operand.label(2 * n)]))
    ops.extend(Microop(MicroopKind.NOP, []) for _ in range(n))
    ops.append(Microop(MicroopKind.CMP_R, []))
    out = _prune_dead_alu_flag_cmps(ops)
    assert len(out) == len(ops) - n
    assert ops.reads < 10 * n


def test_shift_result_flags_and_count_zero_preservation() -> None:
    """Regression for histogram256 O2-scalar SHR+JZ stale-flag bug and class-wide
    x86-64 shift flag semantics across 8/16/32/64-bit, imm & CL counts."""
    from mantle_primitives.self_compiler.mom.elf_lifter import lift_function_bytes
    from mantle_primitives.self_compiler.mom.microop import MicroopCrate, MicroopModule
    from mantle_primitives.self_compiler.mom.interpreter import MicroopInterpreter

    def _run(name: str, hex_code: str, args: list[int]) -> int:
        fn = lift_function_bytes(name, bytes.fromhex(hex_code), 0, {name: 0}, {0: 0}, {}, {})
        crate = MicroopCrate(name=name, modules=[MicroopModule(name=name, functions=[fn])])
        return MicroopInterpreter().run(crate, name, args) & 0xFFFFFFFF

    # 1. Exact histogram256 repros:
    # shr_jz_stale_one: xor eax,eax; mov edx,edi; shr edx,2; jz +6; mov eax,1; ret; mov eax,2; ret
    stale_one = "31c0 89fa c1ea02 7406 b801000000 c3 b802000000 c3"
    # shr_jz_stale_zero: mov eax,1; test eax,eax; mov edx,edi; shr edx,2; jz +6; mov eax,1; ret; mov eax,2; ret
    stale_zero = "b801000000 85c0 89fa c1ea02 7406 b801000000 c3 b802000000 c3"
    for x in (0, 1, 3, 4, 8, 0xFFFFFFFF, 0x80000000, 0x12345678):
        want = 2 if ((x & 0xFFFFFFFF) >> 2) == 0 else 1
        assert _run("stale_one", stale_one, [x]) == want, f"stale_one({hex(x)})"
        assert _run("stale_zero", stale_zero, [x]) == want, f"stale_zero({hex(x)})"

    # 2. 32-bit shift with imm=32 (effective count 0): must preserve prior CMP flags
    #    AND zero-extend EDX.
    #    cmp esi, 7; mov edx, edi; shrl $32, edx; je +6; mov eax, 1; ret; mov eax, 2; ret
    shrl_imm32 = "83fe07 89fa c1ea20 7406 b801000000 c3 b802000000 c3"
    assert _run("shrl_imm32", shrl_imm32, [0, 7]) == 2
    assert _run("shrl_imm32", shrl_imm32, [0, 8]) == 1

    # 3. Variable CL 32-bit shift: CL=0 or CL=32 preserves prior CMP flags;
    #    CL=1 updates ZF and CF (jc).
    #    mov ecx, esi; cmp edx, 5; shrl cl, edi; je +6; mov eax, 1; ret; mov eax, 2; ret
    shrl_cl_jz = "89f1 83fa05 d3ef 7406 b801000000 c3 b802000000 c3"
    assert _run("shrl_cl_jz", shrl_cl_jz, [0x10, 0, 5]) == 2   # CL=0 -> prior ZF=1 preserved
    assert _run("shrl_cl_jz", shrl_cl_jz, [0x10, 32, 5]) == 2  # CL=32 -> eff 0 -> prior ZF=1 preserved
    assert _run("shrl_cl_jz", shrl_cl_jz, [0x10, 0, 6]) == 1   # CL=0 -> prior ZF=0 preserved
    assert _run("shrl_cl_jz", shrl_cl_jz, [0x1, 1, 6]) == 2    # CL=1 -> 1>>1==0 -> ZF=1
    assert _run("shrl_cl_jz", shrl_cl_jz, [0x2, 1, 5]) == 1    # CL=1 -> 2>>1==1 -> ZF=0

    # 4. Carry flag after SHR by 1 (`jc`):
    #    mov eax, edi; shrl $1, eax; jc +6; mov eax, 10; ret; mov eax, 20; ret
    shr1_jc = "89f8 d1e8 7206 b80a000000 c3 b814000000 c3"
    assert _run("shr1_jc", shr1_jc, [0x0]) == 10
    assert _run("shr1_jc", shr1_jc, [0x1]) == 20
    assert _run("shr1_jc", shr1_jc, [0x2]) == 10
    assert _run("shr1_jc", shr1_jc, [0x3]) == 20

    # 5. 8-bit and 16-bit shifts update ZF/SF on non-zero count and preserve on count 0:
    #    8-bit: xor eax,eax; mov edx,edi; shrb $2, dl; jz +6; mov eax,1; ret; mov eax,2; ret
    shrb_jz = "31c0 89fa c0ea02 7406 b801000000 c3 b802000000 c3"
    assert _run("shrb_jz", shrb_jz, [0xFF03]) == 2  # low byte 0x03 >> 2 == 0 -> ZF=1
    assert _run("shrb_jz", shrb_jz, [0x0004]) == 1  # low byte 0x04 >> 2 == 1 -> ZF=0
    #    16-bit: xor eax,eax; mov edx,edi; shrw $8, dx; jz +6; mov eax,1; ret; mov eax,2; ret
    shrw_jz = "31c0 89fa 66c1ea08 7406 b801000000 c3 b802000000 c3"
    assert _run("shrw_jz", shrw_jz, [0xFFFF00FF]) == 2  # low word 0x00FF >> 8 == 0 -> ZF=1
    assert _run("shrw_jz", shrw_jz, [0x00000100]) == 1  # low word 0x0100 >> 8 == 1 -> ZF=0
    print("shift_result_flags_and_count_zero_preservation: PASS")


def test_scalar_f64_sse2_lift_matrix_and_parity() -> None:
    """Bounded ELF64 decoder for scalar f64 SSE2 MicroopKinds: exact
    register-direct encodings, fail-closed reject matrix, and differential
    lifted MOM vs native compiler output + materialized native execution."""
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _operand_regs(mop) -> tuple:
        return tuple(
            (op.value.cls, op.value.idx) if op.tag == "reg" else None
            for op in mop.operands
        )

    # 1. Exact register-direct support matrix (low + high XMM/GPR via REX.R/B).
    accepted = (
        ("fadd_rr", "f2 0f 58 c1 c3", MicroopKind.FADD,
         ((RegClass.XMM, 0), (RegClass.XMM, 1))),
        ("fsub_rr", "f2 0f 5c c1 c3", MicroopKind.FSUB,
         ((RegClass.XMM, 0), (RegClass.XMM, 1))),
        ("fmul_rr", "f2 0f 59 c1 c3", MicroopKind.FMUL,
         ((RegClass.XMM, 0), (RegClass.XMM, 1))),
        ("fdiv_rr", "f2 0f 5e c1 c3", MicroopKind.FDIV,
         ((RegClass.XMM, 0), (RegClass.XMM, 1))),
        ("fmov_rr", "f2 0f 10 c1 c3", MicroopKind.FMOV,
         ((RegClass.XMM, 0), (RegClass.XMM, 1))),
        ("fcmp_rr", "66 0f 2e c1 c3", MicroopKind.FCMP,
         ((RegClass.XMM, 0), (RegClass.XMM, 1))),
        ("fcvt_i2f_rr", "f2 48 0f 2a c1 c3", MicroopKind.FCVT_I2F,
         ((RegClass.XMM, 0), (RegClass.GPR, 1))),
        ("fcvt_f2i_rr", "f2 48 0f 2c c1 c3", MicroopKind.FCVT_F2I,
         ((RegClass.GPR, 0), (RegClass.XMM, 1))),
        ("fadd_hi", "f2 44 0f 58 c1 c3", MicroopKind.FADD,
         ((RegClass.XMM, 8), (RegClass.XMM, 1))),
        ("fsub_hi_both", "f2 45 0f 5c c1 c3", MicroopKind.FSUB,
         ((RegClass.XMM, 8), (RegClass.XMM, 9))),
        ("fmul_hi", "f2 44 0f 59 c1 c3", MicroopKind.FMUL,
         ((RegClass.XMM, 8), (RegClass.XMM, 1))),
        ("fdiv_hi", "f2 44 0f 5e c1 c3", MicroopKind.FDIV,
         ((RegClass.XMM, 8), (RegClass.XMM, 1))),
        ("fmov_hi", "f2 44 0f 10 c1 c3", MicroopKind.FMOV,
         ((RegClass.XMM, 8), (RegClass.XMM, 1))),
        ("fcmp_hi_both", "66 45 0f 2e c1 c3", MicroopKind.FCMP,
         ((RegClass.XMM, 8), (RegClass.XMM, 9))),
        ("fcvt_i2f_hi_both", "f2 4d 0f 2a c4 c3", MicroopKind.FCVT_I2F,
         ((RegClass.XMM, 8), (RegClass.GPR, 12))),
        ("fcvt_f2i_hi_both", "f2 4d 0f 2c c1 c3", MicroopKind.FCVT_F2I,
         ((RegClass.GPR, 8), (RegClass.XMM, 9))),
    )
    for name, hex_code, kind, want_ops in accepted:
        fn = lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        assert len(fn.microops) == 2, (name, [m.kind for m in fn.microops])
        mop = fn.microops[0]
        assert mop.kind == kind, (name, mop.kind, kind)
        assert _operand_regs(mop) == want_ops, (name, _operand_regs(mop), want_ops)
        assert fn.microops[1].kind == MicroopKind.RET

    # 2. Fail-closed reject matrix: wrong prefix/width variants,
    #    combined/segment prefixes, REX.W/REX.X unsupported forms, and
    #    unrelocated RIP-relative memory (memory forms themselves are covered
    #    by test_scalar_f64_memory_movq_xor_parity).
    rejected = (
        ("mem_riprel_addsd_no_reloc", "f2 0f 58 05 00 00 00 00 c3",
         "RIP-relative memory operand has no data relocation"),
        ("addss_f3", "f3 0f 58 c1 c3", "unsupported"),
        ("addpd_66", "66 0f 58 c1 c3", "unsupported"),
        ("addps_none", "0f 58 c1 c3", "unsupported"),
        ("subss_f3", "f3 0f 5c c1 c3", "unsupported"),
        ("subpd_66", "66 0f 5c c1 c3", "unsupported"),
        ("mulss_f3", "f3 0f 59 c1 c3", "unsupported"),
        ("mulpd_66", "66 0f 59 c1 c3", "unsupported"),
        ("divss_f3", "f3 0f 5e c1 c3", "unsupported"),
        ("divpd_66", "66 0f 5e c1 c3", "unsupported"),
        ("movss_f3", "f3 0f 10 c1 c3", "unsupported"),
        ("movupd_66", "66 0f 10 c1 c3", "unsupported"),
        ("movups_none", "0f 10 c1 c3", "unsupported"),
        ("ucomiss_none", "0f 2e c1 c3", "unsupported"),
        ("comisd_66_2f", "66 0f 2f c1 c3", "unsupported"),
        ("comiss_none_2f", "0f 2f c1 c3", "unsupported"),
        ("ucomisd_f2_wrong", "f2 0f 2e c1 c3", "unsupported"),
        ("addsd_rexw", "f2 48 0f 58 c1 c3", "REX.W"),
        ("movsd_rexw", "f2 48 0f 10 c1 c3", "REX.W"),
        ("ucomisd_rexw", "66 48 0f 2e c1 c3", "REX.W"),
        ("cvtsi2sd_r32", "f2 0f 2a c1 c3", "REX.W"),
        ("cvttsd2si_r32", "f2 0f 2c c1 c3", "REX.W"),
        ("addsd_combined_f2_66", "f2 66 0f 58 c1 c3", "unsupported"),
        ("addsd_combined_f2_f3", "f2 f3 0f 58 c1 c3", "unsupported"),
        ("ucomisd_combined_66_f2", "66 f2 0f 2e c1 c3", "unsupported"),
        ("addsd_fs", "64 f2 0f 58 c1 c3", "unsupported"),
        ("ucomisd_gs", "65 66 0f 2e c1 c3", "unsupported"),
        ("addsd_rexx", "f2 42 0f 58 c1 c3", "REX.X"),
        ("ucomisd_lock", "f0 66 0f 2e c1 c3", "unsupported"),
        ("addsd_dup_f2", "f2 f2 0f 58 c1 c3", "duplicate mandatory F2"),
        ("movsd_dup_f2", "f2 f2 0f 10 c1 c3", "duplicate mandatory F2"),
        ("cvtsi2sd_dup_f2", "f2 f2 48 0f 2a c1 c3", "duplicate mandatory F2"),
        ("ucomisd_dup_66", "66 66 0f 2e c1 c3", "duplicate mandatory 66"),
        ("ucomisd_triple_66", "66 66 66 0f 2e c1 c3", "duplicate mandatory 66"),
    )
    for name, hex_code, needle in rejected:
        try:
            lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        except ElfLiftError as exc:
            msg = str(exc)
            assert needle in msg, (name, msg)
        else:
            raise AssertionError(f"{name}: expected fail-closed ElfLiftError")

    # 3. Differential fixture: real ET_REL .o lifted to MOM, native .so linked
    #    from the same object, and materialized lifted crate native execution.
    if not shutil.which("gcc"):
        raise unittest.SkipTest("gcc required for scalar f64 ELF fixture")
    src = r"""
.intel_syntax noprefix
.text
.globl f64_arith
.type f64_arith,@function
f64_arith:
  mov r8, rdi
  mov r9, rsi
  mov r10, rdx
  mov r11, rcx
  cvtsi2sd xmm0, r8
  cvtsi2sd xmm8, r9
  cvtsi2sd xmm15, r10
  movsd xmm1, xmm0
  addsd xmm1, xmm8
  subsd xmm15, xmm8
  mulsd xmm1, xmm15
  cvtsi2sd xmm2, r11
  divsd xmm1, xmm2
  cvttsd2si r10, xmm1
  mov rax, r10
  ret
.size f64_arith,.-f64_arith
.globl f64_cmp_eq
.type f64_cmp_eq,@function
f64_cmp_eq:
  cvtsi2sd xmm0, rdi
  cvtsi2sd xmm8, rsi
  ucomisd xmm0, xmm8
  sete al
  movzx eax, al
  ret
.size f64_cmp_eq,.-f64_cmp_eq
.globl f64_cmp_ne
.type f64_cmp_ne,@function
f64_cmp_ne:
  cvtsi2sd xmm0, rdi
  cvtsi2sd xmm8, rsi
  ucomisd xmm0, xmm8
  setne al
  movzx eax, al
  ret
.size f64_cmp_ne,.-f64_cmp_ne
.globl f64_cmp_gt
.type f64_cmp_gt,@function
f64_cmp_gt:
  cvtsi2sd xmm0, rdi
  cvtsi2sd xmm8, rsi
  ucomisd xmm0, xmm8
  seta al
  movzx eax, al
  ret
.size f64_cmp_gt,.-f64_cmp_gt
.globl f64_flags_preserved
.type f64_flags_preserved,@function
f64_flags_preserved:
  cmp rdi, 5
  cvtsi2sd xmm0, rdi
  cvtsi2sd xmm1, rsi
  movsd xmm2, xmm0
  addsd xmm2, xmm1
  subsd xmm2, xmm1
  mulsd xmm2, xmm1
  divsd xmm2, xmm1
  cvttsd2si rax, xmm2
  sete al
  movzx eax, al
  ret
.size f64_flags_preserved,.-f64_flags_preserved
.globl f64_div_gt_zero
.type f64_div_gt_zero,@function
f64_div_gt_zero:
  cvtsi2sd xmm0, rdi
  cvtsi2sd xmm1, rsi
  movsd xmm2, xmm1
  subsd xmm2, xmm1
  divsd xmm2, xmm1
  divsd xmm0, xmm2
  movsd xmm3, xmm1
  subsd xmm3, xmm1
  ucomisd xmm0, xmm3
  seta al
  movzx eax, al
  ret
.size f64_div_gt_zero,.-f64_div_gt_zero
.section .note.GNU-stack,"",@progbits
"""
    indef = -(1 << 63)
    arg_cases = {
        "f64_arith": (
            ([10, 3, 20, 4], 55),
            ([-15, 4, 2, 3], 7),
            ([7, 0, 1, 2], 3),
            ([-7, 0, 1, 2], -3),
            ([1, 0, 1, 0], indef),
            ([-1, 0, 1, 0], indef),
            ([0, 0, 0, 0], indef),
            ([indef, 0, 1, 1], indef),
            ([(1 << 63) - 1024, 0, 1, 1], (1 << 63) - 1024),
            ([1 << 62, 1 << 62, 1, 1], indef),
        ),
        "f64_cmp_eq": (([1, 1], 1), ([1, 2], 0), ([-5, -5], 1), ([10**12, 10**12], 1)),
        "f64_cmp_ne": (([1, 1], 0), ([1, 2], 1), ([-5, -5], 0)),
        "f64_cmp_gt": (([2, 1], 1), ([1, 1], 0), ([1, 2], 0), ([-1, -2], 1)),
        "f64_flags_preserved": (([5, 2], 1), ([6, 2], 0), ([4, 2], 0)),
        "f64_div_gt_zero": (
            ([1, 1], 1), ([1, -1], 0), ([-1, 1], 0),
            ([-1, -1], 1), ([0, 1], 0), ([0, -1], 0),
        ),
    }
    with tempfile.TemporaryDirectory(prefix="mom_f64_sse2_") as td:
        root = pathlib.Path(td)
        asm_s = root / "f64_fixture.s"
        asm_o = root / "f64_fixture.o"
        asm_so = root / "f64_fixture.so"
        asm_s.write_text(src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="f64_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        assert set(arg_cases).issubset(funcs), (set(arg_cases), set(funcs))
        lifted_kinds = {mop.kind for fn in crate.modules[0].functions for mop in fn.microops}
        for kind in (
            MicroopKind.FADD, MicroopKind.FSUB, MicroopKind.FMUL, MicroopKind.FDIV,
            MicroopKind.FMOV, MicroopKind.FCMP, MicroopKind.FCVT_I2F, MicroopKind.FCVT_F2I,
        ):
            assert kind in lifted_kinds, f"fixture did not lift {kind.name}"

        lib = ctypes.CDLL(str(asm_so))
        materialize_cases = {
            "f64_arith": (0, 4), "f64_cmp_eq": (0, 1), "f64_cmp_ne": (0, 1),
            "f64_cmp_gt": (0, 1), "f64_flags_preserved": (0, 1),
            "f64_div_gt_zero": (0, 1),
        }
        for fname, cases in arg_cases.items():
            native_fn = getattr(lib, fname)
            native_fn.argtypes = [ctypes.c_int64] * (4 if fname == "f64_arith" else 2)
            native_fn.restype = ctypes.c_int64
            for args, expected in cases:
                want = int(native_fn(*args))
                assert want == expected, f"{fname}{args}: native={want} expected={expected}"
                got = MicroopInterpreter().run(crate, fname, args)
                assert got == want, f"{fname}{args}: MOM={got} native={want}"
            for idx in materialize_cases[fname]:
                args, expected = cases[idx]
                elf_bytes = materialize_crate_to_elf64(crate, fname, args)
                exe = root / f"mat_{fname}_{idx}"
                exe.write_bytes(elf_bytes)
                exe.chmod(0o755)
                proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
                assert proc.returncode == 0, (fname, args, proc.stderr)
                assert len(proc.stdout) == 8, (fname, args, proc.stdout)
                got = struct.unpack("<q", proc.stdout)[0]
                assert got == expected, f"{fname}{args}: materialized={got} expected={expected}"

    print("scalar_f64_sse2_lift_matrix_and_parity: PASS (8 ops x low/high regs + reject matrix + ET_REL/native/materialized parity)")


def test_scalar_f64_memory_movq_xor_parity() -> None:
    """A3b bounded ELF64 decoder: scalar f64 memory forms, register-direct
    MOVQ raw-bit transfers, self-zeroing XORPS/XORPD, unused-temp-XMM selection,
    fail-closed matrix, differential native .so and materialized native parity."""
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass, Target
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        if op.tag == "mem":
            return ("mem", op.value[0].cls, op.value[0].idx, op.value[1])
        return (op.tag, op.value)

    def _shape(hex_code: str, name: str):
        fn = lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        return [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]

    # 1. Exact microop shapes for memory forms (explicit width=8 LOAD_R/STORE_R,
    #    GPR scratch 16..19, unused-XMM temp selection) + MOVQ + self-zero XOR.
    GPR = RegClass.GPR
    XMM = RegClass.XMM
    RET = (MicroopKind.RET, ())
    mem_rdi8 = ("mem", GPR, 7, 8)
    mem_rdi16 = ("mem", GPR, 7, 16)
    ld8 = ("imm", 8)
    cases = (
        (
            "movsd_load", "f2 0f 10 47 08 c3",
            [
                (MicroopKind.LOAD_R, (("reg", GPR, 18), mem_rdi8, ld8)),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
                RET,
            ],
        ),
        (
            "movsd_store", "f2 0f 11 4f 08 c3",
            [
                (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 18), ("reg", XMM, 1))),
                (MicroopKind.STORE_R, (mem_rdi8, ("reg", GPR, 18), ld8)),
                RET,
            ],
        ),
        (
            "addsd_mem", "f2 0f 58 47 10 c3",
            [
                (MicroopKind.LOAD_R, (("reg", GPR, 18), mem_rdi16, ld8)),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 1), ("reg", GPR, 18))),
                (MicroopKind.FADD, (("reg", XMM, 0), ("reg", XMM, 1))),
                RET,
            ],
        ),
        (
            "subsd_mem", "f2 0f 5c 47 10 c3",
            [
                (MicroopKind.LOAD_R, (("reg", GPR, 18), mem_rdi16, ld8)),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 1), ("reg", GPR, 18))),
                (MicroopKind.FSUB, (("reg", XMM, 0), ("reg", XMM, 1))),
                RET,
            ],
        ),
        (
            "mulsd_mem", "f2 0f 59 47 10 c3",
            [
                (MicroopKind.LOAD_R, (("reg", GPR, 18), mem_rdi16, ld8)),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 1), ("reg", GPR, 18))),
                (MicroopKind.FMUL, (("reg", XMM, 0), ("reg", XMM, 1))),
                RET,
            ],
        ),
        (
            "divsd_mem", "f2 0f 5e 47 10 c3",
            [
                (MicroopKind.LOAD_R, (("reg", GPR, 18), mem_rdi16, ld8)),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 1), ("reg", GPR, 18))),
                (MicroopKind.FDIV, (("reg", XMM, 0), ("reg", XMM, 1))),
                RET,
            ],
        ),
        (
            "ucomisd_mem", "66 0f 2e 4f 10 c3",
            [
                (MicroopKind.LOAD_R, (("reg", GPR, 18), mem_rdi16, ld8)),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
                (MicroopKind.FCMP, (("reg", XMM, 1), ("reg", XMM, 0))),
                RET,
            ],
        ),
        (
            "cvtsi2sd_mem", "f2 48 0f 2a 47 10 c3",
            [
                (MicroopKind.LOAD_R, (("reg", GPR, 18), mem_rdi16, ld8)),
                (MicroopKind.FCVT_I2F, (("reg", XMM, 0), ("reg", GPR, 18))),
                RET,
            ],
        ),
        (
            "cvttsd2si_mem", "f2 48 0f 2c 47 10 c3",
            [
                (MicroopKind.LOAD_R, (("reg", GPR, 18), mem_rdi16, ld8)),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
                (MicroopKind.FCVT_F2I, (("reg", GPR, 0), ("reg", XMM, 0))),
                RET,
            ],
        ),
        (
            "movq_to_xmm", "66 48 0f 6e c1 c3",
            [
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 1))),
                RET,
            ],
        ),
        (
            "movq_from_xmm", "66 48 0f 7e c1 c3",
            [
                (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 1), ("reg", XMM, 0))),
                RET,
            ],
        ),
        (
            "movq_hi_to_xmm", "66 4d 0f 6e c1 c3",
            [
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 8), ("reg", GPR, 9))),
                RET,
            ],
        ),
        (
            "movq_hi_from_xmm", "66 4d 0f 7e c1 c3",
            [
                (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 9), ("reg", XMM, 8))),
                RET,
            ],
        ),
        (
            "xorps_zero", "0f 57 c0 c3",
            [
                (MicroopKind.LOAD_IMM, (("reg", GPR, 18), ("imm", 0))),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
                RET,
            ],
        ),
        (
            "xorpd_zero", "66 0f 57 c9 c3",
            [
                (MicroopKind.LOAD_IMM, (("reg", GPR, 18), ("imm", 0))),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 1), ("reg", GPR, 18))),
                RET,
            ],
        ),
        (
            "xorps_zero_hi", "45 0f 57 c0 c3",
            [
                (MicroopKind.LOAD_IMM, (("reg", GPR, 18), ("imm", 0))),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 8), ("reg", GPR, 18))),
                RET,
            ],
        ),
        (
            "xorpd_zero_hi", "66 45 0f 57 c0 c3",
            [
                (MicroopKind.LOAD_IMM, (("reg", GPR, 18), ("imm", 0))),
                (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 8), ("reg", GPR, 18))),
                RET,
            ],
        ),
    )
    for name, hex_code, expected in cases:
        got = _shape(hex_code, name)
        assert got == expected, (name, got, expected)

    # 2. Unused-XMM temporary selection must scan the whole lifted function
    #    and fail closed when all XMM0..XMM15 are referenced.
    def _fmov_self(n: int) -> bytes:
        modrm = 0xC0 | ((n & 7) << 3) | (n & 7)
        if n >= 8:
            return bytes((0xF2, 0x45, 0x0F, 0x10, modrm))
        return bytes((0xF2, 0x0F, 0x10, modrm))

    later_ref = bytes.fromhex("f2 0f 58 07 f2 0f 10 ca c3")
    fn_later = lift_function_bytes("later_ref", later_ref, 0, {}, {}, {})
    assert [m.kind for m in fn_later.microops] == [
        MicroopKind.LOAD_R, MicroopKind.MOVQ_TO_XMM, MicroopKind.FADD,
        MicroopKind.FMOV, MicroopKind.RET,
    ]
    assert fn_later.microops[1].operands[0].value.idx == 3  # xmm0,xmm1,xmm2 used

    one_free_code = b"".join(_fmov_self(i) for i in range(15)) + bytes.fromhex("f2 0f 58 07 c3")
    fn_one_free = lift_function_bytes(
        "one_free", one_free_code, 0, {}, {}, {}, target=Target.X86_64Linux,
    )
    assert fn_one_free.microops[-2].operands[1].value.idx == 15

    all_used_code = b"".join(_fmov_self(i) for i in range(16)) + bytes.fromhex("f2 0f 58 07 c3")
    try:
        lift_function_bytes(
            "all_used", all_used_code, 0, {}, {}, {}, target=Target.X86_64Linux,
        )
    except ElfLiftError as exc:
        assert "no unused XMM register" in str(exc), str(exc)
    else:
        raise AssertionError("all-16-XMM-referenced SysV function must fail closed")

    # 3. Fail-closed matrix for new A3b forms (prefix/width/duplicate/malformed/
    #    truncated; non-self XORPS/XORPD and memory bitwise forms are covered by A7).
    rejected = (
        ("movsd_load_rexw", "f2 48 0f 10 07 c3", "REX.W"),
        ("movsd_store_rexw", "f2 48 0f 11 07 c3", "REX.W"),
        ("movsd_load_dup_f2", "f2 f2 0f 10 07 c3", "duplicate mandatory F2"),
        ("movsd_store_dup_f2", "f2 f2 0f 11 07 c3", "duplicate mandatory F2"),
        ("movsd_store_reg_form", "f2 0f 11 c1 c3", "F2 0F 11"),
        ("movsd_load_f3", "f3 0f 10 07 c3", "unsupported"),
        ("movsd_load_66", "66 0f 10 07 c3", "unsupported"),
        ("movsd_load_none", "0f 10 07 c3", "unsupported"),
        ("movsd_store_f3", "f3 0f 11 07 c3", "unsupported"),
        ("movsd_store_66", "66 0f 11 07 c3", "unsupported"),
        ("movsd_mem_combined_f2_66", "f2 66 0f 10 07 c3", "unsupported"),
        ("movsd_mem_combined_f2_f3", "f2 f3 0f 58 07 c3", "unsupported"),
        ("addsd_mem_fs", "64 f2 0f 58 07 c3", "unsupported"),
        ("ucomisd_mem_gs", "65 66 0f 2e 07 c3", "unsupported"),
        ("addsd_mem_rexw", "f2 48 0f 58 07 c3", "REX.W"),
        ("subsd_mem_rexw", "f2 48 0f 5c 07 c3", "REX.W"),
        ("mulsd_mem_rexw", "f2 48 0f 59 07 c3", "REX.W"),
        ("divsd_mem_rexw", "f2 48 0f 5e 07 c3", "REX.W"),
        ("addss_mem_f3", "f3 0f 58 07 c3", "unsupported"),
        ("addpd_mem_66", "66 0f 58 07 c3", "unsupported"),
        ("addps_mem_none", "0f 58 07 c3", "unsupported"),
        ("addsd_mem_dup_f2", "f2 f2 0f 58 07 c3", "duplicate mandatory F2"),
        ("ucomisd_mem_rexw", "66 48 0f 2e 07 c3", "REX.W"),
        ("ucomisd_mem_dup_66", "66 66 0f 2e 07 c3", "duplicate mandatory 66"),
        ("ucomiss_mem_none", "0f 2e 07 c3", "unsupported"),
        ("comisd_mem_66_2f", "66 0f 2f 07 c3", "unsupported"),
        ("cvtsi2sd_mem_r32", "f2 0f 2a 07 c3", "REX.W"),
        ("cvttsd2si_mem_r32", "f2 0f 2c 07 c3", "REX.W"),
        ("cvtsi2sd_mem_dup_f2", "f2 f2 48 0f 2a 07 c3", "duplicate mandatory F2"),
        ("cvttsd2si_mem_dup_f2", "f2 f2 48 0f 2c 07 c3", "duplicate mandatory F2"),
        ("cvtsi2sd_mem_f3", "f3 0f 2a 07 c3", "unsupported"),
        ("movq_to_movd_r32", "66 0f 6e c1 c3", "REX.W"),
        ("movq_from_movd_r32", "66 0f 7e c1 c3", "REX.W"),
        ("movq_to_mem", "66 48 0f 6e 07 c3", "memory operand"),
        ("movq_from_mem", "66 48 0f 7e 07 c3", "memory operand"),
        ("movq_to_dup_66", "66 66 48 0f 6e c1 c3", "duplicate mandatory 66"),
        ("movq_to_triple_66", "66 66 66 48 0f 6e c1 c3", "duplicate mandatory 66"),
        ("movq_to_f3", "f3 66 48 0f 6e c1 c3", "unsupported"),
        ("movq_to_rexx", "66 4a 0f 6e c1 c3", "REX.X"),
        ("movq_from_rexx", "66 4a 0f 7e c1 c3", "REX.X"),
        ("xorps_f3", "f3 0f 57 c0 c3", "unsupported"),
        ("xorpd_dup_66", "66 66 0f 57 c0 c3", "duplicate mandatory 66"),
        ("xorpd_triple_66", "66 66 66 0f 57 c0 c3", "duplicate mandatory 66"),
        ("xorps_rexw", "48 0f 57 c0 c3", "REX.W"),
        ("xorpd_rexw", "66 48 0f 57 c0 c3", "REX.W"),
        ("xorps_rexx", "42 0f 57 c0 c3", "REX.X"),
        ("xorpd_rexx", "66 42 0f 57 c0 c3", "REX.X"),
        ("movsd_trunc_modrm", "f2 0f 10", "truncated"),
        ("ucomisd_trunc_modrm", "66 0f 2e", "truncated"),
        ("xorps_trunc_modrm", "0f 57", "truncated"),
        ("movq_trunc_modrm", "66 48 0f 6e", "truncated"),
        ("addsd_trunc_sib", "f2 0f 58 04", "truncated SIB"),
        ("movsd_trunc_riprel", "f2 0f 10 05 00", "truncated RIP-relative disp32"),
    )
    for name, hex_code, needle in rejected:
        try:
            lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        except ElfLiftError as exc:
            msg = str(exc)
            assert needle in msg, (name, msg)
        else:
            raise AssertionError(f"{name}: expected fail-closed ElfLiftError")

    # 4. Differential assembly fixture: real ET_REL .o with .rodata/.data RIP
    #    constants, base+disp/SIB (including REX.X high index), memory arithmetic,
    #    MOVSD load/store, UCOMISD/CVT memory, MOVQ low/high regs, self-zero XOR.
    if not shutil.which("gcc"):
        raise unittest.SkipTest("gcc required for A3b scalar f64 ELF fixture")
    src = r"""
.intel_syntax noprefix
.section .rodata
.align 8
d_const0: .double 8.0
d_const1: .double 2.0
d_const2: .double 4.0
d_const3: .double 3.75
d_int_neg: .quad -7
d_arr: .double 1.0, 5.0, 9.0
d_nan: .quad 0x7ff8000000000000
.section .data
.align 8
d_out: .quad 0
.text
.globl f64_mem_arith
.type f64_mem_arith,@function
f64_mem_arith:
  lea r8, [rip + d_arr]
  movsd xmm0, QWORD PTR [rip + d_const0]
  mulsd xmm0, QWORD PTR [rip + d_const1]
  addsd xmm0, QWORD PTR [r8 + rdi*8]
  subsd xmm0, QWORD PTR [r8 + 16]
  divsd xmm0, QWORD PTR [rip + d_const2]
  movsd QWORD PTR [rip + d_out], xmm0
  cvttsd2si rax, QWORD PTR [rip + d_out]
  ret
.size f64_mem_arith,.-f64_mem_arith
.globl f64_sib_rex_x
.type f64_sib_rex_x,@function
f64_sib_rex_x:
  lea rdi, [rip + d_arr]
  mov r8, 1
  movsd xmm0, QWORD PTR [rip + d_const0]
  addsd xmm0, QWORD PTR [rdi + r8*8]
  cvttsd2si rax, xmm0
  ret
.size f64_sib_rex_x,.-f64_sib_rex_x
.globl f64_cmp_mem
.type f64_cmp_mem,@function
f64_cmp_mem:
  lea r8, [rip + d_arr]
  movsd xmm0, QWORD PTR [r8 + rdi*8]
  ucomisd xmm0, QWORD PTR [rip + d_const3]
  seta al
  movzx eax, al
  ret
.size f64_cmp_mem,.-f64_cmp_mem
.globl f64_cmp_nan_mem
.type f64_cmp_nan_mem,@function
f64_cmp_nan_mem:
  movsd xmm0, QWORD PTR [rip + d_nan]
  ucomisd xmm0, QWORD PTR [rip + d_const3]
  sete al
  setb cl
  movzx eax, al
  movzx ecx, cl
  shl ecx, 1
  or eax, ecx
  ret
.size f64_cmp_nan_mem,.-f64_cmp_nan_mem
.globl f64_cvt_i2f_mem
.type f64_cvt_i2f_mem,@function
f64_cvt_i2f_mem:
  cvtsi2sd xmm0, QWORD PTR [rip + d_int_neg]
  cvttsd2si rax, xmm0
  ret
.size f64_cvt_i2f_mem,.-f64_cvt_i2f_mem
.globl f64_cvt_f2i_mem
.type f64_cvt_f2i_mem,@function
f64_cvt_f2i_mem:
  cvttsd2si rax, QWORD PTR [rip + d_const3]
  ret
.size f64_cvt_f2i_mem,.-f64_cvt_f2i_mem
.globl f64_cvt_f2i_nan_mem
.type f64_cvt_f2i_nan_mem,@function
f64_cvt_f2i_nan_mem:
  cvttsd2si rax, QWORD PTR [rip + d_nan]
  ret
.size f64_cvt_f2i_nan_mem,.-f64_cvt_f2i_nan_mem
.globl f64_movq_bits
.type f64_movq_bits,@function
f64_movq_bits:
  mov r10, rdi
  movq xmm15, r10
  movq rax, xmm15
  ret
.size f64_movq_bits,.-f64_movq_bits
.globl f64_mem_preserve_xmm
.type f64_mem_preserve_xmm,@function
f64_mem_preserve_xmm:
  movq xmm1, rdi
  movsd xmm0, QWORD PTR [rip + d_const0]
  addsd xmm0, QWORD PTR [rip + d_const1]
  movq rax, xmm1
  ret
.size f64_mem_preserve_xmm,.-f64_mem_preserve_xmm
.globl f64_xorps_zero
.type f64_xorps_zero,@function
f64_xorps_zero:
  movq xmm0, rdi
  xorps xmm0, xmm0
  movq rax, xmm0
  ret
.size f64_xorps_zero,.-f64_xorps_zero
.globl f64_xorpd_zero
.type f64_xorpd_zero,@function
f64_xorpd_zero:
  movq xmm8, rdi
  xorpd xmm8, xmm8
  movq rax, xmm8
  ret
.size f64_xorpd_zero,.-f64_xorpd_zero
.section .note.GNU-stack,"",@progbits
"""
    indef = -(1 << 63)
    nan_bits = 0xfff8000000000001
    nan_signed = nan_bits - (1 << 64)
    arg_cases = {
        "f64_mem_arith": (([0], 2), ([1], 3), ([2], 4)),
        "f64_sib_rex_x": (([], 13),),
        "f64_cmp_mem": (([0], 0), ([1], 1), ([2], 1)),
        "f64_cmp_nan_mem": (([], 3),),
        "f64_cvt_i2f_mem": (([], -7),),
        "f64_cvt_f2i_mem": (([], 3),),
        "f64_cvt_f2i_nan_mem": (([], indef),),
        "f64_movq_bits": (
            ([0], 0), ([1], 1), ([-1], -1), ([indef], indef), ([nan_signed], nan_signed),
        ),
        "f64_mem_preserve_xmm": (([0], 0), ([1], 1), ([-1], -1), ([nan_signed], nan_signed)),
        "f64_xorps_zero": tuple(([b], 0) for b in (0, 1, -1, indef, nan_signed)),
        "f64_xorpd_zero": tuple(([b], 0) for b in (0, 1, -1, indef, nan_signed)),
    }
    with tempfile.TemporaryDirectory(prefix="mom_f64_mem_") as td:
        root = pathlib.Path(td)
        asm_s = root / "f64_mem.s"
        asm_o = root / "f64_mem.o"
        asm_so = root / "f64_mem.so"
        asm_s.write_text(src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="f64_mem")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        assert set(arg_cases).issubset(funcs), (set(arg_cases), set(funcs))
        for fname in arg_cases:
            fn = funcs[fname]
            if fname in ("f64_sib_rex_x", "f64_cmp_nan_mem", "f64_cvt_i2f_mem", "f64_cvt_f2i_mem", "f64_cvt_f2i_nan_mem"):
                assert any(
                    m.kind is MicroopKind.LOAD_R and len(m.operands) == 3
                    and m.operands[2].tag == "imm" and m.operands[2].value == 8
                    for m in fn.microops
                ), f"{fname} missing explicit width-8 LOAD_R"

        lib = ctypes.CDLL(str(asm_so))
        materialize_cases = {
            "f64_mem_arith": (0, 2), "f64_sib_rex_x": (0,), "f64_cmp_mem": (0, 1),
            "f64_cmp_nan_mem": (0,), "f64_cvt_i2f_mem": (0,), "f64_cvt_f2i_mem": (0,),
            "f64_cvt_f2i_nan_mem": (0,), "f64_movq_bits": (0, 2, 4),
            "f64_mem_preserve_xmm": (0, 2, 3),
            "f64_xorps_zero": (0, 4), "f64_xorpd_zero": (0, 4),
        }
        for fname, cases in arg_cases.items():
            native_fn = getattr(lib, fname)
            arg_len = len(cases[0][0])
            native_fn.argtypes = [ctypes.c_int64] * arg_len
            native_fn.restype = ctypes.c_int64
            for args, expected in cases:
                want = int(native_fn(*args))
                assert want == expected, f"{fname}{args}: native={want} expected={expected}"
                got = MicroopInterpreter().run(crate, fname, args)
                assert got == want, f"{fname}{args}: MOM={got} native={want}"
            for idx in materialize_cases[fname]:
                args, expected = cases[idx]
                elf_bytes = materialize_crate_to_elf64(crate, fname, args)
                exe = root / f"mat_{fname}_{idx}"
                exe.write_bytes(elf_bytes)
                exe.chmod(0o755)
                proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
                assert proc.returncode == 0, (fname, args, proc.stderr)
                assert len(proc.stdout) == 8, (fname, args, proc.stdout)
                got = struct.unpack("<q", proc.stdout)[0]
                assert got == expected, f"{fname}{args}: materialized={got} expected={expected}"
        # Confirm the fixture actually exercised REX.X SIB addressing and all
        # new MicroopKinds (memory load/store, MOVQ, self-zero XOR).
        assert "f64_sib_rex_x" in funcs
        kinds = {m.kind for fn in crate.modules[0].functions for m in fn.microops}
        for kind in (
            MicroopKind.LOAD_R, MicroopKind.STORE_R, MicroopKind.MOVQ_TO_XMM,
            MicroopKind.MOVQ_FROM_XMM, MicroopKind.FADD, MicroopKind.FSUB,
            MicroopKind.FMUL, MicroopKind.FDIV, MicroopKind.FCMP,
            MicroopKind.FCVT_I2F, MicroopKind.FCVT_F2I, MicroopKind.LOAD_IMM,
        ):
            assert kind in kinds, f"fixture did not lift {kind.name}"

    print("scalar_f64_memory_movq_xor_parity: PASS (memory/MOVQ/XOR + temp-XMM bounds + reject matrix + ET_REL/native/materialized parity)")


def test_scalar_f64_windows_temp_xmm_abi_policy() -> None:
    """Win64 target temp selection must use only volatile XMM0..5; when all six
    are referenced, dedicated-GPR20 low-64 spill/restore fallback preserves the
    volatile temp, live XMM6 across nested calls, and SysV's all-XMM0..15
    fail-closed policy separately."""
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass, Target
    from mantle_primitives.self_compiler.mom.pe_lifter import (
        build_minimal_pe32plus, lift_pe32plus_to_mom, run_lifted_pe_function,
    )

    def _fmov_self(n: int) -> bytes:
        modrm = 0xC0 | ((n & 7) << 3) | (n & 7)
        if n >= 8:
            return bytes((0xF2, 0x45, 0x0F, 0x10, modrm))
        return bytes((0xF2, 0x0F, 0x10, modrm))

    def _temp_xmm(fn) -> int:
        for mop in fn.microops:
            if (
                mop.kind is MicroopKind.MOVQ_TO_XMM
                and mop.operands[0].tag == "reg"
                and mop.operands[0].value.cls is RegClass.XMM
            ):
                return mop.operands[0].value.idx
        raise AssertionError("no MOVQ_TO_XMM temp found")

    mem_addsd_rdi = bytes.fromhex("f2 0f 58 07 c3")  # addsd xmm0, [rdi]
    # 1. Windows/default target: XMM0..4 referenced -> temp XMM5 (volatile).
    refs_0_4 = b"".join(_fmov_self(i) for i in range(5)) + mem_addsd_rdi
    for kwargs in ({}, {"target": Target.X86_64Windows}):
        fn = lift_function_bytes("win_refs04", refs_0_4, 0, {}, {}, {}, **kwargs)
        assert _temp_xmm(fn) == 5
        for mop in fn.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is RegClass.XMM:
                    assert 0 <= op.value.idx <= 5, (op, mop)

    # 2. Windows/default target: all volatile XMM0..5 referenced -> Win64
    #    GPR20 spill/restore fallback using volatile tmp_x=XMM1 (dst XMM0).
    refs_0_5 = b"".join(_fmov_self(i) for i in range(6)) + mem_addsd_rdi
    for kwargs in ({}, {"target": Target.X86_64Windows}):
        fn_fb = lift_function_bytes("win_refs05", refs_0_5, 0, {}, {}, {}, **kwargs)
        tail = fn_fb.microops[-6:]
        assert [m.kind for m in tail] == [
            MicroopKind.MOVQ_FROM_XMM, MicroopKind.LOAD_R, MicroopKind.MOVQ_TO_XMM,
            MicroopKind.FADD, MicroopKind.MOVQ_TO_XMM, MicroopKind.RET,
        ], (kwargs, [m.kind for m in fn_fb.microops])
        assert tail[0].operands[0].value.idx == 20
        assert tail[0].operands[1].value.idx == 1
        assert tail[1].operands[0].value.idx == 18
        assert tail[1].operands[2].tag == "imm" and tail[1].operands[2].value == 8
        assert tail[2].operands[0].value.idx == 1
        assert tail[2].operands[1].value.idx == 18
        assert [op.value.idx for op in tail[3].operands] == [0, 1]
        assert tail[4].operands[0].value.idx == 1
        assert tail[4].operands[1].value.idx == 20
        for mop in fn_fb.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is RegClass.XMM:
                    assert 0 <= op.value.idx <= 5, (kwargs, op, mop)

    # 3. SysV target preserves full XMM0..15 volatile policy: same XMM0..5
    #    referenced function selects XMM6.
    fn_sysv = lift_function_bytes(
        "sysv_refs05", refs_0_5, 0, {}, {}, {}, target=Target.X86_64Linux,
    )
    assert _temp_xmm(fn_sysv) == 6

    # 4. Windows target referencing only XMM6..15 (nonvolatile) selects a
    #    volatile temp (lowest unused volatile XMM1) and never XMM6..15.
    refs_6_15 = b"".join(_fmov_self(i) for i in range(6, 16)) + mem_addsd_rdi
    fn_hi = lift_function_bytes(
        "win_refs615", refs_6_15, 0, {}, {}, {}, target=Target.X86_64Windows,
    )
    assert _temp_xmm(fn_hi) == 1
    # Only the memory temp is XMM1; XMM6..15 are only read/written by their
    # exact self-move instructions (FMOV xmmN, xmmN), never as a temp source.
    assert all(
        op.value.idx <= 5
        for mop in fn_hi.microops
        if mop.kind in (MicroopKind.LOAD_R, MicroopKind.MOVQ_TO_XMM, MicroopKind.FADD)
        for op in mop.operands
        if op.tag == "reg" and op.value.cls is RegClass.XMM
    )

    # 5. Actual PE/Windows-target lift: minimal PE memory scalar f64 uses only
    #    volatile XMM temp; PE function referencing XMM0..5 fails closed.
    pe_ok = build_minimal_pe32plus(
        bytes.fromhex("f2 0f 58 00 c3"), exports={"mem_addsd": 0},
    )
    crate_pe = lift_pe32plus_to_mom(pe_ok, module_name="pe_win_temp")
    assert crate_pe.target is Target.X86_64Windows
    fn_pe = crate_pe.modules[0].functions[0]
    assert fn_pe.name == "mem_addsd"
    assert _temp_xmm(fn_pe) <= 5

    pe_fb_code = b"".join(_fmov_self(i) for i in range(6)) + bytes.fromhex("f2 0f 58 00 c3")
    pe_fb = build_minimal_pe32plus(pe_fb_code, exports={"fb_fn": 0})
    crate_pe_fb = lift_pe32plus_to_mom(pe_fb, module_name="pe_win_spill")
    fn_pe_fb = crate_pe_fb.modules[0].functions[0]
    assert fn_pe_fb.name == "fb_fn"
    fb_tail = fn_pe_fb.microops[-6:]
    assert [m.kind for m in fb_tail] == [
        MicroopKind.MOVQ_FROM_XMM, MicroopKind.LOAD_R, MicroopKind.MOVQ_TO_XMM,
        MicroopKind.FADD, MicroopKind.MOVQ_TO_XMM, MicroopKind.RET,
    ]
    assert fb_tail[0].operands[0].value.idx == 20
    assert fb_tail[0].operands[1].value.idx == 1
    for mop in fn_pe_fb.microops:
        for op in mop.operands:
            if op.tag == "reg" and op.value.cls is RegClass.XMM:
                assert 0 <= op.value.idx <= 5, (op, mop)

    # 6. Nested PE call with live nonvolatile XMM6: callee memory temp is
    #    volatile and XMM6 bit pattern survives the call.
    caller = bytes.fromhex(
        "66 48 0f 6e f1"        # movq xmm6, rcx (live nonvolatile arg0 bits)
        "e8 06 00 00 00"        # call callee (callee at offset 16)
        "66 48 0f 7e f0"        # movq rax, xmm6
        "c3"                    # ret
    )
    callee = bytes.fromhex(
        "f2 0f 58 44 24 08"     # addsd xmm0, [rsp+8] (memory temp)
        "c3"                    # ret
    )
    pe_nested = build_minimal_pe32plus(
        caller + callee, exports={"caller": 0, "callee": len(caller)},
    )
    crate_nested = lift_pe32plus_to_mom(pe_nested, module_name="pe_nested_xmm6")
    fn_callee = next(f for f in crate_nested.modules[0].functions if f.name == "callee")
    assert _temp_xmm(fn_callee) <= 5
    indef = -(1 << 63)
    nan_bits = 0xfff8000000000001
    nan_signed = nan_bits - (1 << 64)
    for arg in (0, 1, -1, 0x123456789ABC, indef, nan_signed):
        got = run_lifted_pe_function(crate_nested, "caller", [arg])
        assert got == arg, f"live XMM6 arg={arg} -> {got}"

    # 7. Nested PE call where callee references all volatile XMM0..5 plus a
    #    memory temp: Win64 spill fallback keeps tmp_x volatile, saves/restores
    #    low-64 via GPR20, and preserves caller live nonvolatile XMM6.
    callee_bad = (
        b"".join(_fmov_self(i) for i in range(6))
        + bytes.fromhex("f2 0f 58 44 24 08 c3")
    )
    pe_nested_bad = build_minimal_pe32plus(
        caller + callee_bad, exports={"caller": 0, "callee": len(caller)},
    )
    crate_nested_bad = lift_pe32plus_to_mom(pe_nested_bad, module_name="pe_nested_xmm6_fb")
    fn_callee_bad = next(
        f for f in crate_nested_bad.modules[0].functions if f.name == "callee"
    )
    assert any(
        m.kind is MicroopKind.MOVQ_FROM_XMM and m.operands[0].value.idx == 20
        for m in fn_callee_bad.microops
    )
    assert all(
        not (op.tag == "reg" and op.value.cls is RegClass.XMM and op.value.idx >= 6)
        for m in fn_callee_bad.microops for op in m.operands
    )
    for arg in (0, 1, -1, 0x123456789ABC, indef, nan_signed):
        got = run_lifted_pe_function(crate_nested_bad, "caller", [arg])
        assert got == arg, f"live XMM6 fallback arg={arg} -> {got}"

    print("scalar_f64_windows_temp_xmm_abi_policy: PASS (Win64 volatile-only temp + GPR20 spill fallback + live XMM6 nested call + SysV policy)")


def test_sqrtsd_sse2_lift_matrix_and_parity() -> None:
    """A4b bounded ELF64 SQRTSD decoder: accepted F2 0F 51 reg/m64 forms,
    no-temp-XMM memory lowering, exact reject matrix, and differential
    interpreter/native/materialized parity including NaN/zero/domain cases."""
    import ctypes
    import math
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass, Target
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        if op.tag == "mem":
            return ("mem", op.value[0].cls, op.value[0].idx, op.value[1])
        return (op.tag, op.value)

    GPR = RegClass.GPR
    XMM = RegClass.XMM
    RET = (MicroopKind.RET, ())

    # 1. Register-direct exact shapes: low/high XMM, REX.R/B/X rules, rm=4 is
    #    XMM4 (not SIB) in mod=3.
    reg_cases = (
        ("sqrtsd_rr", "f2 0f 51 c1 c3",
         [((MicroopKind.FSQRT), (("reg", XMM, 0), ("reg", XMM, 1))), RET]),
        ("sqrtsd_hi_r", "f2 44 0f 51 c1 c3",
         [((MicroopKind.FSQRT), (("reg", XMM, 8), ("reg", XMM, 1))), RET]),
        ("sqrtsd_hi_rb", "f2 45 0f 51 c1 c3",
         [((MicroopKind.FSQRT), (("reg", XMM, 8), ("reg", XMM, 9))), RET]),
        ("sqrtsd_hi_b", "f2 41 0f 51 c1 c3",
         [((MicroopKind.FSQRT), (("reg", XMM, 0), ("reg", XMM, 9))), RET]),
        ("sqrtsd_empty_rex", "f2 40 0f 51 c1 c3",
         [((MicroopKind.FSQRT), (("reg", XMM, 0), ("reg", XMM, 1))), RET]),
        ("sqrtsd_rm4_xmm", "f2 0f 51 e0 c3",
         [((MicroopKind.FSQRT), (("reg", XMM, 4), ("reg", XMM, 0))), RET]),
        ("sqrtsd_rm4_self", "f2 0f 51 e4 c3",
         [((MicroopKind.FSQRT), (("reg", XMM, 4), ("reg", XMM, 4))), RET]),
    )
    for name, hex_code, expected in reg_cases:
        fn = lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        got = [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]
        assert got == expected, (name, got, expected)

    # 2. Memory shapes: exact LOAD_R(8) -> MOVQ_TO_XMM(dst,scratch) ->
    #    FSQRT(dst,dst), no XMM temporary/placeholder.
    def _suffix_mem(raw_hex: str, name: str, dst_xmm: int, mem_desc):
        fn = lift_function_bytes(name, bytes.fromhex(raw_hex), 0, {}, {}, {})
        ops = [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]
        assert ops[-4] == (
            MicroopKind.LOAD_R,
            (("reg", GPR, 18), mem_desc, ("imm", 8)),
        ), (name, ops)
        assert ops[-3] == (
            MicroopKind.MOVQ_TO_XMM, (("reg", XMM, dst_xmm), ("reg", GPR, 18)),
        ), (name, ops)
        assert ops[-2] == (
            MicroopKind.FSQRT, (("reg", XMM, dst_xmm), ("reg", XMM, dst_xmm)),
        ), (name, ops)
        assert ops[-1] == RET
        for mop in fn.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is XMM:
                    assert op.value.idx != 16, (name, "temp placeholder leaked", mop)
        return fn

    _suffix_mem("f2 0f 51 07 c3", "sqrtsd_mem_base", 0, ("mem", GPR, 7, 0))
    _suffix_mem("f2 0f 51 47 08 c3", "sqrtsd_mem_disp8", 0, ("mem", GPR, 7, 8))
    _suffix_mem("f2 44 0f 51 07 c3", "sqrtsd_mem_hi_dst", 8, ("mem", GPR, 7, 0))
    _suffix_mem("f2 41 0f 51 00 c3", "sqrtsd_mem_hi_base", 0, ("mem", GPR, 8, 0))
    # REX.X is ignored for memory operands without SIB (no synthesized index),
    # matching existing ELF _decode_modrm_mem and shared A4b contract.
    _suffix_mem("f2 42 0f 51 07 c3", "sqrtsd_mem_rexx_nosib", 0, ("mem", GPR, 7, 0))
    _suffix_mem("f2 42 0f 51 47 08 c3", "sqrtsd_mem_rexx_nosib_disp8", 0,
                ("mem", GPR, 7, 8))
    # Memory with SIB/disp32 and REX.X high-index: suffix 4 mops still match;
    # address calc microops precede them.
    _suffix_mem(
        "f2 0f 51 84 8f 78 56 34 12 c3", "sqrtsd_mem_sib_disp32", 0,
        ("mem", GPR, 16, 0),  # _emit_mem_addr_begin materializes SIB into GPR16
    )
    _suffix_mem(
        "f2 42 0f 51 04 4f c3", "sqrtsd_mem_rexx_sib", 0,
        ("mem", GPR, 16, 0),
    )

    # Windows target SQRTSD memory needs no temp XMM: succeeds even when all
    # Win64 volatile XMM0..5 are referenced, and explicit nonvolatile dst is
    # allowed as architectural operand.
    def _fmov_self(n: int) -> bytes:
        modrm = 0xC0 | ((n & 7) << 3) | (n & 7)
        if n >= 8:
            return bytes((0xF2, 0x45, 0x0F, 0x10, modrm))
        return bytes((0xF2, 0x0F, 0x10, modrm))

    all_volatile = b"".join(_fmov_self(i) for i in range(6)) + bytes.fromhex(
        "f2 0f 51 07 c3"  # sqrtsd xmm0, [rdi]
    )
    fn_win = lift_function_bytes(
        "win_sqrtsd_all_volatile", all_volatile, 0, {}, {}, {},
        target=Target.X86_64Windows,
    )
    assert fn_win.microops[-2].kind is MicroopKind.FSQRT
    assert [op.value.idx for op in fn_win.microops[-2].operands] == [0, 0]
    fn_win6 = lift_function_bytes(
        "win_sqrtsd_xmm6", bytes.fromhex("f2 0f 51 37 c3"), 0, {}, {}, {},
        target=Target.X86_64Windows,
    )
    assert [op.value.idx for op in fn_win6.microops[-2].operands] == [6, 6]

    # 3. Fail-closed reject matrix per accepted shared contract.
    rejected = (
        ("no_f2_sqrtpd", "0f 51 c1 c3", "unsupported"),
        ("66_sqrtpd", "66 0f 51 c1 c3", "unsupported"),
        ("f3_sqrtss", "f3 0f 51 c1 c3", "unsupported"),
        ("dup_f2", "f2 f2 0f 51 c1 c3", "duplicate mandatory F2"),
        ("triple_f2", "f2 f2 f2 0f 51 c1 c3", "duplicate mandatory F2"),
        ("f2_66_conflict", "f2 66 0f 51 c1 c3", "unsupported"),
        ("f2_f3_conflict", "f2 f3 0f 51 c1 c3", "unsupported"),
        ("f2_f0_lock", "f2 f0 0f 51 c1 c3", "unsupported"),
        ("f2_2e_cs", "f2 2e 0f 51 c1 c3", "unsupported"),
        ("f2_26_ds", "f2 26 0f 51 c1 c3", "unsupported"),
        ("f2_36_ss", "f2 36 0f 51 c1 c3", "unsupported"),
        ("f2_3e_ds", "f2 3e 0f 51 c1 c3", "unsupported"),
        ("f2_64_fs", "f2 64 0f 51 c1 c3", "unsupported"),
        ("f2_65_gs", "f2 65 0f 51 c1 c3", "unsupported"),
        ("f2_67_addr", "f2 67 0f 51 c1 c3", "unsupported"),
        ("66_f2_conflict", "66 f2 0f 51 c1 c3", "unsupported"),
        ("rex_before_f2", "48 f2 0f 51 c1 c3", "unsupported"),
        ("dup_rex", "f2 48 48 0f 51 c1 c3", "unsupported"),
        ("rexw_reg", "f2 48 0f 51 c1 c3", "REX.W"),
        ("rexw_mem", "f2 48 0f 51 07 c3", "REX.W"),
        ("rexx_reg", "f2 42 0f 51 c1 c3", "REX.X"),
        ("rexx_reg_c0", "f2 42 0f 51 c0 c3", "REX.X"),
        ("trunc_after_prefix", "f2", "truncated"),
        ("trunc_0f", "f2 0f", "unsupported"),
        ("trunc_modrm", "f2 0f 51", "truncated"),
        ("trunc_disp8", "f2 0f 51 47", "truncated"),
        ("trunc_disp32", "f2 0f 51 87 00 00", "truncated"),
        ("trunc_sib", "f2 0f 51 04", "truncated"),
        ("trunc_sib_disp8", "f2 0f 51 44", "truncated"),
        ("trunc_sib_base5_disp32", "f2 0f 51 04 25 00 00", "truncated"),
        ("trunc_riprel_disp32", "f2 0f 51 05 00", "truncated"),
        ("trunc_sib_disp32", "f2 0f 51 84 8f 00", "truncated"),
        ("unreloc_riprel", "f2 0f 51 05 00 00 00 00 c3",
         "RIP-relative memory operand has no data relocation"),
        ("vex_opcode", "c5 f2 51 c1 c3", "unsupported"),
        ("evex_opcode", "62 f2 51 c1 c3", "unsupported"),
    )
    for name, hex_code, needle in rejected:
        try:
            lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        except ElfLiftError as exc:
            msg = str(exc)
            assert needle in msg, (name, msg)
        else:
            raise AssertionError(f"{name}: expected fail-closed ElfLiftError")

    # 4. Differential ET_REL fixture: register/dst!=src/high-XMM/memory RIP/
    #    base+disp/SIB REX.X/negative domain/flags-preserved vs native .so and
    #    materialized native ELF64.
    if not shutil.which("gcc"):
        raise unittest.SkipTest("gcc required for SQRTSD ELF fixture")
    src = r"""
.intel_syntax noprefix
.section .rodata
.align 8
d_four: .quad 0x4010000000000000
d_neg: .quad 0xbff0000000000000
d_arr: .double 4.0, 9.0, 16.0
.text
.globl sqrtsd_reg_bits
.type sqrtsd_reg_bits,@function
sqrtsd_reg_bits:
  movq xmm0, rdi
  sqrtsd xmm1, xmm0
  movq rax, xmm1
  ret
.size sqrtsd_reg_bits,.-sqrtsd_reg_bits
.globl sqrtsd_hi_bits
.type sqrtsd_hi_bits,@function
sqrtsd_hi_bits:
  movq xmm8, rdi
  sqrtsd xmm15, xmm8
  movq rax, xmm15
  ret
.size sqrtsd_hi_bits,.-sqrtsd_hi_bits
.globl sqrtsd_mem_riprel
.type sqrtsd_mem_riprel,@function
sqrtsd_mem_riprel:
  sqrtsd xmm0, QWORD PTR [rip + d_four]
  movq rax, xmm0
  ret
.size sqrtsd_mem_riprel,.-sqrtsd_mem_riprel
.globl sqrtsd_mem_neg
.type sqrtsd_mem_neg,@function
sqrtsd_mem_neg:
  sqrtsd xmm0, QWORD PTR [rip + d_neg]
  movq rax, xmm0
  ret
.size sqrtsd_mem_neg,.-sqrtsd_mem_neg
.globl sqrtsd_mem_base_disp
.type sqrtsd_mem_base_disp,@function
sqrtsd_mem_base_disp:
  lea rdi, [rip + d_arr]
  sqrtsd xmm0, QWORD PTR [rdi + 8]
  movq rax, xmm0
  ret
.size sqrtsd_mem_base_disp,.-sqrtsd_mem_base_disp
.globl sqrtsd_mem_sib_rexx
.type sqrtsd_mem_sib_rexx,@function
sqrtsd_mem_sib_rexx:
  lea rdi, [rip + d_arr]
  mov r8, 1
  sqrtsd xmm8, QWORD PTR [rdi + r8*8]
  movq rax, xmm8
  ret
.size sqrtsd_mem_sib_rexx,.-sqrtsd_mem_sib_rexx
.globl sqrtsd_flags_preserved
.type sqrtsd_flags_preserved,@function
sqrtsd_flags_preserved:
  cmp rdi, 5
  movq xmm0, rsi
  sqrtsd xmm0, xmm0
  sete al
  movzx eax, al
  ret
.size sqrtsd_flags_preserved,.-sqrtsd_flags_preserved
.section .note.GNU-stack,"",@progbits
"""
    mask = (1 << 64) - 1

    def _s64(v: int) -> int:
        v &= mask
        return v - (1 << 64) if v >= (1 << 63) else v

    def _bits(v: float) -> int:
        return struct.unpack("<Q", struct.pack("<d", v))[0]

    exact_inputs = (
        (0x0000000000000000, 0x0000000000000000),       # +0 -> +0
        (0x8000000000000000, 0x8000000000000000),       # -0 -> -0
        (0x4010000000000000, 0x4000000000000000),       # 4 -> 2
        (0x4022000000000000, 0x4008000000000000),       # 9 -> 3
        (0x4000000000000000, _bits(math.sqrt(2.0))),    # 2 -> sqrt(2)
        (0x0000000000000001, _bits(math.sqrt(5e-324))), # min subnormal
        (0x7ff0000000000000, 0x7ff0000000000000),       # +inf
        (0x7ff0000000000001, 0x7ff8000000000001),       # +sNaN quieted
        (0xfff0000012345678, 0xfff8000012345678),       # -sNaN quieted exact
        (0x7ff8000000000001, 0x7ff8000000000001),       # +qNaN preserved
        (0xfff8000000000000, 0xfff8000000000000),       # -qNaN preserved
    )
    nan_domain_inputs = (
        0xbff0000000000000,  # -1.0
        0x8000000000000001,  # -min subnormal
        0xfff0000000000000,  # -inf
    )
    with tempfile.TemporaryDirectory(prefix="mom_sqrtsd_") as td:
        root = pathlib.Path(td)
        asm_s = root / "sqrtsd.s"
        asm_o = root / "sqrtsd.o"
        asm_so = root / "sqrtsd.so"
        asm_s.write_text(src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="sqrtsd_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        assert set((
            "sqrtsd_reg_bits", "sqrtsd_hi_bits", "sqrtsd_mem_riprel",
            "sqrtsd_mem_neg", "sqrtsd_mem_base_disp", "sqrtsd_mem_sib_rexx",
            "sqrtsd_flags_preserved",
        )).issubset(funcs)
        assert any(
            m.kind is MicroopKind.LOAD_R and len(m.operands) == 3
            and m.operands[2].tag == "imm" and m.operands[2].value == 8
            for fn in crate.modules[0].functions for m in fn.microops
        )
        # No XMM temporary/placeholder selected for SQRTSD anywhere in fixture.
        for fn in crate.modules[0].functions:
            for mop in fn.microops:
                for op in mop.operands:
                    if op.tag == "reg" and op.value.cls is XMM:
                        assert op.value.idx != 16, (fn.name, mop)
                # Every memory SQRTSD sequence in fixture retains the shared
                # LOAD_R(8) -> MOVQ_TO_XMM -> FSQRT shape without extra XMM.
        for fn in crate.modules[0].functions:
            if fn.name.startswith("sqrtsd_mem_"):
                kinds = [m.kind for m in fn.microops]
                assert any(
                    kinds[i] is MicroopKind.LOAD_R
                    and kinds[i + 1] is MicroopKind.MOVQ_TO_XMM
                    and kinds[i + 2] is MicroopKind.FSQRT
                    for i in range(len(kinds) - 2)
                ), fn.name

        lib = ctypes.CDLL(str(asm_so))

        def _mat_bits(fname, args):
            elf = materialize_crate_to_elf64(crate, fname, args)
            exe = root / f"mat_{fname}_{len(args)}_{abs(hash(tuple(args))) & 0xffff}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, proc.stderr)
            assert len(proc.stdout) == 8, (fname, proc.stdout)
            return struct.unpack("<Q", proc.stdout)[0]

        for fname in ("sqrtsd_reg_bits", "sqrtsd_hi_bits"):
            native_fn = getattr(lib, fname)
            native_fn.argtypes = [ctypes.c_int64]
            native_fn.restype = ctypes.c_int64
            for idx, (in_bits, exp_bits) in enumerate(exact_inputs):
                s_in = _s64(in_bits)
                nat = int(native_fn(s_in)) & mask
                mom = MicroopInterpreter().run(crate, fname, [s_in]) & mask
                assert nat == exp_bits, (fname, hex(in_bits), hex(nat), hex(exp_bits))
                assert mom == exp_bits, (fname, hex(in_bits), hex(mom), hex(exp_bits))
                if idx in (0, 1, 2, 3, 7, 8, 9):
                    mat = _mat_bits(fname, [s_in])
                    assert mat == exp_bits, (fname, hex(in_bits), hex(mat), hex(exp_bits))
            for in_bits in nan_domain_inputs:
                s_in = _s64(in_bits)
                nat = int(native_fn(s_in)) & mask
                mom = MicroopInterpreter().run(crate, fname, [s_in]) & mask
                mat = _mat_bits(fname, [s_in])
                assert math.isnan(struct.unpack("<d", struct.pack("<Q", nat))[0])
                assert math.isnan(struct.unpack("<d", struct.pack("<Q", mom))[0])
                assert math.isnan(struct.unpack("<d", struct.pack("<Q", mat))[0])
                assert mat == nat

        # Memory-form RIP/base+disp/SIB REX.X exact results.
        mem_expected = {
            "sqrtsd_mem_riprel": 0x4000000000000000,   # sqrt(4)=2
            "sqrtsd_mem_base_disp": 0x4008000000000000,  # sqrt(9)=3 via [rdi+8]
            "sqrtsd_mem_sib_rexx": 0x4008000000000000,   # sqrt(9)=3 via REX.X SIB
        }
        for fname, exp_bits in mem_expected.items():
            native_fn = getattr(lib, fname)
            native_fn.argtypes = []
            native_fn.restype = ctypes.c_int64
            nat = int(native_fn()) & mask
            mom = MicroopInterpreter().run(crate, fname, []) & mask
            mat = _mat_bits(fname, [])
            assert nat == mom == mat == exp_bits, (fname, hex(mom), hex(nat), hex(exp_bits))
        native_neg = lib.sqrtsd_mem_neg
        native_neg.argtypes = []
        native_neg.restype = ctypes.c_int64
        for bits in (
            int(native_neg()) & mask,
            MicroopInterpreter().run(crate, "sqrtsd_mem_neg", []) & mask,
            _mat_bits("sqrtsd_mem_neg", []),
        ):
            assert math.isnan(struct.unpack("<d", struct.pack("<Q", bits))[0]), hex(bits)

        # Flags preserved across SQRTSD (CMP flags survive FSQRT).
        flags_fn = lib.sqrtsd_flags_preserved
        flags_fn.argtypes = [ctypes.c_int64, ctypes.c_int64]
        flags_fn.restype = ctypes.c_int64
        for cmpv, bits_in, expected in (
            (5, 0x4010000000000000, 1),
            (6, 0x4010000000000000, 0),
            (4, 0x4010000000000000, 0),
            (5, 0xbff0000000000000, 1),  # NaN domain still flag-inert
        ):
            args = [cmpv, _s64(bits_in)]
            nat = int(flags_fn(*args))
            mom = MicroopInterpreter().run(crate, "sqrtsd_flags_preserved", args)
            mat = _mat_bits("sqrtsd_flags_preserved", args)
            assert nat == mom == mat == expected, (cmpv, hex(bits_in), nat, mom, mat)

    print("sqrtsd_sse2_lift_matrix_and_parity: PASS (reg/m64 + no-temp lowering + reject matrix + ET_REL/native/materialized parity)")


def test_maxsd_minsd_sse2_lift_matrix_and_parity() -> None:
    """A5b bounded ELF64 MAXSD/MINSD decoder: F2 [REX] 0F 5F/5D reg/m64
    forms, target-aware temp-XMM memory lowering, fail-closed matrix, and
    differential interpreter/native/materialized parity."""
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass, Target
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        if op.tag == "mem":
            return ("mem", op.value[0].cls, op.value[0].idx, op.value[1])
        return (op.tag, op.value)

    GPR = RegClass.GPR
    XMM = RegClass.XMM
    RET = (MicroopKind.RET, ())

    # 1. Register-direct exact shapes: MAXSD/MINSD, low/high XMM via REX.R/B,
    #    empty REX, mod=3 rm=4 is XMM4 (not SIB), dst==src accepted.
    reg_cases = (
        ("maxsd_rr", "f2 0f 5f c1 c3",
         [(MicroopKind.FMAX, (("reg", XMM, 0), ("reg", XMM, 1))), RET]),
        ("minsd_rr", "f2 0f 5d c1 c3",
         [(MicroopKind.FMIN, (("reg", XMM, 0), ("reg", XMM, 1))), RET]),
        ("maxsd_hi_r", "f2 44 0f 5f c1 c3",
         [(MicroopKind.FMAX, (("reg", XMM, 8), ("reg", XMM, 1))), RET]),
        ("maxsd_hi_rb", "f2 45 0f 5f c1 c3",
         [(MicroopKind.FMAX, (("reg", XMM, 8), ("reg", XMM, 9))), RET]),
        ("minsd_hi_b", "f2 41 0f 5d c1 c3",
         [(MicroopKind.FMIN, (("reg", XMM, 0), ("reg", XMM, 9))), RET]),
        ("maxsd_empty_rex", "f2 40 0f 5f c1 c3",
         [(MicroopKind.FMAX, (("reg", XMM, 0), ("reg", XMM, 1))), RET]),
        ("maxsd_rm4", "f2 0f 5f e0 c3",
         [(MicroopKind.FMAX, (("reg", XMM, 4), ("reg", XMM, 0))), RET]),
        ("minsd_self", "f2 0f 5d e4 c3",
         [(MicroopKind.FMIN, (("reg", XMM, 4), ("reg", XMM, 4))), RET]),
    )
    for name, hex_code, expected in reg_cases:
        fn = lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        got = [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]
        assert got == expected, (name, got, expected)

    # 2. Memory shapes: target-aware unused XMM temp (Windows volatile XMM0..5;
    #    SysV XMM0..15) with exact LOAD_R(8) -> MOVQ_TO_XMM(temp) -> FMAX/FMIN
    #    [dst, temp]. Used XMM0 -> temp XMM1; used XMM8 -> temp XMM0.
    def _suffix_mem(raw_hex: str, name: str, kind, dst_xmm: int, temp_xmm: int, mem_desc):
        fn = lift_function_bytes(name, bytes.fromhex(raw_hex), 0, {}, {}, {})
        ops = [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]
        assert ops[-4] == (
            MicroopKind.LOAD_R,
            (("reg", GPR, 18), mem_desc, ("imm", 8)),
        ), (name, ops)
        assert ops[-3] == (
            MicroopKind.MOVQ_TO_XMM, (("reg", XMM, temp_xmm), ("reg", GPR, 18)),
        ), (name, ops)
        assert ops[-2] == (
            kind, (("reg", XMM, dst_xmm), ("reg", XMM, temp_xmm)),
        ), (name, ops)
        assert ops[-1] == RET
        for mop in fn.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is XMM:
                    assert op.value.idx != 16, (name, "temp placeholder leaked", mop)
        return fn

    _suffix_mem("f2 0f 5f 07 c3", "maxsd_mem_base", MicroopKind.FMAX,
                0, 1, ("mem", GPR, 7, 0))
    _suffix_mem("f2 0f 5d 47 08 c3", "minsd_mem_disp8", MicroopKind.FMIN,
                0, 1, ("mem", GPR, 7, 8))
    _suffix_mem("f2 44 0f 5f 07 c3", "maxsd_mem_hi_dst", MicroopKind.FMAX,
                8, 0, ("mem", GPR, 7, 0))
    _suffix_mem("f2 41 0f 5d 00 c3", "minsd_mem_hi_base", MicroopKind.FMIN,
                0, 1, ("mem", GPR, 8, 0))
    _suffix_mem("f2 0f 5d 84 8f 78 56 34 12 c3", "minsd_mem_sib_disp32",
                MicroopKind.FMIN, 0, 1, ("mem", GPR, 16, 0))
    _suffix_mem("f2 42 0f 5f 04 4f c3", "maxsd_mem_rexx_sib", MicroopKind.FMAX,
                0, 1, ("mem", GPR, 16, 0))
    # REX.X ignored for memory operands without SIB (no synthesized index).
    _suffix_mem("f2 42 0f 5f 07 c3", "maxsd_mem_rexx_nosib", MicroopKind.FMAX,
                0, 1, ("mem", GPR, 7, 0))
    _suffix_mem("f2 42 0f 5d 47 08 c3", "minsd_mem_rexx_nosib_disp8",
                MicroopKind.FMIN, 0, 1, ("mem", GPR, 7, 8))

    # 3. Target-aware temp-XMM ABI policy for memory MAXSD/MINSD.
    def _fmov_self(n: int) -> bytes:
        modrm = 0xC0 | ((n & 7) << 3) | (n & 7)
        if n >= 8:
            return bytes((0xF2, 0x45, 0x0F, 0x10, modrm))
        return bytes((0xF2, 0x0F, 0x10, modrm))

    refs_0_4 = b"".join(_fmov_self(i) for i in range(5)) + bytes.fromhex(
        "f2 0f 5f 07 c3"  # maxsd xmm0, [rdi]
    )
    for kwargs in ({}, {"target": Target.X86_64Windows}):
        fn_win = lift_function_bytes(
            "win_maxsd_refs04", refs_0_4, 0, {}, {}, {}, **kwargs,
        )
        assert fn_win.microops[-2].kind is MicroopKind.FMAX
        assert [op.value.idx for op in fn_win.microops[-2].operands] == [0, 5]
        for mop in fn_win.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is XMM:
                    assert 0 <= op.value.idx <= 5, (op, mop)

    refs_0_5 = b"".join(_fmov_self(i) for i in range(6)) + bytes.fromhex(
        "f2 0f 5f 07 c3"
    )
    for kwargs in ({}, {"target": Target.X86_64Windows}):
        fn_fb = lift_function_bytes("win_maxsd_refs05", refs_0_5, 0, {}, {}, {}, **kwargs)
        fb_tail = fn_fb.microops[-6:]
        assert [m.kind for m in fb_tail] == [
            MicroopKind.MOVQ_FROM_XMM, MicroopKind.LOAD_R, MicroopKind.MOVQ_TO_XMM,
            MicroopKind.FMAX, MicroopKind.MOVQ_TO_XMM, MicroopKind.RET,
        ]
        assert fb_tail[0].operands[0].value.idx == 20
        assert fb_tail[0].operands[1].value.idx == 1
        assert [op.value.idx for op in fb_tail[3].operands] == [0, 1]
        assert fb_tail[4].operands[0].value.idx == 1
        assert fb_tail[4].operands[1].value.idx == 20
        for mop in fn_fb.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is XMM:
                    assert 0 <= op.value.idx <= 5, (op, mop)

    fn_sysv = lift_function_bytes(
        "sysv_maxsd_refs05", refs_0_5, 0, {}, {}, {}, target=Target.X86_64Linux,
    )
    assert [op.value.idx for op in fn_sysv.microops[-2].operands] == [0, 6]

    refs_6_15 = b"".join(_fmov_self(i) for i in range(6, 16)) + bytes.fromhex(
        "f2 0f 5d 07 c3"  # minsd xmm0, [rdi]
    )
    fn_hi = lift_function_bytes(
        "win_minsd_refs615", refs_6_15, 0, {}, {}, {},
        target=Target.X86_64Windows,
    )
    assert fn_hi.microops[-2].kind is MicroopKind.FMIN
    assert [op.value.idx for op in fn_hi.microops[-2].operands] == [0, 1]

    # 4. Fail-closed reject matrix: packed/single variants, duplicate/extra
    #    prefixes, REX ordering/W/X, truncation, unrelocated RIP, VEX/EVEX.
    rejected = (
        ("maxps_no_f2", "0f 5f c1 c3", "unsupported"),
        ("minps_no_f2", "0f 5d c1 c3", "unsupported"),
        ("maxpd_66", "66 0f 5f c1 c3", "unsupported"),
        ("minpd_66", "66 0f 5d c1 c3", "unsupported"),
        ("maxss_f3", "f3 0f 5f c1 c3", "unsupported"),
        ("minss_f3", "f3 0f 5d c1 c3", "unsupported"),
        ("maxsd_dup_f2", "f2 f2 0f 5f c1 c3", "duplicate mandatory F2"),
        ("minsd_triple_f2", "f2 f2 f2 0f 5d c1 c3", "duplicate mandatory F2"),
        ("maxsd_66_conflict", "f2 66 0f 5f c1 c3", "unsupported"),
        ("minsd_f3_conflict", "f2 f3 0f 5d c1 c3", "unsupported"),
        ("maxsd_lock", "f2 f0 0f 5f c1 c3", "unsupported"),
        ("minsd_cs", "f2 2e 0f 5d c1 c3", "unsupported"),
        ("maxsd_ds", "f2 26 0f 5f c1 c3", "unsupported"),
        ("minsd_es", "f2 36 0f 5d c1 c3", "unsupported"),
        ("maxsd_ss", "f2 3e 0f 5f c1 c3", "unsupported"),
        ("minsd_fs", "f2 64 0f 5d c1 c3", "unsupported"),
        ("maxsd_gs", "f2 65 0f 5f c1 c3", "unsupported"),
        ("minsd_addr", "f2 67 0f 5d c1 c3", "unsupported"),
        ("maxsd_66_f2_conflict", "66 f2 0f 5f c1 c3", "unsupported"),
        ("rex_before_f2", "48 f2 0f 5d c1 c3", "unsupported"),
        ("dup_rex", "f2 48 48 0f 5f c1 c3", "unsupported"),
        ("maxsd_rexw_reg", "f2 48 0f 5f c1 c3", "REX.W"),
        ("minsd_rexw_mem", "f2 48 0f 5d 07 c3", "REX.W"),
        ("maxsd_rexx_reg", "f2 42 0f 5f c1 c3", "REX.X"),
        ("minsd_rexx_reg", "f2 42 0f 5d c0 c3", "REX.X"),
        ("maxsd_trunc_prefix", "f2", "truncated"),
        ("minsd_trunc_0f", "f2 0f", "unsupported"),
        ("maxsd_trunc_modrm", "f2 0f 5f", "truncated"),
        ("minsd_trunc_modrm", "f2 0f 5d", "truncated"),
        ("maxsd_trunc_disp8", "f2 0f 5f 47", "truncated"),
        ("minsd_trunc_disp32", "f2 0f 5d 87 00 00", "truncated"),
        ("maxsd_trunc_sib", "f2 0f 5f 04", "truncated"),
        ("minsd_trunc_sib_disp8", "f2 0f 5d 44", "truncated"),
        ("maxsd_trunc_sib_base5", "f2 0f 5f 04 25 00 00", "truncated"),
        ("minsd_trunc_riprel", "f2 0f 5d 05 00", "truncated"),
        ("maxsd_trunc_sib_disp32", "f2 0f 5f 84 8f 00", "truncated"),
        ("maxsd_unreloc_riprel", "f2 0f 5f 05 00 00 00 00 c3",
         "RIP-relative memory operand has no data relocation"),
        ("minsd_unreloc_riprel", "f2 0f 5d 05 00 00 00 00 c3",
         "RIP-relative memory operand has no data relocation"),
        ("maxsd_vex", "c5 f2 5f c1 c3", "unsupported"),
        ("minsd_evex", "62 f2 5d c1 c3", "unsupported"),
    )
    for name, hex_code, needle in rejected:
        try:
            lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        except ElfLiftError as exc:
            msg = str(exc)
            assert needle in msg, (name, msg)
        else:
            raise AssertionError(f"{name}: expected fail-closed ElfLiftError")

    # 5. Differential ET_REL fixture: reg/dst!=src/high-XMM/memory RIP/
    #    base+disp/SIB REX.X/flags vs native .so and materialized ELF64.
    if not shutil.which("gcc"):
        raise unittest.SkipTest("gcc required for MAXSD/MINSD ELF fixture")
    src = r"""
.intel_syntax noprefix
.section .rodata
.align 8
d_b: .quad 0x4008000000000000
d_nan: .quad 0x7ff0000000000001
d_arr: .quad 0x4010000000000000, 0x3ff0000000000000, 0x4000000000000000
.text
.globl fmax_reg_bits
.type fmax_reg_bits,@function
fmax_reg_bits:
  movq xmm0, rdi
  movq xmm8, rsi
  maxsd xmm0, xmm8
  movq rax, xmm0
  ret
.size fmax_reg_bits,.-fmax_reg_bits
.globl fmin_reg_bits
.type fmin_reg_bits,@function
fmin_reg_bits:
  movq xmm15, rdi
  movq xmm8, rsi
  minsd xmm15, xmm8
  movq rax, xmm15
  ret
.size fmin_reg_bits,.-fmin_reg_bits
.globl fmax_mem_riprel_bits
.type fmax_mem_riprel_bits,@function
fmax_mem_riprel_bits:
  movq xmm0, rdi
  maxsd xmm0, QWORD PTR [rip + d_b]
  movq rax, xmm0
  ret
.size fmax_mem_riprel_bits,.-fmax_mem_riprel_bits
.globl fmin_mem_riprel_bits
.type fmin_mem_riprel_bits,@function
fmin_mem_riprel_bits:
  movq xmm1, rdi
  minsd xmm1, QWORD PTR [rip + d_b]
  movq rax, xmm1
  ret
.size fmin_mem_riprel_bits,.-fmin_mem_riprel_bits
.globl fmax_mem_nan_src_bits
.type fmax_mem_nan_src_bits,@function
fmax_mem_nan_src_bits:
  movq xmm0, rdi
  maxsd xmm0, QWORD PTR [rip + d_nan]
  movq rax, xmm0
  ret
.size fmax_mem_nan_src_bits,.-fmax_mem_nan_src_bits
.globl fmax_mem_base_disp_bits
.type fmax_mem_base_disp_bits,@function
fmax_mem_base_disp_bits:
  lea rdx, [rip + d_arr]
  movq xmm0, rdi
  maxsd xmm0, QWORD PTR [rdx + 8]
  movq rax, xmm0
  ret
.size fmax_mem_base_disp_bits,.-fmax_mem_base_disp_bits
.globl fmin_mem_sib_rexx_bits
.type fmin_mem_sib_rexx_bits,@function
fmin_mem_sib_rexx_bits:
  lea rdx, [rip + d_arr]
  mov r8, 2
  movq xmm8, rdi
  minsd xmm8, QWORD PTR [rdx + r8*8]
  movq rax, xmm8
  ret
.size fmin_mem_sib_rexx_bits,.-fmin_mem_sib_rexx_bits
.globl fmax_flags_preserved
.type fmax_flags_preserved,@function
fmax_flags_preserved:
  cmp rdi, 5
  movq xmm0, rsi
  movq xmm1, rdx
  maxsd xmm0, xmm1
  sete al
  movzx eax, al
  ret
.size fmax_flags_preserved,.-fmax_flags_preserved
.globl fmin_flags_preserved
.type fmin_flags_preserved,@function
fmin_flags_preserved:
  cmp rdi, 5
  movq xmm0, rsi
  movq xmm1, rdx
  minsd xmm0, xmm1
  sete al
  movzx eax, al
  ret
.size fmin_flags_preserved,.-fmin_flags_preserved
.section .note.GNU-stack,"",@progbits
"""
    mask = (1 << 64) - 1

    def _s64(v: int) -> int:
        v &= mask
        return v - (1 << 64) if v >= (1 << 63) else v

    pos0 = 0x0000000000000000
    neg0 = 0x8000000000000000
    pos1 = 0x3ff0000000000000
    pos2 = 0x4000000000000000
    pos3 = 0x4008000000000000
    pos4 = 0x4010000000000000
    neg2 = 0xc000000000000000
    qnan = 0x7ff8000000000001
    snan = 0x7ff0000000000001
    neg_qnan = 0xfff8000012345678

    # (a, b, fmax expected, fmin expected) exact selection with source1=dsrc,
    # source2=src: FMAX picks a iff a>b, FMIN picks a iff a<b, otherwise b.
    pair_cases = (
        (pos2, pos3, pos3, pos2),
        (pos3, pos2, pos3, pos2),
        (pos2, pos2, pos2, pos2),
        (pos0, neg0, neg0, neg0),       # +0/-0 tie selects source2 exact bits
        (neg0, pos0, pos0, pos0),       # -0/+0 tie selects source2 exact bits
        (neg2, pos2, pos2, neg2),
        (pos2, neg2, pos2, neg2),
        (pos2, qnan, qnan, qnan),       # NaN source2 selected verbatim
        (qnan, pos2, pos2, pos2),       # NaN source1 -> source2
        (pos2, snan, snan, snan),       # sNaN source2 exact bits, no quieting
        (snan, pos2, pos2, pos2),       # sNaN source1 -> source2
        (neg_qnan, pos1, pos1, pos1),
        (pos1, neg_qnan, neg_qnan, neg_qnan),
    )
    with tempfile.TemporaryDirectory(prefix="mom_maxsd_minsd_") as td:
        root = pathlib.Path(td)
        asm_s = root / "maxsd_minsd.s"
        asm_o = root / "maxsd_minsd.o"
        asm_so = root / "maxsd_minsd.so"
        asm_s.write_text(src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="maxsd_minsd_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        expected_funcs = (
            "fmax_reg_bits", "fmin_reg_bits", "fmax_mem_riprel_bits",
            "fmin_mem_riprel_bits", "fmax_mem_nan_src_bits",
            "fmax_mem_base_disp_bits", "fmin_mem_sib_rexx_bits",
            "fmax_flags_preserved", "fmin_flags_preserved",
        )
        assert set(expected_funcs).issubset(funcs), (set(expected_funcs), set(funcs))
        for fn in crate.modules[0].functions:
            for mop in fn.microops:
                for op in mop.operands:
                    if op.tag == "reg" and op.value.cls is XMM:
                        assert op.value.idx != 16, (fn.name, mop)
            if "_mem_" in fn.name:
                kinds = [m.kind for m in fn.microops]
                assert any(
                    kinds[i] is MicroopKind.LOAD_R
                    and kinds[i + 1] is MicroopKind.MOVQ_TO_XMM
                    and kinds[i + 2] in (MicroopKind.FMAX, MicroopKind.FMIN)
                    for i in range(len(kinds) - 2)
                ), fn.name
        assert any(
            m.kind is MicroopKind.LOAD_R and len(m.operands) == 3
            and m.operands[2].tag == "imm" and m.operands[2].value == 8
            for fn in crate.modules[0].functions for m in fn.microops
        )

        lib = ctypes.CDLL(str(asm_so))

        def _mat(fname, args):
            elf = materialize_crate_to_elf64(crate, fname, args)
            exe = root / f"mat_{fname}_{len(args)}_{abs(hash(tuple(args))) & 0xffff}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, proc.stderr)
            return struct.unpack("<q", proc.stdout)[0] & mask

        for fname, exp_idx in (("fmax_reg_bits", 2), ("fmin_reg_bits", 3)):
            native_fn = getattr(lib, fname)
            native_fn.argtypes = [ctypes.c_int64, ctypes.c_int64]
            native_fn.restype = ctypes.c_int64
            for idx, pair in enumerate(pair_cases):
                a, b = pair[0], pair[1]
                exp_bits = pair[exp_idx]
                args = [_s64(a), _s64(b)]
                nat = int(native_fn(*args)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp_bits, (fname, hex(a), hex(b), hex(nat), hex(exp_bits))
                assert mom == exp_bits, (fname, hex(a), hex(b), hex(mom), hex(exp_bits))
                if idx in (0, 1, 3, 4, 7, 8, 9, 10, 12):
                    assert _mat(fname, args) == exp_bits, (fname, hex(a), hex(b))

        # Memory forms: source1 = argument bits, source2 = .rodata constant
        # (d_b=3.0, arr[1]=1.0, arr[2]=2.0 via REX.X SIB).
        mem_cases = {
            "fmax_mem_riprel_bits": (
                (pos2, pos3), (pos3, pos3), (pos4, pos4),
                (neg2, pos3), (qnan, pos3), (snan, pos3),
            ),
            "fmin_mem_riprel_bits": (
                (pos2, pos2), (pos3, pos3), (pos4, pos3),
                (neg2, neg2), (qnan, pos3), (snan, pos3),
            ),
            "fmax_mem_nan_src_bits": ((pos2, snan), (pos4, snan), (qnan, snan)),
            "fmax_mem_base_disp_bits": (
                (pos0, pos1), (pos1, pos1), (pos2, pos2),
                (qnan, pos1), (snan, pos1),
            ),
            "fmin_mem_sib_rexx_bits": (
                (pos1, pos1), (pos2, pos2), (pos3, pos2),
                (qnan, pos2), (snan, pos2),
            ),
        }
        for fname, cases in mem_cases.items():
            native_fn = getattr(lib, fname)
            native_fn.argtypes = [ctypes.c_int64]
            native_fn.restype = ctypes.c_int64
            for idx, (a, exp_bits) in enumerate(cases):
                args = [_s64(a)]
                nat = int(native_fn(*args)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp_bits, (fname, hex(a), hex(nat), hex(exp_bits))
                assert mom == exp_bits, (fname, hex(a), hex(mom), hex(exp_bits))
                if idx in (0, min(4, len(cases) - 1)):
                    assert _mat(fname, args) == exp_bits, (fname, hex(a))

        # Flags preserved across FMAX/FMIN (CMP flags survive).
        for fname in ("fmax_flags_preserved", "fmin_flags_preserved"):
            native_fn = getattr(lib, fname)
            native_fn.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
            native_fn.restype = ctypes.c_int64
            for cmpv, a, b, expected in (
                (5, pos2, pos3, 1),
                (6, pos2, pos3, 0),
                (4, pos2, pos3, 0),
                (5, qnan, snan, 1),  # NaN selection still flag-inert
            ):
                args = [cmpv, _s64(a), _s64(b)]
                nat = int(native_fn(*args))
                mom = MicroopInterpreter().run(crate, fname, args)
                mat = _mat(fname, args)
                assert nat == mom == mat == expected, (fname, cmpv, hex(a), hex(b), nat, mom, mat, expected)

    print("maxsd_minsd_sse2_lift_matrix_and_parity: PASS (reg/m64 + temp-XMM ABI + reject matrix + ET_REL/native/materialized parity)")


def test_movaps_movapd_sse2_lift_matrix_and_parity() -> None:
    """A6 reg-direct MOVAPS/MOVAPD (0F 28 / 66 0F 28, mod=3) -> scalar FMOV.

    Closed-subset soundness invariant: MOVAPS/MOVAPD are 128-bit copies, but
    this lowering models only XMM low-64 bits because the self-contained MOM
    scalar-f64 harness cannot read, store, or observe XMM bits [127:64]. Any
    future 128-bit access or external Win64 ABI boundary requires a full-width
    XMM move/state operation; tests below compare low-64 bits/flags only.
    """
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        return (op.tag, op.value)

    GPR = RegClass.GPR
    XMM = RegClass.XMM
    RET = (MicroopKind.RET, ())

    # 1. Exact register-direct shapes: MOVAPS/MOVAPD, low/high XMM via REX.R/B,
    #    empty REX, mod=3 rm=4 is XMM4 (not SIB), dst==src and dst!=src.
    accepted = (
        ("movaps_rr", "0f 28 c1 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 0), ("reg", XMM, 1))), RET]),
        ("movapd_rr", "66 0f 28 c1 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 0), ("reg", XMM, 1))), RET]),
        ("movaps_rm4", "0f 28 e0 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 4), ("reg", XMM, 0))), RET]),
        ("movapd_self_rm4", "66 0f 28 e4 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 4), ("reg", XMM, 4))), RET]),
        ("movaps_self", "0f 28 c0 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 0), ("reg", XMM, 0))), RET]),
        ("movaps_hi_r", "44 0f 28 c1 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 8), ("reg", XMM, 1))), RET]),
        ("movapd_hi_rb", "66 45 0f 28 c1 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 8), ("reg", XMM, 9))), RET]),
        ("movaps_hi_b", "41 0f 28 c1 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 0), ("reg", XMM, 9))), RET]),
        ("movaps_empty_rex", "40 0f 28 c1 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 0), ("reg", XMM, 1))), RET]),
        ("movapd_empty_rex", "66 40 0f 28 c1 c3",
         [(MicroopKind.FMOV, (("reg", XMM, 0), ("reg", XMM, 1))), RET]),
    )
    for name, hex_code, expected in accepted:
        fn = lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        got = [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]
        assert got == expected, (name, got, expected)
        assert all(
            op.value.idx != 16
            for mop in fn.microops for op in mop.operands
            if op.tag == "reg" and op.value.cls is XMM
        )

    # 2. Fail-closed reject matrix: memory forms, 0x29 store, F2/F3/F0/other
    #    legacy prefixes, duplicate/conflicting prefixes, REX.W/X/order/dup,
    #    truncation, VEX/EVEX.
    rejected = (
        ("movaps_mem_base", "0f 28 00 c3", "memory operand"),
        ("movapd_mem_base", "66 0f 28 00 c3", "memory operand"),
        ("movaps_mem_disp8", "0f 28 47 08 c3", "memory operand"),
        ("movapd_mem_riprel", "66 0f 28 05 00 00 00 00 c3", "memory operand"),
        ("movaps_store_0x29", "0f 29 c1 c3", "unsupported"),
        ("movapd_store_0x29", "66 0f 29 c1 c3", "unsupported"),
        ("f2_movaps", "f2 0f 28 c1 c3", "unsupported"),
        ("f2_movapd", "f2 66 0f 28 c1 c3", "unsupported"),
        ("f3_movaps", "f3 0f 28 c1 c3", "unsupported"),
        ("f3_movapd", "f3 66 0f 28 c1 c3", "unsupported"),
        ("f0_movaps", "f0 0f 28 c1 c3", "unsupported"),
        ("f0_movapd", "66 f0 0f 28 c1 c3", "unsupported"),
        ("fs_movaps", "64 0f 28 c1 c3", "unsupported"),
        ("gs_movapd", "65 66 0f 28 c1 c3", "unsupported"),
        ("cs_movaps", "2e 0f 28 c1 c3", "unsupported"),
        ("ds_movaps", "26 0f 28 c1 c3", "unsupported"),
        ("es_movaps", "36 0f 28 c1 c3", "unsupported"),
        ("ss_movaps", "3e 0f 28 c1 c3", "unsupported"),
        ("addr_movaps", "67 0f 28 c1 c3", "unsupported"),
        ("dup_66_movapd", "66 66 0f 28 c1 c3", "duplicate mandatory 66"),
        ("triple_66_movapd", "66 66 66 0f 28 c1 c3", "duplicate mandatory 66"),
        ("conflict_66_f2", "66 f2 0f 28 c1 c3", "unsupported"),
        ("conflict_f2_66", "f2 66 0f 28 c1 c3", "unsupported"),
        ("rexw_movaps", "48 0f 28 c1 c3", "REX.W"),
        ("rexw_movapd", "66 48 0f 28 c1 c3", "REX.W"),
        ("rexx_movaps", "42 0f 28 c1 c3", "REX.X"),
        ("rexx_movapd", "66 42 0f 28 c1 c3", "REX.X"),
        ("rex_before_prefix", "48 66 0f 28 c1 c3", "unsupported"),
        ("dup_rex", "66 48 48 0f 28 c1 c3", "unsupported"),
        ("trunc_prefix", "66", "truncated"),
        ("trunc_0f", "0f", "truncated"),
        ("trunc_modrm_movaps", "0f 28", "truncated"),
        ("trunc_modrm_movapd", "66 0f 28", "truncated"),
        ("trunc_66_0f", "66 0f", "unsupported"),
        ("vex_movaps", "c5 f8 28 c1 c3", "unsupported"),
        ("evex_movapd", "62 f1 7c 48 28 c1 c3", "unsupported"),
    )
    for name, hex_code, needle in rejected:
        try:
            lift_function_bytes(name, bytes.fromhex(hex_code), 0, {}, {}, {})
        except ElfLiftError as exc:
            msg = str(exc)
            assert needle in msg, (name, msg)
        else:
            raise AssertionError(f"{name}: expected fail-closed ElfLiftError")

    # 3. Differential ET_REL fixture + native .so + materialized ELF64:
    #    bitwise-exact low-64 copy (including NaN/sign/subnormal patterns) and
    #    RFLAGS preservation; upper [127:64] is intentionally unobserved under
    #    the closed scalar-FMOV soundness boundary.
    if not shutil.which("gcc"):
        raise unittest.SkipTest("gcc required for MOVAPS/MOVAPD ELF fixture")
    src = r"""
.intel_syntax noprefix
.text
.globl movaps_reg_bits
.type movaps_reg_bits,@function
movaps_reg_bits:
  movq xmm8, rdi
  movaps xmm15, xmm8
  movq rax, xmm15
  ret
.size movaps_reg_bits,.-movaps_reg_bits
.globl movapd_reg_bits
.type movapd_reg_bits,@function
movapd_reg_bits:
  movq xmm1, rdi
  movapd xmm8, xmm1
  movq rax, xmm8
  ret
.size movapd_reg_bits,.-movapd_reg_bits
.globl movaps_self_bits
.type movaps_self_bits,@function
movaps_self_bits:
  movq xmm0, rdi
  movaps xmm0, xmm0
  movq rax, xmm0
  ret
.size movaps_self_bits,.-movaps_self_bits
.globl movaps_flags_preserved
.type movaps_flags_preserved,@function
movaps_flags_preserved:
  cmp rdi, 5
  movq xmm1, rsi
  movaps xmm0, xmm1
  movapd xmm2, xmm0
  sete al
  movzx eax, al
  ret
.size movaps_flags_preserved,.-movaps_flags_preserved
.section .note.GNU-stack,"",@progbits
"""
    mask = (1 << 64) - 1

    def _s64(v: int) -> int:
        v &= mask
        return v - (1 << 64) if v >= (1 << 63) else v

    bit_cases = (
        0x0000000000000000,
        0x0000000000000001,
        0x8000000000000000,
        0xbff0000000000000,
        0x7ff8000000000001,
        0x7ff0000000000001,
        0xfff8000012345678,
        0x123456789abcdef0,
    )
    with tempfile.TemporaryDirectory(prefix="mom_movaps_movapd_") as td:
        root = pathlib.Path(td)
        asm_s = root / "movap.s"
        asm_o = root / "movap.o"
        asm_so = root / "movap.so"
        asm_s.write_text(src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="movaps_movapd_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        for fname in (
            "movaps_reg_bits", "movapd_reg_bits", "movaps_self_bits",
            "movaps_flags_preserved",
        ):
            assert fname in funcs, fname
        for fn in crate.modules[0].functions:
            for mop in fn.microops:
                for op in mop.operands:
                    if op.tag == "reg" and op.value.cls is XMM:
                        assert op.value.idx != 16, (fn.name, mop)
        for fname in ("movaps_reg_bits", "movapd_reg_bits", "movaps_self_bits"):
            kinds = [m.kind for m in funcs[fname].microops]
            assert MicroopKind.FMOV in kinds, (fname, kinds)
            assert all(m.kind is not MicroopKind.LOAD_R for m in funcs[fname].microops)

        lib = ctypes.CDLL(str(asm_so))

        def _mat_bits(fname, args):
            elf = materialize_crate_to_elf64(crate, fname, args)
            exe = root / f"mat_{fname}_{len(args)}_{abs(hash(tuple(args))) & 0xffff}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, proc.stderr)
            return struct.unpack("<q", proc.stdout)[0] & mask

        for fname in ("movaps_reg_bits", "movapd_reg_bits", "movaps_self_bits"):
            native_fn = getattr(lib, fname)
            native_fn.argtypes = [ctypes.c_int64]
            native_fn.restype = ctypes.c_int64
            for idx, bits in enumerate(bit_cases):
                s_in = _s64(bits)
                nat = int(native_fn(s_in)) & mask
                mom = MicroopInterpreter().run(crate, fname, [s_in]) & mask
                assert nat == bits, (fname, hex(bits), hex(nat))
                assert mom == bits, (fname, hex(bits), hex(mom))
                if idx in (0, 1, 3, 4, 5, 6, 7):
                    assert _mat_bits(fname, [s_in]) == bits, (fname, hex(bits))

        flags_fn = lib.movaps_flags_preserved
        flags_fn.argtypes = [ctypes.c_int64, ctypes.c_int64]
        flags_fn.restype = ctypes.c_int64
        for cmpv, bits, expected in (
            (5, 0x4010000000000000, 1),
            (6, 0x4010000000000000, 0),
            (4, 0x4010000000000000, 0),
            (5, 0x7ff0000000000001, 1),
        ):
            args = [cmpv, _s64(bits)]
            nat = int(flags_fn(*args))
            mom = MicroopInterpreter().run(crate, "movaps_flags_preserved", args)
            mat = _mat_bits("movaps_flags_preserved", args)
            assert nat == mom == mat == expected, (cmpv, hex(bits), nat, mom, mat, expected)

    print("movaps_movapd_sse2_lift_matrix_and_parity: PASS (reg-direct FMOV + reject matrix + ET_REL/native/materialized low-64 parity; closed-subset upper lane boundary)")


def test_win64_gpr20_xmm_spill_fallback_and_branches() -> None:
    """A6b Win64-only GPR20 volatile-XMM spill fallback.

    Closed scalar-harness soundness boundary: save/restore uses MOVQ low-64
    only via dedicated GPR20 scratch+96 and volatile tmp_x XMM0..5; XMM bits
    [127:64] are unobservable under the supported scalar-f64 MOM subset, and
    XMM6..15/red-zone are never used for spills. System V all-XMM exhaustion
    remains fail-closed.
    """
    from mantle_primitives.self_compiler.mom.elf_lifter import (
        _XMM_TEMP_PLACEHOLDER, _resolve_xmm_temp_placeholders,
    )
    from mantle_primitives.self_compiler.mom.microop import (
        Microop, MicroopCrate, MicroopKind, MicroopModule, Operand, PhysReg,
        RegClass, Target,
    )
    from mantle_primitives.self_compiler.mom.pe_lifter import (
        build_minimal_pe32plus, lift_pe32plus_to_mom, run_lifted_pe_function,
    )
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    GPR = RegClass.GPR
    XMM = RegClass.XMM

    def _fmov_self(n: int) -> bytes:
        modrm = 0xC0 | ((n & 7) << 3) | (n & 7)
        if n >= 8:
            return bytes((0xF2, 0x45, 0x0F, 0x10, modrm))
        return bytes((0xF2, 0x0F, 0x10, modrm))

    refs = b"".join(_fmov_self(i) for i in range(6))

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        if op.tag == "mem":
            return ("mem", op.value[0].cls, op.value[0].idx, op.value[1])
        return (op.tag, op.value)

    # 1. Win64 fallback shape for every memory-temp form when XMM0..5 are all
    #    referenced: save XMM tmp_x via GPR20 -> LOAD_R(8) -> MOVQ_TO_XMM ->
    #    FOP/FCVT_F2I -> restore XMM tmp_x via GPR20 -> RET.
    forms = (
        ("addsd", "f2 0f 58 07 c3", MicroopKind.FADD, 1, ("xmm", 0)),
        ("subsd", "f2 0f 5c 07 c3", MicroopKind.FSUB, 1, ("xmm", 0)),
        ("mulsd", "f2 0f 59 07 c3", MicroopKind.FMUL, 1, ("xmm", 0)),
        ("divsd", "f2 0f 5e 07 c3", MicroopKind.FDIV, 1, ("xmm", 0)),
        ("maxsd", "f2 0f 5f 07 c3", MicroopKind.FMAX, 1, ("xmm", 0)),
        ("minsd", "f2 0f 5d 07 c3", MicroopKind.FMIN, 1, ("xmm", 0)),
        ("ucomisd", "66 0f 2e 07 c3", MicroopKind.FCMP, 1, ("xmm", 0)),
        ("cvttsd2si", "f2 48 0f 2c 07 c3", MicroopKind.FCVT_F2I, 0, ("gpr", 0)),
        ("addsd_xmm1_dst", "f2 0f 58 0f c3", MicroopKind.FADD, 0, ("xmm", 1)),
        ("addsd_hi_dst", "f2 44 0f 58 07 c3", MicroopKind.FADD, 0, ("xmm", 8)),
    )
    for name, hex_op, fop_kind, exp_tmp, dst in forms:
        code = refs + bytes.fromhex(hex_op)
        fn = lift_function_bytes(
            f"win_fb_{name}", code, 0, {}, {}, {}, target=Target.X86_64Windows,
        )
        tail = fn.microops[-6:]
        assert [m.kind for m in tail] == [
            MicroopKind.MOVQ_FROM_XMM, MicroopKind.LOAD_R, MicroopKind.MOVQ_TO_XMM,
            fop_kind, MicroopKind.MOVQ_TO_XMM, MicroopKind.RET,
        ], (name, [(m.kind, tuple(_norm(o) for o in m.operands)) for m in fn.microops])
        assert tuple(_norm(o) for o in tail[0].operands) == (
            ("reg", GPR, 20), ("reg", XMM, exp_tmp),
        ), (name, tail[0])
        assert tuple(_norm(o) for o in tail[1].operands) == (
            ("reg", GPR, 18), ("mem", GPR, 7, 0), ("imm", 8),
        ), (name, tail[1])
        assert tuple(_norm(o) for o in tail[2].operands) == (
            ("reg", XMM, exp_tmp), ("reg", GPR, 18),
        ), (name, tail[2])
        if dst[0] == "xmm":
            assert tuple(_norm(o) for o in tail[3].operands) == (
                ("reg", XMM, dst[1]), ("reg", XMM, exp_tmp),
            ), (name, tail[3])
        else:
            assert tuple(_norm(o) for o in tail[3].operands) == (
                ("reg", GPR, dst[1]), ("reg", XMM, exp_tmp),
            ), (name, tail[3])
        assert tuple(_norm(o) for o in tail[4].operands) == (
            ("reg", XMM, exp_tmp), ("reg", GPR, 20),
        ), (name, tail[4])
        # No nonvolatile XMM temp and no GPR21/-1/17/19 in fallback spill ops.
        for mop in tail[:5]:
            virtual = {
                op.value.idx for op in mop.operands
                if op.tag == "reg" and op.value.cls is GPR and op.value.idx >= 16
            }
            assert len(virtual) <= 2, (name, mop, virtual)
            assert 21 not in virtual, (name, mop)
            if mop.kind in (MicroopKind.MOVQ_FROM_XMM, MicroopKind.MOVQ_TO_XMM):
                assert all(op.tag != "mem" for op in mop.operands)
                assert not any(
                    op.tag == "reg" and op.value.cls is XMM and 6 <= op.value.idx <= 15
                    for op in mop.operands
                ), (name, mop)
        # Only explicit architectural dst may be XMM6..15 in whole function.
        if dst[0] == "xmm" and dst[1] >= 6:
            assert dst[1] == 8
        else:
            assert all(
                not (op.tag == "reg" and op.value.cls is XMM and op.value.idx >= 6)
                for mop in fn.microops for op in mop.operands
            )

    # SIB/address-calc memory form: GPR16 holds the computed address across
    # fallback save/load; spill remains GPR20/GPR18-only.
    sib_code = refs + bytes.fromhex("f2 0f 58 44 8f 08 c3")  # addsd xmm0,[rdi+rcx*4+8]
    fn_sib = lift_function_bytes(
        "win_fb_sib", sib_code, 0, {}, {}, {}, target=Target.X86_64Windows,
    )
    tail = fn_sib.microops[-6:]
    assert [m.kind for m in tail] == [
        MicroopKind.MOVQ_FROM_XMM, MicroopKind.LOAD_R, MicroopKind.MOVQ_TO_XMM,
        MicroopKind.FADD, MicroopKind.MOVQ_TO_XMM, MicroopKind.RET,
    ]
    assert tuple(_norm(o) for o in tail[1].operands) == (
        ("reg", GPR, 18), ("mem", GPR, 16, 0), ("imm", 8),
    )

    # SysV all-16-XMM exhaustion remains fail-closed.
    all16 = b"".join(_fmov_self(i) for i in range(16)) + bytes.fromhex("f2 0f 58 07 c3")
    try:
        lift_function_bytes(
            "sysv_all16_flush", all16, 0, {}, {}, {},
            target=Target.X86_64Linux,
        )
    except ElfLiftError as exc:
        assert "no unused XMM register" in str(exc), str(exc)
    else:
        raise AssertionError("SysV all-XMM exhaustion must remain fail-closed")

    # 2. Branch/off_to_mop remap + execution: branch targets fallback
    #    instruction start, which must include the inserted GPR20 save mop;
    #    XMM1 sentinel must restore after memory op and return unchanged.
    def _crate_for(fn):
        return MicroopCrate(
            name=fn.name, target=Target.X86_64Windows,
            modules=[MicroopModule(name="m", functions=[fn])],
        )

    # RCX (Win64 arg0) -> XMM1 sentinel; refs XMM0,2,3,4,5; jmp rel8 0 to the
    # fallback instruction at offset 27; addsd xmm0,[rsp+8]; branch to ret;
    # movq rax,xmm1; ret.
    branch_code = bytearray()
    branch_code += bytes.fromhex("66 48 0f 6e c9")  # movq xmm1, rcx (offset 0..5)
    branch_code += b"".join(_fmov_self(i) for i in (0, 2, 3, 4, 5))  # offsets 5..25
    jmp1_off = len(branch_code)
    branch_code += bytes.fromhex("eb 00")  # jmp to fallback instruction start
    fb_off = len(branch_code)
    branch_code += bytes.fromhex("f2 0f 58 44 24 08")  # addsd xmm0,[rsp+8] fallback
    jmp2_off = len(branch_code)
    branch_code += bytes.fromhex("eb 00")  # jmp to ret
    ret_off = len(branch_code)
    branch_code += bytes.fromhex("66 48 0f 7e c8")  # movq rax,xmm1
    branch_code += bytes.fromhex("c3")
    fn_branch = lift_function_bytes(
        "win_fb_branch", bytes(branch_code), 0, {}, {}, {},
        target=Target.X86_64Windows,
    )
    kinds = [m.kind for m in fn_branch.microops]
    # JMP rel8 lowers to BR.
    br_indices = [i for i, m in enumerate(fn_branch.microops) if m.kind is MicroopKind.BR]
    assert len(br_indices) == 2, (kinds, br_indices)
    save_idx = next(
        i for i, m in enumerate(fn_branch.microops)
        if m.kind is MicroopKind.MOVQ_FROM_XMM and m.operands[0].value.idx == 20
    )
    # First branch targets fallback start -> save mop; second targets ret.
    assert fn_branch.microops[br_indices[0]].operands[0].value == save_idx, (
        fn_branch.microops[br_indices[0]], save_idx,
    )
    movq_ret_idx = next(
        i for i, m in enumerate(fn_branch.microops)
        if m.kind is MicroopKind.MOVQ_FROM_XMM
        and m.operands[0].value.cls is GPR and m.operands[0].value.idx == 0
        and m.operands[1].value.cls is XMM and m.operands[1].value.idx == 1
    )
    assert fn_branch.microops[br_indices[1]].operands[0].value == movq_ret_idx, (
        fn_branch.microops[br_indices[1]], movq_ret_idx,
    )
    crate_branch = _crate_for(fn_branch)
    mask = (1 << 64) - 1
    for bits in (
        0x0000000000000000,
        0x3ff0000000000000,
        0xbff0000000000000,
        0x7ff8000000000001,
        0xfff0000012345678,
    ):
        s_in = bits - (1 << 64) if bits >= (1 << 63) else bits
        got = run_lifted_pe_function(crate_branch, "win_fb_branch", [s_in]) & mask
        assert got == bits, (hex(bits), hex(got))

    # 2b. Native materialization executes the GPR20 spill sequence (absolute
    #     scratch+96 slot, no stack/red-zone spill traffic). Function uses RDI
    #     for SysV materializer args, contains XMM0/2/3/4/5 refs + XMM1 sentinel
    #     (then addsd memory fallback and movq rax,xmm1) and returns bits intact.
    nat_code = (
        bytes.fromhex("66 48 0f 6e cf")  # movq xmm1, rdi
        + b"".join(_fmov_self(i) for i in (0, 2, 3, 4, 5))
        + bytes.fromhex("f2 0f 58 44 24 08")  # addsd xmm0,[rsp+8]
        + bytes.fromhex("66 48 0f 7e c8")     # movq rax, xmm1
        + bytes.fromhex("c3")
    )
    fn_nat = lift_function_bytes(
        "win_fb_native", nat_code, 0, {}, {}, {},
        target=Target.X86_64Windows,
    )
    crate_nat = MicroopCrate(
        name="win_fb_native", target=Target.X86_64Linux,
        modules=[MicroopModule(name="m", functions=[fn_nat])],
    )
    with tempfile.TemporaryDirectory(prefix="mom_gpr20_native_") as td:
        root = pathlib.Path(td)
        for idx, bits in enumerate((
            0x0000000000000000,
            0x3ff0000000000000,
            0xbff0000000000000,
            0x7ff8000000000001,
            0xfff0000012345678,
        )):
            s_in = bits - (1 << 64) if bits >= (1 << 63) else bits
            elf = materialize_crate_to_elf64(crate_nat, "win_fb_native", [s_in])
            exe = root / f"win_fb_native_{idx}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (hex(bits), proc.stderr)
            got = struct.unpack("<q", proc.stdout)[0] & mask
            assert got == bits, (hex(bits), hex(got))

    # 3. FCMP/UCOMISD flags observed after GPR20 restore: function refs
    #    XMM0..5, compares xmm0 (RCX bits) vs zero stack shadow [rsp+8], then
    #    seta; restore of tmp_x=XMM1 occurs before seta and must preserve flags.
    pe_cmp_code = (
        bytes.fromhex("66 48 0f 6e c1")        # movq xmm0, rcx
        + b"".join(_fmov_self(i) for i in range(1, 6))
        + bytes.fromhex("66 0f 2e 44 24 08")  # ucomisd xmm0,[rsp+8] (memory temp fallback)
        + bytes.fromhex("0f 97 c0")            # seta al
        + bytes.fromhex("0f b6 c0")            # movzx eax,al
        + bytes.fromhex("c3")
    )
    pe_cmp = build_minimal_pe32plus(pe_cmp_code, exports={"cmp_fb": 0})
    crate_cmp = lift_pe32plus_to_mom(pe_cmp, module_name="pe_win_cmp_fb")
    fn_cmp = crate_cmp.modules[0].functions[0]
    cmp_kinds = [m.kind for m in fn_cmp.microops]
    assert MicroopKind.FCMP in cmp_kinds
    assert any(
        m.kind is MicroopKind.MOVQ_FROM_XMM and m.operands[0].value.idx == 20
        for m in fn_cmp.microops
    )
    for bits, expected in (
        (0x3ff0000000000000, 1),  # 1.0 > 0.0
        (0x0000000000000000, 0),  # 0.0 > 0.0 false
        (0xbff0000000000000, 0),  # -1.0 > 0.0 false
        (0x7ff8000000000001, 0),  # NaN > 0.0 false (unordered)
    ):
        s_in = bits - (1 << 64) if bits >= (1 << 63) else bits
        got = run_lifted_pe_function(crate_cmp, "cmp_fb", [s_in])
        assert got == expected, (hex(bits), got, expected)

    # 4. Mixed integer/float Win64 function: integer product in RAX survives
    #    fallback memory MAXSD with GPR20 spill; XMM1 sentinel also survives.
    mixed_code = (
        bytes.fromhex("48 89 c8")              # mov rax, rcx
        + bytes.fromhex("48 0f af c2")         # imul rax, rdx
        + bytes.fromhex("66 48 0f 6e c9")      # movq xmm1, rcx (sentinel)
        + b"".join(_fmov_self(i) for i in (0, 2, 3, 4, 5))
        + bytes.fromhex("f2 0f 5f 44 24 08")  # maxsd xmm0,[rsp+8] fallback
        + bytes.fromhex("48 83 c0 07")         # add rax, 7
        + bytes.fromhex("c3")
    )
    pe_mixed = build_minimal_pe32plus(mixed_code, exports={"mixed_fb": 0})
    crate_mixed = lift_pe32plus_to_mom(pe_mixed, module_name="pe_win_mixed_fb")
    for a, b in ((3, 5), (-4, 7), (0, 9), (11, -13)):
        got = run_lifted_pe_function(crate_mixed, "mixed_fb", [a, b])
        assert got == a * b + 7, (a, b, got)

    # 5. Direct helper test with live virtual GPR16/17/18/19 values consumed
    #    after the fallback site: spill/restore must use dedicated GPR20 only,
    #    leaving prior GPR17/GPR19/GPR16 operands untouched and remapping
    #    off_to_mop/branch fixups/labels when save+restore mops are inserted.
    def _g(i):
        return Operand.reg(PhysReg(RegClass.GPR, i))

    def _x(i):
        return Operand.reg(PhysReg(RegClass.XMM, i))

    synth = [
        Microop(MicroopKind.LOAD_IMM, [_g(17), Operand.imm(11)]),          # old 0
        Microop(MicroopKind.LOAD_IMM, [_g(19), Operand.imm(22)]),          # old 1
        Microop(MicroopKind.LOAD_IMM, [_g(16), Operand.imm(100)]),         # old 2
        Microop(MicroopKind.FMOV, [_x(0), _x(0)]),                        # old 3
        Microop(MicroopKind.FMOV, [_x(1), _x(1)]),                        # old 4
        Microop(MicroopKind.FMOV, [_x(2), _x(2)]),                        # old 5
        Microop(MicroopKind.FMOV, [_x(3), _x(3)]),                        # old 6
        Microop(MicroopKind.FMOV, [_x(4), _x(4)]),                        # old 7
        Microop(MicroopKind.FMOV, [_x(5), _x(5)]),                        # old 8
        Microop(MicroopKind.LOAD_R, [                                      # old 9
            _g(18), Operand.mem(PhysReg(RegClass.GPR, 16), 0), Operand.imm(8),
        ]),
        Microop(MicroopKind.MOVQ_TO_XMM, [Operand.reg(_XMM_TEMP_PLACEHOLDER), _g(18)]),  # old 10
        Microop(MicroopKind.FADD, [_x(0), Operand.reg(_XMM_TEMP_PLACEHOLDER)]),          # old 11
        Microop(MicroopKind.ADD_R, [_g(17), _g(19)]),                     # old 12
        Microop(MicroopKind.BR, [Operand.label(14)]),                     # old 13
        Microop(MicroopKind.RET, []),                                     # old 14
    ]
    off_to_mop = {0: 0, 9: 9, 14: 14}
    fixups = [(13, 0, 14, 0)]
    new_mops, new_off, new_fixups = _resolve_xmm_temp_placeholders(
        synth, "synth_gpr_live", Target.X86_64Windows, off_to_mop, fixups,
    )
    assert len(new_mops) == len(synth) + 2
    # Inserted save at old LOAD_R index 9 -> new index 9; old 10->11, old 11->12,
    # restore after FADD -> new index 13, old 12->14, old 13->15, old 14->16.
    assert new_mops[9].kind is MicroopKind.MOVQ_FROM_XMM
    assert tuple(_norm(o) for o in new_mops[9].operands) == (
        ("reg", GPR, 20), ("reg", XMM, 1),
    )
    assert new_mops[10].kind is MicroopKind.LOAD_R
    assert new_mops[11].kind is MicroopKind.MOVQ_TO_XMM
    assert new_mops[12].kind is MicroopKind.FADD
    assert new_mops[13].kind is MicroopKind.MOVQ_TO_XMM
    assert tuple(_norm(o) for o in new_mops[13].operands) == (
        ("reg", XMM, 1), ("reg", GPR, 20),
    )
    # Existing GPR16/17/18/19 operands unchanged (only inserted ops use GPR20).
    assert tuple(_norm(o) for o in new_mops[0].operands) == (
        ("reg", GPR, 17), ("imm", 11),
    )
    assert tuple(_norm(o) for o in new_mops[1].operands) == (
        ("reg", GPR, 19), ("imm", 22),
    )
    assert tuple(_norm(o) for o in new_mops[2].operands) == (
        ("reg", GPR, 16), ("imm", 100),
    )
    assert tuple(_norm(o) for o in new_mops[10].operands) == (
        ("reg", GPR, 18), ("mem", GPR, 16, 0), ("imm", 8),
    )
    assert new_mops[14].kind is MicroopKind.ADD_R
    assert tuple(_norm(o) for o in new_mops[14].operands) == (
        ("reg", GPR, 17), ("reg", GPR, 19),
    )
    # Branch fixup mop_idx shifted by +2; label target old RET shifted by +2;
    # off_to_mop for fallback instruction start (9) now points to save (9),
    # and old RET offset 14 points to new RET index 16.
    assert new_fixups == [(15, 0, 14, 0)]
    assert new_off[9] == 9
    assert new_off[14] == 16
    assert new_mops[15].kind is MicroopKind.BR
    assert new_mops[15].operands[0].value == 16
    assert new_mops[16].kind is MicroopKind.RET

    print("win64_gpr20_xmm_spill_fallback_and_branches: PASS (all memory-temp forms + GPR20 spill + branch/remap + FCMP flags + live GPR16..19/XMM6 safety + SysV fail-closed)")


def test_scalar_f64_bitwise_vector_lift_matrix_and_parity() -> None:
    """A7 scalar f64 bitwise vector ops: XORPS/XORPD, ANDPS/ANDPD, ORPS/ORPD.

    Closed scalar-harness soundness boundary: these are 128-bit bitwise vector
    instructions, but under the supported scalar-f64 MOM subset only XMM
    low-64 bits can be read, stored, or observed. The low-64 lane is lowered
    exactly through MOVQ_FROM_XMM -> GPR AND_R/OR_R/XOR_R -> MOVQ_TO_XMM
    (memory form loads low-64 with LOAD_R width=8); MOVQ_TO_XMM clears the
    unobservable upper lane [127:64]. Memory operands are assumed 16-byte
    aligned as required by hardware (alignment-fault delivery is outside this
    closed scalar harness). Any full-vector/external ABI boundary requires
    full-width XMM state. GPR18/19 are the only scratch temporaries; GPR20
    stays reserved for the A6b Win64 XMM spill contract. Both x86-64 targets
    (SysV/ELF and Win64) accept the A7 forms with identical microop shapes;
    non-x86-64 targets remain fail-closed for new forms.
    """
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass, Target
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        if op.tag == "mem":
            return ("mem", op.value[0].cls, op.value[0].idx, op.value[1])
        return (op.tag, op.value)

    GPR = RegClass.GPR
    XMM = RegClass.XMM
    RET = (MicroopKind.RET, ())

    def _shape(hex_code: str, name: str):
        shapes = {}
        for target in (Target.X86_64Linux, Target.X86_64Windows):
            fn = lift_function_bytes(
                name, bytes.fromhex(hex_code), 0, {}, {}, {}, target=target,
            )
            for mop in fn.microops:
                for op in mop.operands:
                    if op.tag == "reg" and op.value.cls is XMM:
                        assert op.value.idx != 16, (target.name, name, mop)
                    if op.tag == "reg" and op.value.cls is GPR:
                        assert op.value.idx != 20, (target.name, name, mop)
            shapes[target] = [
                (m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops
            ]
        assert shapes[Target.X86_64Linux] == shapes[Target.X86_64Windows], (
            name, shapes,
        )
        return shapes[Target.X86_64Linux]

    def _exp_reg(kind, dst, src):
        return [
            (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 18), ("reg", XMM, dst))),
            (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 19), ("reg", XMM, src))),
            (kind, (("reg", GPR, 18), ("reg", GPR, 19))),
            (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, dst), ("reg", GPR, 18))),
            RET,
        ]

    def _exp_mem(kind, dst, base_idx, disp):
        return [
            (MicroopKind.LOAD_R, (
                ("reg", GPR, 18), ("mem", GPR, base_idx, disp), ("imm", 8),
            )),
            (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 19), ("reg", XMM, dst))),
            (kind, (("reg", GPR, 19), ("reg", GPR, 18))),
            (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, dst), ("reg", GPR, 19))),
            RET,
        ]

    def _with_rex(prefix: str, rex: int, tail: str) -> str:
        return prefix.replace("0f", f"{rex:02x} 0f", 1) + " " + tail

    bit_ops = (
        ("andps", "0f 54", MicroopKind.AND_R),
        ("andpd", "66 0f 54", MicroopKind.AND_R),
        ("orps", "0f 56", MicroopKind.OR_R),
        ("orpd", "66 0f 56", MicroopKind.OR_R),
        ("xorps", "0f 57", MicroopKind.XOR_R),
        ("xorpd", "66 0f 57", MicroopKind.XOR_R),
    )

    # 1. Accepted exact microop shapes: reg-direct (low/high XMM via REX.R/B,
    #    empty REX, mod=3 rm=4 not SIB), memory base+disp, REX.X SIB address
    #    calc, and preserved self-zero XORPS/XORPD exact 2-mop shape.
    for mnem, prefix, kind in bit_ops:
        assert _shape(f"{prefix} c1 c3", f"{mnem}_reg_lo") == _exp_reg(kind, 0, 1)
        assert _shape(
            _with_rex(prefix, 0x45, "c1 c3"), f"{mnem}_reg_hi"
        ) == _exp_reg(kind, 8, 9), mnem
        assert _shape(
            _with_rex(prefix, 0x40, "c1 c3"), f"{mnem}_empty_rex"
        ) == _exp_reg(kind, 0, 1), mnem
        assert _shape(f"{prefix} c4 c3", f"{mnem}_rm4") == _exp_reg(kind, 0, 4)
        assert _shape(
            f"{prefix} 47 08 c3", f"{mnem}_mem_base"
        ) == _exp_mem(kind, 0, 7, 8), mnem
        assert _shape(
            _with_rex(prefix, 0x44, "47 08 c3"), f"{mnem}_mem_hi_dst"
        ) == _exp_mem(kind, 8, 7, 8), mnem
        sib_expected = [
            (MicroopKind.MOV_R, (("reg", GPR, 16), ("reg", GPR, 8))),
            (MicroopKind.SHL_R, (("reg", GPR, 16), ("imm", 3))),
            (MicroopKind.ADD_R, (("reg", GPR, 16), ("reg", GPR, 7))),
            (MicroopKind.ADD_R, (("reg", GPR, 16), ("imm", 16))),
            (MicroopKind.LOAD_R, (
                ("reg", GPR, 18), ("mem", GPR, 16, 0), ("imm", 8),
            )),
            (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 19), ("reg", XMM, 0))),
            (kind, (("reg", GPR, 19), ("reg", GPR, 18))),
            (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 19))),
            RET,
        ]
        assert _shape(
            _with_rex(prefix, 0x42, "44 c7 10 c3"), f"{mnem}_mem_sib_rexx"
        ) == sib_expected, mnem

    # Existing self-zero XORPS/XORPD lowering must remain byte-for-byte shape.
    for name, hex_code, dst in (
        ("xorps_zero", "0f 57 c0 c3", 0),
        ("xorpd_zero", "66 0f 57 c9 c3", 1),
        ("xorps_zero_hi", "45 0f 57 c0 c3", 8),
        ("xorpd_zero_hi", "66 45 0f 57 c0 c3", 8),
    ):
        expected_zero = [
            (MicroopKind.LOAD_IMM, (("reg", GPR, 18), ("imm", 0))),
            (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, dst), ("reg", GPR, 18))),
            RET,
        ]
        assert _shape(hex_code, name) == expected_zero, name

    # 2. Fail-closed matrix: REX.W, register-direct REX.X, duplicate/conflicting
    #    prefixes, lock/segment/address-size, truncation, unrelocated RIP,
    #    unsupported stores/ANDNPS, VEX/EVEX.
    rejected = (
        ("andps_rexw_reg", "48 0f 54 c1 c3", "REX.W"),
        ("andpd_rexw_reg", "66 48 0f 54 c1 c3", "REX.W"),
        ("orps_rexw_reg", "48 0f 56 c1 c3", "REX.W"),
        ("orpd_rexw_reg", "66 48 0f 56 c1 c3", "REX.W"),
        ("xorps_rexw_reg", "48 0f 57 c1 c3", "REX.W"),
        ("xorpd_rexw_reg", "66 48 0f 57 c1 c3", "REX.W"),
        ("xorps_rexw_self", "48 0f 57 c0 c3", "REX.W"),
        ("xorpd_rexw_self", "66 48 0f 57 c0 c3", "REX.W"),
        ("andps_rexw_mem", "48 0f 54 07 c3", "REX.W"),
        ("andpd_rexw_mem", "66 48 0f 54 07 c3", "REX.W"),
        ("orps_rexw_mem", "48 0f 56 07 c3", "REX.W"),
        ("orpd_rexw_mem", "66 48 0f 56 07 c3", "REX.W"),
        ("xorps_rexw_mem", "48 0f 57 07 c3", "REX.W"),
        ("xorpd_rexw_mem", "66 48 0f 57 07 c3", "REX.W"),
        ("andps_rexx_reg", "42 0f 54 c1 c3", "REX.X"),
        ("andpd_rexx_reg", "66 42 0f 54 c1 c3", "REX.X"),
        ("orps_rexx_reg", "42 0f 56 c1 c3", "REX.X"),
        ("orpd_rexx_reg", "66 42 0f 56 c1 c3", "REX.X"),
        ("xorps_rexx_reg", "42 0f 57 c1 c3", "REX.X"),
        ("xorpd_rexx_reg", "66 42 0f 57 c1 c3", "REX.X"),
        ("xorps_rexx_self", "42 0f 57 c0 c3", "REX.X"),
        ("xorpd_rexx_self", "66 42 0f 57 c0 c3", "REX.X"),
        ("andpd_dup_66", "66 66 0f 54 c1 c3", "duplicate mandatory 66"),
        ("orpd_dup_66", "66 66 0f 56 c1 c3", "duplicate mandatory 66"),
        ("xorpd_dup_66", "66 66 0f 57 c1 c3", "duplicate mandatory 66"),
        ("andps_dup_66", "66 66 0f 54 c1 c3", "duplicate mandatory 66"),
        ("andps_conflict_66_f2", "66 f2 0f 54 c1 c3", "unsupported"),
        ("andpd_conflict_f2_66", "f2 66 0f 54 c1 c3", "unsupported"),
        ("andps_f2", "f2 0f 54 c1 c3", "unsupported"),
        ("orps_f2", "f2 0f 56 c1 c3", "unsupported"),
        ("andps_f3", "f3 0f 54 c1 c3", "unsupported"),
        ("orps_f3", "f3 0f 56 c1 c3", "unsupported"),
        ("xorps_f3_nonself", "f3 0f 57 c1 c3", "unsupported"),
        ("andps_lock", "f0 0f 54 c1 c3", "unsupported"),
        ("andps_fs", "64 0f 54 c1 c3", "unsupported"),
        ("orpd_gs", "65 66 0f 56 c1 c3", "unsupported"),
        ("andps_cs", "2e 0f 54 c1 c3", "unsupported"),
        ("andps_ds", "26 0f 54 c1 c3", "unsupported"),
        ("orps_es", "36 0f 56 c1 c3", "unsupported"),
        ("xorpd_ss", "3e 66 0f 57 c1 c3", "unsupported"),
        ("andps_addr_size", "67 0f 54 c1 c3", "unsupported"),
        ("andpd_rex_before_66", "48 66 0f 54 c1 c3", "unsupported"),
        ("xorpd_rex_before_66", "48 66 0f 57 c1 c3", "unsupported"),
        ("andps_dup_rex", "40 40 0f 54 c1 c3", "unsupported"),
        ("andps_trunc_opcode", "0f 54", "truncated"),
        ("orpd_trunc_opcode", "66 0f 56", "truncated"),
        ("andps_trunc_disp8", "0f 54 47", "truncated"),
        ("andps_trunc_sib", "0f 54 04", "truncated"),
        ("orps_trunc_riprel", "0f 56 05 00", "truncated"),
        ("andps_unreloc_riprel", "0f 54 05 00 00 00 00 c3", "no data relocation"),
        ("orpd_unreloc_riprel", "66 0f 56 05 00 00 00 00 c3", "no data relocation"),
        ("movaps_store", "0f 29 c1 c3", "unsupported"),
        ("movapd_store", "66 0f 29 c1 c3", "unsupported"),
        ("andnps_reg", "0f 55 c1 c3", "unsupported"),
        ("andnps_mem", "0f 55 07 c3", "unsupported"),
        ("andnpd_reg", "66 0f 55 c1 c3", "unsupported"),
        ("andps_vex", "c5 f8 54 c1 c3", "unsupported"),
        ("andps_evex", "62 f1 7c 48 54 c1 c3", "unsupported"),
    )
    for target in (Target.X86_64Linux, Target.X86_64Windows):
        for name, hex_code, needle in rejected:
            try:
                lift_function_bytes(
                    name, bytes.fromhex(hex_code), 0, {}, {}, {},
                    target=target,
                )
            except ElfLiftError as exc:
                msg = str(exc)
                assert needle in msg, (target.name, name, msg)
            else:
                raise AssertionError(
                    f"{target.name} {name}: expected fail-closed ElfLiftError"
                )

    # Unsupported non-x86-64 targets remain fail-closed for new A7
    # non-self/memory forms; existing self-zero XORPS/XORPD behavior stays
    # unchanged for all targets (already covered by A3b Win64/ELF shapes).
    for target in (Target.ARM64Linux, Target.RiscV64Linux):
        for name, hex_code in (
            ("andps_reg", "0f 54 c1 c3"),
            ("andpd_mem", "66 0f 54 07 c3"),
            ("orps_reg", "0f 56 c1 c3"),
            ("orpd_mem", "66 0f 56 07 c3"),
            ("xorps_nonself", "0f 57 c1 c3"),
            ("xorpd_mem", "66 0f 57 07 c3"),
        ):
            try:
                lift_function_bytes(
                    name, bytes.fromhex(hex_code), 0, {}, {}, {},
                    target=target,
                )
            except ElfLiftError as exc:
                assert "unsupported target" in str(exc), (target.name, name, str(exc))
            else:
                raise AssertionError(
                    f"{target.name} {name}: expected unsupported-target fail-closed"
                )

    # 3. Assembly differential fixture: exact 64-bit patterns (+0/-0/subnormal/
    #    infinity/NaN payload/sign), REX.R/B high XMM, RIP reloc, base+disp,
    #    REX.X SIB, ordered scratch reuse, GPR preservation, and RFLAGS consumers
    #    across every lowered reg/memory bitwise form.
    if not (shutil.which("gcc") and shutil.which("clang")):
        raise unittest.SkipTest("gcc and clang required for A7 bitwise ELF parity tests")
    mnemonics = tuple(m for m, _, _ in bit_ops)
    asm_lines = [
        ".intel_syntax noprefix",
        ".section .rodata",
        ".align 16",
        "mask_a:",
        "  .quad 0x0f0f0f0f0f0f0f0f",
        "  .quad 0xf0f0f0f0f0f0f0f0",
        "mask_b:",
        "  .quad 0x7fffffffffffffff",
        "  .quad 0x7fffffffffffffff",
        "mask_arr:",
        "  .quad 0x1111111111111111",
        "  .quad 0x2222222222222222",
        "  .quad 0x3333333333333333",
        "  .quad 0x4444444444444444",
        "  .quad 0x5555555555555555",
        "  .quad 0x6666666666666666",
        "  .quad 0x7777777777777777",
        "  .quad 0x8888888888888888",
        ".text",
    ]
    for mnem in mnemonics:
        asm_lines += [
            f".globl bits_{mnem}_reg",
            f".type bits_{mnem}_reg,@function",
            f"bits_{mnem}_reg:",
            "  movq xmm0, rdi",
            "  movq xmm9, rsi",
            f"  {mnem} xmm0, xmm9",
            "  movq rax, xmm0",
            "  ret",
            f".size bits_{mnem}_reg,.-bits_{mnem}_reg",
            f".globl bits_{mnem}_reg_hi",
            f".type bits_{mnem}_reg_hi,@function",
            f"bits_{mnem}_reg_hi:",
            "  movq xmm8, rdi",
            "  movq xmm1, rsi",
            f"  {mnem} xmm8, xmm1",
            "  movq rax, xmm8",
            "  ret",
            f".size bits_{mnem}_reg_hi,.-bits_{mnem}_reg_hi",
            f".globl bits_{mnem}_riprel",
            f".type bits_{mnem}_riprel,@function",
            f"bits_{mnem}_riprel:",
            "  movq xmm0, rdi",
            f"  {mnem} xmm0, XMMWORD PTR [rip + mask_a]",
            "  movq rax, xmm0",
            "  ret",
            f".size bits_{mnem}_riprel,.-bits_{mnem}_riprel",
            f".globl bits_{mnem}_base",
            f".type bits_{mnem}_base,@function",
            f"bits_{mnem}_base:",
            "  movq xmm0, rdi",
            "  lea rdx, [rip + mask_arr]",
            f"  {mnem} xmm0, XMMWORD PTR [rdx + 16]",
            "  movq rax, xmm0",
            "  ret",
            f".size bits_{mnem}_base,.-bits_{mnem}_base",
            f".globl bits_{mnem}_sib",
            f".type bits_{mnem}_sib,@function",
            f"bits_{mnem}_sib:",
            "  movq xmm0, rdi",
            "  mov r8, 2",
            "  lea rdx, [rip + mask_arr]",
            f"  {mnem} xmm0, XMMWORD PTR [rdx + r8*8 + 16]",
            "  movq rax, xmm0",
            "  ret",
            f".size bits_{mnem}_sib,.-bits_{mnem}_sib",
            f".globl flags_{mnem}_reg",
            f".type flags_{mnem}_reg,@function",
            f"flags_{mnem}_reg:",
            "  cmp rdi, 5",
            "  movq xmm0, rsi",
            "  movq xmm1, rdx",
            f"  {mnem} xmm0, xmm1",
            "  sete al",
            "  setb cl",
            "  movzx eax, al",
            "  movzx ecx, cl",
            "  shl ecx, 1",
            "  or eax, ecx",
            "  ret",
            f".size flags_{mnem}_reg,.-flags_{mnem}_reg",
            f".globl flags_{mnem}_mem",
            f".type flags_{mnem}_mem,@function",
            f"flags_{mnem}_mem:",
            "  cmp rdi, 5",
            "  movq xmm0, rsi",
            f"  {mnem} xmm0, XMMWORD PTR [rip + mask_a]",
            "  sete al",
            "  setb cl",
            "  movzx eax, al",
            "  movzx ecx, cl",
            "  shl ecx, 1",
            "  or eax, ecx",
            "  ret",
            f".size flags_{mnem}_mem,.-flags_{mnem}_mem",
        ]
    asm_lines += [
        ".globl ordered_bits",
        ".type ordered_bits,@function",
        "ordered_bits:",
        "  movq xmm0, rdi",
        "  movq xmm1, rsi",
        "  andps xmm0, xmm1",
        "  orps xmm1, xmm0",
        "  xorps xmm0, xmm1",
        "  andpd xmm1, XMMWORD PTR [rip + mask_b]",
        "  orpd xmm0, xmm1",
        "  movq rax, xmm0",
        "  ret",
        ".size ordered_bits,.-ordered_bits",
        ".globl gpr_alias_bits",
        ".type gpr_alias_bits,@function",
        "gpr_alias_bits:",
        "  movq xmm0, rdi",
        "  movq xmm1, rsi",
        "  andps xmm0, xmm1",
        "  orps xmm0, XMMWORD PTR [rip + mask_a]",
        "  xorps xmm0, XMMWORD PTR [rip + mask_b]",
        "  movq rax, xmm0",
        "  add rax, rdx",
        "  xor rax, rcx",
        "  add rax, r8",
        "  xor rax, r9",
        "  add rax, rsi",
        "  add rax, rdi",
        "  ret",
        ".size gpr_alias_bits,.-gpr_alias_bits",
        '.section .note.GNU-stack,"",@progbits',
    ]
    asm_src = "\n".join(asm_lines) + "\n"
    mask = (1 << 64) - 1

    def _s64(v: int) -> int:
        v &= mask
        return v - (1 << 64) if v >= (1 << 63) else v

    with tempfile.TemporaryDirectory(prefix="mom_bitwise_f64_") as td:
        root = pathlib.Path(td)
        asm_s = root / "bitw.s"
        asm_o = root / "bitw.o"
        asm_so = root / "bitw.so"
        asm_s.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="bitw_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        expected_funcs = ["ordered_bits", "gpr_alias_bits"]
        for mnem in mnemonics:
            for suffix in ("reg", "reg_hi", "riprel", "base", "sib"):
                expected_funcs.append(f"bits_{mnem}_{suffix}")
            expected_funcs += [f"flags_{mnem}_reg", f"flags_{mnem}_mem"]
        assert set(expected_funcs).issubset(funcs), (
            sorted(set(expected_funcs) - set(funcs)),
        )
        for fn in crate.modules[0].functions:
            kinds = [m.kind for m in fn.microops]
            assert MicroopKind.PUSH_R not in kinds and MicroopKind.POP_R not in kinds, fn.name
            assert MicroopKind.STORE_R not in kinds, fn.name
            for mop in fn.microops:
                for op in mop.operands:
                    if op.tag == "reg" and op.value.cls is XMM:
                        assert op.value.idx != 16, (fn.name, mop)
                    if op.tag == "reg" and op.value.cls is GPR:
                        assert op.value.idx != 20, (fn.name, mop)
        for mnem, _, kind in bit_ops:
            for suffix in ("reg", "reg_hi"):
                kinds = [m.kind for m in funcs[f"bits_{mnem}_{suffix}"].microops]
                assert kinds.count(kind) == 1, (mnem, suffix, kinds)
            kinds = [m.kind for m in funcs[f"bits_{mnem}_riprel"].microops]
            assert MicroopKind.LOAD_R in kinds and kind in kinds, (mnem, kinds)
            load_mop = next(
                m for m in funcs[f"bits_{mnem}_riprel"].microops
                if m.kind is MicroopKind.LOAD_R
            )
            assert load_mop.operands[2].value == 8, (mnem, load_mop)

        lib = ctypes.CDLL(str(asm_so))
        mat_counter = [0]

        def _mat(f: str, args):
            mat_counter[0] += 1
            elf = materialize_crate_to_elf64(crate, f, args)
            exe = root / f"mat_{mat_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (f, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        patterns = (
            0x0000000000000000,  # +0.0
            0x8000000000000000,  # -0.0
            0x0000000000000001,  # smallest positive subnormal
            0x8000000000000001,  # smallest negative subnormal
            0x3ff0000000000000,  # +1.0
            0xbff0000000000000,  # -1.0
            0x7ff0000000000000,  # +inf
            0xfff0000000000000,  # -inf
            0x7ff8000000000001,  # qNaN payload
            0xfff0000012345678,  # negative sNaN payload
            0x123456789abcdef0,
        )
        sem = {
            "andps": lambda a, b: a & b,
            "andpd": lambda a, b: a & b,
            "orps": lambda a, b: a | b,
            "orpd": lambda a, b: a | b,
            "xorps": lambda a, b: a ^ b,
            "xorpd": lambda a, b: a ^ b,
        }
        pair_cases = [
            (patterns[i], patterns[(i * 5 + 3) % len(patterns)])
            for i in range(len(patterns))
        ] + [
            (0x7ff8000000000001, 0xfff0000012345678),
            (0xfff0000012345678, 0x7ff8000000000001),
            (0x8000000000000000, 0x7fffffffffffffff),
        ]
        for mnem in mnemonics:
            op = sem[mnem]
            for suffix in ("reg", "reg_hi"):
                fname = f"bits_{mnem}_{suffix}"
                nfn = getattr(lib, fname)
                nfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                nfn.restype = ctypes.c_uint64
                for idx, (a, b) in enumerate(pair_cases):
                    exp = op(a, b)
                    nat = int(nfn(a, b)) & mask
                    mom = MicroopInterpreter().run(
                        crate, fname, [_s64(a), _s64(b)],
                    ) & mask
                    assert nat == exp, (fname, hex(a), hex(b), hex(nat), hex(exp))
                    assert mom == exp, (fname, hex(a), hex(b), hex(mom), hex(exp))
                    if idx in (0, 1, 3, 8, 9, 10):
                        assert _mat(fname, [_s64(a), _s64(b)]) == exp, (
                            fname, hex(a), hex(b),
                        )
            # RIP base+disp / SIB REX.X memory forms (mask_a low = 0x0f0f..,
            # mask_arr[2] = 0x3333.. via [rdx+16], mask_arr[4] = 0x5555.. via
            # [rdx+r8*8+16] with r8=2; aligned 16-byte SSE memory operands).
            for suffix, mem_mask in (
                ("riprel", 0x0f0f0f0f0f0f0f0f),
                ("base", 0x3333333333333333),
                ("sib", 0x5555555555555555),
            ):
                fname = f"bits_{mnem}_{suffix}"
                nfn = getattr(lib, fname)
                nfn.argtypes = [ctypes.c_uint64]
                nfn.restype = ctypes.c_uint64
                for idx, a in enumerate(patterns):
                    exp = op(a, mem_mask)
                    nat = int(nfn(a)) & mask
                    mom = MicroopInterpreter().run(crate, fname, [_s64(a)]) & mask
                    assert nat == exp, (fname, hex(a), hex(nat), hex(exp))
                    assert mom == exp, (fname, hex(a), hex(mom), hex(exp))
                    if idx in (0, 3, 8, 9):
                        assert _mat(fname, [_s64(a)]) == exp, (fname, hex(a))

        # RFLAGS consumers (sete/setb packing ZF | CF<<1) across each lowered
        # reg/memory bitwise form; tests both MOM oracle and materialized code.
        for mnem in mnemonics:
            for suffix in ("reg", "mem"):
                fname = f"flags_{mnem}_{suffix}"
                nfn = getattr(lib, fname)
                if suffix == "reg":
                    nfn.argtypes = [ctypes.c_int64, ctypes.c_uint64, ctypes.c_uint64]
                    nfn.restype = ctypes.c_int64
                    for cmpv in (3, 4, 5, 6):
                        exp = (1 if cmpv == 5 else 0) | ((1 if cmpv < 5 else 0) << 1)
                        args = [
                            cmpv,
                            _s64(0xfff0000012345678 if cmpv & 1 else 0x7ff8000000000001),
                            _s64(0x8000000000000000 if cmpv == 5 else 0x0f0f0f0f0f0f0f0f),
                        ]
                        nat = int(nfn(*args))
                        mom = MicroopInterpreter().run(crate, fname, args)
                        assert nat == exp, (fname, cmpv, nat, exp)
                        assert mom == exp, (fname, cmpv, mom, exp)
                        if cmpv in (4, 5):
                            assert _mat(fname, args) == exp, (fname, cmpv)
                else:
                    nfn.argtypes = [ctypes.c_int64, ctypes.c_uint64]
                    nfn.restype = ctypes.c_int64
                    for cmpv in (3, 4, 5, 6):
                        exp = (1 if cmpv == 5 else 0) | ((1 if cmpv < 5 else 0) << 1)
                        args = [cmpv, _s64(0x7ff8000000000001)]
                        nat = int(nfn(*args))
                        mom = MicroopInterpreter().run(crate, fname, args)
                        assert nat == exp, (fname, cmpv, nat, exp)
                        assert mom == exp, (fname, cmpv, mom, exp)
                        if cmpv in (4, 5):
                            assert _mat(fname, args) == exp, (fname, cmpv)

        # Ordered scratch reuse: repeated PS/PD reg/mem ops chained in sequence.
        ordered = lib.ordered_bits
        ordered.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        ordered.restype = ctypes.c_uint64
        for idx, (a0, b0) in enumerate((
            (0x3ff0000000000000, 0x8000000000000000),
            (0x7ff8000000000001, 0xfff0000012345678),
            (0x0f0f0f0f0f0f0f0f, 0xf0f0f0f0f0f0f0f0),
        )):
            a, b = a0, b0
            a &= b
            b |= a
            a ^= b
            b &= 0x7fffffffffffffff
            a |= b
            args = [_s64(a0), _s64(b0)]
            nat = int(ordered(*args)) & mask
            mom = MicroopInterpreter().run(crate, "ordered_bits", args) & mask
            assert nat == mom == a, (hex(a0), hex(b0), hex(nat), hex(mom), hex(a))
            assert _mat("ordered_bits", args) == a, (hex(a0), hex(b0))

        # GPR scratch aliasing: architectural args GPRs stay intact across
        # lowered bitwise ops and are all consumed after them.
        alias = lib.gpr_alias_bits
        alias.argtypes = [ctypes.c_uint64] * 6
        alias.restype = ctypes.c_uint64
        for idx, args_u in enumerate((
            (0x3ff0000000000000, 0x8000000000000000, 17, 23, 41, 59),
            (0x7ff8000000000001, 0xfff0000012345678, 1, 2, 3, 4),
            (0xffffffffffffffff, 0x0000000000000001, 0, 0, 0, 0),
        )):
            mix = ((args_u[0] & args_u[1]) | 0x0f0f0f0f0f0f0f0f) ^ 0x7fffffffffffffff
            acc = mix & mask
            acc = (acc + args_u[2]) & mask
            acc ^= args_u[3]
            acc = (acc + args_u[4]) & mask
            acc ^= args_u[5]
            acc = (acc + args_u[1]) & mask
            acc = (acc + args_u[0]) & mask
            args = [_s64(v) for v in args_u]
            nat = int(alias(*args)) & mask
            mom = MicroopInterpreter().run(crate, "gpr_alias_bits", args) & mask
            assert nat == acc, (idx, hex(nat), hex(acc))
            assert mom == acc, (idx, hex(mom), hex(acc))
            assert _mat("gpr_alias_bits", args) == acc, idx

        # 4. Real Clang -O2 ELF64 output: scalar neg/abs/copysign compile to
        #    xorps/andps/orps memory/reg forms; integer-ABI wrappers exercise
        #    CALL_DIRECT and exact bit patterns through interpreter and
        #    materialized ELF64 against native Clang .so.
        clang_c = root / "bitw_clang.c"
        clang_o = root / "bitw_clang.o"
        clang_so = root / "bitw_clang.so"
        clang_c.write_text(r"""
#include <stdint.h>
typedef union { uint64_t u; double d; } U;
__attribute__((noinline, visibility("default"))) double neg_d(double x) { return -x; }
__attribute__((noinline, visibility("default"))) double abs_d(double x) { return __builtin_fabs(x); }
__attribute__((noinline, visibility("default"))) double copysign_d(double x, double y) { return __builtin_copysign(x, y); }
__attribute__((visibility("default"))) uint64_t neg_bits(uint64_t x) { U v, r; v.u = x; r.d = neg_d(v.d); return r.u; }
__attribute__((visibility("default"))) uint64_t abs_bits(uint64_t x) { U v, r; v.u = x; r.d = abs_d(v.d); return r.u; }
__attribute__((visibility("default"))) uint64_t copysign_bits(uint64_t x, uint64_t y) { U a, b, r; a.u = x; b.u = y; r.d = copysign_d(a.d, b.d); return r.u; }
""")
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
             "-c", str(clang_c), "-o", str(clang_o)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-shared", str(clang_c), "-o", str(clang_so)],
            check=True, capture_output=True,
        )
        ccrate = lift_elf64_to_mom(clang_o.read_bytes(), module_name="bitw_clang")
        cfuncs = {fn.name: fn for fn in ccrate.modules[0].functions}
        for fname in ("neg_d", "abs_d", "copysign_d", "neg_bits", "abs_bits", "copysign_bits"):
            assert fname in cfuncs, fname
        for fn in ccrate.modules[0].functions:
            for mop in fn.microops:
                for op in mop.operands:
                    if op.tag == "reg" and op.value.cls is XMM:
                        assert op.value.idx != 16, (fn.name, mop)
                    if op.tag == "reg" and op.value.cls is GPR:
                        assert op.value.idx != 20, (fn.name, mop)
        assert [m.kind for m in cfuncs["neg_d"].microops] == [
            MicroopKind.LOAD_IMM, MicroopKind.LOAD_R, MicroopKind.MOVQ_FROM_XMM,
            MicroopKind.XOR_R, MicroopKind.MOVQ_TO_XMM, MicroopKind.RET,
        ]
        assert [m.kind for m in cfuncs["abs_d"].microops] == [
            MicroopKind.LOAD_IMM, MicroopKind.LOAD_R, MicroopKind.MOVQ_FROM_XMM,
            MicroopKind.AND_R, MicroopKind.MOVQ_TO_XMM, MicroopKind.RET,
        ]
        cs_kinds = [m.kind for m in cfuncs["copysign_d"].microops]
        assert MicroopKind.AND_R in cs_kinds and MicroopKind.OR_R in cs_kinds, cs_kinds
        assert cs_kinds.count(MicroopKind.AND_R) >= 2, cs_kinds
        for fname in ("neg_d", "abs_d", "copysign_d"):
            for mop in cfuncs[fname].microops:
                if mop.kind is MicroopKind.LOAD_R:
                    assert len(mop.operands) == 3 and mop.operands[2].value == 8, (fname, mop)

        libc = ctypes.CDLL(str(clang_so))
        c_counter = [0]

        def _mat_c(fname, args):
            c_counter[0] += 1
            elf = materialize_crate_to_elf64(ccrate, fname, args)
            exe = root / f"matc_{c_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        for fname, unary in (("neg_bits", lambda x: x ^ 0x8000000000000000),
                             ("abs_bits", lambda x: x & 0x7fffffffffffffff)):
            nfn = getattr(libc, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(patterns):
                exp = unary(x)
                args = [_s64(x)]
                nat = int(nfn(x)) & mask
                mom = MicroopInterpreter().run(ccrate, fname, args) & mask
                assert nat == exp, (fname, hex(x), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(x), hex(mom), hex(exp))
                if idx in (0, 1, 2, 8, 9):
                    assert _mat_c(fname, args) == exp, (fname, hex(x))

        nfn = libc.copysign_bits
        nfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        nfn.restype = ctypes.c_uint64
        cs_cases = [
            (a, b) for a in patterns[:10] for b in (
                patterns[0], patterns[1], patterns[3], patterns[8], patterns[9],
            )
        ]
        for idx, (x, y) in enumerate(cs_cases):
            exp = (x & 0x7fffffffffffffff) | (y & 0x8000000000000000)
            args = [_s64(x), _s64(y)]
            nat = int(nfn(x, y)) & mask
            mom = MicroopInterpreter().run(ccrate, "copysign_bits", args) & mask
            assert nat == exp, (hex(x), hex(y), hex(nat), hex(exp))
            assert mom == exp, (hex(x), hex(y), hex(mom), hex(exp))
            if idx in (0, 6, 12, 24, 39, 44):
                assert _mat_c("copysign_bits", args) == exp, (hex(x), hex(y))

    print("scalar_f64_bitwise_vector_lift_matrix_and_parity: PASS (XORPS/XORPD, ANDPS/ANDPD, ORPS/ORPD reg/mem/SIB/RIP + real Clang ET_REL differential parity; closed-subset low-64 boundary)")


def test_parity_condition_code_lift_and_parity() -> None:
    """A8 parity condition codes: JP/JNP, SETP/SETNP, CMOVP/CMOVNP.

    Real Clang -O2 scalar-f64 NaN checks emit `ucomisd xmm0,xmm0` followed by
    `setp al` (0F 9A) / `cmovnp` (0F 4B). The decoder previously lacked parity
    low-nibbles 0xA/0xB in _JCC_MAP/_INV_CC even though interpreter and native
    materializer already implement MOM CC_P/CC_NP. This slice maps those
    conditions onto existing Jcc/SETcc/CMOVcc lowering paths only (no new
    microops or core/interpreter/materializer changes). Parity conditions use
    the existing MOM CC_P/CC_NP unordered/PF model (FCMP NaN checks); tests
    below compare ordered vs unordered NaN/±0/inf behavior only.
    """
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import (
        CC_NP, CC_P, MicroopKind, Target,
    )
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _lift(hx: str, name: str, target=Target.X86_64Linux):
        return lift_function_bytes(
            name, bytes.fromhex(hx), 0, {}, {}, {}, target=target,
        )

    # 1. Synthetic lift matrix under both x86-64 targets.
    for target in (Target.X86_64Linux, Target.X86_64Windows):
        for name, hx, cc in (
            ("jp_short", "7a 00 c3", CC_P),
            ("jnp_short", "7b 00 c3", CC_NP),
            ("jp_rel32", "0f 8a 00 00 00 00 c3", CC_P),
            ("jnp_rel32", "0f 8b 00 00 00 00 c3", CC_NP),
        ):
            fn = _lift(hx, name, target)
            assert [m.kind for m in fn.microops] == [MicroopKind.BR_IF, MicroopKind.RET], (target, name)
            assert fn.microops[0].operands[1].value == cc, (target, name)
        for name, hx, inv_cc in (
            ("setp_al", "0f 9a c0 c3", CC_NP),
            ("setnp_al", "0f 9b c0 c3", CC_P),
        ):
            fn = _lift(hx, name, target)
            assert [m.kind for m in fn.microops] == [
                MicroopKind.LOAD_IMM, MicroopKind.BR_IF, MicroopKind.LOAD_IMM,
                MicroopKind.AND_R, MicroopKind.OR_R, MicroopKind.RET,
            ], (target, name)
            assert fn.microops[1].operands[1].value == inv_cc, (target, name)
            assert fn.microops[0].operands[0].value.idx == 18
            assert fn.microops[0].operands[1].value == 0
            assert fn.microops[2].operands[1].value == 1
        setp_ah = _lift("0f 9a c4 c3", "setp_ah", target)
        ah_kinds = [m.kind for m in setp_ah.microops]
        assert ah_kinds[:3] == [
            MicroopKind.LOAD_IMM, MicroopKind.BR_IF, MicroopKind.LOAD_IMM,
        ]
        assert setp_ah.microops[1].operands[1].value == CC_NP
        assert MicroopKind.SHL_R in ah_kinds and MicroopKind.OR_R in ah_kinds
        setp_mem = _lift("0f 9a 00 c3", "setp_mem", target)
        assert [m.kind for m in setp_mem.microops] == [
            MicroopKind.LOAD_IMM, MicroopKind.BR_IF, MicroopKind.LOAD_IMM,
            MicroopKind.STORE_BYTE_R, MicroopKind.RET,
        ]
        assert setp_mem.microops[1].operands[1].value == CC_NP
        for name, hx, cc, width in (
            ("cmovp32", "0f 4a c1 c3", CC_P, 4),
            ("cmovnp32", "0f 4b c1 c3", CC_NP, 4),
            ("cmovp64", "48 0f 4a c1 c3", CC_P, 8),
            ("cmovnp64", "48 0f 4b c1 c3", CC_NP, 8),
        ):
            fn = _lift(hx, name, target)
            kinds = [m.kind for m in fn.microops]
            # Lowering skips the move on the inverse condition.
            inv_expected = CC_NP if cc == CC_P else CC_P
            assert fn.microops[0].kind is MicroopKind.BR_IF, (target, name)
            assert fn.microops[0].operands[1].value == inv_expected, (target, name)
            assert MicroopKind.MOV_R in kinds and kinds[-1] is MicroopKind.RET
            if width == 4:
                assert any(
                    m.kind is MicroopKind.AND_R
                    and len(m.operands) == 2
                    and m.operands[1].tag == "imm"
                    and m.operands[1].value == 0xFFFFFFFF
                    for m in fn.microops
                ), (target, name)
            else:
                assert not any(
                    m.kind is MicroopKind.AND_R
                    and len(m.operands) == 2
                    and m.operands[1].tag == "imm"
                    and m.operands[1].value == 0xFFFFFFFF
                    for m in fn.microops
                ), (target, name)
        for name, hx, inv_cc, width in (
            ("cmovp_mem32", "0f 4a 07 c3", CC_NP, 4),
            ("cmovnp_mem64", "48 0f 4b 47 08 c3", CC_P, 8),
            ("cmovp_mem64_high", "4c 0f 4a 44 0f 08 c3", CC_NP, 8),
        ):
            fn = _lift(hx, name, target)
            branch = next(m for m in fn.microops if m.kind is MicroopKind.BR_IF)
            assert branch.operands[1].value == inv_cc, (target, name)
            loads = [m for m in fn.microops if m.kind is MicroopKind.LOAD_R]
            assert loads, (target, name)
            if width == 4:
                assert len(loads[0].operands) == 3 and loads[0].operands[2].value == 4
            else:
                assert loads[0].operands[1].tag == "mem"

    # 2. Fail-closed matrix: unsupported overflow conditions, truncation,
    #    unrelocated RIP, lock/F3/FS/CS prefixes remain rejected.
    rejected = (
        ("jo_short", "70 00 c3", "unsupported Jcc 0x70"),
        ("jno_short", "71 00 c3", "unsupported Jcc 0x71"),
        ("jo_rel32", "0f 80 00 00 00 00 c3", "unsupported Jcc 0F 80"),
        ("jno_rel32", "0f 81 00 00 00 00 c3", "unsupported Jcc 0F 81"),
        ("seto", "0f 90 c0 c3", "unsupported SETcc 0F 90"),
        ("setno", "0f 91 c0 c3", "unsupported SETcc 0F 91"),
        ("cmovo", "0f 40 c1 c3", "unsupported CMOVcc 0F 40"),
        ("cmovno", "0f 41 c1 c3", "unsupported CMOVcc 0F 41"),
        ("jp_trunc_rel8", "7a", "truncated"),
        ("jnp_trunc_rel32", "0f 8b 00", "truncated"),
        ("setp_trunc_modrm", "0f 9a", "truncated"),
        ("cmovp_trunc_modrm", "0f 4a", "truncated"),
        ("setp_trunc_disp8", "0f 9a 47", "truncated"),
        ("cmovp_trunc_sib", "0f 4a 04", "truncated"),
        ("setp_unreloc_riprel", "0f 9a 05 00 00 00 00 c3", "no data relocation"),
        ("cmovp_unreloc_riprel", "0f 4a 05 00 00 00 00 c3", "no data relocation"),
        ("setp_lock_prefix", "f0 0f 9a c0 c3", "unsupported"),
        ("cmovp_f3_prefix", "f3 0f 4a c1 c3", "unsupported"),
        ("cmovp_cs_prefix", "2e 0f 4a c1 c3", "unsupported"),
    )
    for target in (Target.X86_64Linux, Target.X86_64Windows):
        for name, hx, needle in rejected:
            try:
                _lift(hx, name, target)
            except ElfLiftError as exc:
                assert needle in str(exc), (target, name, str(exc))
            else:
                raise AssertionError(f"{target.name} {name}: expected ElfLiftError")

    # 3. GCC assembly + real Clang differential fixture: ordered/unordered
    #    FCMP results through MOM interpreter, materialized ELF64, and native.
    if not (shutil.which("gcc") and shutil.which("clang")):
        raise unittest.SkipTest("gcc and clang required for A8 parity-CC tests")
    asm_src = r"""
.intel_syntax noprefix
.text
.globl isnan_jp_short_bits
.type isnan_jp_short_bits,@function
isnan_jp_short_bits:
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  jp 1f
  mov eax, 7
  ret
1:
  mov eax, 11
  ret
.size isnan_jp_short_bits,.-isnan_jp_short_bits
.globl isnan_jnp_short_bits
.type isnan_jnp_short_bits,@function
isnan_jnp_short_bits:
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  jnp 1f
  mov eax, 9
  ret
1:
  mov eax, 13
  ret
.size isnan_jnp_short_bits,.-isnan_jnp_short_bits
.globl isnan_jp_rel32_bits
.type isnan_jp_rel32_bits,@function
isnan_jp_rel32_bits:
  .byte 0x66,0x48,0x0f,0x6e,0xc7,0x31,0xc0,0x66,0x0f,0x2e,0xc0
  .byte 0x0f,0x8a,0x06,0x00,0x00,0x00,0xb8,0x07,0x00,0x00,0x00,0xc3
  .byte 0xb8,0x0b,0x00,0x00,0x00,0xc3
.size isnan_jp_rel32_bits,.-isnan_jp_rel32_bits
.globl isnan_jnp_rel32_bits
.type isnan_jnp_rel32_bits,@function
isnan_jnp_rel32_bits:
  .byte 0x66,0x48,0x0f,0x6e,0xc7,0x31,0xc0,0x66,0x0f,0x2e,0xc0
  .byte 0x0f,0x8b,0x06,0x00,0x00,0x00,0xb8,0x09,0x00,0x00,0x00,0xc3
  .byte 0xb8,0x0d,0x00,0x00,0x00,0xc3
.size isnan_jnp_rel32_bits,.-isnan_jnp_rel32_bits
.globl setp_bits
.type setp_bits,@function
setp_bits:
  xor eax, eax
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  setp al
  ret
.size setp_bits,.-setp_bits
.globl setnp_bits
.type setnp_bits,@function
setnp_bits:
  xor eax, eax
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  setnp al
  ret
.size setnp_bits,.-setnp_bits
.globl setp_ah_bits
.type setp_ah_bits,@function
setp_ah_bits:
  movabs rax, 0x1122334455667700
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  setp ah
  ret
.size setp_ah_bits,.-setp_ah_bits
.globl setnp_al_bits
.type setnp_al_bits,@function
setnp_al_bits:
  movabs rax, 0x1122334455667700
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  setnp al
  ret
.size setnp_al_bits,.-setnp_al_bits
.globl setp_mem_bits
.type setp_mem_bits,@function
setp_mem_bits:
  push rax
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  setp BYTE PTR [rsp]
  movzx eax, BYTE PTR [rsp]
  pop rcx
  ret
.size setp_mem_bits,.-setp_mem_bits
.globl setnp_mem_bits
.type setnp_mem_bits,@function
setnp_mem_bits:
  push rax
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  setnp BYTE PTR [rsp]
  movzx eax, BYTE PTR [rsp]
  pop rcx
  ret
.size setnp_mem_bits,.-setnp_mem_bits
.globl cmovp32_bits
.type cmovp32_bits,@function
cmovp32_bits:
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  mov eax, esi
  cmovp eax, edx
  ret
.size cmovp32_bits,.-cmovp32_bits
.globl cmovnp32_bits
.type cmovnp32_bits,@function
cmovnp32_bits:
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  mov eax, esi
  cmovnp eax, edx
  ret
.size cmovnp32_bits,.-cmovnp32_bits
.globl cmovp64_bits
.type cmovp64_bits,@function
cmovp64_bits:
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  mov rax, rsi
  cmovp rax, rdx
  ret
.size cmovp64_bits,.-cmovp64_bits
.globl cmovnp64_bits
.type cmovnp64_bits,@function
cmovnp64_bits:
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  mov rax, rsi
  cmovnp rax, rdx
  ret
.size cmovnp64_bits,.-cmovnp64_bits
.globl cmovp_mem64_bits
.type cmovp_mem64_bits,@function
cmovp_mem64_bits:
  push rdx
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  mov rax, rsi
  cmovp rax, QWORD PTR [rsp]
  pop rcx
  ret
.size cmovp_mem64_bits,.-cmovp_mem64_bits
.globl cmovnp_mem64_bits
.type cmovnp_mem64_bits,@function
cmovnp_mem64_bits:
  push rdx
  movq xmm0, rdi
  ucomisd xmm0, xmm0
  mov rax, rsi
  cmovnp rax, QWORD PTR [rsp]
  pop rcx
  ret
.size cmovnp_mem64_bits,.-cmovnp_mem64_bits
.globl cmp_setp32_bits
.type cmp_setp32_bits,@function
cmp_setp32_bits:
  xor eax, eax
  cmp edi, esi
  setp al
  ret
.size cmp_setp32_bits,.-cmp_setp32_bits
.globl cmp_setnp32_bits
.type cmp_setnp32_bits,@function
cmp_setnp32_bits:
  xor eax, eax
  cmp edi, esi
  setnp al
  ret
.size cmp_setnp32_bits,.-cmp_setnp32_bits
.globl cmp_setp64_bits
.type cmp_setp64_bits,@function
cmp_setp64_bits:
  xor eax, eax
  cmp rdi, rsi
  setp al
  ret
.size cmp_setp64_bits,.-cmp_setp64_bits
.globl test_setp32_bits
.type test_setp32_bits,@function
test_setp32_bits:
  xor eax, eax
  test edi, esi
  setp al
  ret
.size test_setp32_bits,.-test_setp32_bits
.globl test_setnp32_bits
.type test_setnp32_bits,@function
test_setnp32_bits:
  xor eax, eax
  test edi, esi
  setnp al
  ret
.size test_setnp32_bits,.-test_setnp32_bits
.globl test_setp64_bits
.type test_setp64_bits,@function
test_setp64_bits:
  xor eax, eax
  test rdi, rsi
  setp al
  ret
.size test_setp64_bits,.-test_setp64_bits
.globl cmp_jp32_bits
.type cmp_jp32_bits,@function
cmp_jp32_bits:
  cmp edi, esi
  jp 1f
  mov eax, 7
  ret
1:
  mov eax, 11
  ret
.size cmp_jp32_bits,.-cmp_jp32_bits
.globl cmp_jnp32_bits
.type cmp_jnp32_bits,@function
cmp_jnp32_bits:
  cmp edi, esi
  jnp 1f
  mov eax, 9
  ret
1:
  mov eax, 13
  ret
.size cmp_jnp32_bits,.-cmp_jnp32_bits
.globl test_jp64_bits
.type test_jp64_bits,@function
test_jp64_bits:
  test rdi, rsi
  jp 1f
  mov eax, 7
  ret
1:
  mov eax, 11
  ret
.size test_jp64_bits,.-test_jp64_bits
.globl test_jnp64_bits
.type test_jnp64_bits,@function
test_jnp64_bits:
  test rdi, rsi
  jnp 1f
  mov eax, 9
  ret
1:
  mov eax, 13
  ret
.size test_jnp64_bits,.-test_jnp64_bits
.globl test_cmovp32_bits
.type test_cmovp32_bits,@function
test_cmovp32_bits:
  mov eax, edx
  test rdi, rsi
  cmovp eax, ecx
  ret
.size test_cmovp32_bits,.-test_cmovp32_bits
.globl test_cmovnp64_bits
.type test_cmovnp64_bits,@function
test_cmovnp64_bits:
  mov rax, rdx
  test rdi, rsi
  cmovnp rax, rcx
  ret
.size test_cmovnp64_bits,.-test_cmovnp64_bits
.section .note.GNU-stack,"",@progbits
"""
    mask = (1 << 64) - 1

    def _s64(v: int) -> int:
        v &= mask
        return v - (1 << 64) if v >= (1 << 63) else v

    def _is_nan_bits(x: int) -> bool:
        return (
            (x & 0x7FF0000000000000) == 0x7FF0000000000000
            and (x & 0x000FFFFFFFFFFFFF) != 0
        )

    patterns = (
        0x0000000000000000,
        0x8000000000000000,
        0x0000000000000001,
        0x8000000000000001,
        0x3FF0000000000000,
        0xBFF0000000000000,
        0x7FF0000000000000,
        0xFFF0000000000000,
        0x7FF8000000000001,
        0xFFF0000012345678,
    )

    with tempfile.TemporaryDirectory(prefix="mom_parity_cc_") as td:
        root = pathlib.Path(td)
        asm_s = root / "parity.s"
        asm_o = root / "parity.o"
        asm_so = root / "parity.so"
        asm_s.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="parity_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        expected_funcs = (
            "isnan_jp_short_bits", "isnan_jnp_short_bits",
            "isnan_jp_rel32_bits", "isnan_jnp_rel32_bits",
            "setp_bits", "setnp_bits", "setp_ah_bits", "setnp_al_bits",
            "setp_mem_bits", "setnp_mem_bits",
            "cmovp32_bits", "cmovnp32_bits", "cmovp64_bits", "cmovnp64_bits",
            "cmovp_mem64_bits", "cmovnp_mem64_bits",
            "cmp_setp32_bits", "cmp_setnp32_bits", "cmp_setp64_bits",
            "test_setp32_bits", "test_setnp32_bits", "test_setp64_bits",
            "cmp_jp32_bits", "cmp_jnp32_bits", "test_jp64_bits", "test_jnp64_bits",
            "test_cmovp32_bits", "test_cmovnp64_bits",
        )
        assert set(expected_funcs).issubset(funcs), sorted(set(expected_funcs) - set(funcs))
        lib = ctypes.CDLL(str(asm_so))
        mat_counter = [0]

        def _mat(f: str, args):
            mat_counter[0] += 1
            elf = materialize_crate_to_elf64(crate, f, args)
            exe = root / f"mat_{mat_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (f, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        # Integer-ABI wrappers returning 0/1 or selected constants.
        for fname, expected_fn in (
            ("isnan_jp_short_bits", lambda x: 11 if _is_nan_bits(x) else 7),
            ("isnan_jp_rel32_bits", lambda x: 11 if _is_nan_bits(x) else 7),
            ("isnan_jnp_short_bits", lambda x: 9 if _is_nan_bits(x) else 13),
            ("isnan_jnp_rel32_bits", lambda x: 9 if _is_nan_bits(x) else 13),
            ("setp_bits", lambda x: 1 if _is_nan_bits(x) else 0),
            ("setnp_bits", lambda x: 0 if _is_nan_bits(x) else 1),
            ("setp_mem_bits", lambda x: 1 if _is_nan_bits(x) else 0),
            ("setnp_mem_bits", lambda x: 0 if _is_nan_bits(x) else 1),
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(patterns):
                exp = expected_fn(x)
                args = [_s64(x)]
                nat = int(nfn(x)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp, (fname, hex(x), nat, exp)
                assert mom == exp, (fname, hex(x), mom, exp)
                if idx in (0, 8, 9):
                    assert _mat(fname, args) == exp, (fname, hex(x))

        base_high = 0x1122334455667700
        for fname, expected_fn in (
            ("setp_ah_bits", lambda x: (base_high & ~0xFF00) | ((1 if _is_nan_bits(x) else 0) << 8)),
            ("setnp_al_bits", lambda x: (base_high & ~0xFF) | (0 if _is_nan_bits(x) else 1)),
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(patterns):
                exp = expected_fn(x)
                args = [_s64(x)]
                nat = int(nfn(x)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp, (fname, hex(x), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(x), hex(mom), hex(exp))
                if idx in (0, 8):
                    assert _mat(fname, args) == exp, (fname, hex(x))

        a32, b32 = 29, 47
        for fname, is_p in (
            ("cmovp32_bits", True), ("cmovnp32_bits", False),
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64, ctypes.c_int32, ctypes.c_int32]
            nfn.restype = ctypes.c_int32
            for idx, x in enumerate(patterns):
                unordered = _is_nan_bits(x)
                exp = (b32 if unordered else a32) if is_p else (a32 if unordered else b32)
                args = [_s64(x), a32, b32]
                nat = int(nfn(x, a32, b32))
                mom = MicroopInterpreter().run(crate, fname, args)
                assert nat == exp, (fname, hex(x), nat, exp)
                assert mom == exp, (fname, hex(x), mom, exp)
                if idx in (0, 8, 9):
                    assert _mat(fname, args) == exp, (fname, hex(x))

        a64, b64 = 0x1122334455667788, 0x9988776655443322
        for fname, is_p in (
            ("cmovp64_bits", True), ("cmovnp64_bits", False),
            ("cmovp_mem64_bits", True), ("cmovnp_mem64_bits", False),
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(patterns):
                unordered = _is_nan_bits(x)
                exp = (b64 if unordered else a64) if is_p else (a64 if unordered else b64)
                args = [_s64(x), _s64(a64), _s64(b64)]
                nat = int(nfn(x, a64, b64)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp, (fname, hex(x), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(x), hex(mom), hex(exp))
                if idx in (0, 8, 9):
                    assert _mat(fname, args) == exp, (fname, hex(x))

        # 3b. Integer CMP/TEST PF differential parity after the corrected PF
        #     interpreter predecessor: ordered integer compares/tests exercise
        #     hardware low-byte parity just like FCMP NaN unordered parity.
        pf_pairs = (
            (0x0000000000000000, 0x0000000000000000),
            (0x0000000000000000, 0x0000000000000001),
            (0x0000000000000000, 0x0000000000000003),
            (0x0000000000000000, 0x000000000000007F),
            (0x0000000000000000, 0x0000000000000080),
            (0x0000000000000000, 0x00000000000000FF),
            (0x1122334455667788, 0x8877665544332211),
            (0x00000000000000FF, 0x00000000000000FF),
            (0x0000000000000003, 0x0000000000000005),
            (0x0000000000000081, 0x0000000000000081),
            (0x123456789ABCDE10, 0x123456789ABCDE13),
            (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFF00),
        )

        def _pf(result: int) -> bool:
            return ((result & 0xFF).bit_count() & 1) == 0

        for fname, width, op, want_p in (
            ("cmp_setp32_bits", 32, "cmp", True),
            ("cmp_setnp32_bits", 32, "cmp", False),
            ("cmp_setp64_bits", 64, "cmp", True),
            ("test_setp32_bits", 32, "test", True),
            ("test_setnp32_bits", 32, "test", False),
            ("test_setp64_bits", 64, "test", True),
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            width_mask = (1 << width) - 1
            for idx, (a, b) in enumerate(pf_pairs):
                result = ((a - b) if op == "cmp" else (a & b)) & width_mask
                pf = _pf(result)
                exp = 1 if (pf if want_p else not pf) else 0
                args = [_s64(a), _s64(b)]
                nat = int(nfn(a, b)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp, (fname, hex(a), hex(b), nat, exp)
                assert mom == exp, (fname, hex(a), hex(b), mom, exp)
                if idx in (0, 2, 5, 9):
                    assert _mat(fname, args) == exp, (fname, hex(a), hex(b))

        for fname, width, op, is_p in (
            ("cmp_jp32_bits", 32, "cmp", True),
            ("cmp_jnp32_bits", 32, "cmp", False),
            ("test_jp64_bits", 64, "test", True),
            ("test_jnp64_bits", 64, "test", False),
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            width_mask = (1 << width) - 1
            for idx, (a, b) in enumerate(pf_pairs):
                result = ((a - b) if op == "cmp" else (a & b)) & width_mask
                pf = _pf(result)
                exp = (11 if pf else 7) if is_p else (9 if pf else 13)
                args = [_s64(a), _s64(b)]
                nat = int(nfn(a, b)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp, (fname, hex(a), hex(b), nat, exp)
                assert mom == exp, (fname, hex(a), hex(b), mom, exp)
                if idx in (0, 2, 5, 9):
                    assert _mat(fname, args) == exp, (fname, hex(a), hex(b))

        c32, d32 = 29, 47
        nfn = lib.test_cmovp32_bits
        nfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_int32, ctypes.c_int32]
        nfn.restype = ctypes.c_int32
        for idx, (a, b) in enumerate(pf_pairs):
            pf = _pf((a & b) & 0xFFFFFFFF)
            exp = d32 if pf else c32
            args = [_s64(a), _s64(b), c32, d32]
            nat = int(nfn(a, b, c32, d32))
            mom = MicroopInterpreter().run(crate, "test_cmovp32_bits", args)
            assert nat == exp, (hex(a), hex(b), nat, exp)
            assert mom == exp, (hex(a), hex(b), mom, exp)
            if idx in (0, 2, 5, 9):
                assert _mat("test_cmovp32_bits", args) == exp, (hex(a), hex(b))

        c64, d64 = 0x1122334455667788, 0x9988776655443322
        nfn = lib.test_cmovnp64_bits
        nfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        nfn.restype = ctypes.c_uint64
        for idx, (a, b) in enumerate(pf_pairs):
            pf = _pf(a & b)
            exp = c64 if pf else d64
            args = [_s64(a), _s64(b), _s64(c64), _s64(d64)]
            nat = int(nfn(a, b, c64, d64)) & mask
            mom = MicroopInterpreter().run(crate, "test_cmovnp64_bits", args) & mask
            assert nat == exp, (hex(a), hex(b), hex(nat), hex(exp))
            assert mom == exp, (hex(a), hex(b), hex(mom), hex(exp))
            if idx in (0, 2, 5, 9):
                assert _mat("test_cmovnp64_bits", args) == exp, (hex(a), hex(b))

        # 4. Real Clang -O2 ELF64 output: isnan/isfinite/cmovp/cmovnp plus
        #    integer-ABI wrappers; interpreter + materialized ELF64 vs native.
        clang_c = root / "parity_clang.c"
        clang_o = root / "parity_clang.o"
        clang_so = root / "parity_clang.so"
        clang_c.write_text(r"""
#include <stdint.h>
typedef union { uint64_t u; double d; } U;
__attribute__((noinline, visibility("default"))) int isnan_d(double x) { return __builtin_isnan(x); }
__attribute__((noinline, visibility("default"))) int isfinite_d(double x) { return __builtin_isfinite(x); }
__attribute__((noinline, visibility("default"))) int nan_sel(int a, int b, double x) { if (__builtin_isnan(x)) return a; return b; }
__attribute__((noinline, visibility("default"))) long nan_sel64(long a, long b, double x) { if (x != x) return a; return b; }
__attribute__((visibility("default"))) uint64_t isnan_bits(uint64_t x) { U v; v.u = x; return (uint64_t)isnan_d(v.d); }
__attribute__((visibility("default"))) uint64_t isfinite_bits(uint64_t x) { U v; v.u = x; return (uint64_t)isfinite_d(v.d); }
__attribute__((visibility("default"))) uint64_t nan_sel_bits(uint64_t x, int a, int b) { U v; v.u = x; return (uint64_t)nan_sel(a, b, v.d); }
__attribute__((visibility("default"))) uint64_t nan_sel64_bits(uint64_t x, long a, long b) { U v; v.u = x; return (uint64_t)nan_sel64(a, b, v.d); }
""")
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
             "-c", str(clang_c), "-o", str(clang_o)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-shared", str(clang_c), "-o", str(clang_so)],
            check=True, capture_output=True,
        )
        ccrate = lift_elf64_to_mom(clang_o.read_bytes(), module_name="parity_clang")
        cfuncs = {fn.name: fn for fn in ccrate.modules[0].functions}
        for fname in (
            "isnan_d", "isfinite_d", "nan_sel", "nan_sel64",
            "isnan_bits", "isfinite_bits", "nan_sel_bits", "nan_sel64_bits",
        ):
            assert fname in cfuncs, fname
        isnan_mops = cfuncs["isnan_d"].microops
        assert any(m.kind is MicroopKind.FCMP for m in isnan_mops), isnan_mops
        assert any(
            m.kind is MicroopKind.BR_IF and m.operands[1].value == CC_NP
            for m in isnan_mops
        ), isnan_mops
        for fname in ("nan_sel", "nan_sel64"):
            mops = cfuncs[fname].microops
            assert any(m.kind is MicroopKind.FCMP for m in mops), (fname, mops)
            assert any(
                m.kind is MicroopKind.BR_IF and m.operands[1].value == CC_P
                for m in mops
            ), (fname, mops)
        for fname in ("isnan_bits", "isfinite_bits", "nan_sel_bits", "nan_sel64_bits"):
            assert any(m.kind is MicroopKind.CALL_DIRECT for m in cfuncs[fname].microops), fname

        libc = ctypes.CDLL(str(clang_so))
        c_counter = [0]

        def _mat_c(fname: str, args):
            c_counter[0] += 1
            elf = materialize_crate_to_elf64(ccrate, fname, args)
            exe = root / f"matc_{c_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        for fname, expected_fn in (
            ("isnan_bits", lambda x: 1 if _is_nan_bits(x) else 0),
            ("isfinite_bits", lambda x: 0 if (_is_nan_bits(x) or (x & 0x7FFFFFFFFFFFFFFF) == 0x7FF0000000000000) else 1),
        ):
            nfn = getattr(libc, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(patterns):
                exp = expected_fn(x)
                args = [_s64(x)]
                nat = int(nfn(x)) & mask
                mom = MicroopInterpreter().run(ccrate, fname, args) & mask
                assert nat == exp, (fname, hex(x), nat, exp)
                assert mom == exp, (fname, hex(x), mom, exp)
                if idx in (0, 4, 6, 8, 9):
                    assert _mat_c(fname, args) == exp, (fname, hex(x))

        for fname, a, b, wrapper_kind in (
            ("nan_sel_bits", a32, b32, "32"),
            ("nan_sel64_bits", a64, b64, "64"),
        ):
            nfn = getattr(libc, fname)
            if wrapper_kind == "32":
                nfn.argtypes = [ctypes.c_uint64, ctypes.c_int32, ctypes.c_int32]
                nfn.restype = ctypes.c_uint64
            else:
                nfn.argtypes = [ctypes.c_uint64, ctypes.c_int64, ctypes.c_int64]
                nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(patterns):
                exp = (a if _is_nan_bits(x) else b) & mask
                args = [_s64(x), _s64(a), _s64(b)]
                nat = int(nfn(x, _s64(a), _s64(b))) & mask
                mom = MicroopInterpreter().run(ccrate, fname, args) & mask
                assert nat == exp, (fname, hex(x), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(x), hex(mom), hex(exp))
                if idx in (0, 4, 8, 9):
                    assert _mat_c(fname, args) == exp, (fname, hex(x))

    print("parity_condition_code_lift_and_parity: PASS (JP/JNP short/rel32, SETP/SETNP reg/mem/high-byte, CMOVP/CMOVNP 32/64 reg/mem + real Clang isnan/isfinite differential parity)")


def test_cvtsi2sd_r32_signed_lift_and_parity() -> None:
    """A9-ELF signed 32-bit CVTSI2SD xmm, r/m32 (F2 [REX] 0F 2A /r, REX.W=0).

    Accepted for Target.X86_64Linux only; Win64/other targets stay fail-closed
    with the existing REX.W-required diagnostic. Lowering uses GPR18 scratch
    only (GPR20 remains A6b Win64 spill-reserved): copy/load low32, existing
    _emit_sext32 (AND/XOR/SUB immediates; flag-inert in MOM oracle and native
    materializer preserves live RFLAGS), then FCVT_I2F. REX.W 64-bit path is
    unchanged; reverse 32-bit CVTTSD2SI is covered by A12 for Linux and remains
    fail-closed on Win64/other targets.
    """
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass, Target
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        if op.tag == "mem":
            return ("mem", op.value[0].cls, op.value[0].idx, op.value[1])
        return (op.tag, op.value)

    GPR = RegClass.GPR
    XMM = RegClass.XMM
    RET = (MicroopKind.RET, ())

    def _lift(hx: str, name: str, target=Target.X86_64Linux):
        return lift_function_bytes(
            name, bytes.fromhex(hx), 0, {}, {}, {}, target=target,
        )

    def _shape(hx: str, name: str, target=Target.X86_64Linux):
        fn = _lift(hx, name, target)
        for mop in fn.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is XMM:
                    assert op.value.idx != 16, (name, mop)
                if op.tag == "reg" and op.value.cls is GPR:
                    assert op.value.idx != 20, (name, mop)
        return [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]

    def _sext18():
        return [
            (MicroopKind.AND_R, (("reg", GPR, 18), ("imm", 0xFFFFFFFF))),
            (MicroopKind.XOR_R, (("reg", GPR, 18), ("imm", 0x80000000))),
            (MicroopKind.SUB_R, (("reg", GPR, 18), ("imm", 0x80000000))),
        ]

    # 1. Exact accepted 32-bit shapes (Linux target).
    assert _shape("f2 0f 2a c1 c3", "r32_reg_lo") == [
        (MicroopKind.MOV_R, (("reg", GPR, 18), ("reg", GPR, 1))),
        *_sext18(),
        (MicroopKind.FCVT_I2F, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f2 45 0f 2a c1 c3", "r32_reg_hi") == [
        (MicroopKind.MOV_R, (("reg", GPR, 18), ("reg", GPR, 9))),
        *_sext18(),
        (MicroopKind.FCVT_I2F, (("reg", XMM, 8), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f2 40 0f 2a c7 c3", "r32_reg_empty_rex") == [
        (MicroopKind.MOV_R, (("reg", GPR, 18), ("reg", GPR, 7))),
        *_sext18(),
        (MicroopKind.FCVT_I2F, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f2 0f 2a c4 c3", "r32_reg_rm4") == [
        (MicroopKind.MOV_R, (("reg", GPR, 18), ("reg", GPR, 4))),
        *_sext18(),
        (MicroopKind.FCVT_I2F, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f2 0f 2a 47 08 c3", "r32_mem_base") == [
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 7, 8), ("imm", 4),
        )),
        *_sext18(),
        (MicroopKind.FCVT_I2F, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f2 44 0f 2a 47 08 c3", "r32_mem_hi_dst") == [
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 7, 8), ("imm", 4),
        )),
        *_sext18(),
        (MicroopKind.FCVT_I2F, (("reg", XMM, 8), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f2 42 0f 2a 44 c7 10 c3", "r32_mem_sib_rexx") == [
        (MicroopKind.MOV_R, (("reg", GPR, 16), ("reg", GPR, 8))),
        (MicroopKind.SHL_R, (("reg", GPR, 16), ("imm", 3))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("reg", GPR, 7))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("imm", 16))),
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 16, 0), ("imm", 4),
        )),
        *_sext18(),
        (MicroopKind.FCVT_I2F, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    # Existing REX.W 64-bit shapes unchanged under both x86-64 targets.
    for target in (Target.X86_64Linux, Target.X86_64Windows):
        assert _shape("f2 48 0f 2a c1 c3", "r64_reg", target) == [
            (MicroopKind.FCVT_I2F, (("reg", XMM, 0), ("reg", GPR, 1))),
            RET,
        ]
        assert _shape("f2 48 0f 2a 47 08 c3", "r64_mem", target) == [
            (MicroopKind.LOAD_R, (
                ("reg", GPR, 18), ("mem", GPR, 7, 8), ("imm", 8),
            )),
            (MicroopKind.FCVT_I2F, (("reg", XMM, 0), ("reg", GPR, 18))),
            RET,
        ]

    # 2. Fail-closed matrix: malformed prefixes/REX, truncation, unrelocated
    #    RIP; Windows/other targets reject 32-bit 2A/2C.
    rejected_linux = (
        ("cvtsi2sd_dup_f2", "f2 f2 0f 2a c1 c3", "duplicate mandatory F2"),
        ("cvtsi2sd_conflict_66_f2", "66 f2 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_conflict_f2_66", "f2 66 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_f3", "f3 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_lock", "f2 f0 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_fs", "64 f2 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_gs", "65 f2 0f 2a 07 c3", "unsupported"),
        ("cvtsi2sd_cs", "2e f2 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_ds", "26 f2 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_es", "36 f2 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_ss", "3e f2 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_addr", "67 f2 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_rex_before_f2", "48 f2 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_dup_rex", "f2 40 40 0f 2a c1 c3", "unsupported"),
        ("cvtsi2sd_reg_rexx", "f2 42 0f 2a c1 c3", "REX.X"),
        ("cvtsi2sd_trunc_modrm", "f2 0f 2a", "truncated"),
        ("cvtsi2sd_trunc_disp8", "f2 0f 2a 47", "truncated"),
        ("cvtsi2sd_trunc_sib", "f2 0f 2a 04", "truncated"),
        ("cvtsi2sd_trunc_riprel", "f2 0f 2a 05 00", "truncated"),
        ("cvtsi2sd_unreloc_riprel", "f2 0f 2a 05 00 00 00 00 c3", "no data relocation"),
    )
    for name, hx, needle in rejected_linux:
        try:
            _lift(hx, name, Target.X86_64Linux)
        except ElfLiftError as exc:
            assert needle in str(exc), (name, str(exc))
        else:
            raise AssertionError(f"{name}: expected ElfLiftError")
    for target in (Target.X86_64Windows, Target.ARM64Linux, Target.RiscV64Linux):
        for name, hx in (
            ("r32_reg", "f2 0f 2a c1 c3"),
            ("r32_mem", "f2 0f 2a 07 c3"),
            ("r32_high", "f2 45 0f 2a c1 c3"),
            ("r32_empty_rex", "f2 40 0f 2a c7 c3"),
            ("cvttsd2si_r32_reg", "f2 0f 2c c1 c3"),
            ("cvttsd2si_r32_mem", "f2 0f 2c 07 c3"),
        ):
            try:
                _lift(hx, name, target)
            except ElfLiftError as exc:
                assert "REX.W" in str(exc), (target, name, str(exc))
            else:
                raise AssertionError(f"{target.name} {name}: expected ElfLiftError")

    # 3. Differential execution fixture: register/stack/SIB/REX.X/RIP forms
    #    and RFLAGS preservation; interpreter + materialized ELF64 vs native.
    if not (shutil.which("gcc") and shutil.which("clang")):
        raise unittest.SkipTest("gcc and clang required for A9 CVTSI2SD r32 tests")
    mask = (1 << 64) - 1

    def _s64(v: int) -> int:
        v &= mask
        return v - (1 << 64) if v >= (1 << 63) else v

    def _dbl_bits(val: float) -> int:
        return struct.unpack("<Q", struct.pack("<d", val))[0]

    def _signed32(x: int) -> int:
        low = x & 0xFFFFFFFF
        return low - (1 << 32) if low >= (1 << 31) else low

    asm_src = r"""
.intel_syntax noprefix
.section .rodata
.align 4
i32_neg_const:
  .long 0x80000000
.text
.globl i32_reg_to_d_bits
.type i32_reg_to_d_bits,@function
i32_reg_to_d_bits:
  cvtsi2sd xmm0, edi
  movq rax, xmm0
  ret
.size i32_reg_to_d_bits,.-i32_reg_to_d_bits
.globl i32_reg_hi_xmm_to_d_bits
.type i32_reg_hi_xmm_to_d_bits,@function
i32_reg_hi_xmm_to_d_bits:
  cvtsi2sd xmm9, edi
  movq rax, xmm9
  ret
.size i32_reg_hi_xmm_to_d_bits,.-i32_reg_hi_xmm_to_d_bits
.globl i32_reg_hi_gpr_to_d_bits
.type i32_reg_hi_gpr_to_d_bits,@function
i32_reg_hi_gpr_to_d_bits:
  mov r9, rdi
  cvtsi2sd xmm0, r9d
  movq rax, xmm0
  ret
.size i32_reg_hi_gpr_to_d_bits,.-i32_reg_hi_gpr_to_d_bits
.globl i32_stack_to_d_bits
.type i32_stack_to_d_bits,@function
i32_stack_to_d_bits:
  push rdi
  cvtsi2sd xmm0, DWORD PTR [rsp]
  movq rax, xmm0
  pop rcx
  ret
.size i32_stack_to_d_bits,.-i32_stack_to_d_bits
.globl i32_sib_rexx_to_d_bits
.type i32_sib_rexx_to_d_bits,@function
i32_sib_rexx_to_d_bits:
  push rdi
  mov r8, 0
  cvtsi2sd xmm0, DWORD PTR [rsp + r8*4]
  movq rax, xmm0
  pop rcx
  ret
.size i32_sib_rexx_to_d_bits,.-i32_sib_rexx_to_d_bits
.globl i32_riprel_to_d_bits
.type i32_riprel_to_d_bits,@function
i32_riprel_to_d_bits:
  cvtsi2sd xmm0, DWORD PTR [rip + i32_neg_const]
  movq rax, xmm0
  ret
.size i32_riprel_to_d_bits,.-i32_riprel_to_d_bits
.globl i32_flags_bits
.type i32_flags_bits,@function
i32_flags_bits:
  xor eax, eax
  xor ecx, ecx
  cmp rdi, 5
  cvtsi2sd xmm0, esi
  sete al
  setb cl
  movzx eax, al
  movzx ecx, cl
  shl ecx, 1
  or eax, ecx
  ret
.size i32_flags_bits,.-i32_flags_bits
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_cvtsi2sd_r32_") as td:
        root = pathlib.Path(td)
        asm_s = root / "cvt.s"
        asm_o = root / "cvt.o"
        asm_so = root / "cvt.so"
        asm_s.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="cvt_r32_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        expected_funcs = (
            "i32_reg_to_d_bits", "i32_reg_hi_xmm_to_d_bits",
            "i32_reg_hi_gpr_to_d_bits", "i32_stack_to_d_bits",
            "i32_sib_rexx_to_d_bits", "i32_riprel_to_d_bits", "i32_flags_bits",
        )
        assert set(expected_funcs).issubset(funcs), sorted(set(expected_funcs) - set(funcs))
        lib = ctypes.CDLL(str(asm_so))
        mat_counter = [0]

        def _mat(f: str, args):
            mat_counter[0] += 1
            elf = materialize_crate_to_elf64(crate, f, args)
            exe = root / f"mat_{mat_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (f, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        inputs = (
            0x0000000000000000,
            0x0000000000000001,
            0x00000000FFFFFFFF,
            0x0000000080000000,
            0x000000007FFFFFFF,
            0x0000000080000001,
            0xFFFFFFFF7FFFFFFF,
            0xDEADBEEF80000000,
            0x123456789ABCDEF0,
            0xFFFFFFFFFF000000,
        )
        for fname in (
            "i32_reg_to_d_bits", "i32_reg_hi_xmm_to_d_bits",
            "i32_reg_hi_gpr_to_d_bits", "i32_stack_to_d_bits",
            "i32_sib_rexx_to_d_bits",
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(inputs):
                exp = _dbl_bits(float(_signed32(x)))
                args = [_s64(x)]
                nat = int(nfn(x)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp, (fname, hex(x), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(x), hex(mom), hex(exp))
                if idx in (0, 3, 7, 8):
                    assert _mat(fname, args) == exp, (fname, hex(x))

        rip_exp = _dbl_bits(float(-2147483648))
        rip_nfn = lib.i32_riprel_to_d_bits
        rip_nfn.argtypes = []
        rip_nfn.restype = ctypes.c_uint64
        assert (int(rip_nfn()) & mask) == rip_exp
        assert (MicroopInterpreter().run(crate, "i32_riprel_to_d_bits", []) & mask) == rip_exp
        assert _mat("i32_riprel_to_d_bits", []) == rip_exp
        rip_fn = funcs["i32_riprel_to_d_bits"]
        rip_load = next(m for m in rip_fn.microops if m.kind is MicroopKind.LOAD_R)
        assert rip_load.operands[2].value == 4, rip_load

        flags_nfn = lib.i32_flags_bits
        flags_nfn.argtypes = [ctypes.c_int64, ctypes.c_uint64]
        flags_nfn.restype = ctypes.c_int64
        for cmpv in (3, 4, 5, 6):
            exp = (1 if cmpv == 5 else 0) | ((1 if cmpv < 5 else 0) << 1)
            args = [cmpv, _s64(0xDEADBEEF80000000)]
            nat = int(flags_nfn(*args))
            mom = MicroopInterpreter().run(crate, "i32_flags_bits", args)
            assert nat == exp, (cmpv, nat, exp)
            assert mom == exp, (cmpv, mom, exp)
            if cmpv in (4, 5):
                assert _mat("i32_flags_bits", args) == exp, cmpv

        # 4. Real Clang -O2 -fPIC ELF64 fixture: i32/i16/i8/mem -> double.
        clang_c = root / "cvt_clang.c"
        clang_o = root / "cvt_clang.o"
        clang_so = root / "cvt_clang.so"
        clang_c.write_text(r"""
#include <stdint.h>
typedef union { uint64_t u; double d; } U;
__attribute__((noinline, visibility("default"))) double i32_to_d(int32_t x) { return (double)x; }
__attribute__((noinline, visibility("default"))) double i16_to_d(int16_t x) { return (double)x; }
__attribute__((noinline, visibility("default"))) double i8_to_d(int8_t x) { return (double)x; }
__attribute__((noinline, visibility("default"))) double i32_mem_to_d(const int32_t *p) { return (double)*p; }
__attribute__((visibility("default"))) uint64_t i32_to_d_bits(uint64_t x) { U r; r.d = i32_to_d((int32_t)x); return r.u; }
__attribute__((visibility("default"))) uint64_t i16_to_d_bits(uint64_t x) { U r; r.d = i16_to_d((int16_t)x); return r.u; }
__attribute__((visibility("default"))) uint64_t i8_to_d_bits(uint64_t x) { U r; r.d = i8_to_d((int8_t)x); return r.u; }
""")
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
             "-c", str(clang_c), "-o", str(clang_o)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-shared", str(clang_c), "-o", str(clang_so)],
            check=True, capture_output=True,
        )
        ccrate = lift_elf64_to_mom(clang_o.read_bytes(), module_name="cvt_r32_clang")
        cfuncs = {fn.name: fn for fn in ccrate.modules[0].functions}
        for fname in (
            "i32_to_d", "i16_to_d", "i8_to_d", "i32_mem_to_d",
            "i32_to_d_bits", "i16_to_d_bits", "i8_to_d_bits",
        ):
            assert fname in cfuncs, fname
        for fname in ("i32_to_d", "i16_to_d", "i8_to_d"):
            kinds = [m.kind for m in cfuncs[fname].microops]
            assert kinds == [
                MicroopKind.MOV_R, MicroopKind.AND_R, MicroopKind.XOR_R,
                MicroopKind.SUB_R, MicroopKind.FCVT_I2F, MicroopKind.RET,
            ], (fname, kinds)
        mem_kinds = [m.kind for m in cfuncs["i32_mem_to_d"].microops]
        assert mem_kinds == [
            MicroopKind.LOAD_R, MicroopKind.AND_R, MicroopKind.XOR_R,
            MicroopKind.SUB_R, MicroopKind.FCVT_I2F, MicroopKind.RET,
        ], mem_kinds
        mem_load = next(
            m for m in cfuncs["i32_mem_to_d"].microops if m.kind is MicroopKind.LOAD_R
        )
        assert mem_load.operands[2].value == 4, mem_load
        for fname in ("i32_to_d_bits", "i16_to_d_bits", "i8_to_d_bits"):
            assert any(
                m.kind is MicroopKind.CALL_DIRECT for m in cfuncs[fname].microops
            ), fname

        libc = ctypes.CDLL(str(clang_so))
        c_counter = [0]

        def _mat_c(fname: str, args):
            c_counter[0] += 1
            elf = materialize_crate_to_elf64(ccrate, fname, args)
            exe = root / f"matc_{c_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        def _signed16(x: int) -> int:
            low = x & 0xFFFF
            return low - (1 << 16) if low >= (1 << 15) else low

        def _signed8(x: int) -> int:
            low = x & 0xFF
            return low - (1 << 8) if low >= (1 << 7) else low

        for fname, conv in (
            ("i32_to_d_bits", _signed32),
            ("i16_to_d_bits", _signed16),
            ("i8_to_d_bits", _signed8),
        ):
            nfn = getattr(libc, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(inputs):
                exp = _dbl_bits(float(conv(x)))
                args = [_s64(x)]
                nat = int(nfn(x)) & mask
                mom = MicroopInterpreter().run(ccrate, fname, args) & mask
                assert nat == exp, (fname, hex(x), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(x), hex(mom), hex(exp))
                if idx in (0, 3, 7, 8):
                    assert _mat_c(fname, args) == exp, (fname, hex(x))

    print("cvtsi2sd_r32_signed_lift_and_parity: PASS (F2 [REX] 0F 2A r/m32 reg/mem/SIB/RIP, sign-ext + FCVT_I2F, RFLAGS preserved + real Clang i32/i16/i8 differential parity; Win64/0x2C fail-closed)")


def test_movd_r32_raw_bit_transfer_lift_and_parity() -> None:
    """A10-ELF 32-bit MOVD raw-bit transfers (66 [REX] 0F 6E/7E, REX.W=0).

    Accepted for Target.X86_64Linux only; Win64/ARM64/RISC-V stay fail-closed
    with the existing REX.W-required diagnostic. Lowering uses existing
    microops only: reg/mem MOVD-to-XMM uses MOV_R/LOAD_R(width=4) ->
    zext32 (flag-inert in MOM, materializer preserves live RFLAGS) ->
    MOVQ_TO_XMM; reg/mem MOVD-from-XMM uses MOVQ_FROM_XMM -> zext32 or
    STORE_R(width=4). GPR18 only scratch; GPR20 remains A6b Win64
    spill-reserved. Closed scalar-harness boundary models only low32/low64
    bits; no scalar-f32 arithmetic is added. REX.W=1 reg-direct MOVQ behavior
    and 64-bit memory MOVQ reject remain unchanged.
    """
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass, Target
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        if op.tag == "mem":
            return ("mem", op.value[0].cls, op.value[0].idx, op.value[1])
        return (op.tag, op.value)

    GPR = RegClass.GPR
    XMM = RegClass.XMM
    RET = (MicroopKind.RET, ())

    def _lift(hx: str, name: str, target=Target.X86_64Linux):
        return lift_function_bytes(
            name, bytes.fromhex(hx), 0, {}, {}, {}, target=target,
        )

    def _shape(hx: str, name: str, target=Target.X86_64Linux):
        fn = _lift(hx, name, target)
        for mop in fn.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is XMM:
                    assert op.value.idx != 16, (name, mop)
                if op.tag == "reg" and op.value.cls is GPR:
                    assert op.value.idx != 20, (name, mop)
        return [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]

    # 1. Exact accepted 32-bit MOVD shapes (Linux target).
    assert _shape("66 0f 6e c1 c3", "movd_to_reg") == [
        (MicroopKind.MOV_R, (("reg", GPR, 18), ("reg", GPR, 1))),
        (MicroopKind.AND_R, (("reg", GPR, 18), ("imm", 0xFFFFFFFF))),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("66 45 0f 6e c1 c3", "movd_to_reg_hi") == [
        (MicroopKind.MOV_R, (("reg", GPR, 18), ("reg", GPR, 9))),
        (MicroopKind.AND_R, (("reg", GPR, 18), ("imm", 0xFFFFFFFF))),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 8), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("66 40 0f 6e c7 c3", "movd_to_reg_empty_rex") == [
        (MicroopKind.MOV_R, (("reg", GPR, 18), ("reg", GPR, 7))),
        (MicroopKind.AND_R, (("reg", GPR, 18), ("imm", 0xFFFFFFFF))),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("66 0f 6e c4 c3", "movd_to_reg_rm4") == [
        (MicroopKind.MOV_R, (("reg", GPR, 18), ("reg", GPR, 4))),
        (MicroopKind.AND_R, (("reg", GPR, 18), ("imm", 0xFFFFFFFF))),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("66 0f 6e 47 08 c3", "movd_to_mem_base") == [
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 7, 8), ("imm", 4),
        )),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("66 42 0f 6e 44 c7 10 c3", "movd_to_mem_sib_rexx") == [
        (MicroopKind.MOV_R, (("reg", GPR, 16), ("reg", GPR, 8))),
        (MicroopKind.SHL_R, (("reg", GPR, 16), ("imm", 3))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("reg", GPR, 7))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("imm", 16))),
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 16, 0), ("imm", 4),
        )),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("66 0f 7e c1 c3", "movd_from_reg") == [
        (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 1), ("reg", XMM, 0))),
        (MicroopKind.AND_R, (("reg", GPR, 1), ("imm", 0xFFFFFFFF))),
        RET,
    ]
    assert _shape("66 45 0f 7e c1 c3", "movd_from_reg_hi") == [
        (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 9), ("reg", XMM, 8))),
        (MicroopKind.AND_R, (("reg", GPR, 9), ("imm", 0xFFFFFFFF))),
        RET,
    ]
    assert _shape("66 0f 7e 4f 08 c3", "movd_from_mem_base") == [
        (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 18), ("reg", XMM, 1))),
        (MicroopKind.STORE_R, (
            ("mem", GPR, 7, 8), ("reg", GPR, 18), ("imm", 4),
        )),
        RET,
    ]
    assert _shape("66 42 0f 7e 4c c7 10 c3", "movd_from_mem_sib_rexx") == [
        (MicroopKind.MOV_R, (("reg", GPR, 16), ("reg", GPR, 8))),
        (MicroopKind.SHL_R, (("reg", GPR, 16), ("imm", 3))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("reg", GPR, 7))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("imm", 16))),
        (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 18), ("reg", XMM, 1))),
        (MicroopKind.STORE_R, (
            ("mem", GPR, 16, 0), ("reg", GPR, 18), ("imm", 4),
        )),
        RET,
    ]
    for target in (Target.X86_64Linux, Target.X86_64Windows):
        assert _shape("66 48 0f 6e c1 c3", "movq_to_reg", target) == [
            (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 1))),
            RET,
        ]
        assert _shape("66 48 0f 7e c1 c3", "movq_from_reg", target) == [
            (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 1), ("reg", XMM, 0))),
            RET,
        ]

    # 2. Fail-closed matrix: malformed prefixes/REX/truncation/unrelocated RIP,
    #    64-bit memory MOVQ reject unchanged; Windows/other targets reject
    #    well-formed 32-bit MOVD forms.
    rejected_linux = (
        ("movq_to_mem", "66 48 0f 6e 07 c3", "memory operand"),
        ("movq_from_mem", "66 48 0f 7e 07 c3", "memory operand"),
        ("movd_dup_66", "66 66 0f 6e c1 c3", "duplicate mandatory 66"),
        ("movd_from_dup_66", "66 66 0f 7e c1 c3", "duplicate mandatory 66"),
        ("movd_conflict_66_f2", "66 f2 0f 6e c1 c3", "unsupported"),
        ("movd_conflict_f2_66", "f2 66 0f 6e c1 c3", "unsupported"),
        ("movd_f3", "f3 66 0f 6e c1 c3", "unsupported"),
        ("movd_lock", "66 f0 0f 6e c1 c3", "unsupported"),
        ("movd_fs", "64 66 0f 6e c1 c3", "unsupported"),
        ("movd_addr", "67 66 0f 6e c1 c3", "unsupported"),
        ("movd_rex_before_66", "48 66 0f 6e c1 c3", "unsupported"),
        ("movd_dup_rex", "66 40 40 0f 6e c1 c3", "unsupported"),
        ("movd_reg_rexx", "66 42 0f 6e c1 c3", "REX.X"),
        ("movd_from_reg_rexx", "66 42 0f 7e c1 c3", "REX.X"),
        ("movd_trunc_modrm", "66 0f 6e", "truncated"),
        ("movd_from_trunc_modrm", "66 0f 7e", "truncated"),
        ("movd_trunc_disp8", "66 0f 6e 47", "truncated"),
        ("movd_trunc_sib", "66 0f 6e 04", "truncated"),
        ("movd_trunc_riprel", "66 0f 6e 05 00", "truncated"),
        ("movd_unreloc_riprel", "66 0f 6e 05 00 00 00 00 c3", "no data relocation"),
    )
    for name, hx, needle in rejected_linux:
        try:
            _lift(hx, name, Target.X86_64Linux)
        except ElfLiftError as exc:
            assert needle in str(exc), (name, str(exc))
        else:
            raise AssertionError(f"{name}: expected ElfLiftError")
    for target in (Target.X86_64Windows, Target.ARM64Linux, Target.RiscV64Linux):
        for name, hx in (
            ("movd_to_reg", "66 0f 6e c1 c3"),
            ("movd_to_mem", "66 0f 6e 07 c3"),
            ("movd_from_reg", "66 0f 7e c1 c3"),
            ("movd_from_mem", "66 0f 7e 07 c3"),
        ):
            try:
                _lift(hx, name, target)
            except ElfLiftError as exc:
                assert "REX.W" in str(exc), (target, name, str(exc))
            else:
                raise AssertionError(f"{target.name} {name}: expected ElfLiftError")

    # 3. Differential execution fixture: reg/stack/SIB/REX.X/RIP roundtrips,
    #    high XMM/GPR forms and RFLAGS preservation; interpreter/materialized/native.
    if not (shutil.which("gcc") and shutil.which("clang")):
        raise unittest.SkipTest("gcc and clang required for A10 MOVD r32 tests")
    mask = (1 << 64) - 1

    def _s64(v: int) -> int:
        v &= mask
        return v - (1 << 64) if v >= (1 << 63) else v

    asm_src = r"""
.intel_syntax noprefix
.section .rodata
.align 4
movd_const:
  .long 0xDEADBEEF
.text
.globl movd_reg_roundtrip_bits
.type movd_reg_roundtrip_bits,@function
movd_reg_roundtrip_bits:
  movd xmm0, edi
  movd eax, xmm0
  ret
.size movd_reg_roundtrip_bits,.-movd_reg_roundtrip_bits
.globl movd_hi_xmm_bits
.type movd_hi_xmm_bits,@function
movd_hi_xmm_bits:
  movd xmm9, edi
  movd eax, xmm9
  ret
.size movd_hi_xmm_bits,.-movd_hi_xmm_bits
.globl movd_hi_gpr_bits
.type movd_hi_gpr_bits,@function
movd_hi_gpr_bits:
  mov r9, rdi
  movd xmm0, r9d
  movd r9d, xmm0
  mov rax, r9
  ret
.size movd_hi_gpr_bits,.-movd_hi_gpr_bits
.globl movd_stack_load_bits
.type movd_stack_load_bits,@function
movd_stack_load_bits:
  push rdi
  movd xmm0, DWORD PTR [rsp]
  movd eax, xmm0
  pop rcx
  ret
.size movd_stack_load_bits,.-movd_stack_load_bits
.globl movd_stack_store_bits
.type movd_stack_store_bits,@function
movd_stack_store_bits:
  push rax
  movd xmm0, edi
  movd DWORD PTR [rsp], xmm0
  mov eax, DWORD PTR [rsp]
  pop rcx
  ret
.size movd_stack_store_bits,.-movd_stack_store_bits
.globl movd_sib_rexx_bits
.type movd_sib_rexx_bits,@function
movd_sib_rexx_bits:
  push rdi
  mov r8, 0
  movd xmm0, DWORD PTR [rsp + r8*4]
  movd eax, xmm0
  pop rcx
  ret
.size movd_sib_rexx_bits,.-movd_sib_rexx_bits
.globl movd_riprel_bits
.type movd_riprel_bits,@function
movd_riprel_bits:
  movd xmm0, DWORD PTR [rip + movd_const]
  movd eax, xmm0
  ret
.size movd_riprel_bits,.-movd_riprel_bits
.globl movd_flags_bits
.type movd_flags_bits,@function
movd_flags_bits:
  xor eax, eax
  xor ecx, ecx
  movd xmm0, esi
  cmp rdi, 5
  movd edx, xmm0
  sete al
  setb cl
  movzx eax, al
  movzx ecx, cl
  shl ecx, 1
  or eax, ecx
  ret
.size movd_flags_bits,.-movd_flags_bits
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_movd_r32_") as td:
        root = pathlib.Path(td)
        asm_s = root / "movd.s"
        asm_o = root / "movd.o"
        asm_so = root / "movd.so"
        asm_s.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="movd_r32_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        expected_funcs = (
            "movd_reg_roundtrip_bits", "movd_hi_xmm_bits", "movd_hi_gpr_bits",
            "movd_stack_load_bits", "movd_stack_store_bits",
            "movd_sib_rexx_bits", "movd_riprel_bits", "movd_flags_bits",
        )
        assert set(expected_funcs).issubset(funcs), sorted(set(expected_funcs) - set(funcs))
        lib = ctypes.CDLL(str(asm_so))
        mat_counter = [0]

        def _mat(f: str, args):
            mat_counter[0] += 1
            elf = materialize_crate_to_elf64(crate, f, args)
            exe = root / f"mat_{mat_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (f, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        inputs = (
            0x0000000000000000,
            0x0000000000000001,
            0x00000000FFFFFFFF,
            0x0000000080000000,
            0x000000003F800000,
            0x000000007FC00001,
            0x000000007F800001,
            0xDEADBEEF12345678,
            0xFFFFFFFF80000000,
            0x1122334455667788,
        )
        for fname in (
            "movd_reg_roundtrip_bits", "movd_hi_xmm_bits", "movd_hi_gpr_bits",
            "movd_stack_load_bits", "movd_stack_store_bits", "movd_sib_rexx_bits",
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(inputs):
                exp = x & 0xFFFFFFFF
                args = [_s64(x)]
                nat = int(nfn(x)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp, (fname, hex(x), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(x), hex(mom), hex(exp))
                if idx in (0, 4, 5, 7, 9):
                    assert _mat(fname, args) == exp, (fname, hex(x))

        rip_nfn = lib.movd_riprel_bits
        rip_nfn.argtypes = []
        rip_nfn.restype = ctypes.c_uint64
        assert int(rip_nfn()) == 0xDEADBEEF
        assert MicroopInterpreter().run(crate, "movd_riprel_bits", []) == 0xDEADBEEF
        assert _mat("movd_riprel_bits", []) == 0xDEADBEEF
        rip_fn = funcs["movd_riprel_bits"]
        rip_load = next(m for m in rip_fn.microops if m.kind is MicroopKind.LOAD_R)
        assert rip_load.operands[2].value == 4, rip_load

        flags_nfn = lib.movd_flags_bits
        flags_nfn.argtypes = [ctypes.c_int64, ctypes.c_uint64]
        flags_nfn.restype = ctypes.c_int64
        for cmpv in (3, 4, 5, 6):
            exp = (1 if cmpv == 5 else 0) | ((1 if cmpv < 5 else 0) << 1)
            args = [cmpv, _s64(0xDEADBEEF)]
            nat = int(flags_nfn(*args))
            mom = MicroopInterpreter().run(crate, "movd_flags_bits", args)
            assert nat == exp, (cmpv, nat, exp)
            assert mom == exp, (cmpv, mom, exp)
            if cmpv in (4, 5):
                assert _mat("movd_flags_bits", args) == exp, cmpv

        # 4. Real Clang -O2 -fPIC ELF64 fixture: float bitcast helpers + roundtrip.
        clang_c = root / "movd_clang.c"
        clang_o = root / "movd_clang.o"
        clang_so = root / "movd_clang.so"
        clang_c.write_text(r"""
#include <stdint.h>
__attribute__((noinline, visibility("default"))) uint32_t f32_to_bits(float x) { return __builtin_bit_cast(uint32_t, x); }
__attribute__((noinline, visibility("default"))) float bits_to_f32(uint32_t u) { return __builtin_bit_cast(float, u); }
__attribute__((visibility("default"))) uint32_t f32_roundtrip(uint32_t u) { return f32_to_bits(bits_to_f32(u)); }
""")
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
             "-c", str(clang_c), "-o", str(clang_o)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-shared", str(clang_c), "-o", str(clang_so)],
            check=True, capture_output=True,
        )
        ccrate = lift_elf64_to_mom(clang_o.read_bytes(), module_name="movd_r32_clang")
        cfuncs = {fn.name: fn for fn in ccrate.modules[0].functions}
        for fname in ("f32_to_bits", "bits_to_f32", "f32_roundtrip"):
            assert fname in cfuncs, fname
        assert [m.kind for m in cfuncs["f32_to_bits"].microops] == [
            MicroopKind.MOVQ_FROM_XMM, MicroopKind.AND_R, MicroopKind.RET,
        ]
        assert [m.kind for m in cfuncs["bits_to_f32"].microops] == [
            MicroopKind.MOV_R, MicroopKind.AND_R, MicroopKind.MOVQ_TO_XMM,
            MicroopKind.RET,
        ]
        assert any(
            m.kind is MicroopKind.CALL_DIRECT for m in cfuncs["f32_roundtrip"].microops
        ), cfuncs["f32_roundtrip"].microops

        libc = ctypes.CDLL(str(clang_so))
        rt = libc.f32_roundtrip
        rt.argtypes = [ctypes.c_uint32]
        rt.restype = ctypes.c_uint32
        c_counter = [0]

        def _mat_c(fname: str, args):
            c_counter[0] += 1
            elf = materialize_crate_to_elf64(ccrate, fname, args)
            exe = root / f"matc_{c_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        for idx, x in enumerate((
            0x00000000, 0x00000001, 0xFFFFFFFF, 0x80000000,
            0x3F800000, 0x7FC00001, 0x7F800001, 0x00000001,
            0xDEADBEEF, 0x12345678,
        )):
            exp = x
            args = [x]
            nat = int(rt(x)) & 0xFFFFFFFF
            mom = MicroopInterpreter().run(ccrate, "f32_roundtrip", args) & 0xFFFFFFFF
            assert nat == exp, (hex(x), hex(nat), hex(exp))
            assert mom == exp, (hex(x), hex(mom), hex(exp))
            if idx in (0, 3, 5, 7, 8):
                assert _mat_c("f32_roundtrip", args) == exp, hex(x)

    print("movd_r32_raw_bit_transfer_lift_and_parity: PASS (66 [REX] 0F 6E/7E REX.W=0 reg/mem/SIB/RIP MOVD, zero-extend semantics, RFLAGS preserved + real Clang float bitcast roundtrip differential parity; Win64/64-bit-mem fail-closed)")


def test_movss_r32_memory_lift_and_parity() -> None:
    """A11-ELF scalar f32 MOVSS memory load/store raw-bit transfers.

    F3 [REX] 0F 10 /r mod!=3 (MOVSS xmm, m32) -> LOAD_R GPR18,[eff],4 ->
    MOVQ_TO_XMM dst,GPR18; F3 [REX] 0F 11 /r mod!=3 (MOVSS m32, xmm) ->
    MOVQ_FROM_XMM GPR18,src -> STORE_R [eff],GPR18,4. Accepted for
    Target.X86_64Linux only; register-direct merge forms, REX.W, and Win64/
    ARM64/RISC-V stay fail-closed. GPR18 only scratch; GPR20 reserved.
    Closed scalar-harness boundary models only low32/low64 bits; MOVSS m32
    load clears bits [127:32] per ISA and no scalar-f32 arithmetic is added.
    """
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass, Target
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        if op.tag == "mem":
            return ("mem", op.value[0].cls, op.value[0].idx, op.value[1])
        return (op.tag, op.value)

    GPR = RegClass.GPR
    XMM = RegClass.XMM
    RET = (MicroopKind.RET, ())

    def _lift(hx: str, name: str, target=Target.X86_64Linux):
        return lift_function_bytes(
            name, bytes.fromhex(hx), 0, {}, {}, {}, target=target,
        )

    def _shape(hx: str, name: str, target=Target.X86_64Linux):
        fn = _lift(hx, name, target)
        for mop in fn.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is XMM:
                    assert op.value.idx != 16, (name, mop)
                if op.tag == "reg" and op.value.cls is GPR:
                    assert op.value.idx != 20, (name, mop)
        return [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]

    # 1. Exact accepted MOVSS memory load/store shapes (Linux target).
    assert _shape("f3 0f 10 07 c3", "movss_load_base") == [
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 7, 0), ("imm", 4),
        )),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f3 44 0f 10 47 08 c3", "movss_load_hi_dst") == [
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 7, 8), ("imm", 4),
        )),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 8), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f3 40 0f 10 47 08 c3", "movss_load_empty_rex") == [
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 7, 8), ("imm", 4),
        )),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f3 42 0f 10 44 c7 10 c3", "movss_load_sib_rexx") == [
        (MicroopKind.MOV_R, (("reg", GPR, 16), ("reg", GPR, 8))),
        (MicroopKind.SHL_R, (("reg", GPR, 16), ("imm", 3))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("reg", GPR, 7))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("imm", 16))),
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 16, 0), ("imm", 4),
        )),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        RET,
    ]
    assert _shape("f3 0f 11 4f 08 c3", "movss_store_base") == [
        (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 18), ("reg", XMM, 1))),
        (MicroopKind.STORE_R, (
            ("mem", GPR, 7, 8), ("reg", GPR, 18), ("imm", 4),
        )),
        RET,
    ]
    assert _shape("f3 44 0f 11 4f 08 c3", "movss_store_hi_src") == [
        (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 18), ("reg", XMM, 9))),
        (MicroopKind.STORE_R, (
            ("mem", GPR, 7, 8), ("reg", GPR, 18), ("imm", 4),
        )),
        RET,
    ]
    assert _shape("f3 42 0f 11 4c c7 10 c3", "movss_store_sib_rexx") == [
        (MicroopKind.MOV_R, (("reg", GPR, 16), ("reg", GPR, 8))),
        (MicroopKind.SHL_R, (("reg", GPR, 16), ("imm", 3))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("reg", GPR, 7))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("imm", 16))),
        (MicroopKind.MOVQ_FROM_XMM, (("reg", GPR, 18), ("reg", XMM, 1))),
        (MicroopKind.STORE_R, (
            ("mem", GPR, 16, 0), ("reg", GPR, 18), ("imm", 4),
        )),
        RET,
    ]

    # 2. Fail-closed matrix: register-direct merge forms, REX.W, malformed
    #    prefixes/REX, truncation, unrelocated RIP; Windows/other targets.
    rejected_linux = (
        ("movss_load_reg", "f3 0f 10 c1 c3", "register-direct MOVSS"),
        ("movss_load_reg_self", "f3 0f 10 c0 c3", "register-direct MOVSS"),
        ("movss_store_reg", "f3 0f 11 c1 c3", "register-direct MOVSS"),
        ("movss_store_reg_self", "f3 0f 11 c0 c3", "register-direct MOVSS"),
        ("movss_rexw_load_mem", "f3 48 0f 10 07 c3", "REX.W"),
        ("movss_rexw_store_mem", "f3 48 0f 11 07 c3", "REX.W"),
        ("movss_rexw_load_reg", "f3 48 0f 10 c0 c3", "REX.W"),
        ("movss_dup_f3", "f3 f3 0f 10 07 c3", "duplicate mandatory F3"),
        ("movss_conflict_f2_f3", "f2 f3 0f 10 07 c3", "unsupported"),
        ("movss_conflict_f3_f2", "f3 f2 0f 10 07 c3", "unsupported"),
        ("movss_conflict_66_f3", "66 f3 0f 10 07 c3", "unsupported"),
        ("movss_conflict_f3_66", "f3 66 0f 10 07 c3", "unsupported"),
        ("movss_lock", "f3 f0 0f 10 07 c3", "unsupported"),
        ("movss_fs", "64 f3 0f 10 07 c3", "unsupported"),
        ("movss_gs", "65 f3 0f 11 07 c3", "unsupported"),
        ("movss_cs", "2e f3 0f 10 07 c3", "unsupported"),
        ("movss_ds", "26 f3 0f 10 07 c3", "unsupported"),
        ("movss_es", "36 f3 0f 10 07 c3", "unsupported"),
        ("movss_ss", "3e f3 0f 10 07 c3", "unsupported"),
        ("movss_addr", "67 f3 0f 10 07 c3", "unsupported"),
        ("movss_rex_before_f3", "48 f3 0f 10 07 c3", "unsupported"),
        ("movss_dup_rex", "f3 40 40 0f 10 07 c3", "unsupported"),
        ("movss_trunc_modrm", "f3 0f 10", "truncated"),
        ("movss_trunc_modrm_store", "f3 0f 11", "truncated"),
        ("movss_trunc_disp8", "f3 0f 10 47", "truncated"),
        ("movss_trunc_sib", "f3 0f 10 04", "truncated"),
        ("movss_trunc_riprel", "f3 0f 10 05 00", "truncated"),
        ("movss_unreloc_riprel", "f3 0f 10 05 00 00 00 00 c3", "no data relocation"),
        ("movss_unreloc_riprel_store", "f3 0f 11 05 00 00 00 00 c3", "no data relocation"),
    )
    for name, hx, needle in rejected_linux:
        try:
            _lift(hx, name, Target.X86_64Linux)
        except ElfLiftError as exc:
            assert needle in str(exc), (name, str(exc))
        else:
            raise AssertionError(f"{name}: expected ElfLiftError")
    for target in (Target.X86_64Windows, Target.ARM64Linux, Target.RiscV64Linux):
        for name, hx in (
            ("movss_load_base", "f3 0f 10 07 c3"),
            ("movss_load_sib", "f3 42 0f 10 44 c7 10 c3"),
            ("movss_store_base", "f3 0f 11 4f 08 c3"),
            ("movss_store_sib", "f3 42 0f 11 4c c7 10 c3"),
        ):
            try:
                _lift(hx, name, target)
            except ElfLiftError as exc:
                assert "unsupported target" in str(exc), (target, name, str(exc))
            else:
                raise AssertionError(f"{target.name} {name}: expected ElfLiftError")

    # 3. GCC assembly differential fixture: stack/SIB/RIP MOVSS roundtrips,
    #    high XMM register, RFLAGS preservation; interpreter/materialized/native.
    if not (shutil.which("gcc") and shutil.which("clang")):
        raise unittest.SkipTest("gcc and clang required for A11 MOVSS memory tests")
    mask = (1 << 64) - 1

    def _s64(v: int) -> int:
        v &= mask
        return v - (1 << 64) if v >= (1 << 63) else v

    asm_src = r"""
.intel_syntax noprefix
.section .rodata
.align 4
movss_const:
  .long 0xDEADBEEF
.text
.globl movss_load_stack_bits
.type movss_load_stack_bits,@function
movss_load_stack_bits:
  push rdi
  movss xmm0, DWORD PTR [rsp]
  movd eax, xmm0
  pop rcx
  ret
.size movss_load_stack_bits,.-movss_load_stack_bits
.globl movss_store_stack_bits
.type movss_store_stack_bits,@function
movss_store_stack_bits:
  push rax
  movd xmm0, edi
  movss DWORD PTR [rsp], xmm0
  mov eax, DWORD PTR [rsp]
  pop rcx
  ret
.size movss_store_stack_bits,.-movss_store_stack_bits
.globl movss_sib_rexx_bits
.type movss_sib_rexx_bits,@function
movss_sib_rexx_bits:
  push rdi
  mov r8, 0
  movss xmm0, DWORD PTR [rsp + r8*4]
  movd eax, xmm0
  pop rcx
  ret
.size movss_sib_rexx_bits,.-movss_sib_rexx_bits
.globl movss_riprel_bits
.type movss_riprel_bits,@function
movss_riprel_bits:
  movss xmm0, DWORD PTR [rip + movss_const]
  movd eax, xmm0
  ret
.size movss_riprel_bits,.-movss_riprel_bits
.globl movss_hi_xmm_bits
.type movss_hi_xmm_bits,@function
movss_hi_xmm_bits:
  push rax
  movd xmm9, edi
  movss DWORD PTR [rsp], xmm9
  movss xmm8, DWORD PTR [rsp]
  movd eax, xmm8
  pop rcx
  ret
.size movss_hi_xmm_bits,.-movss_hi_xmm_bits
.globl movss_flags_bits
.type movss_flags_bits,@function
movss_flags_bits:
  xor eax, eax
  xor ecx, ecx
  push rdx
  movd xmm0, esi
  cmp rdi, 5
  movss DWORD PTR [rsp], xmm0
  movss xmm1, DWORD PTR [rsp]
  sete al
  setb cl
  movzx eax, al
  movzx ecx, cl
  shl ecx, 1
  or eax, ecx
  pop rdx
  ret
.size movss_flags_bits,.-movss_flags_bits
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_movss_r32_") as td:
        root = pathlib.Path(td)
        asm_s = root / "movss.s"
        asm_o = root / "movss.o"
        asm_so = root / "movss.so"
        asm_s.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="movss_r32_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        expected_funcs = (
            "movss_load_stack_bits", "movss_store_stack_bits",
            "movss_sib_rexx_bits", "movss_riprel_bits",
            "movss_hi_xmm_bits", "movss_flags_bits",
        )
        assert set(expected_funcs).issubset(funcs), sorted(set(expected_funcs) - set(funcs))
        lib = ctypes.CDLL(str(asm_so))
        mat_counter = [0]

        def _mat(f: str, args):
            mat_counter[0] += 1
            elf = materialize_crate_to_elf64(crate, f, args)
            exe = root / f"mat_{mat_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (f, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        inputs = (
            0x0000000000000000,
            0x0000000000000001,
            0x00000000FFFFFFFF,
            0x0000000080000000,
            0x000000003F800000,
            0x000000007FC00001,
            0x000000007F800001,
            0xDEADBEEF12345678,
            0xFFFFFFFF80000000,
            0x1122334455667788,
        )
        for fname in (
            "movss_load_stack_bits", "movss_store_stack_bits",
            "movss_sib_rexx_bits", "movss_hi_xmm_bits",
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, x in enumerate(inputs):
                exp = x & 0xFFFFFFFF
                args = [_s64(x)]
                nat = int(nfn(x)) & mask
                mom = MicroopInterpreter().run(crate, fname, args) & mask
                assert nat == exp, (fname, hex(x), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(x), hex(mom), hex(exp))
                if idx in (0, 4, 5, 7, 9):
                    assert _mat(fname, args) == exp, (fname, hex(x))

        rip_nfn = lib.movss_riprel_bits
        rip_nfn.argtypes = []
        rip_nfn.restype = ctypes.c_uint64
        assert int(rip_nfn()) == 0xDEADBEEF
        assert MicroopInterpreter().run(crate, "movss_riprel_bits", []) == 0xDEADBEEF
        assert _mat("movss_riprel_bits", []) == 0xDEADBEEF
        rip_fn = funcs["movss_riprel_bits"]
        rip_load = next(m for m in rip_fn.microops if m.kind is MicroopKind.LOAD_R)
        assert rip_load.operands[2].value == 4, rip_load

        flags_nfn = lib.movss_flags_bits
        flags_nfn.argtypes = [ctypes.c_int64, ctypes.c_uint64]
        flags_nfn.restype = ctypes.c_int64
        for cmpv in (3, 4, 5, 6):
            exp = (1 if cmpv == 5 else 0) | ((1 if cmpv < 5 else 0) << 1)
            args = [cmpv, _s64(0xDEADBEEF)]
            nat = int(flags_nfn(*args))
            mom = MicroopInterpreter().run(crate, "movss_flags_bits", args)
            assert nat == exp, (cmpv, nat, exp)
            assert mom == exp, (cmpv, mom, exp)
            if cmpv in (4, 5):
                assert _mat("movss_flags_bits", args) == exp, cmpv

        # 4. Real Clang -O2 -fPIC ELF64 fixture: load_f32/store_f32/f32_mem_roundtrip.
        clang_c = root / "movss_clang.c"
        clang_o = root / "movss_clang.o"
        clang_so = root / "movss_clang.so"
        clang_c.write_text(r"""
#include <stdint.h>
__attribute__((noinline, visibility("default"))) float load_f32(const uint32_t *p) { return __builtin_bit_cast(float, *p); }
__attribute__((noinline, visibility("default"))) void store_f32(uint32_t *p, float x) { *p = __builtin_bit_cast(uint32_t, x); }
__attribute__((visibility("default"))) uint32_t f32_mem_roundtrip(uint32_t u) {
    uint32_t tmp = 0;
    store_f32(&tmp, __builtin_bit_cast(float, u));
    return __builtin_bit_cast(uint32_t, load_f32(&tmp));
}
""")
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
             "-c", str(clang_c), "-o", str(clang_o)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-shared", str(clang_c), "-o", str(clang_so)],
            check=True, capture_output=True,
        )
        ccrate = lift_elf64_to_mom(clang_o.read_bytes(), module_name="movss_r32_clang")
        cfuncs = {fn.name: fn for fn in ccrate.modules[0].functions}
        for fname in ("load_f32", "store_f32", "f32_mem_roundtrip"):
            assert fname in cfuncs, fname
        assert [m.kind for m in cfuncs["load_f32"].microops] == [
            MicroopKind.LOAD_R, MicroopKind.MOVQ_TO_XMM, MicroopKind.RET,
        ]
        assert [m.kind for m in cfuncs["store_f32"].microops] == [
            MicroopKind.MOVQ_FROM_XMM, MicroopKind.STORE_R, MicroopKind.RET,
        ]
        assert any(
            m.kind is MicroopKind.CALL_DIRECT for m in cfuncs["f32_mem_roundtrip"].microops
        ), cfuncs["f32_mem_roundtrip"].microops

        libc = ctypes.CDLL(str(clang_so))
        rt = libc.f32_mem_roundtrip
        rt.argtypes = [ctypes.c_uint32]
        rt.restype = ctypes.c_uint32
        c_counter = [0]

        def _mat_c(fname: str, args):
            c_counter[0] += 1
            elf = materialize_crate_to_elf64(ccrate, fname, args)
            exe = root / f"matc_{c_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        for idx, x in enumerate((
            0x00000000, 0x00000001, 0xFFFFFFFF, 0x80000000,
            0x3F800000, 0x7FC00001, 0x7F800001, 0x00000001,
            0xDEADBEEF, 0x12345678,
        )):
            exp = x
            args = [x]
            nat = int(rt(x)) & 0xFFFFFFFF
            mom = MicroopInterpreter().run(ccrate, "f32_mem_roundtrip", args) & 0xFFFFFFFF
            assert nat == exp, (hex(x), hex(nat), hex(exp))
            assert mom == exp, (hex(x), hex(mom), hex(exp))
            if idx in (0, 3, 5, 7, 8):
                assert _mat_c("f32_mem_roundtrip", args) == exp, hex(x)

    print("movss_r32_memory_lift_and_parity: PASS (F3 [REX] 0F 10/11 memory MOVSS load/store reg/mem/SIB/RIP, low32 zero-extension, RFLAGS preserved + real Clang f32_mem_roundtrip differential parity; reg-direct/REX.W/Win64 fail-closed)")


def test_cvttsd2si_r32_signed_lift_and_parity() -> None:
    """A12-ELF signed 32-bit CVTTSD2SI r32, xmm/m64 (F2 [REX] 0F 2C, REX.W=0).

    Accepted for Target.X86_64Linux only. Uses existing 64-bit FCVT_F2I plus
    flag-inert GPR18/GPR19 bit postprocessing to produce exact 32-bit integer
    result bits (low32 zero-extended; 0x0000000080000000 indefinite on
    NaN/±inf/out-of-range). Claim boundary: integer-result-bit parity only;
    MXCSR sticky exception status is outside MOM semantics and using the r64
    intermediate may set different sticky invalid status for values beyond
    int32 but within int64. Existing REX.W=1 64-bit paths, target fail-closed
    gates, GPR20 reservation and memory placeholder fail-closed behavior remain.
    """
    import ctypes
    import math
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, RegClass, Target
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _norm(op):
        if op.tag == "reg":
            return ("reg", op.value.cls, op.value.idx)
        if op.tag == "mem":
            return ("mem", op.value[0].cls, op.value[0].idx, op.value[1])
        return (op.tag, op.value)

    GPR = RegClass.GPR
    XMM = RegClass.XMM
    RET = (MicroopKind.RET, ())

    def _lift(hx: str, name: str, target=Target.X86_64Linux):
        return lift_function_bytes(
            name, bytes.fromhex(hx), 0, {}, {}, {}, target=target,
        )

    def _shape(hx: str, name: str, target=Target.X86_64Linux):
        fn = _lift(hx, name, target)
        for mop in fn.microops:
            for op in mop.operands:
                if op.tag == "reg" and op.value.cls is XMM:
                    assert op.value.idx != 16, (name, mop)
                if op.tag == "reg" and op.value.cls is GPR:
                    assert op.value.idx != 20, (name, mop)
        return [(m.kind, tuple(_norm(op) for op in m.operands)) for m in fn.microops]

    def _post(dst):
        return [
            (MicroopKind.MOV_R, (("reg", GPR, 18), ("reg", GPR, dst))),
            (MicroopKind.AND_R, (("reg", GPR, 18), ("imm", 0xFFFFFFFF))),
            (MicroopKind.XOR_R, (("reg", GPR, 18), ("imm", 0x80000000))),
            (MicroopKind.SUB_R, (("reg", GPR, 18), ("imm", 0x80000000))),
            (MicroopKind.XOR_R, (("reg", GPR, 18), ("reg", GPR, dst))),
            (MicroopKind.LOAD_IMM, (("reg", GPR, 19), ("imm", 0))),
            (MicroopKind.SUB_R, (("reg", GPR, 19), ("reg", GPR, 18))),
            (MicroopKind.OR_R, (("reg", GPR, 19), ("reg", GPR, 18))),
            (MicroopKind.SHR_R, (("reg", GPR, 19), ("imm", 63))),
            (MicroopKind.LOAD_IMM, (("reg", GPR, 18), ("imm", 0))),
            (MicroopKind.SUB_R, (("reg", GPR, 18), ("reg", GPR, 19))),
            (MicroopKind.MOV_R, (("reg", GPR, 19), ("reg", GPR, dst))),
            (MicroopKind.AND_R, (("reg", GPR, 19), ("imm", 0xFFFFFFFF))),
            (MicroopKind.MOV_R, (("reg", GPR, dst), ("reg", GPR, 19))),
            (MicroopKind.XOR_R, (("reg", GPR, 19), ("imm", 0x80000000))),
            (MicroopKind.AND_R, (("reg", GPR, 19), ("reg", GPR, 18))),
            (MicroopKind.XOR_R, (("reg", GPR, dst), ("reg", GPR, 19))),
        ]

    # 1. Exact accepted 32-bit shapes (Linux target).
    assert _shape("f2 0f 2c c1 c3", "r32_reg") == [
        (MicroopKind.FCVT_F2I, (("reg", GPR, 0), ("reg", XMM, 1))),
        *_post(0),
        RET,
    ]
    assert _shape("f2 45 0f 2c c1 c3", "r32_reg_hi") == [
        (MicroopKind.FCVT_F2I, (("reg", GPR, 8), ("reg", XMM, 9))),
        *_post(8),
        RET,
    ]
    assert _shape("f2 40 0f 2c c7 c3", "r32_reg_empty_rex") == [
        (MicroopKind.FCVT_F2I, (("reg", GPR, 0), ("reg", XMM, 7))),
        *_post(0),
        RET,
    ]
    assert _shape("f2 0f 2c c4 c3", "r32_reg_rm4") == [
        (MicroopKind.FCVT_F2I, (("reg", GPR, 0), ("reg", XMM, 4))),
        *_post(0),
        RET,
    ]
    assert _shape("f2 0f 2c 47 08 c3", "r32_mem_base") == [
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 7, 8), ("imm", 8),
        )),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        (MicroopKind.FCVT_F2I, (("reg", GPR, 0), ("reg", XMM, 0))),
        *_post(0),
        RET,
    ]
    assert _shape("f2 44 0f 2c 47 08 c3", "r32_mem_hi_dst") == [
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 7, 8), ("imm", 8),
        )),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        (MicroopKind.FCVT_F2I, (("reg", GPR, 8), ("reg", XMM, 0))),
        *_post(8),
        RET,
    ]
    assert _shape("f2 42 0f 2c 44 c7 10 c3", "r32_mem_sib_rexx") == [
        (MicroopKind.MOV_R, (("reg", GPR, 16), ("reg", GPR, 8))),
        (MicroopKind.SHL_R, (("reg", GPR, 16), ("imm", 3))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("reg", GPR, 7))),
        (MicroopKind.ADD_R, (("reg", GPR, 16), ("imm", 16))),
        (MicroopKind.LOAD_R, (
            ("reg", GPR, 18), ("mem", GPR, 16, 0), ("imm", 8),
        )),
        (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
        (MicroopKind.FCVT_F2I, (("reg", GPR, 0), ("reg", XMM, 0))),
        *_post(0),
        RET,
    ]
    # Existing REX.W=1 64-bit shapes unchanged under both x86-64 targets.
    for target in (Target.X86_64Linux, Target.X86_64Windows):
        assert _shape("f2 48 0f 2c c1 c3", "r64_reg", target) == [
            (MicroopKind.FCVT_F2I, (("reg", GPR, 0), ("reg", XMM, 1))),
            RET,
        ]
        assert _shape("f2 48 0f 2c 07 c3", "r64_mem", target) == [
            (MicroopKind.LOAD_R, (
                ("reg", GPR, 18), ("mem", GPR, 7, 0), ("imm", 8),
            )),
            (MicroopKind.MOVQ_TO_XMM, (("reg", XMM, 0), ("reg", GPR, 18))),
            (MicroopKind.FCVT_F2I, (("reg", GPR, 0), ("reg", XMM, 0))),
            RET,
        ]

    # SysV all-16-XMM exhaustion for r32 memory temp remains fail-closed.
    def _fmov_self(n: int) -> bytes:
        modrm = 0xC0 | ((n & 7) << 3) | (n & 7)
        if n >= 8:
            return bytes((0xF2, 0x45, 0x0F, 0x10, modrm))
        return bytes((0xF2, 0x0F, 0x10, modrm))

    all_used = b"".join(_fmov_self(i) for i in range(16)) + bytes.fromhex(
        "f2 0f 2c 07 c3"
    )
    try:
        lift_function_bytes(
            "all_used_r32", all_used, 0, {}, {}, {}, target=Target.X86_64Linux,
        )
    except ElfLiftError as exc:
        assert "no unused XMM register" in str(exc), str(exc)
    else:
        raise AssertionError("all-16-XMM r32 memory temp must fail closed")

    # 2. Fail-closed matrix: malformed prefixes/REX/truncation/unrelocated RIP;
    #    Windows/ARM64/RISC-V reject well-formed 32-bit 2C forms.
    rejected_linux = (
        ("cvttsd2si_dup_f2", "f2 f2 0f 2c c1 c3", "duplicate mandatory F2"),
        ("cvttsd2si_conflict_66_f2", "66 f2 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_conflict_f2_66", "f2 66 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_f3", "f3 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_lock", "f2 f0 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_fs", "64 f2 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_gs", "65 f2 0f 2c 07 c3", "unsupported"),
        ("cvttsd2si_cs", "2e f2 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_ds", "26 f2 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_es", "36 f2 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_ss", "3e f2 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_addr", "67 f2 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_rex_before_f2", "48 f2 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_dup_rex", "f2 40 40 0f 2c c1 c3", "unsupported"),
        ("cvttsd2si_reg_rexx", "f2 42 0f 2c c1 c3", "REX.X"),
        ("cvttsd2si_trunc_modrm", "f2 0f 2c", "truncated"),
        ("cvttsd2si_trunc_disp8", "f2 0f 2c 47", "truncated"),
        ("cvttsd2si_trunc_sib", "f2 0f 2c 04", "truncated"),
        ("cvttsd2si_trunc_riprel", "f2 0f 2c 05 00", "truncated"),
        ("cvttsd2si_unreloc_riprel", "f2 0f 2c 05 00 00 00 00 c3", "no data relocation"),
    )
    for name, hx, needle in rejected_linux:
        try:
            _lift(hx, name, Target.X86_64Linux)
        except ElfLiftError as exc:
            assert needle in str(exc), (name, str(exc))
        else:
            raise AssertionError(f"{name}: expected ElfLiftError")
    for target in (Target.X86_64Windows, Target.ARM64Linux, Target.RiscV64Linux):
        for name, hx in (
            ("r32_reg", "f2 0f 2c c1 c3"),
            ("r32_mem", "f2 0f 2c 07 c3"),
            ("r32_high", "f2 45 0f 2c c1 c3"),
            ("r32_empty_rex", "f2 40 0f 2c c7 c3"),
        ):
            try:
                _lift(hx, name, target)
            except ElfLiftError as exc:
                assert "REX.W" in str(exc), (target, name, str(exc))
            else:
                raise AssertionError(f"{target.name} {name}: expected ElfLiftError")

    # 3. Differential execution fixture: reg/stack/SIB/RIP memory, high GPR,
    #    RFLAGS preservation; interpreter + materialized ELF64 vs native.
    if not (shutil.which("gcc") and shutil.which("clang")):
        raise unittest.SkipTest("gcc and clang required for A12 CVTTSD2SI r32 tests")
    mask = (1 << 64) - 1

    def _s64(v: int) -> int:
        v &= mask
        return v - (1 << 64) if v >= (1 << 63) else v

    def _dbl_bits(val: float) -> int:
        return struct.unpack("<Q", struct.pack("<d", val))[0]

    def _expected_result(bits: int) -> int:
        val = struct.unpack("<d", struct.pack("<Q", bits))[0]
        if math.isnan(val) or math.isinf(val):
            return 0x80000000
        truncated = int(val)
        if -0x80000000 <= truncated <= 0x7FFFFFFF:
            return truncated & 0xFFFFFFFF
        return 0x80000000

    rip_value_bits = _dbl_bits(42.75)
    rip_expected = 42
    asm_src = f"""
.intel_syntax noprefix
.section .rodata
.align 8
cvttsd2si_const:
  .quad 0x{rip_value_bits:016x}
.text
.globl cvttsd2si_reg_bits
.type cvttsd2si_reg_bits,@function
cvttsd2si_reg_bits:
  movq xmm0, rdi
  cvttsd2si eax, xmm0
  ret
.size cvttsd2si_reg_bits,.-cvttsd2si_reg_bits
.globl cvttsd2si_hi_dst_bits
.type cvttsd2si_hi_dst_bits,@function
cvttsd2si_hi_dst_bits:
  movq xmm0, rdi
  cvttsd2si r8d, xmm0
  mov eax, r8d
  ret
.size cvttsd2si_hi_dst_bits,.-cvttsd2si_hi_dst_bits
.globl cvttsd2si_stack_bits
.type cvttsd2si_stack_bits,@function
cvttsd2si_stack_bits:
  push rdi
  cvttsd2si eax, QWORD PTR [rsp]
  pop rcx
  ret
.size cvttsd2si_stack_bits,.-cvttsd2si_stack_bits
.globl cvttsd2si_sib_rexx_bits
.type cvttsd2si_sib_rexx_bits,@function
cvttsd2si_sib_rexx_bits:
  push rdi
  mov r8, 0
  cvttsd2si eax, QWORD PTR [rsp + r8*8]
  pop rcx
  ret
.size cvttsd2si_sib_rexx_bits,.-cvttsd2si_sib_rexx_bits
.globl cvttsd2si_riprel_bits
.type cvttsd2si_riprel_bits,@function
cvttsd2si_riprel_bits:
  cvttsd2si eax, QWORD PTR [rip + cvttsd2si_const]
  ret
.size cvttsd2si_riprel_bits,.-cvttsd2si_riprel_bits
.globl cvttsd2si_flags_bits
.type cvttsd2si_flags_bits,@function
cvttsd2si_flags_bits:
  xor eax, eax
  xor ecx, ecx
  movq xmm0, rsi
  cmp rdi, 5
  cvttsd2si edx, xmm0
  sete al
  setb cl
  movzx eax, al
  movzx ecx, cl
  shl ecx, 1
  or eax, ecx
  ret
.size cvttsd2si_flags_bits,.-cvttsd2si_flags_bits
.section .note.GNU-stack,"",@progbits
"""
    # Exact boundary/NaN/Inf/int64-range case matrix (integer-result bits only;
    # MXCSR sticky exception status is intentionally not modeled/claimed).
    int32_max = _dbl_bits(float(0x7FFFFFFF))
    int32_min = _dbl_bits(float(-0x80000000))
    int64_min = 0xC3E0000000000000
    int64_pos = 0x43E0000000000000
    cases = (
        0x0000000000000000,  # +0
        0x8000000000000000,  # -0
        0x0000000000000001,  # +subnormal -> 0
        0x8000000000000001,  # -subnormal -> 0
        _dbl_bits(0.9),
        _dbl_bits(-0.9),
        _dbl_bits(1.9),
        _dbl_bits(-1.9),
        int32_max,
        _dbl_bits(math.nextafter(2147483648.0, 0.0)),
        _dbl_bits(2147483648.0),
        _dbl_bits(math.nextafter(2147483648.0, math.inf)),
        int32_min,
        _dbl_bits(-2147483647.0),
        _dbl_bits(math.nextafter(-2147483649.0, 0.0)),
        _dbl_bits(-2147483649.0),
        _dbl_bits(-2147483650.0),
        0x7FF8000000000001,  # qNaN
        0xFFF0000012345678,  # sNaN
        0x7FF0000000000000,  # +inf
        0xFFF0000000000000,  # -inf
        int64_pos,
        int64_min,
        0x43E0000000000001,  # > 2^63
        0xC3E0000000000001,  # < -2^63
        _dbl_bits(1e20),
        _dbl_bits(-1e20),
    )
    with tempfile.TemporaryDirectory(prefix="mom_cvttsd2si_r32_") as td:
        root = pathlib.Path(td)
        asm_s = root / "f2i.s"
        asm_o = root / "f2i.o"
        asm_so = root / "f2i.so"
        asm_s.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True, capture_output=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="cvttsd2si_r32_fixture")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        expected_funcs = (
            "cvttsd2si_reg_bits", "cvttsd2si_hi_dst_bits",
            "cvttsd2si_stack_bits", "cvttsd2si_sib_rexx_bits",
            "cvttsd2si_riprel_bits", "cvttsd2si_flags_bits",
        )
        assert set(expected_funcs).issubset(funcs), sorted(set(expected_funcs) - set(funcs))
        lib = ctypes.CDLL(str(asm_so))
        mat_counter = [0]

        def _mat(f: str, args):
            mat_counter[0] += 1
            elf = materialize_crate_to_elf64(crate, f, args)
            exe = root / f"mat_{mat_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (f, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        for fname in (
            "cvttsd2si_reg_bits", "cvttsd2si_hi_dst_bits",
            "cvttsd2si_stack_bits", "cvttsd2si_sib_rexx_bits",
        ):
            nfn = getattr(lib, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, bits in enumerate(cases):
                exp = _expected_result(bits)
                args = [_s64(bits)]
                nat = int(nfn(bits)) & 0xFFFFFFFF
                mom = MicroopInterpreter().run(crate, fname, args) & 0xFFFFFFFF
                assert nat == exp, (fname, hex(bits), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(bits), hex(mom), hex(exp))
                if idx in (0, 8, 10, 17, 18, 21, 22):
                    assert _mat(fname, args) == exp, (fname, hex(bits))

        rip_nfn = lib.cvttsd2si_riprel_bits
        rip_nfn.argtypes = []
        rip_nfn.restype = ctypes.c_uint64
        assert int(rip_nfn()) == rip_expected
        assert MicroopInterpreter().run(crate, "cvttsd2si_riprel_bits", []) == rip_expected
        assert _mat("cvttsd2si_riprel_bits", []) == rip_expected

        flags_nfn = lib.cvttsd2si_flags_bits
        flags_nfn.argtypes = [ctypes.c_int64, ctypes.c_uint64]
        flags_nfn.restype = ctypes.c_int64
        for cmpv in (3, 4, 5, 6):
            exp = (1 if cmpv == 5 else 0) | ((1 if cmpv < 5 else 0) << 1)
            args = [cmpv, _s64(0x3FF0000000000000)]
            nat = int(flags_nfn(*args))
            mom = MicroopInterpreter().run(crate, "cvttsd2si_flags_bits", args)
            assert nat == exp, (cmpv, nat, exp)
            assert mom == exp, (cmpv, mom, exp)
            if cmpv in (4, 5):
                assert _mat("cvttsd2si_flags_bits", args) == exp, cmpv

        # 4. Real Clang -O2 -fPIC ELF64 fixture: d_to_i32 / d_mem_to_i32 wrappers.
        clang_c = root / "f2i_clang.c"
        clang_o = root / "f2i_clang.o"
        clang_so = root / "f2i_clang.so"
        clang_c.write_text(r"""
#include <stdint.h>
typedef union { uint64_t u; double d; } U;
__attribute__((noinline, visibility("default"))) int32_t d_to_i32(double x) { return (int32_t)x; }
__attribute__((noinline, visibility("default"))) int32_t d_mem_to_i32(const double *p) { return (int32_t)*p; }
__attribute__((visibility("default"))) uint64_t d_to_i32_bits(uint64_t x) { U v; v.u = x; return (uint64_t)(uint32_t)d_to_i32(v.d); }
__attribute__((visibility("default"))) uint64_t d_mem_to_i32_bits(uint64_t x) { U v; v.u = x; return (uint64_t)(uint32_t)d_mem_to_i32(&v.d); }
""")
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
             "-c", str(clang_c), "-o", str(clang_o)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["clang", "-O2", "-fPIC", "-shared", str(clang_c), "-o", str(clang_so)],
            check=True, capture_output=True,
        )
        ccrate = lift_elf64_to_mom(clang_o.read_bytes(), module_name="cvttsd2si_r32_clang")
        cfuncs = {fn.name: fn for fn in ccrate.modules[0].functions}
        for fname in (
            "d_to_i32", "d_mem_to_i32", "d_to_i32_bits", "d_mem_to_i32_bits",
        ):
            assert fname in cfuncs, fname
        reg_kinds = [m.kind for m in cfuncs["d_to_i32"].microops]
        assert reg_kinds[0] is MicroopKind.FCVT_F2I and reg_kinds[-1] is MicroopKind.RET
        assert reg_kinds.count(MicroopKind.SHR_R) == 1
        mem_kinds = [m.kind for m in cfuncs["d_mem_to_i32"].microops]
        assert mem_kinds[:3] == [
            MicroopKind.LOAD_R, MicroopKind.MOVQ_TO_XMM, MicroopKind.FCVT_F2I,
        ], mem_kinds
        assert mem_kinds[-1] is MicroopKind.RET and mem_kinds.count(MicroopKind.SHR_R) == 1
        mem_load = next(
            m for m in cfuncs["d_mem_to_i32"].microops if m.kind is MicroopKind.LOAD_R
        )
        assert mem_load.operands[2].value == 8, mem_load
        for fname in ("d_to_i32_bits", "d_mem_to_i32_bits"):
            assert any(
                m.kind is MicroopKind.CALL_DIRECT for m in cfuncs[fname].microops
            ), fname

        libc = ctypes.CDLL(str(clang_so))
        c_counter = [0]

        def _mat_c(fname: str, args):
            c_counter[0] += 1
            elf = materialize_crate_to_elf64(ccrate, fname, args)
            exe = root / f"matc_{c_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, args, proc.stderr)
            return struct.unpack("<Q", proc.stdout)[0]

        for fname in ("d_to_i32_bits", "d_mem_to_i32_bits"):
            nfn = getattr(libc, fname)
            nfn.argtypes = [ctypes.c_uint64]
            nfn.restype = ctypes.c_uint64
            for idx, bits in enumerate(cases):
                exp = _expected_result(bits)
                args = [_s64(bits)]
                nat = int(nfn(bits)) & mask
                mom = MicroopInterpreter().run(ccrate, fname, args) & mask
                assert nat == exp, (fname, hex(bits), hex(nat), hex(exp))
                assert mom == exp, (fname, hex(bits), hex(mom), hex(exp))
                if idx in (0, 8, 10, 17, 18, 21, 22):
                    assert _mat_c(fname, args) == exp, (fname, hex(bits))

    print("cvttsd2si_r32_signed_lift_and_parity: PASS (F2 [REX] 0F 2C r32 reg/mem/SIB/RIP + r64 intermediate postprocess, int32/int64 boundaries/NaN/inf/finite exact result bits, RFLAGS preserved + real Clang d_to_i32/d_mem differential parity; MXCSR status out of scope; Win64/64-bit paths unchanged)")


def test_test_accumulator_imm_and_byte_alu_al_imm8_parity() -> None:
    """A13-ELF byte ALU AL,imm8 fix + TEST accumulator immediates 0xA8/0xA9.

    Fixes the missing dst_high argument on the existing accumulator byte ALU
    forms 0x04/0x0C/0x24/0x2C/0x34/0x3C (real Clang -O0 f64 compare emits
    `and al,0x1`), and decodes TEST AL,imm8 (0xA8) and TEST AX/EAX/RAX,imm
    (0xA9; REX.W consumes signed imm32 extended to 64 bits, never imm64).
    Flags-only TEST_R leaves RAX unchanged; 0x66 0xA9 is TEST AX,imm16.
    """
    import ctypes
    import math
    import shutil
    from mantle_primitives.self_compiler.mom import (
        MicroopCrate, MicroopModule, Target,
    )
    from mantle_primitives.self_compiler.mom.microop import MicroopKind
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _lift_raw(hx: str, name: str, target=Target.X86_64Linux):
        return lift_function_bytes(
            name, bytes.fromhex(hx), 0, {}, {}, {}, target=target,
        )

    def _run_raw(fn, name: str, val: int) -> int:
        crate = MicroopCrate(
            name=name, target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[fn])],
        )
        return MicroopInterpreter().run(crate, name, [val]) & ((1 << 64) - 1)

    # 1. Exact raw encodings: instruction length, no register write, widths.
    raw_cases = (
        ("test_al_raw", "48 89 f8 a8 01 c3", 8),
        ("test_a9_16_raw", "48 89 f8 66 a9 34 12 c3", 16),
        ("test_a9_32_raw", "48 89 f8 a9 78 56 34 f2 c3", 32),
        ("test_a9_64_raw", "48 89 f8 48 a9 00 00 00 80 c3", 64),
    )
    for name, hx, width in raw_cases:
        fn = _lift_raw(hx, name)
        assert fn.microops[0].kind is MicroopKind.MOV_R, (name, fn.microops)
        assert fn.microops[-1].kind is MicroopKind.RET, (name, fn.microops)
        tests = [m for m in fn.microops if m.kind is MicroopKind.TEST_R]
        assert len(tests) == 1, (name, tests)
        assert tests[0].operands[2].value == width, (name, tests[0])
        for val in (0, 1, 0x80, 0xFF, 0x1122334455667788,
                    0xFFFFFFFF00000000, 0xFFFFFFFFFFFFFFFF):
            got = _run_raw(fn, name, val)
            assert got == val, (name, hex(val), hex(got))

    # 2. Fail-closed prefix/truncation matrix.
    for label, raw, fragment in (
        ("trunc_a8", b"\xa8", "truncated imm8"),
        ("trunc_a9_two", b"\xa9\x11\x22", "truncated imm32"),
        ("trunc_a9_three", b"\xa9\x11\x22\x33", "truncated imm32"),
        ("trunc_a9_rexw_three", b"\x48\xa9\x11\x22\x33", "truncated imm32"),
        ("prefix_66_a8", b"\x66\xa8\x01\xc3", "unsupported 0x66"),
        ("prefix_66_rexw_a9", b"\x66\x48\xa9\x11\x22\x33\x44\xc3",
         "unsupported 0x66+REX.W"),
        ("prefix_f3_a8", b"\xf3\xa8\x01\xc3", "unsupported 0xf3"),
        ("prefix_f2_a9", b"\xf2\xa9\x11\x22\x33\x44\xc3", "unsupported 0xf2"),
        ("prefix_lock_a8", b"\xf0\xa8\x01\xc3", "unsupported 0xf0 lock"),
    ):
        try:
            lift_function_bytes(
                label, raw, 0, {}, {}, {}, target=Target.X86_64Linux,
            )
        except ElfLiftError as exc:
            assert fragment in str(exc), (label, str(exc))
        else:
            raise AssertionError(f"{label}: expected ElfLiftError")

    # All accumulator TEST widths support Win64; other targets remain fail-closed.
    for target in (Target.X86_64Windows, Target.ARM64Linux, Target.RiscV64Linux):
        for label, hx in (
            ("target_a8", "a8 01 c3"),
            ("target_a9_32", "a9 78 56 34 f2 c3"),
            ("target_a9_64", "48 a9 00 00 00 80 c3"),
            ("target_66_a9", "66 a9 34 12 c3"),
        ):
            if target is Target.X86_64Windows and label in ("target_a8", "target_a9_32", "target_a9_64", "target_66_a9"):
                continue
            try:
                _lift_raw(hx, f"{label}_{target.name}", target=target)
            except ElfLiftError as exc:
                assert "fail-closed" in str(exc), (target, label, str(exc))
            else:
                raise AssertionError(f"{target.name} {label}: expected ElfLiftError")

    if not (shutil.which("gcc") and shutil.which("clang")):
        raise unittest.SkipTest("gcc and clang required for A13 tests")

    # 3. Native (GCC asm) vs MOM vs materialized ELF64 differential.
    alu_specs = (
        # name, opcode, immediate, writes_rax
        ("add", 0x04, 0x7F, True),
        ("or", 0x0C, 0x80, True),
        ("and", 0x24, 0x0F, True),
        ("sub", 0x2C, 0x0F, True),
        ("xor", 0x34, 0xAA, True),
        ("cmp", 0x3C, 0x0F, False),
    )
    test_specs = (
        # name, bytes, width, effective masked immediate
        ("al", (0xA8, 0x01), 8, 0x01),
        ("a9_16", (0x66, 0xA9, 0x34, 0x12), 16, 0x1234),
        ("a9_32", (0xA9, 0x78, 0x56, 0x34, 0xF2), 32, 0xF2345678),
        ("a9_64", (0x48, 0xA9, 0x00, 0x00, 0x00, 0x80), 64,
         0xFFFFFFFF80000000),
    )
    pack_flags = (
        "setz %al",
        "setp %cl",
        "sets %dl",
        "movzbl %al, %eax",
        "movzbl %cl, %ecx",
        "movzbl %dl, %edx",
        "shl $1, %ecx",
        "shl $2, %edx",
        "or %ecx, %eax",
        "or %edx, %eax",
    )
    asm_lines = [".text"]

    def emit(name: str, body) -> None:
        asm_lines.extend([
            f".globl {name}",
            f".type {name},@function",
            f"{name}:",
        ])
        asm_lines.extend("  " + line for line in body)
        asm_lines.extend(["  ret", f".size {name},.-{name}"])

    for key, opcode, imm8, _writes in alu_specs:
        opbytes = [f".byte 0x{opcode:02x}, 0x{imm8:02x}"]
        emit(f"alu_{key}_val", ["mov %rdi, %rax"] + opbytes)
        emit(f"alu_{key}_flags", ["mov %rdi, %rax"] + opbytes + list(pack_flags))
    for key, opbytes_tuple, _width, _imm in test_specs:
        opbytes = [".byte " + ", ".join(f"0x{b:02x}" for b in opbytes_tuple)]
        emit(f"test_{key}_val", ["mov %rdi, %rax"] + opbytes)
        emit(f"test_{key}_flags", ["mov %rdi, %rax"] + opbytes + list(pack_flags))
    asm_lines.append('.section .note.GNU-stack,"",@progbits\n')
    asm_src = "\n".join(asm_lines)

    mask64 = (1 << 64) - 1
    vals = (
        0, 1, 0x80, 0xFF,
        0x1122334455667700, 0x1122334455667788, 0x11223344556677FF,
        0xFFFFFFFF00000000, 0xFFFFFFFFFFFFFF80, 0xFFFFFFFFFFFFFFFF,
    )

    def flags_of(result: int, width: int) -> int:
        mask = (1 << width) - 1
        r = result & mask
        sign_bit = 1 << (width - 1)
        parity = ((r & 0xFF).bit_count() & 1) == 0
        return (1 if r == 0 else 0) | (2 if parity else 0) | (4 if (r & sign_bit) else 0)

    def alu_result(key: str, imm8: int, x: int):
        low = x & 0xFF
        if key == "add":
            r = (low + imm8) & 0xFF
            return ((x & ~0xFF) | r) & mask64, r
        if key == "or":
            r = (low | imm8) & 0xFF
            return ((x & ~0xFF) | r) & mask64, r
        if key == "and":
            r = (low & imm8) & 0xFF
            return ((x & ~0xFF) | r) & mask64, r
        if key == "sub":
            r = (low - imm8) & 0xFF
            return ((x & ~0xFF) | r) & mask64, r
        if key == "xor":
            r = (low ^ imm8) & 0xFF
            return ((x & ~0xFF) | r) & mask64, r
        r = (low - imm8) & 0xFF  # cmp: flags only, RAX unchanged
        return x & mask64, r

    with tempfile.TemporaryDirectory(prefix="mom_test_accum_") as td:
        root = pathlib.Path(td)
        s_path = root / "accum.S"
        o_path = root / "accum.o"
        so_path = root / "accum.so"
        s_path.write_text(asm_src)
        subprocess.run(["gcc", "-c", str(s_path), "-o", str(o_path)], check=True)
        subprocess.run(
            ["gcc", "-shared", "-fPIC", str(s_path), "-o", str(so_path)],
            check=True,
        )
        crate = lift_elf64_to_mom(o_path.read_bytes(), module_name="test_accum")
        funcs = {fn.name: fn for fn in crate.modules[0].functions}
        lib = ctypes.CDLL(str(so_path))
        mat_counter = [0]

        def _mat(fname: str, args):
            mat_counter[0] += 1
            elf = materialize_crate_to_elf64(crate, fname, args)
            exe = root / f"mat_{mat_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, args, proc.stderr)
            assert len(proc.stdout) == 8, (fname, args, proc.stdout)
            return struct.unpack("<Q", proc.stdout)[0]

        def _run(fname: str):
            fn = getattr(lib, fname)
            fn.argtypes = [ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
            return fn

        for key, _opcode, imm8, _writes in alu_specs:
            vnative = _run(f"alu_{key}_val")
            fnative = _run(f"alu_{key}_flags")
            assert f"alu_{key}_val" in funcs and f"alu_{key}_flags" in funcs
            for idx, val in enumerate(vals):
                exp_out, res8 = alu_result(key, imm8, val)
                exp_flags = flags_of(res8, 8)
                nat_out = int(vnative(val)) & mask64
                mom_out = MicroopInterpreter().run(crate, f"alu_{key}_val", [val]) & mask64
                nat_flags = int(fnative(val)) & 0xFF
                mom_flags = MicroopInterpreter().run(crate, f"alu_{key}_flags", [val]) & 0xFF
                assert nat_out == exp_out, (key, hex(val), hex(nat_out), hex(exp_out))
                assert mom_out == exp_out, (key, hex(val), hex(mom_out), hex(exp_out))
                assert nat_flags == exp_flags, (key, hex(val), nat_flags, exp_flags)
                assert mom_flags == exp_flags, (key, hex(val), mom_flags, exp_flags)
                if idx in (0, 5, 8, 9):
                    assert _mat(f"alu_{key}_val", [val]) == exp_out
                    assert _mat(f"alu_{key}_flags", [val]) == exp_flags

        for key, _opbytes, width, imm in test_specs:
            vnative = _run(f"test_{key}_val")
            fnative = _run(f"test_{key}_flags")
            assert f"test_{key}_val" in funcs and f"test_{key}_flags" in funcs
            mask = (1 << width) - 1
            for idx, val in enumerate(vals):
                exp_out = val & mask64
                exp_flags = flags_of((val & imm) & mask, width)
                nat_out = int(vnative(val)) & mask64
                mom_out = MicroopInterpreter().run(crate, f"test_{key}_val", [val]) & mask64
                nat_flags = int(fnative(val)) & 0xFF
                mom_flags = MicroopInterpreter().run(crate, f"test_{key}_flags", [val]) & 0xFF
                assert nat_out == exp_out, (key, hex(val), hex(nat_out), hex(exp_out))
                assert mom_out == exp_out, (key, hex(val), hex(mom_out), hex(exp_out))
                assert nat_flags == exp_flags, (key, hex(val), nat_flags, exp_flags)
                assert mom_flags == exp_flags, (key, hex(val), mom_flags, exp_flags)
                if idx in (0, 5, 8, 9):
                    assert _mat(f"test_{key}_val", [val]) == exp_out
                    assert _mat(f"test_{key}_flags", [val]) == exp_flags

        # 4. Real Clang -O0 -fPIC fixture: byte ALU `and al,0x1` path after
        #    SETcc (f64_gt_i) and TEST AL,1 loop (strcmp_like).
        clang_c = root / "a13_clang.c"
        clang_o = root / "a13_clang.o"
        clang_so = root / "a13_clang.so"
        clang_c.write_text(r"""
#include <stdint.h>
typedef union { uint64_t u; double d; } U;
__attribute__((noinline, visibility("default"))) int f64_gt_i(double a, double b) { return a > b; }
__attribute__((visibility("default"))) uint64_t f64_gt_bits(uint64_t a, uint64_t b) {
    U x, y; x.u = a; y.u = b; return (uint64_t)(uint32_t)f64_gt_i(x.d, y.d);
}
__attribute__((noinline, visibility("default"))) int strcmp_like(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}
__attribute__((visibility("default"))) uint64_t strcmp_pair(uint64_t a, uint64_t b) {
    char x[2] = {(char)a, 0};
    char y[2] = {(char)b, 0};
    return (uint64_t)(uint32_t)strcmp_like(x, y);
}
""")
        subprocess.run(
            ["clang", "-O0", "-fPIC", "-fno-asynchronous-unwind-tables",
             "-c", str(clang_c), "-o", str(clang_o)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["clang", "-O0", "-fPIC", "-shared", str(clang_c), "-o", str(clang_so)],
            check=True, capture_output=True,
        )
        ccrate = lift_elf64_to_mom(clang_o.read_bytes(), module_name="a13_clang")
        cfuncs = {fn.name: fn for fn in ccrate.modules[0].functions}
        for fname in ("f64_gt_i", "f64_gt_bits", "strcmp_like", "strcmp_pair"):
            assert fname in cfuncs, fname
        f64_mops = cfuncs["f64_gt_i"].microops
        assert any(
            m.kind is MicroopKind.AND_R
            and len(m.operands) == 2
            and m.operands[1].tag == "imm"
            and m.operands[1].value == 1
            for m in f64_mops
        ), f64_mops
        strcmp_tests = [
            m for m in cfuncs["strcmp_like"].microops
            if m.kind is MicroopKind.TEST_R
            and m.operands[1].tag == "imm"
            and m.operands[1].value == 1
            and m.operands[2].value == 8
        ]
        assert len(strcmp_tests) == 1, cfuncs["strcmp_like"].microops
        libc = ctypes.CDLL(str(clang_so))
        c_counter = [0]

        def _mat_c(fname: str, args):
            c_counter[0] += 1
            elf = materialize_crate_to_elf64(ccrate, fname, args)
            exe = root / f"matc_{c_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (fname, args, proc.stderr)
            assert len(proc.stdout) == 8, (fname, args, proc.stdout)
            return struct.unpack("<Q", proc.stdout)[0]

        def _dbl_bits(v: float) -> int:
            return struct.unpack("<Q", struct.pack("<d", v))[0]

        def _dbl(bits: int) -> float:
            return struct.unpack("<d", struct.pack("<Q", bits))[0]

        dbits = (
            _dbl_bits(0.0), _dbl_bits(-0.0), _dbl_bits(1.0), _dbl_bits(-1.0),
            _dbl_bits(2.5), _dbl_bits(-2.5), _dbl_bits(math.inf),
            _dbl_bits(-math.inf), 0x7FF8000000000001, 0xFFF0000012345678,
        )
        gtfn = libc.f64_gt_bits
        gtfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        gtfn.restype = ctypes.c_uint64
        pair_cases = [
            (_dbl_bits(1.0), _dbl_bits(2.0)),
            (_dbl_bits(2.0), _dbl_bits(1.0)),
            (_dbl_bits(1.0), _dbl_bits(1.0)),
            (_dbl_bits(0.0), _dbl_bits(-0.0)),
            (_dbl_bits(2.5), _dbl_bits(-2.5)),
            (_dbl_bits(math.inf), _dbl_bits(1.0)),
            (_dbl_bits(-math.inf), _dbl_bits(1.0)),
            (0x7FF8000000000001, _dbl_bits(1.0)),
            (_dbl_bits(1.0), 0xFFF0000012345678),
        ]
        for idx, (ab, bb) in enumerate(pair_cases):
            exp = 1 if (_dbl(ab) > _dbl(bb)) else 0
            args = [ab, bb]
            nat = int(gtfn(ab, bb)) & 0xFFFFFFFF
            mom = MicroopInterpreter().run(ccrate, "f64_gt_bits", args) & 0xFFFFFFFF
            assert nat == exp, (hex(ab), hex(bb), nat, exp)
            assert mom == exp, (hex(ab), hex(bb), mom, exp)
            if idx in (0, 2, 7):
                assert _mat_c("f64_gt_bits", args) & 0xFFFFFFFF == exp

        pairfn = libc.strcmp_pair
        pairfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        pairfn.restype = ctypes.c_uint64
        for idx, (av, bv) in enumerate((
            (0, 0), (ord("a"), ord("a")), (ord("a"), ord("b")),
            (ord("b"), ord("a")), (0, ord("a")), (ord("a"), 0),
            (0xFF, 0x00), (0x00, 0xFF),
        )):
            xb = av & 0xFF
            yb = bv & 0xFF
            exp = (0 if (xb != 0 and xb == yb) else (xb - yb)) & 0xFFFFFFFF
            args = [av, bv]
            nat = int(pairfn(av, bv)) & 0xFFFFFFFF
            mom = MicroopInterpreter().run(ccrate, "strcmp_pair", args) & 0xFFFFFFFF
            assert nat == exp, (av, bv, nat, exp)
            assert mom == exp, (av, bv, mom, exp)
            if idx in (1, 2, 4):
                assert _mat_c("strcmp_pair", args) & 0xFFFFFFFF == exp

    print(
        "test_accumulator_imm_and_byte_alu_al_imm8_parity: PASS "
        "(byte ALU AL,imm8 arity fix + 0xA8/0xA9 widths/lengths/flags/"
        "fail-closed + real Clang -O0 f64_gt_i and strcmp_like differential)"
    )


def test_switch_jump_table_dispatch_parity() -> None:
    """Canonical RIP-relative int32[] switch tables lower to a verified CMP/BR_IF ladder."""
    import shutil
    from mantle_primitives.self_compiler.mom.elf_lifter import (
        ElfLiftError, _MAX_SWITCH_TABLE_ENTRIES, lift_function_bytes,
    )
    from mantle_primitives.self_compiler.mom.microop import MicroopCrate, MicroopModule
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    # Direct synthetic canonical pattern: cmp rdi,1; ja default; mov rax,rdx;
    # lea rcx,[rip+table]; movsxd rdx,[rcx+rdi*4]; add rdx,rcx; jmp rdx.
    code = bytearray()
    code += bytes.fromhex("48 83 ff 01")           # cmp rdi, 1
    code += bytes.fromhex("77 00")                 # ja default (patched)
    code += bytes.fromhex("48 89 d0")              # mov rax, rdx (safe intervening move)
    lea_off = len(code)
    code += bytes.fromhex("48 8d 0d 00 00 00 00")  # lea rcx, [rip+disp32]
    code += bytes.fromhex("48 63 14 b9")           # movsxd rdx, dword [rcx+rdi*4]
    code += bytes.fromhex("48 01 ca")              # add rdx, rcx
    code += bytes.fromhex("ff e2")                 # jmp rdx
    case0_off = len(code)
    code += bytes.fromhex("48 8d 04 06 c3")        # lea rax, [rsi+rax]; ret (rax=b preserved)
    case1_off = len(code)
    code += bytes.fromhex("48 8d 04 70 c3")        # lea rax, [rax+rsi*2]; ret
    default_off = len(code)
    code += bytes.fromhex("48 c7 c0 ff ff ff ff c3")  # mov rax, -1; ret
    code[5] = default_off - 6
    code_vaddr = 0x401000
    table_va = 0x402000
    struct.pack_into("<i", code, lea_off + 3, table_va - (code_vaddr + lea_off + 7))
    table = struct.pack(
        "<ii",
        code_vaddr + case0_off - table_va,
        code_vaddr + case1_off - table_va,
    )
    ranges = [(table_va, table_va + len(table), table)]
    fn = lift_function_bytes(
        "sw", bytes(code), 0, {}, {}, {},
        code_vaddr_base=code_vaddr,
        readonly_data_ranges=ranges,
    )
    crate = MicroopCrate(
        name="sw", modules=[MicroopModule(name="sw", functions=[fn])],
    )
    for op, a, b, exp in (
        (0, 12, 5, 17),
        (1, 12, 5, 29),
        (2, 12, 5, -1),
        (-1, 12, 5, -1),
    ):
        got = MicroopInterpreter().run(crate, "sw", [op, a, b])
        assert got == exp, f"switch op={op} got={got} expected={exp}"

    # Same pattern with MOVSXD destination aliasing the index register
    # (clang Win64 PE emits movsxd rcx,[r8+rcx*4]; add rcx,r8; jmp rcx).
    alias_code = bytearray(code[:lea_off]) + bytearray.fromhex(
        "48 8d 0d 00 00 00 00"   # lea rcx,[rip+disp32]
        "48 63 3c b9"             # movsxd rdi, dword [rcx+rdi*4]
        "48 01 cf"                # add rdi, rcx
        "ff e7"                   # jmp rdi
    ) + bytearray(code[lea_off + 16:])
    struct.pack_into("<i", alias_code, lea_off + 3, table_va - (code_vaddr + lea_off + 7))
    # Original table targets were computed for the same post-pattern offsets.
    alias_fn = lift_function_bytes(
        "sw_alias", bytes(alias_code), 0, {}, {}, {},
        code_vaddr_base=code_vaddr,
        readonly_data_ranges=ranges,
    )
    alias_crate = MicroopCrate(
        name="sw_alias", modules=[MicroopModule(name="sw_alias", functions=[alias_fn])],
    )
    for op, a, b, exp in ((0, 12, 5, 17), (1, 12, 5, 29), (2, 12, 5, -1)):
        got = MicroopInterpreter().run(alias_crate, "sw_alias", [op, a, b])
        assert got == exp, f"aliased-index switch op={op} got={got} expected={exp}"

    # No read-only view -> fail closed (legacy RIP-relative/indirect-jmp rejection).
    try:
        lift_function_bytes(
            "sw_no_ranges", bytes(code), 0, {}, {}, {},
            code_vaddr_base=code_vaddr,
        )
    except ElfLiftError:
        pass
    else:
        raise AssertionError("switch table without readonly_data_ranges must fail closed")

    # Partial range / missing table -> fail closed.
    try:
        lift_function_bytes(
            "sw_partial", bytes(code), 0, {}, {}, {},
            code_vaddr_base=code_vaddr,
            readonly_data_ranges=[(table_va, table_va + len(table) - 1, table[:-1])],
        )
    except ElfLiftError as exc:
        assert "outside supplied read-only data ranges" in str(exc), str(exc)
    else:
        raise AssertionError("partial switch table range must fail closed")

    # Out-of-function / mid-instruction targets -> fail closed.
    bad_table = struct.pack("<ii", code_vaddr + case0_off - table_va, 0x1234)
    try:
        lift_function_bytes(
            "sw_bad_target", bytes(code), 0, {}, {}, {},
            code_vaddr_base=code_vaddr,
            readonly_data_ranges=[(table_va, table_va + 8, bad_table)],
        )
    except ElfLiftError as exc:
        assert "outside the function" in str(exc), str(exc)
    else:
        raise AssertionError("out-of-function switch target must fail closed")

    # Entry count over the bounded limit -> fail closed.
    big = bytearray()
    big += bytes.fromhex("48 81 ff 00 01 00 00")  # cmp rdi, 256 (257 entries > limit)
    big += bytes.fromhex("77 00")
    big += bytes.fromhex("48 8d 0d 00 00 00 00")
    big += bytes.fromhex("48 63 14 b9 48 01 ca ff e2")
    struct.pack_into("<i", big, 9 + 3, 0)
    try:
        lift_function_bytes(
            "sw_too_many", bytes(big), 0, {}, {}, {},
            code_vaddr_base=code_vaddr,
            readonly_data_ranges=[(table_va, table_va + (_MAX_SWITCH_TABLE_ENTRIES + 1) * 4, b"\x00" * ((_MAX_SWITCH_TABLE_ENTRIES + 1) * 4))],
        )
    except ElfLiftError as exc:
        assert "entries" in str(exc) and "limit" in str(exc), str(exc)
    else:
        raise AssertionError("over-limit switch table must fail closed")

    if not (shutil.which("clang") and shutil.which("gcc")):
        raise unittest.SkipTest("clang and gcc required for switch jump-table parity tests")

    switch_c = r"""
#include <stdint.h>
int64_t os_dispatch(int64_t op, int64_t a, int64_t b) {
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return a ^ b;
    case 4: return a | b;
    case 5: return (a << 1) + b;
    case 6: return (a >> 1) - b;
    case 7: return a + b + 7;
    default: return -1;
    }
}
"""
    def expected(op: int, a: int, b: int) -> int:
        return {
            0: a + b,
            1: a - b,
            2: a * b,
            3: a ^ b,
            4: a | b,
            5: (a << 1) + b,
            6: (a >> 1) - b,
            7: a + b + 7,
        }.get(op, -1)

    cases = [(-1, 12, 5), (0, 12, 5), (1, 12, 5), (2, 12, 5), (3, 12, 5),
             (4, 12, 5), (5, 12, 5), (6, 12, 5), (7, 12, 5), (8, 12, 5)]
    with tempfile.TemporaryDirectory(prefix="mom_switch_") as td:
        root = pathlib.Path(td)
        src = root / "switch.c"
        src.write_text(switch_c)
        pie = root / "switch_pie"
        subprocess.run(
            [
                "clang", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
                "-fno-stack-protector", "-nostdlib", "-pie",
                "-Wl,-e,os_dispatch", str(src), "-o", str(pie),
            ],
            check=True, capture_output=True,
        )
        crate_pie = lift_elf64_to_mom(
            pie.read_bytes(), module_name="switch_pie", fn_filter=["os_dispatch"],
        )
        fn_pie = crate_pie.modules[0].functions[0]
        assert any(m.kind.name == "BR_IF" for m in fn_pie.microops), "expected lowered dispatch ladder"
        assert not any(m.kind.name == "CALL_INDIRECT" for m in fn_pie.microops)
        for op, a, b in cases:
            got = MicroopInterpreter().run(crate_pie, "os_dispatch", [op, a, b])
            assert got == expected(op, a, b), (op, a, b, got, expected(op, a, b))

        # Linked ET_EXEC (fixed-address data mapping) also lowers and runs.
        et_exec = root / "switch_exec"
        subprocess.run(
            [
                "clang", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
                "-fno-stack-protector", "-nostdlib", "-no-pie",
                "-Wl,-e,os_dispatch", str(src), "-o", str(et_exec),
            ],
            check=True, capture_output=True,
        )
        crate_exec = lift_elf64_to_mom(
            et_exec.read_bytes(), module_name="switch_exec", fn_filter=["os_dispatch"],
        )
        for op, a, b in cases:
            got = MicroopInterpreter().run(crate_exec, "os_dispatch", [op, a, b])
            assert got == expected(op, a, b), ("ET_EXEC", op, a, b, got, expected(op, a, b))

        # Native Linux materialization of the ladder executes on the host.
        nat = root / "switch_nat"
        nat.write_bytes(materialize_crate_to_elf64(crate_pie, "os_dispatch", [2, 12, 5]))
        nat.chmod(0o755)
        proc = subprocess.run([str(nat)], capture_output=True, timeout=10)
        assert proc.returncode == 0, proc.stderr
        assert struct.unpack("<q", proc.stdout)[0] == 60

        # MantleOS profile materialization (in-window data base, ABI v1 note).
        crate_mos = lift_elf64_to_mom(
            pie.read_bytes(), module_name="switch_mos", fn_filter=["os_dispatch"],
            data_base=0x04100000,
        )
        mos_bytes = materialize_crate_to_elf64(
            crate_mos, "os_dispatch", [2, 12, 5], os_profile="mantleos",
        )
        assert mos_bytes.startswith(b"\x7fELF") and b"UBELoER\x00" in mos_bytes

        # Writable .data table must fail closed (auto range excludes writable sections).
        asm = root / "switch_data.s"
        asm.write_text(r"""
.text
.globl sw_data
.type sw_data,@function
sw_data:
    cmpq $1, %rdi
    ja .Ldefault
    movq %rdx, %rax
    leaq data_table(%rip), %rcx
    movslq (%rcx,%rdi,4), %rdx
    addq %rcx, %rdx
    jmp *%rdx
.Lcase0:
    addq %rsi, %rax
    ret
.Lcase1:
    leaq (%rax,%rsi,2), %rax
    ret
.Ldefault:
    movq $-1, %rax
    ret
.size sw_data,.-sw_data
.data
.align 8
data_table:
    .long .Lcase0 - data_table
    .long .Lcase1 - data_table
.section .note.GNU-stack,"",@progbits
""")
        data_exe = root / "switch_data"
        subprocess.run(
            ["gcc", "-nostdlib", "-no-pie", "-Wl,-e,sw_data", str(asm), "-o", str(data_exe)],
            check=True, capture_output=True,
        )
        try:
            lift_elf64_to_mom(
                data_exe.read_bytes(), module_name="switch_data", fn_filter=["sw_data"],
            )
        except ElfLiftError as exc:
            assert "outside supplied read-only data ranges" in str(exc), str(exc)
        else:
            raise AssertionError("writable .data switch table must fail closed")

    print("switch_jump_table_dispatch_parity: PASS (synthetic + clang PIE + native/MantleOS materialization + fail-closed)")

def test_switch_live_register_and_flag_effects() -> None:
    """Lowered switch suffix must preserve LEA base, MOVSXD/ADD dst, index-alias, and ADD flags."""
    import ctypes
    from mantle_primitives.self_compiler.mom.microop import MicroopCrate, MicroopModule
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    def _build_and_lift(
        name: str, case0: bytes, case1: bytes, alias_index: bool = False,
        table_va: int = 0x402000,
    ):
        code = bytearray()
        code += bytes.fromhex("48 83 ff 01")           # cmp rdi, 1
        code += bytes.fromhex("77 00")                 # ja default (patched)
        code += bytes.fromhex("48 89 d0")              # mov rax, rdx (safe intervening move)
        lea_off = len(code)
        code += bytes.fromhex("48 8d 0d 00 00 00 00")  # lea rcx, [rip+disp32]
        if alias_index:
            code += bytes.fromhex("48 63 3c b9")       # movsxd rdi, dword [rcx+rdi*4]
            code += bytes.fromhex("48 01 cf")          # add rdi, rcx
            code += bytes.fromhex("ff e7")             # jmp rdi
        else:
            code += bytes.fromhex("48 63 14 b9")       # movsxd rdx, dword [rcx+rdi*4]
            code += bytes.fromhex("48 01 ca")          # add rdx, rcx
            code += bytes.fromhex("ff e2")             # jmp rdx
        case0_off = len(code)
        code += case0
        case1_off = len(code)
        code += case1
        default_off = len(code)
        code += bytes.fromhex("48 c7 c0 ff ff ff ff c3")  # mov rax, -1; ret
        code[5] = default_off - 6
        code_vaddr = 0x401000
        struct.pack_into("<i", code, lea_off + 3, table_va - (code_vaddr + lea_off + 7))
        rels = [
            code_vaddr + case0_off - table_va,
            code_vaddr + case1_off - table_va,
        ]
        table = struct.pack("<ii", rels[0], rels[1])
        fn = lift_function_bytes(
            name, bytes(code), 0, {}, {}, {},
            code_vaddr_base=code_vaddr,
            readonly_data_ranges=[(table_va, table_va + len(table), table)],
        )
        crate = MicroopCrate(
            name=name, modules=[MicroopModule(name=name, functions=[fn])],
        )
        return crate, table_va, rels

    def _check(crate, name: str, expected_by_op: dict[int, int], tmp_root: pathlib.Path) -> None:
        for op, exp in expected_by_op.items():
            got = MicroopInterpreter().run(crate, name, [op, 12, 5])
            assert got == exp, f"{name} op={op}: MOM={got} expected={exp}"
            if op in (0, 1):
                exe = tmp_root / f"{name}_{op}"
                exe.write_bytes(materialize_crate_to_elf64(crate, name, [op, 12, 5]))
                exe.chmod(0o755)
                proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
                assert proc.returncode == 0, (name, proc.stderr)
                nat = struct.unpack("<q", proc.stdout)[0]
                assert nat == exp, f"{name} op={op}: native={nat} expected={exp}"

    # 1. Live LEA base register (rcx) must be the relocated table address (nonzero).
    test_base = bytes.fromhex("48 85 c9 0f 94 c0 0f b6 c0 c3")  # test rcx,rcx; sete al; movzx eax,al; ret
    crate_base, _, _ = _build_and_lift("live_base", test_base, test_base)
    # 2. Live destination register (rdx) must be the ADD result (nonzero).
    test_dst = bytes.fromhex("48 85 d2 0f 94 c0 0f b6 c0 c3")   # test rdx,rdx; sete al; movzx eax,al; ret
    crate_dst, _, _ = _build_and_lift("live_dst", test_dst, test_dst)
    # 3. MOVSXD destination aliasing index (rdi) must overwrite index with ADD result.
    test_idx = bytes.fromhex("48 85 ff 0f 94 c0 0f b6 c0 c3")   # test rdi,rdi; sete al; movzx eax,al; ret
    crate_idx, _, _ = _build_and_lift("live_idx_alias", test_idx, test_idx, alias_index=True)
    # 4. Target-entry flags from ADD dst,base: ZF/CF/SF/LT bitmask from SETcc.
    flag_case = bytes.fromhex(
        "0f 94 c0"        # sete al
        "0f 92 c1"        # setb cl
        "0f 98 c2"        # sets dl
        "0f 9c c3"        # setl bl
        "0f b6 c0"        # movzx eax, al
        "0f b6 c9"        # movzx ecx, cl
        "d1 e1"           # shl ecx, 1
        "09 c8"           # or eax, ecx
        "0f b6 d2"        # movzx edx, dl
        "c1 e2 02"        # shl edx, 2
        "09 d0"           # or eax, edx
        "0f b6 db"        # movzx ebx, bl
        "c1 e3 03"        # shl ebx, 3
        "09 d8"           # or eax, ebx
        "c3"              # ret
    )
    # Negative rel32 table offsets (table after code) -> ADD CF=1; nonnegative (table before code) -> CF=0.
    crate_flags_neg, base_neg, rels_neg = _build_and_lift(
        "live_flags_neg", flag_case, flag_case, table_va=0x402000,
    )
    crate_flags_pos, base_pos, rels_pos = _build_and_lift(
        "live_flags_pos", flag_case, flag_case, table_va=0x400000,
    )
    assert all(r < 0 for r in rels_neg) and all(r > 0 for r in rels_pos)

    native_asm = r"""
.intel_syntax noprefix
.text
.globl add_cf, add_zf, add_sf, add_lt
.type add_cf,@function
add_cf:
    movsxd rax, esi
    add rax, rdi
    setb al
    movzx eax, al
    ret
.size add_cf,.-add_cf
.type add_zf,@function
add_zf:
    movsxd rax, esi
    add rax, rdi
    setz al
    movzx eax, al
    ret
.size add_zf,.-add_zf
.type add_sf,@function
add_sf:
    movsxd rax, esi
    add rax, rdi
    sets al
    movzx eax, al
    ret
.size add_sf,.-add_sf
.type add_lt,@function
add_lt:
    movsxd rax, esi
    add rax, rdi
    setl al
    movzx eax, al
    ret
.size add_lt,.-add_lt
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_switch_live_") as td:
        root = pathlib.Path(td)
        asm = root / "add_flags.s"
        so = root / "add_flags.so"
        asm.write_text(native_asm)
        subprocess.run(["gcc", "-c", str(asm), "-o", str(root / "add_flags.o")], check=True)
        subprocess.run(["gcc", "-shared", str(root / "add_flags.o"), "-o", str(so)], check=True)
        lib = ctypes.CDLL(str(so))
        helpers = {}
        for label in ("cf", "zf", "sf", "lt"):
            fn = getattr(lib, f"add_{label}")
            fn.argtypes = [ctypes.c_uint64, ctypes.c_int32]
            fn.restype = ctypes.c_uint64
            helpers[label] = fn

        def native_mask(base: int, rel: int) -> int:
            return (
                int(helpers["zf"](base, rel))
                | (int(helpers["cf"](base, rel)) << 1)
                | (int(helpers["sf"](base, rel)) << 2)
                | (int(helpers["lt"](base, rel)) << 3)
            )

        _check(crate_base, "live_base", {0: 0, 1: 0, 2: -1}, root)
        _check(crate_dst, "live_dst", {0: 0, 1: 0, 2: -1}, root)
        _check(crate_idx, "live_idx_alias", {0: 0, 1: 0, 2: -1}, root)
        _check(
            crate_flags_neg, "live_flags_neg",
            {
                0: native_mask(base_neg, rels_neg[0]),
                1: native_mask(base_neg, rels_neg[1]),
                2: -1,
            },
            root,
        )
        _check(
            crate_flags_pos, "live_flags_pos",
            {
                0: native_mask(base_pos, rels_pos[0]),
                1: native_mask(base_pos, rels_pos[1]),
                2: -1,
            },
            root,
        )

    # 5. Negative: base==index canonical suffix shape is not recognized/lowered (fail closed).
    bad_code = bytearray()
    bad_code += bytes.fromhex("48 83 ff 01")
    bad_code += bytes.fromhex("77 08")
    bad_code += bytes.fromhex("48 8d 3d 00 00 00 00")  # lea rdi,[rip+disp]
    bad_code += bytes.fromhex("48 63 14 bf")           # movsxd rdx,[rdi+rdi*4]
    bad_code += bytes.fromhex("48 01 fa")              # add rdx,rdi
    bad_code += bytes.fromhex("ff e2")                 # jmp rdx
    try:
        lift_function_bytes(
            "bad_base_index", bytes(bad_code), 0, {}, {}, {},
            code_vaddr_base=0x401000,
            readonly_data_ranges=[(0x402000, 0x402008, b"\x00" * 8)],
        )
    except ElfLiftError:
        pass
    else:
        raise AssertionError("base==index switch shape must fail closed")

    print("switch_live_register_and_flag_effects: PASS (base/dst/index-alias/flags + native materialization + negative)")

def test_switch_expansion_and_span_tracking_bounds() -> None:
    """Switch lowering must gate/limit span retention and bound cumulative expansion budgets."""
    from unittest import mock
    from mantle_primitives.self_compiler.mom import elf_lifter
    from mantle_primitives.self_compiler.mom.elf_lifter import (
        ElfLiftError, SwitchExpansionBudget, lift_function_bytes,
    )

    pattern = bytes.fromhex(
        "48 83 ff 01"           # cmp rdi,1
        "77 00"                 # ja default (patched)
        "48 89 d0"              # mov rax,rdx
        "48 8d 0d 00 00 00 00"  # lea rcx,[rip+disp32]
        "48 63 14 b9"           # movsxd rdx,[rcx+rdi*4]
        "48 01 ca"              # add rdx,rcx
        "ff e2"                 # jmp rdx
    )

    def _multi_site(n_sites: int):
        code = bytearray()
        site_offsets = []
        for _ in range(n_sites):
            site_offsets.append(len(code))
            code += pattern
        case0_off = len(code)
        code += bytes.fromhex("48 8d 04 06 c3")
        case1_off = len(code)
        code += bytes.fromhex("48 8d 04 70 c3")
        default_off = len(code)
        code += bytes.fromhex("48 c7 c0 ff ff ff ff c3")
        code_vaddr = 0x401000
        table_va = 0x402000
        for s in site_offsets:
            code[s + 5] = (default_off - (s + 6)) & 0xFF
            struct.pack_into("<i", code, s + 12, table_va - (code_vaddr + s + 16))
        table = struct.pack(
            "<ii",
            code_vaddr + case0_off - table_va,
            code_vaddr + case1_off - table_va,
        )
        return bytes(code), code_vaddr, table_va, table

    code2, code_vaddr, table_va, table = _multi_site(2)
    ranges = [(table_va, table_va + len(table), table)]
    # Both sites are individually valid and lift under default budgets.
    fn = lift_function_bytes(
        "multi_site", code2, 0, {}, {}, {},
        code_vaddr_base=code_vaddr,
        readonly_data_ranges=ranges,
    )
    assert fn.microops

    # Per-function cumulative entry budget is checked before lowering the second site.
    try:
        with mock.patch.object(elf_lifter, "_MAX_SWITCH_ENTRIES_PER_FUNCTION", 3):
            lift_function_bytes(
                "multi_site_over", code2, 0, {}, {}, {},
                code_vaddr_base=code_vaddr,
                readonly_data_ranges=ranges,
            )
    except ElfLiftError as exc:
        assert "cumulative switch jump-table expansion per-function budget" in str(exc), str(exc)
    else:
        raise AssertionError("per-function cumulative switch expansion must fail closed")

    # Crate budget is shared across separate lift_function_bytes calls.
    single_code, single_va, single_table_va, single_table = _multi_site(1)
    single_ranges = [(single_table_va, single_table_va + len(single_table), single_table)]
    shared_budget = SwitchExpansionBudget(max_entries=3)
    lift_function_bytes(
        "crate_first", single_code, 0, {}, {}, {},
        code_vaddr_base=single_va,
        readonly_data_ranges=single_ranges,
        switch_expansion_budget=shared_budget,
    )
    assert shared_budget.used_entries == 2
    try:
        lift_function_bytes(
            "crate_second", single_code, 0, {}, {}, {},
            code_vaddr_base=single_va,
            readonly_data_ranges=single_ranges,
            switch_expansion_budget=shared_budget,
        )
    except ElfLiftError as exc:
        assert "cumulative switch jump-table expansion crate budget" in str(exc), str(exc)
    else:
        raise AssertionError("crate cumulative switch expansion must fail closed")

    # Span tracking is gated on switch prerequisites and retains at most six spans.
    instances = []
    orig_tracker = elf_lifter._SwitchSpanTracker

    class RecordingTracker(orig_tracker):
        def __init__(self):
            super().__init__()
            instances.append(self)

    with mock.patch.object(elf_lifter, "_SwitchSpanTracker", RecordingTracker):
        plain = b"\x90" * 100 + b"\xc3"
        lift_function_bytes("plain", plain, 0, {}, {}, {})
        assert instances == [], "plain lift must not construct switch span tracker"
        lift_function_bytes(
            "tracked", plain, 0, {}, {}, {},
            code_vaddr_base=0x401000,
            readonly_data_ranges=[(0x402000, 0x402004, b"\x00" * 4)],
        )
        assert len(instances) == 1
        assert len(instances[0].spans) <= elf_lifter._SWITCH_TRACK_SPANS
        # Direct tracker also enforces the six-span rolling window.
        t = elf_lifter._SwitchSpanTracker()
        for i in range(20):
            t.record(i, i + 1)
        assert t.spans == [(14, 15), (15, 16), (16, 17), (17, 18), (18, 19), (19, 20)]

    print("switch_expansion_and_span_tracking_bounds: PASS")

def test_relocatable_object_switch_jump_table_parity() -> None:
    """ET_REL clang-PIC .o switch tables resolve .rela.rodata entries and lower cleanly."""
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.elf_lifter import parse_elf64
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    if not shutil.which("clang"):
        raise unittest.SkipTest("clang required for relocatable-object switch tests")

    src_text = r"""
#include <stdint.h>
int64_t os_dispatch(int64_t op, int64_t a, int64_t b) {
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return a ^ b;
    case 4: return a | b;
    case 5: return (a << 1) + b;
    case 6: return (a >> 1) - b;
    case 7: return a + b + 7;
    default: return -1;
    }
}
int64_t os_dispatch2(int64_t op, int64_t x) {
    switch (op) {
    case 0: return x + 1;
    case 1: return x * 3;
    case 2: return x ^ 0x55;
    case 3: return ~x;
    default: return -7;
    }
}
"""
    def exp1(op: int, a: int, b: int) -> int:
        return {
            0: a + b, 1: a - b, 2: a * b, 3: a ^ b,
            4: a | b, 5: (a << 1) + b, 6: (a >> 1) - b, 7: a + b + 7,
        }.get(op, -1)

    def exp2(op: int, x: int) -> int:
        return {0: x + 1, 1: x * 3, 2: x ^ 0x55, 3: ~x}.get(op, -7)

    with tempfile.TemporaryDirectory(prefix="mom_switch_obj_") as td:
        root = pathlib.Path(td)
        src = root / "switch_obj.c"
        obj = root / "switch_obj.o"
        src.write_text(src_text)
        subprocess.run(
            [
                "clang", "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
                "-fno-stack-protector", "-c", str(src), "-o", str(obj),
            ],
            check=True, capture_output=True,
        )
        obj_bytes = obj.read_bytes()
        parsed = parse_elf64(obj_bytes)
        self_relocs = [rl for rls in parsed.relocs_by_section.values() for rl in rls]
        assert any(rl.r_type == 2 for rl in self_relocs), "expected PC32 relocations in .o"

        crate = lift_elf64_to_mom(
            obj_bytes, module_name="switch_obj", fn_filter=["os_dispatch", "os_dispatch2"],
        )
        fns = {f.name: f for f in crate.modules[0].functions}
        assert set(fns) == {"os_dispatch", "os_dispatch2"}
        for fn in fns.values():
            assert any(m.kind.name == "BR_IF" for m in fn.microops), f"{fn.name}: missing dispatch ladder"
            assert not any(m.kind.name == "CALL_INDIRECT" for m in fn.microops)

        for op, a, b in ((-1, 12, 5), (0, 12, 5), (1, 12, 5), (2, 12, 5),
                         (3, 12, 5), (4, 12, 5), (5, 12, 5), (6, 12, 5),
                         (7, 12, 5), (8, 12, 5)):
            got = MicroopInterpreter().run(crate, "os_dispatch", [op, a, b])
            assert got == exp1(op, a, b), (op, a, b, got, exp1(op, a, b))
        for op, x in ((-1, 10), (0, 10), (1, 10), (2, 10), (3, 10), (4, 10)):
            got = MicroopInterpreter().run(crate, "os_dispatch2", [op, x])
            assert got == exp2(op, x), (op, x, got, exp2(op, x))

        # ET_REL native Linux materialization executes ladder on host.
        nat = root / "switch_obj_nat"
        nat.write_bytes(materialize_crate_to_elf64(crate, "os_dispatch", [2, 12, 5]))
        nat.chmod(0o755)
        proc = subprocess.run([str(nat)], capture_output=True, timeout=10)
        assert proc.returncode == 0, proc.stderr
        assert struct.unpack("<q", proc.stdout)[0] == 60

        # ET_REL with explicit in-window data_base also materializes MantleOS profile.
        crate_mos = lift_elf64_to_mom(
            obj_bytes, module_name="switch_obj_mos", fn_filter=["os_dispatch"],
            data_base=0x04100000,
        )
        mos_bytes = materialize_crate_to_elf64(
            crate_mos, "os_dispatch", [2, 12, 5], os_profile="mantleos",
        )
        assert mos_bytes.startswith(b"\x7fELF") and b"UBELoER\x00" in mos_bytes

        # Writable .data table in an ET_REL object must fail closed.
        asm = root / "switch_obj_data.s"
        asm.write_text(r"""
.text
.globl sw_data
.type sw_data,@function
sw_data:
    cmpq $1, %rdi
    ja .Ldefault
    movq %rdx, %rax
    leaq data_table(%rip), %rcx
    movslq (%rcx,%rdi,4), %rdx
    addq %rcx, %rdx
    jmp *%rdx
.Lcase0:
    addq %rsi, %rax
    ret
.Lcase1:
    leaq (%rax,%rsi,2), %rax
    ret
.Ldefault:
    movq $-1, %rax
    ret
.size sw_data,.-sw_data
.data
.align 8
data_table:
    .long .Lcase0 - data_table
    .long .Lcase1 - data_table
.section .note.GNU-stack,"",@progbits
""")
        asm_obj = root / "switch_obj_data.o"
        subprocess.run(
            ["clang", "-c", str(asm), "-o", str(asm_obj)],
            check=True, capture_output=True,
        )
        try:
            lift_elf64_to_mom(
                asm_obj.read_bytes(), module_name="switch_obj_data", fn_filter=["sw_data"],
            )
        except ElfLiftError as exc:
            assert "outside supplied read-only data ranges" in str(exc), str(exc)
        else:
            raise AssertionError("ET_REL writable .data switch table must fail closed")

        # ET_REL target-entry ADD flags (negative .rodata rel32 offset) match
        # native linked code: case code reads SETB/SETZ immediately.
        pf_src = r"""
.intel_syntax noprefix
.text
.globl probe
.type probe,@function
probe:
  cmp rdi,1
  ja def
  lea r8,[rip+table]
  movsxd rax,DWORD PTR [r8+rdi*4]
  add rax,r8
  jmp rax
c0:
  setb al
  movzx eax,al
  ret
c1:
  setz al
  movzx eax,al
  ret
def:
  mov eax,7
  ret
.size probe,.-probe
.section .rodata
.align 4
table:
 .long c0-table
 .long c1-table
.section .note.GNU-stack,"",@progbits
"""
        pf_s = root / "pf_flags.s"
        pf_o = root / "pf_flags.o"
        pf_so = root / "pf_flags.so"
        pf_s.write_text(pf_src)
        subprocess.run(["clang", "-c", str(pf_s), "-o", str(pf_o)], check=True, capture_output=True)
        subprocess.run(["gcc", "-shared", str(pf_o), "-o", str(pf_so)], check=True, capture_output=True)
        crate_pf = lift_elf64_to_mom(
            pf_o.read_bytes(), module_name="pf_flags", fn_filter=["probe"],
        )
        lib_pf = ctypes.CDLL(str(pf_so))
        lib_pf.probe.argtypes = [ctypes.c_int64]
        lib_pf.probe.restype = ctypes.c_int64
        for idx in (0, 1, 2):
            want = int(lib_pf.probe(idx))
            got = MicroopInterpreter().run(crate_pf, "probe", [idx])
            assert got == want, f"ET_REL flags probe({idx}) MOM={got} native={want}"

    print("relocatable_object_switch_jump_table_parity: PASS (multi-table ET_REL .o + flags + native/MantleOS + fail-closed)")

def test_relocatable_object_plt_overlap_local_call_parity() -> None:
    """ET_REL .plt section addresses must not shadow overlapping local direct CALL/JMP."""
    import shutil
    from mantle_primitives.self_compiler.mom.elf_lifter import parse_elf64

    if not shutil.which("clang"):
        raise unittest.SkipTest("clang required for relocatable-object PLT overlap test")

    src = r"""
.intel_syntax noprefix
.text
.globl local_caller
.type local_caller,@function
local_caller:
  push rdi
  call local_target
  pop rdi
  add eax, 1
  ret
.size local_caller,.-local_caller
.globl local_jmp_caller
.type local_jmp_caller,@function
local_jmp_caller:
  .byte 0xe9
  .long local_target - . - 4
.size local_jmp_caller,.-local_jmp_caller
.local local_target
.type local_target,@function
local_target:
  mov eax, 41
  ret
.size local_target,.-local_target
.extern ext_fn
.globl call_ext
.type call_ext,@function
call_ext:
  call ext_fn@PLT
  ret
.size call_ext,.-call_ext
.section .plt,"ax",@progbits
.space 64
.section .note.GNU-stack,"",@progbits
"""
    with tempfile.TemporaryDirectory(prefix="mom_etrel_plt_overlap_") as td:
        root = pathlib.Path(td)
        asm_s = root / "plt_overlap.s"
        asm_o = root / "plt_overlap.o"
        asm_s.write_text(src)
        subprocess.run(["clang", "-c", str(asm_s), "-o", str(asm_o)], check=True, capture_output=True)
        raw = asm_o.read_bytes()
        obj = parse_elf64(raw)
        local_sym = next(
            s for s in obj.symbols
            if s.name == "local_target" and s.st_type == 2 and s.st_size > 0
        )
        plt_ranges = [
            (s.sh_addr, s.sh_addr + s.sh_size)
            for s in obj.sections
            if s.name.startswith(".plt") and s.sh_size > 0
        ]
        assert any(lo <= local_sym.st_value < hi for lo, hi in plt_ranges), (
            local_sym.st_value, plt_ranges,
        )

        crate_call = lift_elf64_to_mom(
            raw, module_name="etrel_plt_call",
            fn_filter=["local_caller", "local_target"],
        )
        assert MicroopInterpreter().run(crate_call, "local_caller", []) == 42
        crate_jmp = lift_elf64_to_mom(
            raw, module_name="etrel_plt_jmp",
            fn_filter=["local_jmp_caller", "local_target"],
        )
        assert MicroopInterpreter().run(crate_jmp, "local_jmp_caller", []) == 41
        try:
            lift_elf64_to_mom(raw, module_name="etrel_plt_ext", fn_filter=["call_ext"])
        except ElfLiftError as exc:
            assert "ext_fn" in str(exc), str(exc)
        else:
            raise AssertionError("ET_REL imported call with .plt present must fail closed")

    print("relocatable_object_plt_overlap_local_call_parity: PASS (local CALL/JMP + imported fail-closed)")


def test_memory_shift_rotate_lift_matrix_and_fail_closed() -> None:
    """A14-ELF memory-destination shifts/rotates + SHLD/SHRD exact lowering,
    target/indexed-SIB fail-closed matrix, aliasing and flag-inert addressing."""
    from mantle_primitives.self_compiler.mom.elf_lifter import lift_function_bytes
    from mantle_primitives.self_compiler.mom.microop import (
        MicroopCrate, MicroopKind, MicroopModule, RegClass, Target,
    )

    def _lift(name: str, raw_hex: str, target: Target = Target.X86_64Linux):
        return lift_function_bytes(
            name, bytes.fromhex(raw_hex), 0, {}, {}, {}, target=target,
        )

    def _assert_no_gpr20(fn) -> None:
        for mop in fn.microops:
            for op in mop.operands:
                if op.tag == "reg":
                    assert op.value.idx != 20, (fn.name, mop, "clobbered GPR20")

    # 1. Exact accepted shapes on Linux: byte/word/dword/qword memory
    #    shift/rotate (imm/1/CL) and 32/64-bit memory SHLD/SHRD (imm/CL).
    accepted = (
        ("byte_shl_imm", "c0 27 03 c3", MicroopKind.SHL_R, 1, 3, False),
        ("byte_shr_cl", "d2 2f c3", MicroopKind.SHR_R, 1, None, False),
        ("byte_sar_1", "d0 3f c3", MicroopKind.SAR_R, 1, 1, False),
        ("byte_rol_imm", "c0 07 03 c3", MicroopKind.ROL_R, 1, 3, False),
        ("byte_ror_1", "d0 0f c3", MicroopKind.ROR_R, 1, 1, False),
        ("word_shl_imm", "66 c1 27 03 c3", MicroopKind.SHL_R, 2, 3, False),
        ("word_shr_cl", "66 d3 2f c3", MicroopKind.SHR_R, 2, None, False),
        ("word_sar_1", "66 d1 3f c3", MicroopKind.SAR_R, 2, 1, False),
        ("word_rol_cl", "66 d3 07 c3", MicroopKind.ROL_R, 2, None, False),
        ("word_ror_imm", "66 c1 0f 05 c3", MicroopKind.ROR_R, 2, 5, False),
        ("dword_shl_cl", "d3 27 c3", MicroopKind.SHL_R, 4, None, False),
        ("dword_shr_imm", "c1 2f 03 c3", MicroopKind.SHR_R, 4, 3, False),
        ("dword_sar_1", "d1 3f c3", MicroopKind.SAR_R, 4, 1, False),
        ("dword_rol_1", "d1 07 c3", MicroopKind.ROL_R, 4, 1, False),
        ("dword_ror_cl", "d3 0f c3", MicroopKind.ROR_R, 4, None, False),
        ("qword_shl_cl", "48 d3 27 c3", MicroopKind.SHL_R, 8, None, False),
        ("qword_shr_imm", "48 c1 2f 03 c3", MicroopKind.SHR_R, 8, 3, False),
        ("qword_sar_cl", "48 d3 3f c3", MicroopKind.SAR_R, 8, None, False),
        ("qword_rol_imm", "48 c1 07 03 c3", MicroopKind.ROL_R, 8, 3, False),
        ("qword_ror_1", "48 d1 0f c3", MicroopKind.ROR_R, 8, 1, False),
        ("shld32_imm_mem", "0f a4 07 03 c3", MicroopKind.SHLD_R, 4, 3, True),
        ("shld64_cl_mem", "48 0f a5 37 c3", MicroopKind.SHLD_R, 8, None, True),
        ("shrd32_cl_mem", "0f ad 37 c3", MicroopKind.SHRD_R, 4, None, True),
        ("shrd64_imm_mem", "48 0f ac 07 05 c3", MicroopKind.SHRD_R, 8, 5, True),
    )
    for name, raw, kind, width, count_imm, is_double in accepted:
        fn = _lift(name, raw)
        _assert_no_gpr20(fn)
        kinds = [m.kind for m in fn.microops]
        load_kind = MicroopKind.LOAD_BYTE_R if width == 1 else MicroopKind.LOAD_R
        store_kind = MicroopKind.STORE_BYTE_R if width == 1 else MicroopKind.STORE_R
        assert kinds == [load_kind, kind, store_kind, MicroopKind.RET], (name, kinds)
        load, op, store, _ = fn.microops
        assert load.operands[0].tag == "reg"
        assert load.operands[0].value.cls is RegClass.GPR
        assert load.operands[0].value.idx == 18
        assert load.operands[1].tag == "mem"
        assert load.operands[1].value[0].idx == 7  # RDI base, no prep
        assert load.operands[1].value[1] == 0
        if width != 1:
            assert load.operands[2].tag == "imm" and load.operands[2].value == width
        assert op.kind is kind
        assert op.operands[0].tag == "reg" and op.operands[0].value.idx == 18
        width_op = op.operands[3] if is_double else op.operands[2]
        assert width_op.tag == "imm" and width_op.value == width, (name, op)
        count_op = op.operands[2] if is_double else op.operands[1]
        if count_imm is None:
            assert count_op.tag == "reg" and count_op.value.idx == 1, (name, count_op)
        else:
            assert count_op.tag == "imm" and count_op.value == count_imm, (name, count_op)
        assert store.operands[0].tag == "mem"
        assert store.operands[0].value[0].idx == 7
        assert store.operands[1].tag == "reg" and store.operands[1].value.idx == 18
        if width != 1:
            assert store.operands[2].tag == "imm" and store.operands[2].value == width

    # Accepted base+disp8/disp32, SIB-no-index, and absolute disp32 addressing.
    for name, raw, expected_base, expected_disp, has_prep in (
        ("disp8", "c1 67 04 03 c3", 7, 4, False),
        ("disp32", "c1 a7 78 56 34 12 03 c3", 7, 0x12345678, False),
        ("sib_base_rsp", "c1 64 24 08 03 c3", 4, 8, False),
        ("abs_disp32", "c1 24 25 00 10 00 00 03 c3", 16, 0, True),
    ):
        fn = _lift(f"addr_{name}", raw)
        _assert_no_gpr20(fn)
        ops = fn.microops
        assert [m.kind for m in ops] == [
            *( [MicroopKind.LOAD_IMM] if has_prep else [] ),
            MicroopKind.LOAD_R,
            MicroopKind.SHL_R,
            MicroopKind.STORE_R,
            MicroopKind.RET,
        ], (name, [m.kind for m in ops])
        if has_prep:
            imm = ops[0]
            assert imm.operands[0].tag == "reg" and imm.operands[0].value.idx == 16
            assert imm.operands[1].tag == "imm" and imm.operands[1].value == 0x1000
            ops = ops[1:]
        load, op, store, _ = ops
        for mop, mem_pos in ((load, 1), (store, 0)):
            mem = mop.operands[mem_pos]
            assert mem.tag == "mem"
            assert mem.value[0].idx == expected_base
            assert mem.value[1] == expected_disp

    # 2. New memory forms stay fail-closed on every non-Linux target.
    memory_forms = (
        ("byte", "c0 27 03 c3"),
        ("word", "66 c1 27 03 c3"),
        ("dword", "c1 27 03 c3"),
        ("qword", "48 c1 27 03 c3"),
        ("shld_mem", "48 0f a5 37 c3"),
        ("shrd_mem", "48 0f ad 37 c3"),
        ("shld_imm_mem", "48 0f a4 07 03 c3"),
        ("shrd_imm_mem", "48 0f ac 07 03 c3"),
    )
    for target in (
        Target.X86_64Windows, Target.ARM64Linux, Target.RiscV64Linux,
    ):
        for label, raw in memory_forms:
            try:
                _lift(f"target_{label}", raw, target=target)
            except ElfLiftError as exc:
                msg = str(exc)
                assert "unsupported target" in msg, (target, label, msg)
                assert target.value in msg, (target, label, msg)
            else:
                raise AssertionError(f"expected target fail-closed for {target} {label}")

    # 3. Indexed SIB memory addressing is rejected fail-closed (flag-inert
    #    address preparation intentionally only accepts base+disp/RIP/absolute).
    for label, raw in (
        ("byte", "c0 24 b7 03 c3"),
        ("word", "66 c1 24 b7 03 c3"),
        ("dword", "c1 24 b7 03 c3"),
        ("qword", "48 c1 24 b7 03 c3"),
        ("shld", "48 0f a5 34 b7 c3"),
        ("shld_imm", "48 0f a4 34 b7 03 c3"),
        ("shrd", "48 0f ad 34 b7 c3"),
        ("shrd_imm", "48 0f ac 34 b7 03 c3"),
    ):
        try:
            _lift(f"indexed_{label}", raw)
        except ElfLiftError as exc:
            assert "indexed SIB" in str(exc), (label, str(exc))
        else:
            raise AssertionError(f"expected indexed SIB rejection for {label}")

    # 4. Invalid subops, unsupported prefixes, double-shift word memory and
    #    truncated ModRM/disp/SIB/imm encodings stay fail-closed.
    for label, raw in (
        ("byte_rcl_mem", "c0 17 03 c3"),
        ("byte_rcr_mem", "c0 1f 03 c3"),
        ("byte_undef6_mem", "c0 37 03 c3"),
        ("word_rcl_mem", "66 c1 17 03 c3"),
        ("word_rcr_mem", "66 c1 1f 03 c3"),
        ("word_undef6_mem", "66 c1 37 03 c3"),
        ("dword_rcl_mem", "c1 17 03 c3"),
        ("dword_rcr_mem", "c1 1f 03 c3"),
        ("dword_undef6_mem", "c1 37 03 c3"),
        ("lock_dword", "f0 c1 27 03 c3"),
        ("f2_dword", "f2 c1 27 03 c3"),
        ("f3_dword", "f3 c1 27 03 c3"),
        ("combined_fs_gs_dword", "64 65 c1 27 03 c3"),
        ("66_shld_mem", "66 0f a5 37 c3"),
        ("66_shrd_mem", "66 0f ad 37 c3"),
        ("trunc_modrm_byte", "c0"),
        ("trunc_modrm_word", "66 c1"),
        ("trunc_modrm_dword", "d3"),
        ("trunc_modrm_shld", "0f a5"),
        ("trunc_disp_dword", "c1 67"),
        ("trunc_sib_dword", "c1 24"),
        ("trunc_imm_dword", "c1 27"),
        ("trunc_imm_byte", "d0"),
        ("trunc_imm_shld", "48 0f a4 07"),
        ("trunc_disp_shld", "48 0f a4 47 01"),
        ("rip_no_reloc", "48 c1 25 00 00 00 00 03 c3"),
    ):
        try:
            _lift(f"reject_{label}", raw)
        except ElfLiftError:
            continue
        raise AssertionError(f"expected fail-closed ElfLiftError for {label}")

    # 5. Source/base/count aliasing for memory double shifts: interpreter
    #    computes address first, loads into GPR18, and reads the source and
    #    CL at the microop without clobbering them.
    class _AliasInterp(MicroopInterpreter):
        def __init__(self, initial: bytes) -> None:
            super().__init__()
            self._initial = initial

        def _reset(self) -> None:
            super()._reset()
            self._stack[4096:4096 + len(self._initial)] = self._initial

    pattern = bytes((0x40 + i * 7) & 0xFF for i in range(32))

    def _alias_expected(kind: str, width: int, d: int, src: int, count: int) -> int:
        bits = width * 8
        mask = (1 << bits) - 1
        c = count & (0x3F if bits == 64 else 0x1F)
        d &= mask
        src &= mask
        if c == 0:
            return d
        if kind == "shld":
            return ((d << c) | (src >> (bits - c))) & mask
        return ((d >> c) | (src << (bits - c))) & mask

    for bits, width, sfx in ((32, 4, ""), (64, 8, "48 ")):
        for kind, op2 in (("shld", "a5"), ("shrd", "ad")):
            # source == base (RDI)
            raw_src_base = bytes.fromhex(f"{sfx}0f {op2} 3f c3")
            fn = lift_function_bytes(
                f"{kind}{bits}_src_rdi", raw_src_base, 0, {}, {}, {},
                target=Target.X86_64Linux,
            )
            crate = MicroopCrate(
                name=fn.name,
                modules=[MicroopModule(name=fn.name, functions=[fn])],
            )
            for count in (0, 1, 3, 31, 32, 63, 64):
                it = _AliasInterp(pattern)
                it.run(crate, fn.name, [4096 + 4, 0, 0, count])
                d = int.from_bytes(pattern[4:4 + width], "little")
                exp = _alias_expected(kind, width, d, 4096 + 4, count)
                got = int.from_bytes(it._stack[4100:4100 + width], "little")
                assert got == exp, (fn.name, count, hex(got), hex(exp))
                assert bytes(it._stack[4096:4100]) == pattern[:4]
                assert bytes(it._stack[4100 + width:4128]) == pattern[4 + width:]

            # source == RCX == CL count
            raw_src_rcx = bytes.fromhex(f"{sfx}0f {op2} 0f c3")
            fn = lift_function_bytes(
                f"{kind}{bits}_src_rcx", raw_src_rcx, 0, {}, {}, {},
                target=Target.X86_64Linux,
            )
            crate = MicroopCrate(
                name=fn.name,
                modules=[MicroopModule(name=fn.name, functions=[fn])],
            )
            for count in (0, 1, 3, 31, 32, 63, 64):
                it = _AliasInterp(pattern)
                it.run(crate, fn.name, [4096 + 4, 0, 0, count])
                d = int.from_bytes(pattern[4:4 + width], "little")
                exp = _alias_expected(kind, width, d, count, count)
                got = int.from_bytes(it._stack[4100:4100 + width], "little")
                assert got == exp, (fn.name, count, hex(got), hex(exp))

            # base == RCX (and therefore CL count comes from the address low byte)
            raw_base_rcx = bytes.fromhex(f"{sfx}0f {op2} 31 c3")
            fn = lift_function_bytes(
                f"{kind}{bits}_base_rcx", raw_base_rcx, 0, {}, {}, {},
                target=Target.X86_64Linux,
            )
            crate = MicroopCrate(
                name=fn.name,
                modules=[MicroopModule(name=fn.name, functions=[fn])],
            )
            ptr = 4096 + 5  # low byte 5 => count 5; data at pattern[5:]
            src = 0x0123456789ABCDEF
            it = _AliasInterp(pattern)
            it.run(crate, fn.name, [0, src, 0, ptr])
            d = int.from_bytes(pattern[5:5 + width], "little")
            exp = _alias_expected(kind, width, d, src, ptr & 0xFF)
            got = int.from_bytes(it._stack[ptr:ptr + width], "little")
            assert got == exp, (fn.name, hex(got), hex(exp))
            assert bytes(it._stack[4096:4096 + 5]) == pattern[:5]
            assert bytes(it._stack[ptr + width:4128]) == pattern[5 + width:]

    # 6. Count-zero flags survive flag-inert absolute-disp32 address prep for
    #    every width, and memory is unchanged across the RMW.
    class _AbsInterp(MicroopInterpreter):
        def __init__(self, initial: bytes) -> None:
            super().__init__()
            self._initial = initial

        def _reset(self) -> None:
            super()._reset()
            self._stack[0x2000:0x2000 + len(self._initial)] = self._initial

    abs_initial = bytes((0x90 + i * 3) & 0xFF for i in range(16))
    for width in (1, 2, 4, 8):
        prefix = {1: b"", 2: b"\x66", 4: b"", 8: b"\x48"}[width]
        opcode = 0xC0 if width == 1 else 0xC1
        zero_count = 32 if width < 8 else 64
        for imm in (0, zero_count):
            for setcc, expected_by_args in (("0f 94 c0", (1, 0)), ("0f 92 c0", (0, 1))):
                raw = (
                    bytes.fromhex("39 f7")
                    + prefix
                    + bytes([opcode, 0x24, 0x25])
                    + struct.pack("<I", 0x2000)
                    + bytes([imm])
                    + bytes.fromhex(setcc + " 0f b6 c0 c3")
                )
                fn = lift_function_bytes(
                    f"abs_{width}_{imm}_{'z' if setcc == '0f 94 c0' else 'c'}",
                    raw, 0, {}, {}, {}, target=Target.X86_64Linux,
                )
                crate = MicroopCrate(
                    name=fn.name,
                    modules=[MicroopModule(name=fn.name, functions=[fn])],
                )
                for args, exp in zip(((0, 0), (1, 2)), expected_by_args):
                    it = _AbsInterp(abs_initial)
                    got = it.run(crate, fn.name, list(args))
                    assert got == exp, (fn.name, imm, args, got, exp)
                    assert bytes(it._stack[0x2000:0x2010]) == abs_initial, (
                        fn.name, imm, "count-zero RMW changed memory",
                    )

    print(
        "memory_shift_rotate_lift_matrix_and_fail_closed: PASS "
        "(exact byte/word/dword/qword + SHLD/SHRD lowering, target/indexed-SIB/"
        "prefix/truncation fail-closed, source/base/RCX aliasing, abs-disp "
        "count-zero flags)"
    )


def test_memory_shift_rotate_and_double_shift_parity() -> None:
    """A14-ELF differential parity: memory-destination shifts/rotates and
    SHLD/SHRD across widths/counts/flags via native .so, MOM interpreter,
    materialized ELF64, and real Clang -O1/-O2 outputs (pointer + RIP-rel)."""
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.microop import MicroopKind, Target
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    if not shutil.which("gcc") or not shutil.which("clang"):
        raise unittest.SkipTest("gcc and clang required for A14 tests")

    width_info = ((8, 1, "b"), (16, 2, "w"), (32, 4, "l"), (64, 8, "q"))
    shift_ops = ("shl", "shr", "sar")
    rotate_ops = ("rol", "ror")
    load_res = {
        1: "movzbl (%rdi), %eax",
        2: "movzwl (%rdi), %eax",
        4: "movl (%rdi), %eax",
        8: "movq (%rdi), %rax",
    }

    lines = [".text"]

    def emit(name: str, body: list[str]) -> None:
        lines.extend([
            f".globl {name}",
            f".type {name}, @function",
            f"{name}:",
        ])
        lines.extend(f"  {insn}" for insn in body)
        lines.extend(["  ret", f".size {name}, .-{name}"])

    result_meta = {}
    flags_meta = {}

    def flags_tail(out_reg: str) -> list[str]:
        tail = [f"mov %rax, ({out_reg})"]
        for cc, off in (("c", 8), ("z", 16), ("s", 24), ("l", 32)):
            tail.extend([
                f"set{cc} %al",
                "movzbl %al, %eax",
                f"mov %rax, {off}({out_reg})",
            ])
        return tail

    for bits, width, sfx in width_info:
        for op in shift_ops + rotate_ops:
            name = f"mem_{op}{bits}_cl"
            emit(name, ["mov %rsi, %rcx", f"{op}{sfx} %cl, (%rdi)"])
            result_meta[name] = (width, "cl")
            for cnt in (0, 1, 3):
                name = f"mem_{op}{bits}_imm{cnt}"
                emit(name, [f"{op}{sfx} ${cnt}, (%rdi)"])
                result_meta[name] = (width, "imm")
        for op in shift_ops:
            name = f"flags_{op}{bits}_cl"
            emit(name, [
                "mov %rsi, %rcx",
                "cmp $2, %rcx",
                f"{op}{sfx} %cl, (%rdi)",
                load_res[width],
                *flags_tail("%rdx"),
            ])
            flags_meta[name] = (width, "reg_cl")
            for cnt in (0, 1, 3):
                name = f"flags_{op}{bits}_imm{cnt}"
                emit(name, [
                    "mov %rsi, %rcx",
                    "cmp $2, %rcx",
                    f"{op}{sfx} ${cnt}, (%rdi)",
                    load_res[width],
                    *flags_tail("%rdx"),
                ])
                flags_meta[name] = (width, "reg_imm")

    for bits, width, sfx in ((32, 4, "l"), (64, 8, "q")):
        src_reg = "%esi" if width == 4 else "%rsi"
        for op in ("shld", "shrd"):
            name = f"mem_{op}{bits}_cl"
            emit(name, ["mov %rdx, %rcx", f"{op}{sfx} %cl, {src_reg}, (%rdi)"])
            result_meta[name] = (width, "ds_cl")
            for cnt in (0, 1, 3):
                name = f"mem_{op}{bits}_imm{cnt}"
                emit(name, [f"{op}{sfx} ${cnt}, {src_reg}, (%rdi)"])
                result_meta[name] = (width, "ds_imm")
            name = f"flags_{op}{bits}_cl"
            emit(name, [
                "mov %rcx, %r8",
                "mov %rdx, %rcx",
                "cmp $2, %rcx",
                f"{op}{sfx} %cl, {src_reg}, (%rdi)",
                load_res[width],
                *flags_tail("%r8"),
            ])
            flags_meta[name] = (width, "ds_cl")
            for cnt in (0, 1, 3):
                name = f"flags_{op}{bits}_imm{cnt}"
                emit(name, [
                    "mov %rcx, %r8",
                    "mov %rdx, %rcx",
                    "cmp $2, %rcx",
                    f"{op}{sfx} ${cnt}, {src_reg}, (%rdi)",
                    load_res[width],
                    *flags_tail("%r8"),
                ])
                flags_meta[name] = (width, "ds_imm")

    # Materializable scalar wrappers (value/count args -> result or CF/ZF mask)
    # using stack red-zone memory operands so materialized ELF64 executes the
    # same memory-destination lowering with no pointer setup.
    mat_result_funcs = []
    mat_flags_funcs = []
    for bits, width, sfx in width_info:
        store_val = {
            1: "movb %dil, -8(%rsp)",
            2: "movw %di, -8(%rsp)",
            4: "movl %edi, -8(%rsp)",
            8: "movq %rdi, -8(%rsp)",
        }[width]
        load_mat = {
            1: "movzbl -8(%rsp), %eax",
            2: "movzwl -8(%rsp), %eax",
            4: "movl -8(%rsp), %eax",
            8: "movq -8(%rsp), %rax",
        }[width]
        name = f"mat_shl{bits}_cl"
        emit(name, [store_val, "mov %esi, %ecx",
                    f"shl{sfx} %cl, -8(%rsp)", load_mat])
        mat_result_funcs.append((name, width))
        name = f"mat_rol{bits}_cl"
        emit(name, [store_val, "mov %esi, %ecx",
                    f"rol{sfx} %cl, -8(%rsp)", load_mat])
        mat_result_funcs.append((name, width))
        for op in shift_ops:
            name = f"mat_{op}{bits}_cz"
            emit(name, [
                store_val,
                "mov %esi, %ecx",
                "cmp $2, %rcx",
                f"{op}{sfx} %cl, -8(%rsp)",
                "setc %al",
                "movzbl %al, %eax",
                "setz %dl",
                "movzbl %dl, %edx",
                "add %eax, %eax",
                "add %edx, %eax",
            ])
            mat_flags_funcs.append((name, width))

    for bits, width, sfx in ((32, 4, "l"), (64, 8, "q")):
        for op in ("shld", "shrd"):
            name = f"mat_{op}{bits}_cz"
            store_val = "movl %edi, -8(%rsp)" if width == 4 else "movq %rdi, -8(%rsp)"
            src_reg = "%esi" if width == 4 else "%rsi"
            emit(name, [
                store_val,
                "mov %edx, %ecx",
                "cmp $2, %rcx",
                f"{op}{sfx} %cl, {src_reg}, -8(%rsp)",
                "setc %al",
                "movzbl %al, %eax",
                "setz %dl",
                "movzbl %dl, %edx",
                "add %eax, %eax",
                "add %edx, %eax",
            ])
            mat_flags_funcs.append((name, width))

    lines.extend([".section .note.GNU-stack,\"\",@progbits", ""])

    class _BufInterp(MicroopInterpreter):
        def __init__(self, initial: bytes) -> None:
            super().__init__()
            self._initial = initial

        def _reset(self) -> None:
            super()._reset()
            self._stack[4096:4096 + len(self._initial)] = self._initial

    def _buf_mask(width: int) -> int:
        return (1 << (width * 8)) - 1

    def _buf(value: int, width: int) -> bytes:
        b = bytearray((0x20 + i) & 0xFF for i in range(32))
        b[4:4 + width] = (value & _buf_mask(width)).to_bytes(width, "little")
        return bytes(b)

    def _cmp_mem(name: str, libfn, crate, initial: bytes, tail: list[int],
                 width: int, tail_types: list, check_full: bool = True) -> None:
        libfn.argtypes = [ctypes.c_void_p, *tail_types]
        libfn.restype = None
        arr = (ctypes.c_uint8 * len(initial))(*initial)
        libfn(ctypes.addressof(arr) + 4, *tail)
        nat_mem = bytes(arr)
        it = _BufInterp(initial)
        it.run(crate, name, [4096 + 4, *tail])
        mom_mem = bytes(it._stack[4096:4096 + len(initial)])
        if check_full:
            assert nat_mem == mom_mem, (name, tail, nat_mem.hex(), mom_mem.hex())
        else:
            assert nat_mem[4:4 + width] == mom_mem[4:4 + width], (
                name, tail, nat_mem.hex(), mom_mem.hex(),
            )
        # Neighbor bytes around the destination must remain untouched.
        assert nat_mem[:4] == bytes(initial[:4]) == mom_mem[:4], (name, tail)
        assert nat_mem[4 + width:] == bytes(initial[4 + width:]) == mom_mem[4 + width:], (
            name, tail, width,
        )

    with tempfile.TemporaryDirectory(prefix="mom_a14_") as td:
        root = pathlib.Path(td)
        asm_path = root / "memops.s"
        asm_o = root / "memops.o"
        asm_so = root / "memops.so"
        asm_path.write_text("\n".join(lines))
        subprocess.run(["gcc", "-c", str(asm_path), "-o", str(asm_o)], check=True)
        subprocess.run(["gcc", "-shared", str(asm_o), "-o", str(asm_so)], check=True)
        crate = lift_elf64_to_mom(asm_o.read_bytes(), module_name="a14_asm")
        lib = ctypes.CDLL(str(asm_so))
        cfuncs = {f.name: f for f in crate.modules[0].functions}

        # 1. Result parity for all widths/ops, imm/1/CL memory forms.
        result_vals = {
            1: (0x81, 0x7E),
            2: (0x8001, 0x1234),
            4: (0x80000001, 0x12345678),
            8: (0x8000000000000001, 0x0123456789ABCDEF),
        }
        cl_counts = {
            1: (0, 1, 3, 7, 32),
            2: (0, 1, 3, 7, 15, 32),
            4: (0, 1, 3, 7, 16, 31, 32, 33),
            8: (0, 1, 3, 7, 31, 32, 63, 64, 65),
        }
        for name, (width, mode) in result_meta.items():
            if name.startswith("mem_shld") or name.startswith("mem_shrd"):
                continue
            libfn = getattr(lib, name)
            if mode == "cl":
                for val in result_vals[width]:
                    initial = _buf(val, width)
                    for count in cl_counts[width]:
                        _cmp_mem(name, libfn, crate, initial, [count], width,
                                 [ctypes.c_uint64])
            else:
                for val in result_vals[width]:
                    _cmp_mem(name, libfn, crate, _buf(val, width), [], width, [])
        for name, (width, mode) in result_meta.items():
            if not (name.startswith("mem_shld") or name.startswith("mem_shrd")):
                continue
            libfn = getattr(lib, name)
            srcs = {
                4: (0x9ABCDEF0, 0x00000000),
                8: (0xFEDCBA9876543210, 0x0000000000000000),
            }[width]
            if mode == "ds_cl":
                for val in result_vals[width]:
                    for src in srcs:
                        initial = _buf(val, width)
                        for count in cl_counts[width]:
                            _cmp_mem(name, libfn, crate, initial, [src, count],
                                     width, [ctypes.c_uint64, ctypes.c_uint64])
            else:
                for val in result_vals[width]:
                    for src in srcs:
                        _cmp_mem(
                            name, libfn, crate, _buf(val, width), [src], width,
                            [ctypes.c_uint64],
                        )

        # 2. Flags parity for memory shifts and double shifts, including
        #    count-zero/effective-zero preservation of prior CMP flags.
        flag_vals = {
            1: (0x81, 0x7E),
            2: (0x8001, 0x1234),
            4: (0x80000001, 0x12345678),
            8: (0x8000000000000001, 0x0123456789ABCDEF),
        }
        flag_imm_counts = {1: (0, 1), 2: (0, 1, 3), 4: (0, 1, 3), 8: (0, 1, 3)}

        def _check_flags(name, libfn, width, mode, initial, tail):
            full_tail = list(tail)
            arg_types = [ctypes.c_uint64] * len(full_tail)
            libfn.argtypes = [ctypes.c_void_p, *arg_types, ctypes.c_void_p]
            libfn.restype = None
            arr = (ctypes.c_uint8 * len(initial))(*initial)
            out = (ctypes.c_uint64 * 5)()
            libfn(ctypes.addressof(arr) + 4, *full_tail, ctypes.addressof(out))
            nat_mem = bytes(arr)
            nat_flags = tuple(out)
            it = _BufInterp(initial)
            it.run(crate, name, [4096 + 4, *full_tail, 8192])
            mom_mem = bytes(it._stack[4096:4096 + len(initial)])
            mom_flags = struct.unpack("<5Q", bytes(it._stack[8192:8192 + 40]))
            assert nat_mem == mom_mem, (name, full_tail, nat_mem.hex(), mom_mem.hex())
            if mode.endswith("_imm"):
                count = int(name.rsplit("imm", 1)[1])
            elif mode.startswith("ds_"):
                count = absolute_count
            else:
                count = absolute_count
            eff = count & (0x3F if width == 8 else 0x1F)
            if eff == 0:
                assert mom_mem == initial, (name, "count-zero memory changed")
                assert nat_flags == mom_flags, (name, full_tail, nat_flags, mom_flags)
            elif eff <= 1:
                assert nat_flags == mom_flags, (name, full_tail, nat_flags, mom_flags)
            else:
                # OF (and therefore SLT=SF^OF) is architecturally undefined
                # for count > 1; compare result/CF/ZF/SF only.
                assert nat_flags[:4] == mom_flags[:4], (
                    name, full_tail, nat_flags, mom_flags,
                )

        for name, (width, mode) in flags_meta.items():
            libfn = getattr(lib, name)
            for val in flag_vals[width]:
                initial = _buf(val, width)
                if mode in ("reg_cl",):
                    for count in cl_counts[width]:
                        absolute_count = count
                        _check_flags(name, libfn, width, mode, initial, [count])
                elif mode == "reg_imm":
                    for cnt in flag_imm_counts[width]:
                        absolute_count = cnt
                        _check_flags(name, libfn, width, mode, initial, [2])
                elif mode in ("ds_cl",):
                    for src in (0x9ABCDEF0 if width == 4 else 0xFEDCBA9876543210, 0):
                        for count in cl_counts[width]:
                            absolute_count = count
                            _check_flags(name, libfn, width, mode, initial, [src, count])
                else:  # ds_imm
                    for src in (0x9ABCDEF0 if width == 4 else 0xFEDCBA9876543210, 0):
                        for cnt in flag_imm_counts[width]:
                            absolute_count = cnt
                            _check_flags(name, libfn, width, mode, initial, [src, 2])

        # 3. Materialized ELF64 execution parity on stack-memory scalar wrappers.
        mat_counter = [0]

        def _mat(name: str, args: list[int]) -> int:
            mat_counter[0] += 1
            elf = materialize_crate_to_elf64(crate, name, args)
            exe = root / f"mat_{mat_counter[0]}"
            exe.write_bytes(elf)
            exe.chmod(0o755)
            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
            assert proc.returncode == 0, (name, args, proc.stderr)
            assert len(proc.stdout) == 8, (name, args, proc.stdout)
            return struct.unpack("<Q", proc.stdout)[0]

        for name, width in mat_result_funcs:
            libfn = getattr(lib, name)
            libfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            libfn.restype = ctypes.c_uint64
            for val in result_vals[width]:
                for count in cl_counts[width]:
                    nat = int(libfn(val, count)) & _buf_mask(width)
                    mom = MicroopInterpreter().run(crate, name, [val, count]) & _buf_mask(width)
                    assert nat == mom, (name, val, count, nat, mom)
                    if count in (0, 1, cl_counts[width][-1]):
                        assert _mat(name, [val, count]) & _buf_mask(width) == nat, (
                            name, val, count, "materialized mismatch",
                        )
        for name, width in mat_flags_funcs:
            libfn = getattr(lib, name)
            nargs = 3 if name.startswith(("mat_shld", "mat_shrd")) else 2
            libfn.argtypes = [ctypes.c_uint64] * nargs
            libfn.restype = ctypes.c_uint64
            cases = []
            for count in (0, 1, 3):
                if name.startswith(("mat_shld", "mat_shrd")):
                    cases.append((0x80000001 if width == 4 else 0x8000000000000001,
                                  0x12345678 if width == 4 else 0x0123456789ABCDEF,
                                  count))
                else:
                    cases.append((0x81 if width == 1 else
                                  (0x8001 if width == 2 else
                                   (0x80000001 if width == 4 else 0x8000000000000001)),
                                  count))
            for case in cases:
                nat = int(libfn(*case)) & 0xFFFF
                mom = MicroopInterpreter().run(crate, name, list(case)) & 0xFFFF
                assert nat == mom, (name, case, nat, mom)
                assert _mat(name, list(case)) & 0xFFFF == nat, (
                    name, case, "materialized flags mismatch",
                )

        # 4. Real Clang -O1/-O2 -fPIC pointer fixture matches memory RMW forms.
        clang_c = root / "a14_clang_ptr.c"
        clang_src = r"""
#include <stdint.h>
void shl8(uint8_t *p, int n){ *p <<= n; }
void shl16(uint16_t *p, int n){ *p <<= n; }
void shl32(uint32_t *p, int n){ *p <<= n; }
void shl64(uint64_t *p, int n){ *p <<= n; }
void sar64(uint64_t *p, int n){ (*(int64_t*)p) >>= n; }
void ror32(uint32_t *p, int n){ *p = (*p >> n) | (*p << (32 - n)); }
void rol32(uint32_t *p, int n){ *p = (*p << n) | (*p >> (32 - n)); }
void rol32_1(uint32_t *p){ *p = (*p << 1) | (*p >> 31); }
void shld_mem(uint64_t *p, uint64_t b, int n){
    uint64_t a = *p; *p = (a << n) | (b >> (64 - n));
}
"""
        clang_c.write_text(clang_src)
        expected_ops = {
            "shl32": (MicroopKind.SHL_R, 4),
            "shl64": (MicroopKind.SHL_R, 8),
            "sar64": (MicroopKind.SAR_R, 8),
            "ror32": (MicroopKind.ROR_R, 4),
            "rol32": (MicroopKind.ROL_R, 4),
            "rol32_1": (MicroopKind.ROL_R, 4),
            "shld_mem": (MicroopKind.SHLD_R, 8),
        }
        for opt in ("-O1", "-O2"):
            co = root / f"clang_ptr_{opt[1:]}.o"
            cso = root / f"clang_ptr_{opt[1:]}.so"
            subprocess.run([
                "clang", opt, "-fPIC", "-fno-asynchronous-unwind-tables",
                "-c", str(clang_c), "-o", str(co),
            ], check=True, capture_output=True)
            subprocess.run([
                "clang", opt, "-shared", "-fPIC", str(clang_c), "-o", str(cso),
            ], check=True, capture_output=True)
            ccrate = lift_elf64_to_mom(co.read_bytes(), module_name=f"a14_clang_{opt[1:]}")
            cfuncs2 = {f.name: f for f in ccrate.modules[0].functions}
            clib = ctypes.CDLL(str(cso))
            for fname, (kind, width) in expected_ops.items():
                assert fname in cfuncs2, (opt, fname)
                mops = cfuncs2[fname].microops
                assert any(
                    m.kind is kind
                    and len(m.operands) >= 3
                    and m.operands[-1].tag == "imm"
                    and m.operands[-1].value == width
                    for m in mops
                ), (opt, fname, mops)
                assert any(m.kind in (MicroopKind.LOAD_R, MicroopKind.LOAD_BYTE_R) for m in mops)
                assert any(m.kind in (MicroopKind.STORE_R, MicroopKind.STORE_BYTE_R) for m in mops)
                assert not any(
                    op.tag == "reg" and op.value.idx == 20
                    for m in mops for op in m.operands
                ), (opt, fname, "GPR20 clobber")

            def _clang_args(fname, count, src):
                if fname == "rol32_1":
                    return []
                if fname == "shld_mem":
                    return [src, count]
                return [count]

            clang_cases = {
                "shl8": (1, (0, 1, 3, 7, 32)),
                "shl16": (2, (0, 1, 3, 7, 16, 32)),
                "shl32": (4, (0, 1, 3, 7, 16, 31, 32, 33)),
                "shl64": (8, (0, 1, 3, 31, 32, 63, 64, 65)),
                "sar64": (8, (0, 1, 3, 31, 32, 63, 64)),
                "ror32": (4, (1, 3, 7, 16, 31)),
                "rol32": (4, (1, 3, 7, 16, 31)),
                "rol32_1": (4, (0,)),
                "shld_mem": (8, (0, 1, 3, 7, 31, 32, 63, 64)),
            }
            for fname, (width, counts) in clang_cases.items():
                fn = getattr(clib, fname)
                if fname == "rol32_1":
                    fn.argtypes = [ctypes.c_void_p]
                elif fname == "shld_mem":
                    fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_int]
                else:
                    fn.argtypes = [ctypes.c_void_p, ctypes.c_int]
                fn.restype = None
                vals = result_vals[width]
                for val in vals:
                    if fname in ("ror32", "rol32"):
                        initial = _buf(val, width)
                    else:
                        initial = _buf(val, width)
                    for count in counts:
                        tail = _clang_args(fname, count, 0xFEDCBA9876543210)
                        if not tail:
                            tail_types = []
                        elif fname == "shld_mem":
                            tail_types = [ctypes.c_uint64, ctypes.c_int]
                        else:
                            tail_types = [ctypes.c_int]
                        _cmp_mem(
                            fname, fn, ccrate, initial, tail, width, tail_types,
                        )

        # 5. Real Clang -O1/-O2 -fno-pic RIP-relative global memory RMW.
        rip_c = root / "a14_clang_rip.c"
        rip_c.write_text(r"""
#include <stdint.h>
uint32_t g32; uint64_t g64;
__attribute__((noinline, visibility("default"))) void shl_g32(int n){ g32 <<= n; }
__attribute__((noinline, visibility("default"))) void shl_g64(int n){ g64 <<= n; }
__attribute__((noinline, visibility("default"))) void sar_g64(int n){ (*(int64_t*)&g64) >>= n; }
__attribute__((noinline, visibility("default"))) void ror_g32(int n){ g32 = (g32 >> n) | (g32 << (32-n)); }
__attribute__((noinline, visibility("default"))) void rol_g32(int n){ g32 = (g32 << n) | (g32 >> (32-n)); }
__attribute__((noinline, visibility("default"))) void rol_g32_1(void){ g32 = (g32 << 1) | (g32 >> 31); }
__attribute__((noinline, visibility("default"))) void shld_g64(uint64_t b, int n){ uint64_t a=g64; g64 = (a << n) | (b >> (64-n)); }
__attribute__((noinline, visibility("default"))) uint32_t run_shl_g32(uint32_t v, int n){ g32=v; shl_g32(n); return g32; }
__attribute__((noinline, visibility("default"))) uint64_t run_shl_g64(uint64_t v, int n){ g64=v; shl_g64(n); return g64; }
__attribute__((noinline, visibility("default"))) uint64_t run_sar_g64(uint64_t v, int n){ g64=v; sar_g64(n); return g64; }
__attribute__((noinline, visibility("default"))) uint32_t run_ror_g32(uint32_t v, int n){ g32=v; ror_g32(n); return g32; }
__attribute__((noinline, visibility("default"))) uint32_t run_rol_g32(uint32_t v, int n){ g32=v; rol_g32(n); return g32; }
__attribute__((noinline, visibility("default"))) uint32_t run_rol_g32_1(uint32_t v){ g32=v; rol_g32_1(); return g32; }
__attribute__((noinline, visibility("default"))) uint64_t run_shld_g64(uint64_t v, uint64_t b, int n){ g64=v; shld_g64(b,n); return g64; }
""")
        for opt in ("-O1", "-O2"):
            ro = root / f"clang_rip_{opt[1:]}.o"
            rso = root / f"clang_rip_{opt[1:]}.so"
            subprocess.run([
                "clang", opt, "-fno-pic", "-fno-asynchronous-unwind-tables",
                "-c", str(rip_c), "-o", str(ro),
            ], check=True, capture_output=True)
            subprocess.run([
                "clang", opt, "-shared", "-fPIC", str(rip_c), "-o", str(rso),
            ], check=True, capture_output=True)
            rcrate = lift_elf64_to_mom(ro.read_bytes(), module_name=f"a14_rip_{opt[1:]}")
            rfuncs = {f.name: f for f in rcrate.modules[0].functions}
            rlib = ctypes.CDLL(str(rso))
            for fname in (
                "shl_g32", "shl_g64", "sar_g64", "ror_g32", "rol_g32",
                "rol_g32_1", "shld_g64",
            ):
                rops = rfuncs[fname].microops
                assert any(m.kind in (MicroopKind.LOAD_R, MicroopKind.LOAD_BYTE_R) for m in rops)
                assert any(m.kind in (MicroopKind.STORE_R, MicroopKind.STORE_BYTE_R) for m in rops)
            rip_cases = (
                ("run_shl_g32", 4, [0x80000001], [0, 1, 3, 7, 16, 31, 32, 33]),
                ("run_shl_g64", 8, [0x8000000000000001], [0, 1, 3, 31, 32, 63, 64]),
                ("run_sar_g64", 8, [0x8000000000000001], [0, 1, 3, 31, 32, 63, 64]),
                ("run_ror_g32", 4, [0x80000001], [1, 3, 7, 16, 31]),
                ("run_rol_g32", 4, [0x80000001], [1, 3, 7, 16, 31]),
                ("run_rol_g32_1", 4, [0x80000001], [0]),
                ("run_shld_g64", 8, [0x8000000000000001], [0, 1, 3, 7, 31, 32, 63, 64]),
            )
            for fname, width, vals, counts in rip_cases:
                fn = getattr(rlib, fname)
                if fname.startswith("run_shld"):
                    fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_int]
                    fn.restype = ctypes.c_uint64
                else:
                    nargs = 1 if fname == "run_rol_g32_1" else 2
                    fn.argtypes = [ctypes.c_uint64] * nargs
                    fn.restype = ctypes.c_uint64
                for val in vals:
                    for count in counts:
                        if fname.startswith("run_shld"):
                            args = [val, 0x0123456789ABCDEF, count]
                            nat_args = [val, 0x0123456789ABCDEF, count]
                        elif fname == "run_rol_g32_1":
                            args = [val]
                            nat_args = [val]
                        else:
                            args = [val, count]
                            nat_args = [val, count]
                        nat = int(fn(*nat_args)) & _buf_mask(width)
                        mom = MicroopInterpreter().run(rcrate, fname, args) & _buf_mask(width)
                        assert nat == mom, (opt, fname, args, nat, mom)

    print(
        "memory_shift_rotate_and_double_shift_parity: PASS "
        "(GCC asm native/interpreter/materialized + flags count-zero + "
        "Clang -O1/-O2 pointer and RIP-relative memory RMW)"
    )


def test_memory_bit_test_lift_matrix_and_fail_closed() -> None:
    """A15-ELF memory-destination BT/BTS/BTR/BTC exact lowering, target/
    indexed-SIB/prefix/truncation fail-closed, signed register bit-string
    addressing, RSP/base/index aliasing, and live non-CF flags."""
    from mantle_primitives.self_compiler.mom.elf_lifter import lift_function_bytes
    from mantle_primitives.self_compiler.mom.microop import (
        MicroopCrate, MicroopKind, MicroopModule, RegClass, Target,
    )

    def _lift(name: str, raw, target: Target = Target.X86_64Linux):
        raw_bytes = raw if isinstance(raw, (bytes, bytearray)) else bytes.fromhex(raw)
        return lift_function_bytes(
            name, bytes(raw_bytes), 0, {}, {}, {}, target=target,
        )

    def _assert_no_gpr20(fn) -> None:
        for mop in fn.microops:
            for op in mop.operands:
                if op.tag == "reg":
                    assert op.value.idx != 20, (fn.name, mop, "clobbered GPR20")

    op_kind = {
        "bt": MicroopKind.BT_R,
        "bts": MicroopKind.BTS_R,
        "btr": MicroopKind.BTR_R,
        "btc": MicroopKind.BTC_R,
    }

    # 1. Exact accepted immediate and register-offset memory shapes at 32/64.
    #    Base RDI, disp 0 for RDI-based forms.
    reg_cases = (
        ("bt32_eax", "0f a3 07 c3", "bt", 4, 0),
        ("bts32_ecx", "0f ab 0f c3", "bts", 4, 1),
        ("btr32_edx", "0f b3 17 c3", "btr", 4, 2),
        ("btc32_edi", "0f bb 3f c3", "btc", 4, 7),
        ("bt64_rax", "48 0f a3 07 c3", "bt", 8, 0),
        ("bts64_rcx", "48 0f ab 0f c3", "bts", 8, 1),
        ("btr64_rdx", "48 0f b3 17 c3", "btr", 8, 2),
        ("btc64_rdi", "48 0f bb 3f c3", "btc", 8, 7),
    )
    for name, raw, opname, width, bit_idx in reg_cases:
        fn = _lift(name, raw)
        _assert_no_gpr20(fn)
        kinds = [m.kind for m in fn.microops]
        expected = [MicroopKind.MOV_R]
        if width == 4:
            expected += [MicroopKind.AND_R, MicroopKind.XOR_R, MicroopKind.SUB_R]
        expected += [
            MicroopKind.SAR_R, MicroopKind.SHL_R,
            MicroopKind.MOV_R, MicroopKind.ADD_R,
            MicroopKind.LOAD_R, op_kind[opname],
        ]
        if opname != "bt":
            expected.append(MicroopKind.STORE_R)
        expected.append(MicroopKind.RET)
        assert kinds == expected, (name, kinds)
        ops = fn.microops
        # Offset preparation uses GPR17 only; address is GPR16; data is GPR18.
        assert ops[0].operands[0].value.idx == 17
        assert ops[0].operands[1].value.idx == bit_idx
        sar_mop = [m for m in ops if m.kind is MicroopKind.SAR_R][0]
        assert sar_mop.operands[0].value.idx == 17
        assert sar_mop.operands[1].tag == "imm"
        assert sar_mop.operands[1].value == (5 if width == 4 else 6)
        shl_mop = [m for m in ops if m.kind is MicroopKind.SHL_R][0]
        assert shl_mop.operands[1].value == (2 if width == 4 else 3)
        addr_mov = [m for m in ops if m.kind is MicroopKind.MOV_R][1]
        assert addr_mov.operands[0].value.idx == 16
        assert addr_mov.operands[1].value.idx == 7
        load = [m for m in ops if m.kind is MicroopKind.LOAD_R][0]
        assert load.operands[0].value.idx == 18
        assert load.operands[1].tag == "mem"
        assert load.operands[1].value[0].idx == 16
        assert load.operands[1].value[1] == 0
        assert load.operands[2].tag == "imm" and load.operands[2].value == width
        bitop = [m for m in ops if m.kind is op_kind[opname]][0]
        assert bitop.operands[0].value.idx == 18
        assert bitop.operands[1].tag == "reg"
        assert bitop.operands[1].value.idx == bit_idx
        assert bitop.operands[2].tag == "imm" and bitop.operands[2].value == width
        if opname != "bt":
            store = [m for m in ops if m.kind is MicroopKind.STORE_R][0]
            assert store.operands[0].tag == "mem"
            assert store.operands[0].value[0].idx == 16
            assert store.operands[0].value[1] == 0
            assert store.operands[1].value.idx == 18
            assert store.operands[2].value == width

    imm_cases = (
        ("bt32_imm", "0f ba 27 21 c3", "bt", 4, 0x21),
        ("bts32_imm", "0f ba 2f 21 c3", "bts", 4, 0x21),
        ("btr32_imm", "0f ba 37 21 c3", "btr", 4, 0x21),
        ("btc32_imm", "0f ba 3f 21 c3", "btc", 4, 0x21),
        ("bt64_imm", "48 0f ba 27 3f c3", "bt", 8, 0x3F),
        ("bts64_imm", "48 0f ba 2f 3f c3", "bts", 8, 0x3F),
        ("btr64_imm", "48 0f ba 37 3f c3", "btr", 8, 0x3F),
        ("btc64_imm", "48 0f ba 3f 3f c3", "btc", 8, 0x3F),
    )
    for name, raw, opname, width, bit_imm in imm_cases:
        fn = _lift(name, raw)
        _assert_no_gpr20(fn)
        kinds = [m.kind for m in fn.microops]
        expected = [MicroopKind.LOAD_R, op_kind[opname]]
        if opname != "bt":
            expected.append(MicroopKind.STORE_R)
        expected.append(MicroopKind.RET)
        assert kinds == expected, (name, kinds)
        load = fn.microops[0]
        assert load.operands[0].value.idx == 18
        assert load.operands[1].tag == "mem"
        assert load.operands[1].value[0].idx == 7
        assert load.operands[1].value[1] == 0
        assert load.operands[2].tag == "imm" and load.operands[2].value == width
        bitop = fn.microops[1]
        assert bitop.operands[0].value.idx == 18
        assert bitop.operands[1].tag == "imm"
        assert bitop.operands[1].value == bit_imm
        assert bitop.operands[2].tag == "imm" and bitop.operands[2].value == width

    # 2. Accepted addressing shapes for immediate memory forms.
    for name, raw, expected_base, expected_disp, has_prep in (
        ("disp8", "0f ba 67 04 21 c3", 7, 4, False),
        ("disp32", "0f ba a7 78 56 34 12 21 c3", 7, 0x12345678, False),
        ("sib_base_rsp", "0f ba 24 24 21 c3", 4, 0, False),
        ("abs_disp32", "0f ba 24 25 00 10 00 00 21 c3", 16, 0, True),
    ):
        fn = _lift(f"addr_{name}", raw)
        _assert_no_gpr20(fn)
        ops = fn.microops
        assert [m.kind for m in ops] == [
            *([MicroopKind.LOAD_IMM] if has_prep else []),
            MicroopKind.LOAD_R,
            MicroopKind.BT_R,
            MicroopKind.RET,
        ], (name, [m.kind for m in ops])
        if has_prep:
            imm = ops[0]
            assert imm.operands[0].tag == "reg" and imm.operands[0].value.idx == 16
            assert imm.operands[1].tag == "imm" and imm.operands[1].value == 0x1000
            ops = ops[1:]
        load, bitop, _ = ops
        mem = load.operands[1]
        assert mem.tag == "mem"
        assert mem.value[0].idx == expected_base
        assert mem.value[1] == expected_disp
        assert load.operands[0].value.idx == 18
        assert bitop.operands[0].value.idx == 18
        assert bitop.operands[1].value == 0x21
        assert bitop.operands[2].value == 4

    # 3. New memory forms reject every non-Linux target explicitly.
    target_forms = (
        ("bt32", "0f a3 07 c3"),
        ("bts32", "0f ab 07 c3"),
        ("btr32", "0f b3 17 c3"),
        ("btc32", "0f bb 3f c3"),
        ("bt64", "48 0f a3 07 c3"),
        ("bt32_imm", "0f ba 27 21 c3"),
        ("bts32_imm", "0f ba 2f 21 c3"),
        ("btr32_imm", "0f ba 37 21 c3"),
        ("btc32_imm", "0f ba 3f 21 c3"),
        ("bt64_imm", "48 0f ba 27 3f c3"),
    )
    for target in (
        Target.X86_64Windows, Target.ARM64Linux, Target.RiscV64Linux,
    ):
        for label, raw in target_forms:
            try:
                _lift(f"target_{label}", raw, target=target)
            except ElfLiftError as exc:
                msg = str(exc)
                assert "unsupported target" in msg, (target, label, msg)
                assert target.value in msg, (target, label, msg)
            else:
                raise AssertionError(
                    f"expected target fail-closed for {target} {label}"
                )

    # 4. Indexed SIB, invalid subops, prefixes, word/lock forms and truncated
    #    encodings stay fail-closed.
    for label, raw in (
        ("indexed_reg32", "0f a3 04 07 c3"),
        ("indexed_reg64", "48 0f a3 04 07 c3"),
        ("indexed_imm32", "0f ba 24 07 21 c3"),
        ("indexed_imm64", "48 0f ba 24 07 21 c3"),
        ("indexed_disp", "0f a3 44 07 04 c3"),
    ):
        try:
            _lift(f"reject_{label}", raw)
        except ElfLiftError as exc:
            assert "indexed SIB" in str(exc), (label, str(exc))
        else:
            raise AssertionError(f"expected indexed SIB rejection for {label}")

    for label, raw in (
        ("ba_subop0_mem", "0f ba 07 21 c3"),
        ("ba_subop1_mem", "0f ba 0f 21 c3"),
        ("ba_subop2_mem", "0f ba 17 21 c3"),
        ("ba_subop3_mem", "0f ba 1f 21 c3"),
        ("lock_bt", "f0 0f a3 07 c3"),
        ("lock_bts_imm", "f0 0f ba 2f 21 c3"),
        ("word_bt", "66 0f a3 07 c3"),
        ("word_bt_imm", "66 0f ba 27 21 c3"),
        ("f2_bt", "f2 0f a3 07 c3"),
        ("f3_bt", "f3 0f a3 07 c3"),
        ("combined_fs_gs", "64 65 0f a3 07 c3"),
        ("trunc_modrm_reg", "0f a3"),
        ("trunc_disp8_reg", "0f a3 47"),
        ("trunc_sib_reg", "0f a3 04"),
        ("trunc_sib_disp32_reg", "0f a3 04 25"),
        ("trunc_modrm_imm", "0f ba"),
        ("trunc_imm_mem", "0f ba 27"),
        ("trunc_imm_reg", "0f ba e7"),
        ("trunc_disp32_imm64", "48 0f ba a7 01"),
        ("trunc_disp8_reg64", "48 0f a3 47"),
        ("rip_no_reloc_reg", "0f a3 05 00 00 00 00 c3"),
        ("rip_no_reloc_imm", "0f ba 25 00 00 00 00 21 c3"),
    ):
        try:
            _lift(f"reject_{label}", raw)
        except ElfLiftError:
            continue
        raise AssertionError(f"expected fail-closed ElfLiftError for {label}")

    class _MemInterp(MicroopInterpreter):
        def __init__(self, initial: bytes, rsp: int = 0, base: int = 4096) -> None:
            super().__init__()
            self._initial = initial
            self._rsp = rsp
            self._base = base

        def _reset(self) -> None:
            super()._reset()
            self._stack[self._base:self._base + len(self._initial)] = self._initial
            self._gprs[4] = self._rsp

    def _crate(fn):
        return MicroopCrate(
            name=fn.name,
            modules=[MicroopModule(name=fn.name, functions=[fn])],
        )

    # 5. Base/bit-index aliasing: bit index uses the same register as the base
    #    pointer (value 4160 -> floor(4160/32 or 64)*width = +520 bytes).
    pattern = bytes((0x31 + i * 5) & 0xFF for i in range(0x300))
    for bits, width, raw in (
        (32, 4, "0f ab 3f c3"),   # BTS m32 [RDI], EDI
        (64, 8, "48 0f bb 09 c3"),  # BTC m64 [RCX], RCX
    ):
        fn = _lift(f"alias_{bits}", raw)
        crate = _crate(fn)
        ptr = 4096 + 64
        addr = ptr + ((ptr // (width * 8)) * width)
        assert addr == 4096 + 64 + 520
        for initial_bit in (0, 1):
            buf = bytearray(pattern)
            if initial_bit:
                buf[addr - 4096] |= 1
            else:
                buf[addr - 4096] &= ~1
            it = _MemInterp(bytes(buf))
            args = [0, 0, 0, ptr] if bits == 64 else [ptr]
            it.run(crate, fn.name, args)
            got = bytes(it._stack[4096:4096 + len(buf)])
            exp = bytearray(buf)
            if fn.name.startswith("alias_32"):
                # BTS sets; BTC toggles.
                if fn.name == "alias_32":
                    exp[addr - 4096] |= 1
                else:
                    exp[addr - 4096] ^= 1
            else:
                exp[addr - 4096] ^= 1
            assert got == bytes(exp), (fn.name, initial_bit, addr)
            assert bytes(it._stack[4096:4096 + 64]) == pattern[:64]
            assert bytes(it._stack[addr + width:4096 + len(buf)]) == pattern[
                addr - 4096 + width:
            ]
            assert it._gprs[7 if bits == 32 else 1] == ptr

    # 6. RSP base and RSP-as-base aliasing. The interpreter fixes entry RSP at
    #    65528 (8 mod 16); place the fixture around it and include negative
    #    signed bit offsets crossing word boundaries.
    rsp = 65528
    rsp_base = rsp - 64
    rsp_pattern = bytes((0x70 + i * 3) & 0xFF for i in range(128))
    for name, raw, args, bit_idx, width in (
        # EDI bit offset -33 -> floor(-33/32)*4 = -8, bit 31 at rsp-8.
        ("rsp_bts32", "0f ab 3c 24 c3", [-33], (rsp - 8 - rsp_base, 31), 4),
        # EDI bit offset -65 -> floor(-65/64)*8 = -16, bit 63 at rsp-16.
        ("rsp_bts64", "48 0f ab 3c 24 c3", [-65], (rsp - 16 - rsp_base, 63), 8),
        # RSP is both base and bit-index: ESP/RSP = 65528, offset +8188/+8184,
        # absolute disp32 -8188/-8184 returns to [RSP].
        (
            "rsp_alias_bts32",
            "0f ab a4 24 04 e0 ff ff c3",
            [],
            (rsp - rsp_base, 65528 & 31),
            4,
        ),
        (
            "rsp_alias_bts64",
            "48 0f ab a4 24 08 e0 ff ff c3",
            [],
            (rsp - rsp_base, 65528 & 63),
            8,
        ),
    ):
        fn = _lift(name, raw)
        crate = _crate(fn)
        buf = bytearray(rsp_pattern)
        it = _MemInterp(bytes(buf), base=rsp_base)
        it.run(crate, fn.name, args)
        exp = bytearray(buf)
        byte_off, bit = bit_idx
        exp[byte_off + (bit // 8)] |= (1 << (bit % 8))
        got = bytes(it._stack[rsp_base:rsp_base + len(buf)])
        assert got == bytes(exp), (name, byte_off, bit, got.hex(), bytes(exp).hex())
        assert it._gprs[4] == rsp

    # 7. Prior non-CF flags survive register-offset address preparation and
    #    immediate abs-disp32 preparation; CF reflects the addressed word.
    class _AbsInterp(MicroopInterpreter):
        def __init__(self, initial: bytes) -> None:
            super().__init__()
            self._initial = initial

        def _reset(self) -> None:
            super()._reset()
            self._stack[0x2000:0x2000 + len(self._initial)] = self._initial

    abs_base = 0x2000
    abs_target = 0x80
    abs_initial = bytes((0x91 + i * 7) & 0xFF for i in range(0x100))
    pack = bytes.fromhex(
        "0f 92 c0"      # setc al
        "0f 94 c2"      # setz dl
        "c0 e2 01"      # shl dl,1
        "0f b6 c0"      # movzx eax,al
        "0f b6 d2"      # movzx edx,dl
        "09 d0"         # or eax,edx
        "c3"
    )
    for width in (4, 8):
        bits = width * 8
        mask = (1 << bits) - 1
        sfx = "48 " if width == 8 else ""
        for op, op2 in (
            ("bt", "a3"), ("bts", "ab"), ("btr", "b3"), ("btc", "bb"),
        ):
            kind = op_kind[op]
            # Register bit offset: cmp edi,esi; <op> [abs 0x2080], esi.
            raw_reg = (
                bytes.fromhex("39 f7")
                + bytes.fromhex(f"{sfx}0f {op2} 34 25 80 20 00 00")
                + pack
            )
            fn = _lift(f"abs_reg_{width}_{op}", raw_reg)
            crate = _crate(fn)
            for idx, edi, zf in (
                (0, 0, True),
                (1, 0, False),
                (31, 31, True),
                (32, 0, False),
                (33, 33, True),
                (-1, 0, False),
                (-32, -32, True),
                (-33, 0, False),
            ):
                if width == 4:
                    signed_idx = idx & 0xFFFFFFFF
                    if signed_idx & 0x80000000:
                        signed_idx -= 1 << 32
                else:
                    signed_idx = idx & 0xFFFFFFFFFFFFFFFF
                    if signed_idx & (1 << 63):
                        signed_idx -= 1 << 64
                word_off = (signed_idx // bits) * width
                bit_off = signed_idx % bits
                addr = abs_base + abs_target + word_off
                assert abs_base <= addr < abs_base + len(abs_initial)
                old_word = int.from_bytes(
                    abs_initial[addr - abs_base:addr - abs_base + width], "little",
                )
                cf = (old_word >> bit_off) & 1
                new_word = old_word
                if op == "bts":
                    new_word |= (1 << bit_off)
                elif op == "btr":
                    new_word &= ~(1 << bit_off) & mask
                elif op == "btc":
                    new_word ^= (1 << bit_off)
                exp_buf = bytearray(abs_initial)
                exp_buf[addr - abs_base:addr - abs_base + width] = (
                    new_word & mask
                ).to_bytes(width, "little")
                it = _AbsInterp(abs_initial)
                got = it.run(crate, fn.name, [edi, idx])
                assert got == (cf | (int(zf) << 1)), (
                    fn.name, idx, edi, got, cf, zf,
                )
                assert bytes(it._stack[abs_base:abs_base + len(abs_initial)]) == bytes(exp_buf), (
                    fn.name, idx, edi,
                )
                assert it._gprs[6] == idx and it._gprs[7] == edi

            # Immediate bit offset: cmp edi,esi; <op> [abs 0x2080], imm8.
            subop = {"bt": 4, "bts": 5, "btr": 6, "btc": 7}[op]
            modrm = 0x24 | (subop << 3)
            for imm in (0, 1, 31, 32, 33, 63, 64, 65, 255):
                raw_imm = (
                    bytes.fromhex("39 f7")
                    + bytes.fromhex(f"{sfx}0f ba {modrm:02x} 25 80 20 00 00")
                    + bytes([imm])
                    + pack
                )
                fn = _lift(f"abs_imm_{width}_{op}_{imm}", raw_imm)
                crate = _crate(fn)
                bit_off = imm & (bits - 1)
                old_word = int.from_bytes(
                    abs_initial[abs_target:abs_target + width], "little",
                )
                cf = (old_word >> bit_off) & 1
                new_word = old_word
                if op == "bts":
                    new_word |= (1 << bit_off)
                elif op == "btr":
                    new_word &= ~(1 << bit_off) & mask
                elif op == "btc":
                    new_word ^= (1 << bit_off)
                exp_buf = bytearray(abs_initial)
                exp_buf[abs_target:abs_target + width] = (
                    new_word & mask
                ).to_bytes(width, "little")
                for edi, esi, zf in ((0, 0, True), (1, 2, False)):
                    it = _AbsInterp(abs_initial)
                    got = it.run(crate, fn.name, [edi, esi])
                    assert got == (cf | (int(zf) << 1)), (
                        fn.name, edi, esi, got, cf, zf,
                    )
                    assert bytes(it._stack[abs_base:abs_base + len(abs_initial)]) == bytes(exp_buf), (
                        fn.name, imm,
                    )

    print(
        "memory_bit_test_lift_matrix_and_fail_closed: PASS "
        "(exact 32/64 BT/BTS/BTR/BTC memory shapes, target/indexed-SIB/"
        "prefix/truncation fail-closed, signed bit-string offsets, base/index/"
        "RSP aliasing, abs-disp live non-CF flags)"
    )


def test_memory_bit_test_parity_and_compiled_fixtures() -> None:
    """A15-ELF differential parity: memory-destination BT/BTS/BTR/BTC via
    GCC/Clang inline-asm fixtures, native .so vs MOM interpreter and
    materialized ELF64, including RIP-relative relocations."""
    import ctypes
    import shutil
    from mantle_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    if not shutil.which("gcc") or not shutil.which("clang"):
        raise unittest.SkipTest("gcc and clang required for A15 tests")

    width_info = (
        (32, 4, "l", "uint32_t"),
        (64, 8, "q", "uint64_t"),
    )
    ops = ("bt", "bts", "btr", "btc")

    lines = [
        "#include <stdint.h>",
        "",
        "__attribute__((visibility(\"hidden\"))) uint32_t rip_words32[3] = {",
        "    0x11223344u, 0x80000001u, 0x55667788u};",
        "__attribute__((visibility(\"hidden\"))) uint64_t rip_words64[3] = {",
        "    0x1122334455667788ULL, 0x8000000000000001ULL,",
        "    0x5566778899aabbccULL};",
        "",
    ]

    ptr_meta = []
    mat_meta = []

    def emit_pointer_wrapper(name: str, bits: int, op: str, form: str, imm=None) -> None:
        ctype = "uint32_t" if bits == 32 else "uint64_t"
        sfx = "l" if bits == 32 else "q"
        if form == "reg":
            inst = f"{op}{sfx} %[idx], (%[p])"
        else:
            inst = f"{op}{sfx} ${imm}, (%[p])"
        lines.extend([
            f"uint64_t {name}({ctype} *p, {ctype} idx) {{",
            "  uint64_t out, tmp;",
            "  __asm__ volatile(",
            '    "cmp $1, %[idx]\\n\\t"',
            f'    "{inst}\\n\\t"',
            '    "xorq %[out], %[out]\\n\\t"',
            '    "setc %b[out]\\n\\t"',
            '    "xorq %[tmp], %[tmp]\\n\\t"',
            '    "setz %b[tmp]\\n\\t"',
            '    "shlq $1, %[tmp]\\n\\t"',
            '    "orq %[tmp], %[out]\\n\\t"',
            '    : [out] "=&r"(out), [tmp] "=&r"(tmp)',
            '    : [p] "r"(p), [idx] "r"(idx)',
            '    : "cc", "memory");',
            "  return out;",
            "}",
            "",
        ])
        ptr_meta.append((name, bits, op, form, imm))

    def emit_mat_wrapper(
        name: str, bits: int, op: str, form: str, imm=None, is_stat: bool = False,
    ) -> None:
        ctype = "uint32_t" if bits == 32 else "uint64_t"
        sfx = "l" if bits == 32 else "q"
        prev_off = -52 if bits == 32 else -56
        next_off = -44 if bits == 32 else -40
        if form == "reg":
            inst = f"{op}{sfx} %[idx], -48(%%rsp)"
        else:
            inst = f"{op}{sfx} ${imm}, -48(%%rsp)"
        asm_lines = [
            f'"mov{sfx} %[init], -48(%%rsp)\\n\\t"',
            f'"mov{sfx} %[prev], {prev_off}(%%rsp)\\n\\t"',
            f'"mov{sfx} %[next], {next_off}(%%rsp)\\n\\t"',
            '"cmp $1, %[idx]\\n\\t"',
            f'"{inst}\\n\\t"',
        ]
        if is_stat:
            asm_lines.extend([
                '"xorq %[out], %[out]\\n\\t"',
                '"setc %b[out]\\n\\t"',
                '"xorq %[tmp], %[tmp]\\n\\t"',
                '"setz %b[tmp]\\n\\t"',
                '"shlq $1, %[tmp]\\n\\t"',
                '"orq %[tmp], %[out]\\n\\t"',
                '"xorq %[tmp], %[tmp]\\n\\t"',
                f'"cmp{sfx} {prev_off}(%%rsp), %[prev]\\n\\t"',
                '"sete %b[tmp]\\n\\t"',
                '"shlq $2, %[tmp]\\n\\t"',
                '"orq %[tmp], %[out]\\n\\t"',
                '"xorq %[tmp], %[tmp]\\n\\t"',
                f'"cmp{sfx} {next_off}(%%rsp), %[next]\\n\\t"',
                '"sete %b[tmp]\\n\\t"',
                '"shlq $3, %[tmp]\\n\\t"',
                '"orq %[tmp], %[out]\\n\\t"',
                '    : [out] "=&r"(out), [tmp] "=&r"(tmp)',
            ])
        else:
            load = (
                "movl -48(%%rsp), %k[out]"
                if bits == 32 else "movq -48(%%rsp), %[out]"
            )
            asm_lines.extend([
                f'"{load}\\n\\t"',
                '    : [out] "=&r"(out)',
            ])
        asm_lines.extend([
            '    : [init] "r"(init), [idx] "r"(idx), '
            '[prev] "r"(prev), [next] "r"(next)',
            '    : "cc", "memory");',
        ])
        lines.extend([
            f"uint64_t {name}({ctype} init, {ctype} idx, "
            f"{ctype} prev, {ctype} next) {{",
            *(["  uint64_t out, tmp;"] if is_stat else ["  uint64_t out;"]),
            "  __asm__ volatile(",
            *["  " + x for x in asm_lines],
            "  return out;",
            "}",
            "",
        ])
        mat_meta.append((name, bits, op, form, imm, is_stat))

    def emit_rip_wrapper(name: str, bits: int) -> None:
        ctype = "uint32_t" if bits == 32 else "uint64_t"
        sfx = "l" if bits == 32 else "q"
        symbol = "rip_words32" if bits == 32 else "rip_words64"
        center_off = 4 if bits == 32 else 8
        lines.extend([
            f"uint64_t {name}({ctype} idx) {{",
            "  uint64_t out, tmp;",
            "  __asm__ volatile(",
            '    "cmp $1, %[idx]\\n\\t"',
            f'    "bt{sfx} %[idx], {symbol}+{center_off}(%%rip)\\n\\t"',
            '    "xorq %[out], %[out]\\n\\t"',
            '    "setc %b[out]\\n\\t"',
            '    "xorq %[tmp], %[tmp]\\n\\t"',
            '    "setz %b[tmp]\\n\\t"',
            '    "shlq $1, %[tmp]\\n\\t"',
            '    "orq %[tmp], %[out]\\n\\t"',
            '    : [out] "=&r"(out), [tmp] "=&r"(tmp)',
            '    : [idx] "r"(idx)',
            '    : "cc", "memory");',
            "  return out;",
            "}",
            "",
        ])

    for bits, _width, _sfx, _ctype in width_info:
        for op in ops:
            emit_pointer_wrapper(f"ptr_{op}{bits}_reg", bits, op, "reg")
            for imm in ((33,) if bits == 32 else (33, 65)):
                emit_pointer_wrapper(
                    f"ptr_{op}{bits}_imm{imm}", bits, op, "imm", imm,
                )
            for is_stat, suffix in ((False, "val"), (True, "stat")):
                emit_mat_wrapper(
                    f"mat_{op}{bits}_reg_{suffix}", bits, op, "reg",
                    is_stat=is_stat,
                )
                for imm in ((33,) if bits == 32 else (33, 65)):
                    emit_mat_wrapper(
                        f"mat_{op}{bits}_imm{imm}_{suffix}", bits, op, "imm",
                        imm, is_stat=is_stat,
                    )
        emit_rip_wrapper(f"rip_bt{bits}_reg", bits)

    c_source = "\n".join(lines) + "\n"

    class _PtrInterp(MicroopInterpreter):
        def __init__(self, initial: bytes, base: int = 4096) -> None:
            super().__init__()
            self._initial = initial
            self._base = base

        def _reset(self) -> None:
            super()._reset()
            self._stack[self._base:self._base + len(self._initial)] = self._initial

    mat_counter = [0]

    def _run_materialized(crate, root: pathlib.Path, name: str, args: list[int]) -> int:
        mat_counter[0] += 1
        elf = materialize_crate_to_elf64(crate, name, args)
        exe = root / f"a15_mat_{mat_counter[0]}"
        exe.write_bytes(elf)
        exe.chmod(0o755)
        proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
        assert proc.returncode == 0, (name, args, proc.stderr)
        assert len(proc.stdout) == 8, (name, args, proc.stdout)
        return struct.unpack("<Q", proc.stdout)[0]

    ptr_indices = {
        32: (-65, -64, -33, -32, -31, -1, 0, 1, 31, 32, 33, 63, 64),
        64: (-129, -128, -65, -64, -63, -33, -1, 0, 1, 31, 32, 33, 63, 64, 65, 127, 128),
    }
    patterns = (
        bytes((0xA5 ^ ((i * 7) & 0xFF)) for i in range(512)),
        bytes((0x5A ^ ((i * 13) & 0xFF)) for i in range(512)),
    )
    center = 256

    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        cfile = root / "a15_fixtures.c"
        cfile.write_text(c_source)

        for cc in ("gcc", "clang"):
            obj = root / f"a15_{cc}.o"
            so = root / f"a15_{cc}.so"
            subprocess.run([
                cc, "-O2", "-fPIC", "-fno-asynchronous-unwind-tables",
                "-fno-stack-protector", "-c", str(cfile), "-o", str(obj),
            ], check=True, capture_output=True)
            subprocess.run([
                cc, "-O2", "-shared", "-fPIC", "-fno-stack-protector",
                str(cfile), "-o", str(so),
            ], check=True, capture_output=True)
            crate = lift_elf64_to_mom(obj.read_bytes(), module_name=f"a15_{cc}")
            lib = ctypes.CDLL(str(so))

            cases = 0
            for name, bits, op, form, imm in ptr_meta:
                fn = getattr(lib, name)
                fn.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_uint32 if bits == 32 else ctypes.c_uint64,
                ]
                fn.restype = ctypes.c_uint64
                if form == "reg":
                    indices = ptr_indices[bits]
                else:
                    # Immediate forms ignore idx for addressing; idx only sets ZF.
                    indices = (0, 1)
                mask = (1 << bits) - 1
                for pat_idx, pattern in enumerate(patterns):
                    for idx in indices:
                        init = bytearray(pattern)
                        idx_arg = idx & mask
                        arr = (ctypes.c_uint8 * len(init))(*init)
                        nat = int(fn(
                            ctypes.c_void_p(ctypes.addressof(arr) + center),
                            idx_arg,
                        ))
                        nat_bytes = bytes(arr)
                        it = _PtrInterp(bytes(init), 4096)
                        mom = int(it.run(
                            crate, name, [4096 + center, idx_arg],
                        )) & 0xFFFFFFFFFFFFFFFF
                        mom_bytes = bytes(it._stack[4096:4096 + len(init)])
                        assert nat == mom, (
                            name, cc, idx, pat_idx, nat, mom,
                        )
                        assert nat_bytes == mom_bytes, (
                            name, cc, idx, pat_idx,
                        )
                        cases += 1
            assert cases > 0

            # Materialized wrappers (stack red-zone memory) execute on the host.
            for name, bits, op, form, imm, is_stat in mat_meta:
                libfn = getattr(lib, name)
                c_t = ctypes.c_uint32 if bits == 32 else ctypes.c_uint64
                libfn.argtypes = [c_t, c_t, c_t, c_t]
                libfn.restype = ctypes.c_uint64
                mask = (1 << bits) - 1
                allones = mask
                pattern = (0x8000000080000001 if bits == 64 else 0x80000001) & mask
                prev_val = (0x1111222233334444 if bits == 64 else 0x11112222) & mask
                next_val = (0x5555666677778888 if bits == 64 else 0x55556666) & mask
                if form == "reg":
                    # -1 and 32/64 both cross word boundaries (prev/next word).
                    neg_idx = -1
                    pos_idx = 32 if bits == 32 else 64
                    idx_cases = (neg_idx, 1, pos_idx)
                else:
                    idx_cases = (0, 1, 1)
                init_cases = (0, allones, pattern)
                for init_val, idx in zip(init_cases, idx_cases):
                    idx_arg = idx & mask
                    args = [init_val, idx_arg, prev_val, next_val]
                    nat = int(libfn(*args)) & 0xFFFFFFFFFFFFFFFF
                    mom = int(
                        MicroopInterpreter().run(crate, name, list(args))
                    ) & 0xFFFFFFFFFFFFFFFF
                    assert nat == mom, (name, cc, args, nat, mom)
                    assert _run_materialized(crate, root, name, args) == nat, (
                        name, cc, args, "materialized mismatch",
                    )
                    if is_stat:
                        if form == "imm" or idx == 1:
                            # In-word immediate/target: both neighbors unchanged.
                            assert (nat & 0xC) == 0xC, (name, cc, args, hex(nat))
                        elif idx == neg_idx:
                            # Operand hit previous word; next neighbor untouched.
                            assert (nat & 0x8) == 0x8, (name, cc, args, hex(nat))
                        else:
                            # Operand hit next word; previous neighbor untouched.
                            assert (nat & 0x4) == 0x4, (name, cc, args, hex(nat))

            # RIP-relative relocation fixtures use hidden .data arrays.
            for bits in (32, 64):
                name = f"rip_bt{bits}_reg"
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_uint32 if bits == 32 else ctypes.c_uint64]
                fn.restype = ctypes.c_uint64
                mask = (1 << bits) - 1
                if bits == 32:
                    indices = (-32, -1, 0, 1, 31, 32, 63)
                else:
                    indices = (-64, -1, 0, 1, 63, 64, 127)
                for idx in indices:
                    idx_arg = idx & mask
                    nat = int(fn(idx_arg))
                    mom = int(MicroopInterpreter().run(crate, name, [idx_arg]))
                    assert nat == mom, (name, cc, idx, nat, mom)
                    assert _run_materialized(
                        crate, root, name, [idx_arg],
                    ) == nat, (name, cc, idx, "materialized mismatch")

    print(
        "memory_bit_test_parity_and_compiled_fixtures: PASS "
        "(GCC/Clang inline asm pointer + stack wrappers + RIP-rel; "
        "native vs MOM vs materialized CF/ZF/target/neighbors)"
    )


if __name__ == "__main__":
    test_differential_native_vs_mom()
    test_adversarial_fail_closed()
    test_cqo_idiv_udiv_parity()
    test_wide_div_idiv_and_de_traps()
    test_32bit_width_and_movsxd_parity()
    test_32bit_mem_cmp_and_unsigned_flags()
    test_o1_o2_sib_nop_and_inc_dec()
    test_o2_bool_movsx_bswap_and_cmov_parity()
    test_byte_memory_setcc_and_byte_alu_parity()
    test_rip_relative_globals_data_rodata_bss_parity()
    test_0x66_word_prefix_parity()
    test_0x90_prefix_contract()
    test_runtime_shim_calls_and_unknown_symbol_fail_closed()
    test_rodata_abs64_text_relocation()
    test_compact_load_imm_encodings()
    test_compact_alu_imm8_encodings()
    test_relocatable_o_static_mut_data_initializers()
    test_atomic_xchg_xadd_cmpxchg_parity()
    test_tail_call_e9_parity()
    test_dead_alu_flag_cmp_pruning()
    test_no_rex_high_byte_register_parity()
    test_shift_result_flags_and_count_zero_preservation()
    test_scalar_f64_sse2_lift_matrix_and_parity()
    test_scalar_f64_memory_movq_xor_parity()
    test_scalar_f64_windows_temp_xmm_abi_policy()
    test_sqrtsd_sse2_lift_matrix_and_parity()
    test_maxsd_minsd_sse2_lift_matrix_and_parity()
    test_movaps_movapd_sse2_lift_matrix_and_parity()
    test_win64_gpr20_xmm_spill_fallback_and_branches()
    test_relocatable_object_plt_overlap_local_call_parity()
    test_relocatable_object_switch_jump_table_parity()
    test_switch_expansion_and_span_tracking_bounds()
    test_switch_jump_table_dispatch_parity()
    test_switch_live_register_and_flag_effects()
    test_test_accumulator_imm_and_byte_alu_al_imm8_parity()
    test_memory_shift_rotate_lift_matrix_and_fail_closed()
    test_memory_shift_rotate_and_double_shift_parity()
    test_memory_bit_test_lift_matrix_and_fail_closed()
    test_memory_bit_test_parity_and_compiled_fixtures()
    print("ALL MOM ELF LIFTER TESTS PASSED!")
