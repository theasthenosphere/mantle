"""Differential oracle & adversarial fail-closed tests for x86-64 ELF64 -> MOM lifter."""
from __future__ import annotations

import os
import pathlib
import struct
import subprocess
import sys
import tempfile

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ubeloer_primitives.self_compiler.mom import (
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
    # 7. Unsupported two-byte opcode: SYSCALL (0x0F 0x05)
    _must_fail("unsupported_syscall", lambda: lift_function_bytes("bad_sys", b"\x0f\x05\xc3", 0, {}, {}, {}))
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


if __name__ == "__main__":
    test_differential_native_vs_mom()
    test_adversarial_fail_closed()
    test_cqo_idiv_udiv_parity()
    print("ALL MOM ELF LIFTER TESTS PASSED!")
