"""Linux CBW/CWD lifting: compare full registers with host x86 and a bit oracle."""
import ctypes
import platform
import random
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from ubeloer_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import Target, MicroopCrate, MicroopModule
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native

MASK = (1 << 64) - 1


def conditions(a, b):
    result = (a - b) & MASK
    carry, zero, sign = a < b, result == 0, bool(result >> 63)
    overflow = bool(((a ^ b) & (a ^ result)) >> 63)
    parity = (result & 255).bit_count() % 2 == 0
    return (overflow, not overflow, carry, not carry, zero, not zero,
            carry or zero, not (carry or zero), sign, not sign, parity, not parity,
            sign != overflow, sign == overflow, zero or sign != overflow,
            not zero and sign == overflow)


def lift(name, raw, target=Target.X86_64Linux):
    fn = lift_function_bytes(name, bytes.fromhex(raw), 0, {}, {}, {}, target=target)
    return MicroopCrate(name="test", target=target,
                        modules=[MicroopModule(name="test", functions=[fn])])


class CbwCwdTests(unittest.TestCase):
    def test_reject_prefixes(self):
        for op in ("98", "99"):
            for prefix in ("66 66", "66 48", "66 f2", "66 f3", "66 f0", "66 64", "66 65"):
                with self.subTest(prefix=prefix, op=op), self.assertRaises(ElfLiftError):
                    lift("bad", f"{prefix} {op} c3")
            with self.assertRaises(ElfLiftError):
                lift("bad", f"66 {op} c3", Target.X86_64Windows)

    @unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("gcc"),
                         "requires x86-64 and gcc")
    def test_differential(self):
        # Copy both inputs, execute the instruction, return its full destination.
        forms = {
            "cbw": "48 89 f8 48 89 f2 66 98 c3",
            "cwd": "48 89 f8 48 89 f2 66 99 48 89 d0 c3",
        }
        for op in ("98", "99"):
            # MOM currently exposes conditions 2..15; overflow SETcc is outside its subset.
            for cc in range(2, 16):
                forms[f"flags_{op}_{cc}"] = f"48 89 f8 48 39 f7 66 {op} 0f {0x90 + cc:02x} c0 0f b6 c0 c3"
        crates = {name: lift(name, raw) for name, raw in forms.items()}
        asm = ".text\n" + "".join(
            f".globl {name}\n.type {name},@function\n{name}:\n.byte "
            + ",".join("0x" + b for b in raw.split())
            + f"\n.size {name},.-{name}\n"
            for name, raw in forms.items()
        ) + '.section .note.GNU-stack,"",@progbits\n'
        rng = random.Random(991)
        cases = [(a, b) for a in (0, 1, 0x7f, 0x80, 0xff, 0x7fff, 0x8000,
                                    0xffff, 0x123456789abc0080, MASK)
                 for b in (0, MASK, 0xabcdef1234567890)]
        cases += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(40)]
        with tempfile.TemporaryDirectory(prefix="mom-cbw-cwd-") as directory:
            src, so = Path(directory) / "fixture.S", Path(directory) / "fixture.so"
            src.write_text(asm)
            subprocess.run(["gcc", "-shared", "-fPIC", str(src), "-o", str(so)], check=True)
            lib = ctypes.CDLL(str(so))
            for name, crate in crates.items():
                native = getattr(lib, name)
                native.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                native.restype = ctypes.c_uint64
                for a, b in cases:
                    if name == "cbw":
                        low = (a & 255) | (0xff00 if a & 0x80 else 0)
                        expected = (a & ~0xffff) | low
                    elif name == "cwd":
                        expected = (b & ~0xffff) | (0xffff if a & 0x8000 else 0)
                    else:
                        expected = int(conditions(a, b)[int(name.rsplit("_", 1)[1])])
                    with self.subTest(name=name, a=a, b=b):
                        self.assertEqual(native(a, b), expected)
                        self.assertEqual(MicroopInterpreter().run(crate, name, [a, b]) & MASK, expected)
                for a, b in cases[:3] + cases[-3:]:
                    self.assertEqual(_run_materialized_native(crate, name, [a, b]) & MASK,
                                     native(a, b))
