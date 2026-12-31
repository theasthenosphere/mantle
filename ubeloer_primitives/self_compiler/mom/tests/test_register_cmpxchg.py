"""Bounded Linux x86-64 register CMPXCHG differential coverage."""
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
from ubeloer_primitives.self_compiler.mom.microop import MicroopCrate, MicroopModule, Target
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native

MASK = (1 << 64) - 1


def lift(name, raw, target=Target.X86_64Linux):
    fn = lift_function_bytes(name, bytes.fromhex(raw), 0, {}, {}, {}, target=target)
    return MicroopCrate(name="test", target=target,
                        modules=[MicroopModule(name="test", functions=[fn])])


class RegisterCmpxchgTests(unittest.TestCase):
    def test_reject_outside_subset(self):
        for prefix in ("", "40", "4a", "66 48", "f0 48", "f2 48", "f3 48", "64 48", "65 48", "2e 48"):
            with self.subTest(prefix=prefix), self.assertRaises(ElfLiftError):
                lift("bad", f"{prefix} 0f b1 d6 c3")
        with self.assertRaises(ElfLiftError):
            lift("bad", "48 0f b1 d6 c3", Target.X86_64Windows)
        for raw in ("48 0f b1 e6 c3", "48 0f b1 d4 c3"):
            with self.assertRaises(ElfLiftError):
                lift("bad", raw)
        for raw in ("48 0f b1", "48 0f"):
            with self.assertRaises(ElfLiftError):
                lift("bad", raw)

    @unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("gcc"),
                         "requires x86-64 and gcc")
    def test_native_differential(self):
        # SysV inputs: RDI=accumulator, RSI=destination, RDX=source.
        prefix = "48 89 f8 "
        forms = {}
        forms["extended"] = "48 89 f8 49 89 f0 49 89 d1 4d 0f b1 c8 4c 89 c0 c3"
        for label, instruction in (("distinct", "48 0f b1 d6"),
                                   ("src_rax", "48 0f b1 c6"),
                                   ("dst_rax", "48 0f b1 d0"),
                                   ("same", "48 0f b1 f6")):
            for result, tail in (("acc", "c3"), ("dst", "48 89 f0 c3"),
                                 ("src", "48 89 d0 c3")):
                forms[f"{label}_{result}"] = prefix + instruction + " " + tail
        for cc in range(2, 16):
            forms[f"flag_{cc}"] = prefix + f"48 0f b1 d6 0f {0x90 + cc:02x} c0 0f b6 c0 c3"
        crates = {name: lift(name, raw) for name, raw in forms.items()}
        asm = ".text\n" + "".join(
            f".globl {name}\n.type {name},@function\n{name}:\n.byte "
            + ",".join("0x" + b for b in raw.split()) + f"\n.size {name},.-{name}\n"
            for name, raw in forms.items()) + '.section .note.GNU-stack,"",@progbits\n'
        rng = random.Random(3901)
        edge = (0, 1, 255, 1 << 63, MASK, 0x123456789abcdef0)
        cases = [(a, b, c) for a in edge for b in (a, (a + 1) & MASK) for c in edge]
        cases += [tuple(rng.getrandbits(64) for _ in range(3)) for _ in range(32)]
        with tempfile.TemporaryDirectory(prefix="mom-cmpxchg-") as td:
            src, so = Path(td) / "fixture.S", Path(td) / "fixture.so"
            src.write_text(asm)
            subprocess.run(["gcc", "-shared", "-fPIC", str(src), "-o", str(so)], check=True)
            lib = ctypes.CDLL(str(so))
            for name, crate in crates.items():
                native = getattr(lib, name)
                native.argtypes = [ctypes.c_uint64] * 3
                native.restype = ctypes.c_uint64
                for args in cases:
                    with self.subTest(name=name, args=args):
                        self.assertEqual(MicroopInterpreter().run(crate, name, list(args)) & MASK,
                                         native(*args))
                for args in (cases[0], cases[6], cases[-1]):
                    with self.subTest(native_materialized=name, args=args):
                        self.assertEqual(_run_materialized_native(crate, name, list(args)) & MASK,
                                         native(*args))
