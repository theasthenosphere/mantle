"""Linux register-only MOVSX r16,r8 differential coverage."""
import ctypes
import platform
import random
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from mantle_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
from mantle_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from mantle_primitives.self_compiler.mom.microop import MicroopCrate, MicroopModule, Target
from mantle_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native

MASK = (1 << 64) - 1


def lift(name, raw, target=Target.X86_64Linux):
    fn = lift_function_bytes(name, bytes.fromhex(raw), 0, {}, {}, {}, target=target)
    return MicroopCrate(name="test", target=target,
                        modules=[MicroopModule(name="test", functions=[fn])])


class Movsx16RegisterTests(unittest.TestCase):
    def test_reject_outside_subset(self):
        for raw in ("66 0f be", "66 0f be 20 c3", "66 0f be e4 c3",
                    "66 48 0f be c0 c3", "66 42 0f be c0 c3",
                    "66 66 0f be c0 c3", "66 f3 0f be c0 c3",
                    "66 f0 0f be c0 c3", "64 66 0f be c0 c3"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift("bad", raw)
        with self.assertRaises(ElfLiftError):
            lift("bad", "66 0f be c0 c3", Target.X86_64Windows)

    @unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("gcc"),
                         "requires x86-64 and gcc")
    def test_native_differential(self):
        forms = {
            # RAX initially holds the first argument; RCX holds the second.
            "distinct": "48 89 f8 48 89 f1 66 0f be c1 c3",
            "alias": "48 89 f8 66 0f be c0 c3",
            # R8B to R9W, then return the complete R9.
            "extended": "49 89 f9 49 89 f0 66 45 0f be c8 4c 89 c8 c3",
            # CMP flags must survive MOVSX.
            "flags": "48 89 f8 48 89 f1 48 39 f7 66 0f be c1 0f 94 c0 0f b6 c0 c3",
        }
        crates = {name: lift(name, raw) for name, raw in forms.items()}
        asm = ".text\n" + "".join(
            f".globl {name}\n.type {name},@function\n{name}:\n.byte "
            + ",".join("0x" + b for b in raw.split()) + f"\n.size {name},.-{name}\n"
            for name, raw in forms.items()) + '.section .note.GNU-stack,"",@progbits\n'
        rng = random.Random(1608)
        edge = (0, 1, 0x7f, 0x80, 0xff, 0x100, 0x123456789abcdef0, MASK)
        cases = [(a, b) for a in edge for b in edge]
        cases += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(32)]
        with tempfile.TemporaryDirectory(prefix="mom-movsx16-") as td:
            src, so = Path(td) / "fixture.S", Path(td) / "fixture.so"
            src.write_text(asm)
            subprocess.run(["gcc", "-shared", "-fPIC", str(src), "-o", str(so)], check=True)
            lib = ctypes.CDLL(str(so))
            for name, crate in crates.items():
                native = getattr(lib, name)
                native.argtypes = [ctypes.c_uint64] * 2
                native.restype = ctypes.c_uint64
                for args in cases:
                    with self.subTest(name=name, args=args):
                        self.assertEqual(MicroopInterpreter().run(crate, name, list(args)) & MASK,
                                         native(*args))
                for args in (cases[0], cases[4], cases[-1]):
                    with self.subTest(materialized=name, args=args):
                        self.assertEqual(_run_materialized_native(crate, name, list(args)) & MASK,
                                         native(*args))
