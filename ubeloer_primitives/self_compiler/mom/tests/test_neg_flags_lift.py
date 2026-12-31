"""Check Linux NEG lifting against host results and defined condition flags."""
import ctypes
import platform
import random
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from ubeloer_primitives.self_compiler.mom.elf_lifter import lift_function_bytes
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import MicroopCrate, MicroopModule, Target
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native

MASK = (1 << 64) - 1


def lift(raw):
    fn = lift_function_bytes("subject", raw, 0, {}, {}, {}, target=Target.X86_64Linux)
    return MicroopCrate(name="test", target=Target.X86_64Linux,
                        modules=[MicroopModule(name="test", functions=[fn])])


class NegFlagsLiftTests(unittest.TestCase):
    @unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("gcc"),
                         "requires x86-64 and gcc")
    def test_register_and_stack_flags(self):
        forms = {}
        for width in (32, 64):
            rex = b"\x48" if width == 64 else b""
            for location in ("reg", "mem"):
                if location == "reg":
                    body = bytes.fromhex("48 89 f8") + rex + bytes.fromhex("f7 d8")
                else:
                    body = bytes.fromhex("57") + rex + bytes.fromhex("f7 1c 24 58")
                forms[f"result_{width}_{location}"] = body + b"\xc3"
                for cc in range(2, 16):
                    forms[f"flag_{width}_{location}_{cc}"] = (
                        body + bytes([0x0f, 0x90 + cc, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]))
        crates = {name: lift(raw) for name, raw in forms.items()}
        asm = ".text\n" + "".join(
            f".globl {name}\n.type {name},@function\n{name}:\n.byte "
            + ",".join(hex(b) for b in raw) + f"\n.size {name},.-{name}\n"
            for name, raw in forms.items()) + '.section .note.GNU-stack,"",@progbits\n'
        rng = random.Random(713)
        cases = [0, 1, 2, 0x7fffffff, 0x80000000, 0xffffffff,
                 1 << 63, (1 << 63) - 1, MASK, 0x1234567800000000]
        cases += [rng.getrandbits(64) for _ in range(20)]
        with tempfile.TemporaryDirectory(prefix="mom-neg-flags-") as directory:
            src, so = Path(directory) / "fixture.S", Path(directory) / "fixture.so"
            src.write_text(asm)
            subprocess.run(["gcc", "-shared", "-fPIC", str(src), "-o", str(so)], check=True)
            lib = ctypes.CDLL(str(so))
            for name, crate in crates.items():
                native = getattr(lib, name)
                native.argtypes = [ctypes.c_uint64]
                native.restype = ctypes.c_uint64
                for value in cases:
                    with self.subTest(name=name, value=value):
                        self.assertEqual(MicroopInterpreter().run(crate, "subject", [value]) & MASK,
                                         native(value))
                for value in (0, 1, 1 << 63, MASK):
                    with self.subTest(materialized=name, value=value):
                        self.assertEqual(_run_materialized_native(crate, "subject", [value]) & MASK,
                                         native(value))
