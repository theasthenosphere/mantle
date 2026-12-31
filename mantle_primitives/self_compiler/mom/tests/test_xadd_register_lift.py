"""Linux register XADD lifting, including operand aliases."""
import ctypes
from pathlib import Path
import platform
import random
import shutil
import subprocess
import tempfile
import unittest

from mantle_primitives.self_compiler.mom.elf_lifter import (
    ElfLiftError, lift_function_bytes, lift_elf64_to_mom,
)
from mantle_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from mantle_primitives.self_compiler.mom.microop import Target
from mantle_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


class RegisterXaddTests(unittest.TestCase):
    def test_rejects_outside_subset(self):
        for raw in ("f0 48 0f c1 f8", "0f c1 f8", "48 0f c1 e0",
                    "48 0f c1 c4", "48 0f c1"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift_function_bytes("xadd", bytes.fromhex(raw), 0, {}, {}, {}, target=Target.X86_64Linux)
        with self.assertRaises(ElfLiftError):
            lift_function_bytes("xadd", bytes.fromhex("48 0f c1 f8 c3"), 0, {}, {}, {}, target=Target.X86_64Windows)

    @unittest.skipUnless(platform.machine() == "x86_64" and platform.system() == "Linux" and shutil.which("gcc"), "requires Linux x86-64 and gcc")
    def test_native_differential(self):
        bodies = {
            "sumdst": "mov %rdi,%rax; xadd %rsi,%rax; ret",
            "olddst": "mov %rdi,%rax; xadd %rsi,%rax; mov %rsi,%rax; ret",
            "alias": "mov %rdi,%rax; xadd %rax,%rax; ret",
            "extended": "mov %rdi,%r8; mov %rsi,%r9; xadd %r9,%r8; mov %r8,%rax; ret",
            "zero": "mov %rdi,%rax; xadd %rsi,%rax; sete %al; movzbl %al,%eax; ret",
            "sign": "mov %rdi,%rax; xadd %rsi,%rax; sets %al; movzbl %al,%eax; ret",
            "carry": "mov %rdi,%rax; xadd %rsi,%rax; setb %al; movzbl %al,%eax; ret",
            "signed_less": "mov %rdi,%rax; xadd %rsi,%rax; setl %al; movzbl %al,%eax; ret",
            "signed_ge": "mov %rdi,%rax; xadd %rsi,%rax; setge %al; movzbl %al,%eax; ret",
            "unsigned_le": "mov %rdi,%rax; xadd %rsi,%rax; setbe %al; movzbl %al,%eax; ret",
            "parity": "mov %rdi,%rax; xadd %rsi,%rax; setp %al; movzbl %al,%eax; ret",
            "branch": "mov %rdi,%rax; xadd %rsi,%rax; jb 1f; mov $0,%eax; ret; 1: mov $1,%eax; ret",
            "alias_carry": "mov %rdi,%rax; xadd %rax,%rax; setb %al; movzbl %al,%eax; ret",
        }
        asm = ".text\n" + "".join(
            f".globl {name}\n.type {name},@function\n{name}:\n {body}\n.size {name},.-{name}\n"
            for name, body in bodies.items()
        ) + '.section .note.GNU-stack,"",@progbits\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            src, obj, so = root / "fixture.S", root / "fixture.o", root / "fixture.so"
            src.write_text(asm)
            subprocess.run(["gcc", "-c", str(src), "-o", str(obj)], check=True)
            subprocess.run(["gcc", "-shared", "-fPIC", str(src), "-o", str(so)], check=True)
            crate = lift_elf64_to_mom(obj.read_bytes(), module_name="xadd")
            lib = ctypes.CDLL(str(so))
            rng = random.Random(0x58414444)
            cases = [(0, 0), (1, 2), (2**64-1, 1), (2**63, 1),
                     (2**63-1, 2), (2**63, 2**63), (2**64-1, 2)]
            cases.extend((rng.getrandbits(64), rng.getrandbits(64)) for _ in range(16))
            for name in bodies:
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                fn.restype = ctypes.c_int64
                for a, b in cases:
                    with self.subTest(name=name, a=a, b=b):
                        expected = fn(a, b)
                        self.assertEqual(MicroopInterpreter().run(crate, name, [a, b]), expected)
                        self.assertEqual(_run_materialized_native(crate, name, [a, b]), expected)


if __name__ == "__main__":
    unittest.main()
