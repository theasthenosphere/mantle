"""Linux high-byte shift lifting against host x86-64."""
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


def lift(raw, target=Target.X86_64Linux):
    fn = lift_function_bytes("subject", raw, 0, {}, {}, {}, target=target)
    return MicroopCrate(name="test", target=target,
                        modules=[MicroopModule(name="test", functions=[fn])])


def fixture(reg, ext, form, cc=None):
    # RAX, RCX, RDX, RBX hold the input. CL holds the count.
    body = b"\x53" if reg == 3 else b""
    body += bytes.fromhex("48 89 f1")  # mov rsi, rcx
    body += bytes([0x48, 0x89, 0xf8 + reg])  # mov rdi, dst
    if reg == 1:
        body += bytes.fromhex("40 88 f1")  # mov sil, cl
    body += bytes.fromhex("48 39 f7")  # cmp rsi, rdi
    opcode = 0xc0 if form.startswith("imm") else {"one": 0xd0, "cl": 0xd2}[form]
    body += bytes([opcode, 0xc0 | (ext << 3) | (reg + 4)])
    if form.startswith("imm"):
        body += bytes([int(form[3:])])
    if cc is None:
        body += bytes([0x48, 0x89, 0xc0 | (reg << 3)])  # mov dst, rax
    else:
        body += bytes([0x0f, 0x90 + cc, 0xc0, 0x0f, 0xb6, 0xc0])
    if reg == 3:
        body += b"\x5b"
    return body + b"\xc3"


class HighByteShiftTests(unittest.TestCase):
    def test_reject_unsupported(self):
        for raw in ("d0 c4 c3", "d2 cc c3", "c0 e4", "d0 d4 c3"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift(bytes.fromhex(raw))
        with self.assertRaises(ElfLiftError):
            lift(bytes.fromhex("d0 e4 c3"), Target.X86_64Windows)

    @unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("gcc"),
                         "requires x86-64 and gcc")
    def test_host_differential(self):
        forms = {}
        for reg in range(4):
            for ext in (4, 5, 7):
                for form in ("one", "cl", "imm0", "imm1", "imm8", "imm31", "imm32", "imm255"):
                    for cc in (None, *range(2, 16)):
                        name = f"f_{reg}_{ext}_{form}_{cc}"
                        forms[name] = fixture(reg, ext, form, cc)
        asm = ".text\n" + "".join(
            f".globl {name}\n.type {name},@function\n{name}:\n.byte "
            + ",".join(hex(b) for b in raw) + f"\n.size {name},.-{name}\n"
            for name, raw in forms.items()) + '.section .note.GNU-stack,"",@progbits\n'
        rng = random.Random(1761)
        cases = [(a, b) for a in (0, 0x80, 0x8000, 0x123456789abc80ff, MASK)
                 for b in (0, 1, 2, 7, 8, 31, 32, 33, 255)]
        cases += [(rng.getrandbits(64), rng.randrange(256)) for _ in range(12)]
        with tempfile.TemporaryDirectory(prefix="mom-high-byte-") as directory:
            src, so = Path(directory) / "fixture.S", Path(directory) / "fixture.so"
            src.write_text(asm)
            subprocess.run(["gcc", "-shared", "-fPIC", str(src), "-o", str(so)], check=True)
            lib = ctypes.CDLL(str(so))
            for name, raw in forms.items():
                _, reg, ext, form, cc = name.split("_")
                reg = int(reg)
                cc = None if cc == "None" else int(cc)
                crate = lift(raw)
                native = getattr(lib, name)
                native.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                native.restype = ctypes.c_uint64
                for a, b in cases:
                    count = ((b & 31) if form == "cl" else
                             (int(form[3:]) & 31) if form.startswith("imm") else 1)
                    # OF is undefined for counts > 1. CF is undefined for
                    # byte SHL/SHR counts >= 8.
                    if cc is not None and count > 1 and (cc in (0, 1, 12, 13, 14, 15)
                            or (count >= 8 and cc in (2, 3, 6, 7))):
                        continue
                    with self.subTest(name=name, a=a, b=b):
                        self.assertEqual(MicroopInterpreter().run(crate, "subject", [a, b]) & MASK,
                                         native(a, b))
                for a, b in (cases[0], cases[1], cases[12], cases[-1]):
                    if cc is not None and form == "cl":
                        continue
                    with self.subTest(materialized=name, a=a, b=b):
                        self.assertEqual(_run_materialized_native(crate, "subject", [a, b]) & MASK,
                                         native(a, b))
