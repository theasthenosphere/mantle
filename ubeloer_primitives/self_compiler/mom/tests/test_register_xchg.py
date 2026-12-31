"""Differential checks for the bounded register XCHG ELF decoder."""
import ctypes
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

from ubeloer_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, MicroopCrate, MicroopModule, Target,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def lift(raw):
    fn = lift_function_bytes("exchange", raw, 0, {}, {}, {}, target=Target.X86_64Linux)
    return MicroopCrate(name="exchange", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
    ])


@unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("gcc"), "requires x86-64 and gcc")
class RegisterXchgTests(unittest.TestCase):
    def test_native_differential(self):
        # Initialize RAX, RDX, RCX and R8 from the two SysV arguments.
        setup = bytes.fromhex("48 89 f8 48 89 f2 48 89 f1 49 89 f0")
        exchanges = [
            bytes.fromhex(x) for x in (
                "87 d0", "48 87 d0", "91", "48 91", "41 90", "49 90",
                "44 87 c2", "4c 87 c2", "87 c0", "48 87 c0", "90", "48 90",
            )
        ]
        # Observe both exchanged registers separately, including upper-half clearing.
        returns = [bytes.fromhex(x) for x in ("c3", "48 89 d0 c3", "48 89 c8 c3", "4c 89 c0 c3")]
        cases = [setup + exchange + ret for exchange in exchanges for ret in returns]
        with tempfile.TemporaryDirectory(prefix="mom-xchg-") as directory:
            root = Path(directory)
            asm = root / "oracle.S"
            asm.write_text(".text\n" + "".join(
                f".global f{i}\n.type f{i}, @function\nf{i}:\n.byte " +
                ",".join(str(b) for b in raw) + f"\n.size f{i}, .-f{i}\n"
                for i, raw in enumerate(cases)
            ) + '.section .note.GNU-stack,"",@progbits\n')
            libpath = root / "oracle.so"
            subprocess.run(["gcc", "-shared", "-fPIC", str(asm), "-o", str(libpath)], check=True)
            lib = ctypes.CDLL(str(libpath))
            values = [(0, 0), (1, 2), (-1, 0x123456789ABCDEF), (-0x123456789, -7),
                      (0x7FFFFFFFFFFFFFFF, -0x8000000000000000)]
            for i, raw in enumerate(cases):
                native = getattr(lib, f"f{i}")
                native.argtypes = [ctypes.c_int64, ctypes.c_int64]
                native.restype = ctypes.c_int64
                program = lift(raw)
                for args in values:
                    with self.subTest(raw=raw.hex(), args=args):
                        self.assertEqual(MicroopInterpreter().run(program, "exchange", list(args)),
                                         native(*args))
                # Exercise native materialization as well as the interpreter.
                if i % 4 == 0:
                    self.assertEqual(_run_materialized_native(program, "exchange", list(values[-1])),
                                     native(*values[-1]))

    def test_flags_survive_exchange(self):
        # CMP RDI,RSI; XCHG EAX,EDX; SETL AL; MOVZX EAX,AL; RET.
        program = lift(bytes.fromhex("48 39 f7 87 d0 0f 9c c0 0f b6 c0 c3"))
        for a, b in ((0, 0), (-1, 2), (3, -4)):
            self.assertEqual(MicroopInterpreter().run(program, "exchange", [a, b]), int(a < b))
            self.assertEqual(_run_materialized_native(program, "exchange", [a, b]), int(a < b))

    def test_invalid_encodings_rejected(self):
        for raw in ("f0 48 87 d0 c3", "66 f0 87 d0 c3", "48 87", "64 49 90 c3", "64 91 c3"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift(bytes.fromhex(raw))


if __name__ == "__main__":
    unittest.main()
