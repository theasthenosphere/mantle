"""Linux process entry alignment optimization and executable parity."""
import platform
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from mantle_primitives.self_compiler.mom.native_materialize import (
    MaterializeError, _emit_start_harness, materialize_crate_to_elf64,
)
from mantle_primitives.self_compiler.mom.microop import Microop, MicroopKind as K, Operand as O, Target
from mantle_primitives.self_compiler.mom.tests.test_native_start_constants import crate, execute, g


class EntryAlignmentTests(unittest.TestCase):
    def test_stub_and_call_relocation(self):
        for args in ([], [1], list(range(1, 10))):
            for compact in (False, True):
                old, old_call = _emit_start_harness(Target.X86_64Linux, args, compact_constants=compact)
                new, new_call = _emit_start_harness(Target.X86_64Linux, args, compact_constants=compact,
                                                    assume_linux_entry_alignment=True)
                self.assertEqual(old[:4], bytes.fromhex("4883e4f0"))
                self.assertEqual(new, old[4:])
                self.assertEqual(new_call, old_call - 4)
                self.assertEqual(new[new_call - 1], 0xe8)

    def test_validation(self):
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(crate(), "f", assume_linux_entry_alignment=1)
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(crate(), "f", os_profile="mantleos", assume_linux_entry_alignment=True)
        c = crate()
        c.target = Target.X86_64Windows
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(c, "f", assume_linux_entry_alignment=True)
        c = crate()
        c.modules[0].functions[0].microops.insert(0, Microop(K.BR_IF, [O.label(1), O.imm(0)]))
        with self.assertRaisesRegex(MaterializeError, "flag-independent"):
            materialize_crate_to_elf64(c, "f", assume_linux_entry_alignment=True)
        c.modules[0].functions[0].microops = [Microop(K.CMP_R, [g(7), g(6)]), Microop(K.RET, [])]
        materialize_crate_to_elf64(c, "f", assume_linux_entry_alignment=True)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64 required")
    def test_native_images(self):
        for reg in (7, 6, 2, 1, 8, 9):
            for args in ([0, -1, 127, 128, 1 << 40, -(1 << 63)], list(range(1, 10))):
                for alignment in (1, 16):
                    for compact in (False, True):
                        options = dict(function_alignment=alignment, compact_start_constants=compact)
                        old = materialize_crate_to_elf64(crate(reg), "f", args, **options)
                        new = materialize_crate_to_elf64(crate(reg), "f", args,
                                                         assume_linux_entry_alignment=True, **options)
                        expected = struct.pack("<Q", args[(7, 6, 2, 1, 8, 9).index(reg)] & ((1 << 64) - 1))
                        self.assertEqual(execute(old), expected)
                        self.assertEqual(execute(new), expected)
                        self.assertLessEqual(len(new), len(old))

    def test_size_report(self):
        for args in ([], [0], list(range(1, 7)), list(range(1, 10)), [1 << 40]):
            old_stub, _ = _emit_start_harness(Target.X86_64Linux, args)
            new_stub, _ = _emit_start_harness(Target.X86_64Linux, args, assume_linux_entry_alignment=True)
            for alignment in (1, 16):
                old = materialize_crate_to_elf64(crate(), "f", args, function_alignment=alignment)
                new = materialize_crate_to_elf64(crate(), "f", args, function_alignment=alignment,
                                                 assume_linux_entry_alignment=True)
                print(f"args={args!r} alignment={alignment} stub={len(old_stub)}->{len(new_stub)} "
                      f"elf={len(old)}->{len(new)} saved={len(old)-len(new)}")


if __name__ == "__main__":
    unittest.main()
