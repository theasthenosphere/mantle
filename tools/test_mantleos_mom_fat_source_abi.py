"""Regression tests for the explicit, narrow MantleOS FAT source ABI."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mantle_primitives.self_compiler.mom.dropin_runner import DropinError, lift_dropin_binary
from mantle_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
from mantle_primitives.self_compiler.mom.interpreter import MicroopInterpreter, MicroopRuntimeError
from mantle_primitives.self_compiler.mom.microop import MicroopKind, Target
from mantle_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary
from mantle_primitives.self_compiler.mom.native_materialize import (
    MaterializeError, materialize_crate_to_elf64,
)
from tools.probe_mantleos_mom_fat_read_guest import ASM, guard_trap_address


def lift_code(code, source_abi="auto", target=Target.X86_64Linux):
    return lift_function_bytes("test", code, 0, {}, {}, {}, target=target, source_abi=source_abi)


class FatSourceAbiTests(unittest.TestCase):
    def test_linux_default_and_native_encodings_are_distinct(self):
        native = bytes.fromhex("b8 1e 00 00 00 cd 80 c3")
        linux = bytes.fromhex("b8 1e 00 00 00 0f 05 c3")
        with self.assertRaisesRegex(ElfLiftError, "opcode 0xcd"):
            lift_code(native)
        self.assertEqual([op.kind for op in lift_code(linux).microops],
                         [MicroopKind.LOAD_IMM, MicroopKind.SYSCALL, MicroopKind.RET])
        self.assertEqual([op.kind for op in lift_code(native, "mantleos-fat-v1").microops],
                         [MicroopKind.LOAD_IMM, MicroopKind.MANTLEOS_FAT_READ, MicroopKind.RET])
        with self.assertRaisesRegex(ElfLiftError, "Linux syscall"):
            lift_code(linux, "mantleos-fat-v1")

    def test_reject_malformed_and_mixed_abis(self):
        for code in ("cd", "cd 81 c3", "66 cd 80 c3", "f3 cd 80 c3",
                     "48 cd 80 c3", "64 cd 80 c3"):
            with self.subTest(code=code), self.assertRaises(ElfLiftError):
                lift_code(bytes.fromhex(code), "mantleos-fat-v1")
        with self.assertRaises(ElfLiftError):
            lift_code(b"\xc3", "unknown")
        with self.assertRaises(ElfLiftError):
            lift_code(b"\xc3", "mantleos-fat-v1", Target.X86_64Windows)
        with self.assertRaises(DropinError):
            lift_dropin_binary(b"MZ", source_abi="mantleos-fat-v1")
        self.assertEqual(len(MicroopKind.__members__), len(MicroopKind))

    @unittest.skipUnless(shutil.which("as") and shutil.which("ld"), "requires GNU as and ld")
    def test_real_elf_requires_explicit_guest_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            obj, elf = root / "fixture.o", root / "fixture.elf"
            subprocess.run(["as", "--64", str(ASM), "-o", str(obj)], check=True)
            subprocess.run(["ld", "-e", "fat_check", "-o", str(elf), str(obj)], check=True)
            data = elf.read_bytes()
            with self.assertRaises(DropinError):
                lift_dropin_binary(data)
            _, crate = lift_dropin_binary(data, source_abi="mantleos-fat-v1")
            with self.assertRaisesRegex(MaterializeError, "MANTLEOS_FAT_READ"):
                materialize_crate_to_elf64(crate, "fat_check", os_profile="mantleos")
            with self.assertRaisesRegex(MaterializeError, "requires MantleOS"):
                materialize_dropin_binary(data, "fat_check", source_abi="mantleos-fat-v1")
            with self.assertRaisesRegex(MaterializeError, "process startup"):
                materialize_dropin_binary(data, "fat_check", os_profile="mantleos",
                                          source_abi="mantleos-fat-v1", process_argv=["x"])
            native = materialize_dropin_binary(data, "fat_check", os_profile="mantleos",
                                               source_abi="mantleos-fat-v1")
            self.assertGreater(guard_trap_address(native), 0x04000000)

    def test_interpreter_refuses_native_io(self):
        interp = MicroopInterpreter()
        op = lift_code(bytes.fromhex("cd 80 c3"), "mantleos-fat-v1").microops[0]
        with self.assertRaisesRegex(MicroopRuntimeError, "native guest"):
            interp._dispatch(op, 0, None, "test", b"")


if __name__ == "__main__":
    unittest.main()
