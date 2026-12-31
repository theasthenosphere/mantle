"""Bounded Linux MOVBE memory-form lifting and native differential checks."""
import ctypes
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

from ubeloer_primitives.self_compiler.mom.elf_lifter import (
    ElfLiftError, lift_elf64_to_mom, lift_function_bytes,
)
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import Target
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import (
    _run_materialized_native,
)


def lift(raw, target=Target.X86_64Linux):
    return lift_function_bytes("movbe", bytes.fromhex(raw), 0, {}, {}, {}, target=target)


class BufferInterpreter(MicroopInterpreter):
    def __init__(self, data):
        super().__init__()
        self.data = data

    def _reset(self):
        super()._reset()
        self._stack[4096:4096 + len(self.data)] = self.data


class MovbeLiftTests(unittest.TestCase):
    def test_rejects_unsupported_encodings(self):
        for raw in ("0f 38", "0f 38 f0", "0f 38 f0 c0", "0f 38 f1 c0",
                    "66 0f 38 f0 07", "f2 f2 0f 38 f0 07", "f3 0f 38 f0 07",
                    "f0 0f 38 f1 07", "64 0f 38 f0 07", "65 0f 38 f1 07",
                    "0f 38 f2 07", "0f 38 f0 44"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift(raw)
        with self.assertRaises(ElfLiftError):
            lift("0f 38 f0 07", Target.X86_64Windows)

    @unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("gcc"), "requires x86-64 and gcc")
    def test_memory_forms_and_stack_materialization(self):
        # Each stack fixture returns a scalar, so materialization needs no host pointer.
        functions = {
            "load32": "push %rdi; movbe (%rsp),%eax; lea 8(%rsp),%rsp; ret",
            "load64": "push %rdi; movbe (%rsp),%rax; lea 8(%rsp),%rsp; ret",
            "store32": "push %rdi; movbe %edi,(%rsp); mov (%rsp),%rax; lea 8(%rsp),%rsp; ret",
            "store64": "push %rdi; movbe %rdi,(%rsp); mov (%rsp),%rax; lea 8(%rsp),%rsp; ret",
            "indexed": "mov %rdi,%r8; movbe 1(%r8,%rsi,2),%r9d; mov %r9d,%eax; ret",
            "alias": "mov %rdi,%r8; movbe (%r8),%r8; mov %r8,%rax; ret",
            "writeidx": "mov %rdi,%r8; movbe %rdx,1(%r8,%rsi,2); ret",
            "ripload": "movbe movbe_data(%rip),%rax; ret",
            "ripstore": "movbe %rdi,movbe_data(%rip); mov movbe_data(%rip),%rax; ret",
        }
        for cc in ("l", "b", "p", "e"):
            for direction, instruction in (
                ("load", "movbe (%rsp),%r8"),
                ("store", "movbe %rdi,(%rsp)"),
            ):
                functions[f"flags_{direction}_{cc}"] = (
                    f"push %rdi; cmp %rsi,%rdi; {instruction}; "
                    f"set{cc} %al; movzbl %al,%eax; lea 8(%rsp),%rsp; ret"
                )
        asm = ".text\n" + "".join(
            f".globl {name}\n.type {name},@function\n{name}:\n {body}\n.size {name},.-{name}\n"
            for name, body in functions.items()
        ) + (
            ".data\n.hidden movbe_data\nmovbe_data: .quad 0x123456789abcdef0\n"
            '.section .note.GNU-stack,"",@progbits\n'
        )
        with tempfile.TemporaryDirectory(prefix="mom-movbe-") as directory:
            root = Path(directory)
            src, obj, so = root / "fixture.S", root / "fixture.o", root / "fixture.so"
            src.write_text(asm)
            subprocess.run(["gcc", "-c", str(src), "-o", str(obj)], check=True)
            subprocess.run(["gcc", "-shared", "-fPIC", str(src), "-o", str(so)], check=True)
            crate = lift_elf64_to_mom(obj.read_bytes(), module_name="movbe")
            # Python's expected byte order works on hosts without MOVBE too.
            cpuinfo = Path("/proc/cpuinfo")
            native_ok = cpuinfo.exists() and "movbe" in cpuinfo.read_text().split()
            lib = ctypes.CDLL(str(so)) if native_ok else None
            for value in (0, 1, 0x123456789ABCDEF0, 0xFFFFFFFFFFFFFFFF, 0x8000000000000001):
                for name, width in (("load32", 4), ("load64", 8), ("store32", 4), ("store64", 8)):
                    if name == "store32":
                        expected = (value & 0xFFFFFFFF00000000) | int.from_bytes(
                            (value & 0xFFFFFFFF).to_bytes(4, "little"), "big"
                        )
                    else:
                        expected = int.from_bytes((value & ((1 << (width * 8)) - 1)).to_bytes(width, "little"), "big")
                    expected = ctypes.c_int64(expected).value
                    with self.subTest(name=name, value=value):
                        self.assertEqual(MicroopInterpreter().run(crate, name, [value]), expected)
                        self.assertEqual(_run_materialized_native(crate, name, [value]), expected)
                        if lib:
                            fn = getattr(lib, name)
                            fn.argtypes, fn.restype = [ctypes.c_uint64], ctypes.c_int64
                            self.assertEqual(fn(value), expected)
            data = bytes(range(1, 25))
            rip_expected = ctypes.c_int64(0xF0DEBC9A78563412).value
            self.assertEqual(MicroopInterpreter().run(crate, "ripload"), rip_expected)
            self.assertEqual(_run_materialized_native(crate, "ripload", []), rip_expected)
            if lib:
                lib.ripload.restype = ctypes.c_int64
                self.assertEqual(lib.ripload(), rip_expected)
            for value in (0, 0x123456789ABCDEF0, 0xFFFFFFFFFFFFFFFF):
                expected = ctypes.c_int64(int.from_bytes(value.to_bytes(8, "little"), "big")).value
                with self.subTest(name="ripstore", value=value):
                    self.assertEqual(MicroopInterpreter().run(crate, "ripstore", [value]), expected)
                    self.assertEqual(_run_materialized_native(crate, "ripstore", [value]), expected)
                    if lib:
                        lib.ripstore.argtypes, lib.ripstore.restype = [ctypes.c_uint64], ctypes.c_int64
                        self.assertEqual(lib.ripstore(value), expected)
            for name, args, offset, width in (
                ("indexed", [4096, 2], 5, 4),
                ("alias", [4096], 0, 8),
            ):
                expected = ctypes.c_int64(int.from_bytes(data[offset:offset + width], "big")).value
                with self.subTest(name=name):
                    self.assertEqual(BufferInterpreter(data).run(crate, name, args), expected)
                    if lib:
                        buf = ctypes.create_string_buffer(data)
                        fn = getattr(lib, name)
                        fn.argtypes = [ctypes.c_void_p] + ([ctypes.c_uint64] if name == "indexed" else [])
                        fn.restype = ctypes.c_int64
                        self.assertEqual(fn(ctypes.addressof(buf), *args[1:]), expected)
            value = 0x123456789ABCDEF0
            interp = BufferInterpreter(data)
            interp.run(crate, "writeidx", [4096, 2, value])
            expected_data = bytearray(data)
            expected_data[5:13] = value.to_bytes(8, "big")
            self.assertEqual(interp._stack[4096:4096 + len(data)], expected_data)
            if lib:
                buf = ctypes.create_string_buffer(data)
                fn = lib.writeidx
                fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64]
                fn(ctypes.addressof(buf), 2, value)
                self.assertEqual(buf.raw[:len(data)], expected_data)
            for cc in ("l", "b", "p", "e"):
                for direction in ("load", "store"):
                    name = f"flags_{direction}_{cc}"
                    for a, b in ((0, 0), (1, 2), (-1, 0), (3, -4), (0x80, 0)):
                        diff = (a - b) & 0xFFFFFFFFFFFFFFFF
                        expected = {
                            "l": int(a < b),
                            "b": int((a & 0xFFFFFFFFFFFFFFFF) < (b & 0xFFFFFFFFFFFFFFFF)),
                            "p": int((diff & 255).bit_count() % 2 == 0),
                            "e": int(a == b),
                        }[cc]
                        with self.subTest(name=name, a=a, b=b):
                            self.assertEqual(MicroopInterpreter().run(crate, name, [a, b]), expected)
                            self.assertEqual(_run_materialized_native(crate, name, [a, b]), expected)
                            if lib:
                                fn = getattr(lib, name)
                                fn.argtypes = [ctypes.c_int64, ctypes.c_int64]
                                fn.restype = ctypes.c_int64
                                self.assertEqual(fn(a, b), expected)


if __name__ == "__main__":
    unittest.main()
