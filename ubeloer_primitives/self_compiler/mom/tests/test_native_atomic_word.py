"""Word memory atomics: real x86 lifting, oracle/native parity, and refusals."""
import platform
import unittest

from ubeloer_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import MaterializeError, materialize_crate_to_elf64
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def lift(raw, target=Target.X86_64Linux):
    return lift_function_bytes("f", bytes.fromhex(raw), 0, {}, {}, {}, target=target)


def crate(fn):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))])


def signed(value):
    value &= (1 << 64) - 1
    return value - (1 << 64) if value >= 1 << 63 else value


class AtomicWordTests(unittest.TestCase):
    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_register_word_xchg_extended(self):
        fn = lift("48 89 f0 66 44 87 c0 4c 89 c0 c3")
        c = crate(fn)
        args = [0, 0x12345678, 0, 0, 0x112233445566abcd]
        want = 0x1122334455665678
        self.assertEqual(MicroopInterpreter().run(c, "f", args), want)
        self.assertEqual(_run_materialized_native(c, "f", args), want)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_register_word_xchg_preserves_upper_bits_and_flags(self):
        for src in (0, 2):
            for dst in (0, 2):
                insn = f"66 87 {0xc0 | (src << 3) | dst:02x}"
                for suffix, result in (("c3", "rax"), ("48 89 d0 c3", "rdx"),
                                       ("74 06 b8 00 00 00 00 c3 b8 01 00 00 00 c3", "zf")):
                    fn = lift(f"48 89 f0 48 89 fa 48 39 f7 {insn} {suffix}")
                    c = crate(fn)
                    for a, b in ((0x123456789abc1234, 0x112233445566abcd), (42, 42)):
                        regs = [b, a]
                        si, di = src // 2, dst // 2
                        sv, dv = regs[si] & 0xffff, regs[di] & 0xffff
                        regs[si] = (regs[si] & ~0xffff) | dv
                        regs[di] = (regs[di] & ~0xffff) | sv
                        want = {"rax": regs[0], "rdx": regs[1], "zf": int(a == b)}[result]
                        with self.subTest(src=src, dst=dst, result=result, a=a):
                            self.assertEqual(MicroopInterpreter().run(c, "f", [a, b]), want)
                            self.assertEqual(_run_materialized_native(c, "f", [a, b]), want)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lifted_atomic_words_match_native_and_arithmetic(self):
        # Initial memory = RDI, source = RSI, expected accumulator = RDX.
        # The qword readback checks that adjacent bytes remain untouched.
        instructions = {
            "xchg": ("66 87 74 24 f0", K.ATOMIC_STORE),
            "xadd": ("66 f0 0f c1 74 24 f0", K.ATOMIC_FADD),
            "cmpxchg": ("66 f0 0f b1 74 24 f0", K.ATOMIC_CAS),
        }
        vectors = ((0x123456789abcffff, 0x1122334455660001, 0xffff),
                   (0x8765432100008000, 0x1234000000008000, 0x8000),
                   (0x1111222233330000, 0x555566667777ffff, 1),
                   (0x7fffffffffff7fff, 0x2222333344440001, 0x7fff))
        mask = (1 << 64) - 1
        for name, (insn, kind) in instructions.items():
            # Return memory, source, accumulator, or the zero flag.
            for result, suffix in {
                "memory": "48 8b 44 24 f0 c3",
                "source": "48 89 f0 c3",
                "acc": "c3",
                "zf": "74 06 b8 00 00 00 00 c3 b8 01 00 00 00 c3",
            }.items():
                prefix = "48 89 7c 24 f0 48 89 d0 48 39 d2"
                fn = lift(f"{prefix} {insn} {suffix}")
                self.assertIn(kind, [m.kind for m in fn.microops])
                c = crate(fn)
                for memory, source, expected in vectors:
                    low = memory & 0xffff
                    src = source & 0xffff
                    acc = expected & 0xffff
                    if name == "xchg":
                        new_mem, new_src, new_acc, zf = src, (source & ~0xffff) | low, expected, True
                    elif name == "xadd":
                        new_mem = (low + src) & 0xffff
                        new_src, new_acc, zf = (source & ~0xffff) | low, expected, new_mem == 0
                    else:
                        new_mem = src if acc == low else low
                        new_src = source
                        new_acc = expected if acc == low else (expected & ~0xffff) | low
                        zf = acc == low
                    want = {"memory": (memory & (mask ^ 0xffff)) | new_mem,
                            "source": new_src, "acc": new_acc, "zf": int(zf)}[result]
                    args = [signed(memory), signed(source), signed(expected)]
                    with self.subTest(op=name, result=result, args=args):
                        self.assertEqual(MicroopInterpreter().run(c, "f", args), signed(want))
                        self.assertEqual(_run_materialized_native(c, "f", args), signed(want))

    def test_rejects_unhandled_word_encodings(self):
        for raw in ("66 f0 87 c0 c3", "66 87 e0 c3", "66 0f c1 c0 c3", "66 0f b1 c0 c3",
                    "66 48 87 37 c3", "66 66 87 37 c3", "66 64 87 37 c3",
                    "66 f3 0f c1 37 c3", "66 0f b1", "66 87"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift(raw)
        for raw in ("66 87 37 c3", "66 f0 0f c1 37 c3", "66 f0 0f b1 37 c3"):
            with self.subTest(target="windows", raw=raw), self.assertRaises(ElfLiftError):
                lift(raw, Target.X86_64Windows)

    def test_native_rejects_other_atomic_widths(self):
        for kind in (K.ATOMIC_STORE, K.ATOMIC_FADD, K.ATOMIC_CAS):
            for width in (0, 3, 16):
                fn = MicroopFn(name="f", microops=[
                    Microop(kind, [O.mem(PhysReg(RegClass.GPR, 7), 0),
                                   O.reg(PhysReg(RegClass.GPR, 6)), O.imm(width)]),
                    Microop(K.RET, []),
                ])
                with self.subTest(kind=kind, width=width), self.assertRaisesRegex(
                        MaterializeError, "unsupported .* width"):
                    materialize_crate_to_elf64(crate(fn), "f")

    def test_native_rejects_malformed_atomic_operands(self):
        reg = O.reg(PhysReg(RegClass.GPR, 6))
        base = PhysReg(RegClass.GPR, 7)
        for mem, src, width in (
            (O("mem", None), reg, O.imm(2)),
            (O.mem(PhysReg(RegClass.GPR, 7.0), 0), reg, O.imm(2)),
            (O.mem(base, 0.0), reg, O.imm(2)),
            (O.mem(base, 0), O.reg(PhysReg(RegClass.GPR, 6.0)), O.imm(2)),
            (O.mem(base, 0), reg, O.imm(2.0)),
            (O.mem(base, 0), reg, O.imm(True)),
        ):
            fn = MicroopFn(name="f", microops=[
                Microop(K.ATOMIC_FADD, [mem, src, width]), Microop(K.RET, []),
            ])
            with self.assertRaises(MaterializeError):
                materialize_crate_to_elf64(crate(fn), "f")


if __name__ == "__main__":
    unittest.main()
