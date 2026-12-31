"""Low-byte memory atomic lifting and native differential tests."""
import platform
import unittest

from ubeloer_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import DataSegment, MicroopCrate, MicroopKind as K, MicroopModule, Target
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def lift(raw, target=Target.X86_64Linux):
    return lift_function_bytes("f", bytes.fromhex(raw), 0, {}, {}, {}, target=target)


def crate(fn):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))])


class AtomicByteTests(unittest.TestCase):
    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_register_byte_xchg_rex_extended(self):
        # REX.R selects R8B and REX presence selects AL for the other byte.
        fn = lift("48 89 f0 44 86 c0 4c 89 c0 c3")
        c = crate(fn)
        args = [0, 0x1234, 0, 0, 0x5678]
        self.assertEqual(MicroopInterpreter().run(c, "f", args), 0x5634)
        self.assertEqual(_run_materialized_native(c, "f", args), 0x5634)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_register_byte_xchg_aliases_and_flags(self):
        # AL/DL/AH/DH cover same-parent aliases as well as distinct GPRs.
        fields = (0, 2, 4, 6)
        locations = {0: (0, 0), 2: (1, 0), 4: (0, 8), 6: (1, 8)}
        for src in fields:
            for dst in fields:
                insn = f"86 {0xc0 | (src << 3) | dst:02x}"
                # RAX=RSI, RDX=RDI; CMP precedes XCHG and must survive.
                for suffix, result in (("c3", "rax"), ("48 89 d0 c3", "rdx"),
                                       ("74 06 b8 00 00 00 00 c3 b8 01 00 00 00 c3", "zf")):
                    fn = lift(f"48 89 f0 48 89 fa 48 39 f7 {insn} {suffix}")
                    c = crate(fn)
                    for a, b in ((0x1122334455667788, 0x123456789abcdeff), (0x1234, 0x1234)):
                        regs = [b, a]
                        si, ss = locations[src]
                        di, ds = locations[dst]
                        sv, dv = (regs[si] >> ss) & 255, (regs[di] >> ds) & 255
                        regs[si] = (regs[si] & ~(255 << ss)) | (dv << ss)
                        regs[di] = (regs[di] & ~(255 << ds)) | (sv << ds)
                        want = {"rax": regs[0], "rdx": regs[1], "zf": int(a == b)}[result]
                        with self.subTest(src=src, dst=dst, result=result, a=a):
                            self.assertEqual(MicroopInterpreter().run(c, "f", [a, b]), want)
                            self.assertEqual(_run_materialized_native(c, "f", [a, b]), want)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_high_byte_atomic_live_flags_with_indexed_address(self):
        branch = "74 06 b8 00 00 00 00 c3 b8 01 00 00 00 c3"
        for insn, cases in (
            ("86 64 4c f0", ((0x34, 0x34, 1), (0x80, 0x1234, 0))),
            ("f0 0f c0 64 4c f0", ((0xff, 0x0134, 1), (0x80, 0x0134, 0))),
            ("f0 0f b0 64 4c f0", ((0x34, 0x1234, 1), (0x80, 0x1234, 0))),
        ):
            # [rsp+rcx*2-16], AH. Compare RDI to RSI before XCHG;
            # XADD/CAS replace those flags with their own results.
            fn = lift(f"48 89 7c 24 f0 48 89 f0 48 39 f7 {insn} {branch}")
            c = crate(fn)
            for mem, src, expected in cases:
                if insn.startswith("86"):
                    expected = int(mem == src)
                with self.subTest(insn=insn, mem=mem, src=src):
                    args = [mem, src, 0, 0]
                    self.assertEqual(MicroopInterpreter().run(c, "f", args), expected)
                    self.assertEqual(_run_materialized_native(c, "f", args), expected)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_high_byte_sources_and_accumulator_alias(self):
        # AH/CH/DH/BH are selected by ModRM 4..7 without a REX prefix.
        # Set all four source registers to RSI and use RAX as the CAS
        # accumulator. Compare full-width source and memory results.
        for field, read_src in ((4, "48 89 c0"), (5, "48 89 c8"),
                                (6, "48 89 d0"), (7, "48 89 d8")):
            modrm = (field << 3) | 0x44
            for opcode, kind in (("86", K.ATOMIC_STORE), ("f0 0f c0", K.ATOMIC_FADD),
                                 ("f0 0f b0", K.ATOMIC_CAS)):
                insn = f"{opcode} {modrm:02x} 24 f0"
                prefix = "48 89 7c 24 f0 48 89 f0 48 89 f1 48 89 f2 48 89 f3"
                for result, suffix in (("src", read_src + " c3"), ("mem", "48 8b 44 24 f0 c3"),
                                       ("acc", "c3"), ("zf", "74 06 b8 00 00 00 00 c3 b8 01 00 00 00 c3")):
                    fn = lift(f"{prefix} {insn} {suffix}")
                    self.assertIn(kind, [m.kind for m in fn.microops])
                    c = crate(fn)
                    for mem, src in ((0x123456789abcde34, 0x1122334455661234),
                                     (0x123456789abcde80, 0x1122334455661234)):
                        old, high = mem & 255, (src >> 8) & 255
                        if kind is K.ATOMIC_STORE:
                            new_mem, new_src, acc, zf = high, (src & ~0xff00) | (old << 8), src, 0
                        elif kind is K.ATOMIC_FADD:
                            new_mem, new_src, acc = (old + high) & 255, (src & ~0xff00) | (old << 8), src
                            zf = int(new_mem == 0)
                        else:
                            new_mem = high if (src & 255) == old else old
                            new_src = src
                            acc = src if (src & 255) == old else (src & ~255) | old
                            zf = int((src & 255) == old)
                        # XCHG preserves the incoming flags. The setup MOVs
                        # do not change flags; function entry has no specified
                        # flags, so do not test ZF for this operation.
                        if kind is K.ATOMIC_STORE and result == "zf":
                            continue
                        want = {"src": new_src, "mem": (mem & ~255) | new_mem, "acc": acc, "zf": zf}[result]
                        # RAX is both AH's parent and the implicit CAS accumulator.
                        if kind is K.ATOMIC_CAS and result == "src" and field == 4:
                            want = acc
                        if kind is not K.ATOMIC_CAS and result == "acc" and field == 4:
                            want = new_src
                        with self.subTest(field=field, opcode=opcode, result=result, mem=mem):
                            self.assertEqual(MicroopInterpreter().run(c, "f", [mem, src]), want)
                            self.assertEqual(_run_materialized_native(c, "f", [mem, src]), want)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_rex_w_is_ignored_for_byte_memory_atomics(self):
        for insn, expected in (
            ("48 86 74 24 f0", 0x1256),
            ("f0 48 0f c0 74 24 f0", 0x128a),
            ("f0 48 0f b0 74 24 f0", 0x1256),
        ):
            fn = lift(f"48 89 7c 24 f0 48 89 d0 {insn} 48 8b 44 24 f0 c3")
            c = crate(fn)
            args = [0x1234, 0x56, 0x34]
            with self.subTest(insn=insn):
                self.assertEqual(MicroopInterpreter().run(c, "f", args), expected)
                self.assertEqual(_run_materialized_native(c, "f", args), expected)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_extended_low_byte_source(self):
        for insn, expected in (
            ("44 86 44 24 f0", 0x22334455667700ff),
            ("f0 44 0f c0 44 24 f0", 0x22334455667700ff),
            ("f0 44 0f b0 44 24 f0", 0x2233445566770001),
        ):
            # R8B is the source; AL matches the old memory byte for CAS.
            fn = lift(f"48 89 7c 24 f0 48 89 d0 {insn} 4c 89 c0 c3")
            c = crate(fn)
            args = [0x123456789abcdeff, 0, 0xff, 0, 0x2233445566770001]
            with self.subTest(insn=insn):
                self.assertEqual(MicroopInterpreter().run(c, "f", args), expected)
                self.assertEqual(_run_materialized_native(c, "f", args), expected)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lifted_low_byte_atomics(self):
        # Memory RDI, source SIL, expected AL from RDX.
        instructions = {
            "xchg": ("40 86 74 24 f0", K.ATOMIC_STORE),
            "xadd": ("f0 40 0f c0 74 24 f0", K.ATOMIC_FADD),
            "cmpxchg": ("f0 40 0f b0 74 24 f0", K.ATOMIC_CAS),
        }
        vectors = ((0x123456789abcdeff, 0x1122334455660001, 0xff),
                   (0x0765432100000080, 0x1234000000000080, 0x80),
                   (0x1111222233330000, 0x55556666777700ff, 1),
                   (0x7fffffffffff007f, 0x2222333344440001, 0x7f))
        for name, (insn, kind) in instructions.items():
            for result, suffix in {
                "memory": "48 8b 44 24 f0 c3", "source": "48 89 f0 c3", "acc": "c3",
                "zf": "74 06 b8 00 00 00 00 c3 b8 01 00 00 00 c3",
                "cf": "72 06 b8 00 00 00 00 c3 b8 01 00 00 00 c3",
                "sf": "78 06 b8 00 00 00 00 c3 b8 01 00 00 00 c3",
            }.items():
                fn = lift(f"48 89 7c 24 f0 48 89 d0 48 39 d2 {insn} {suffix}")
                self.assertIn(kind, [m.kind for m in fn.microops])
                c = crate(fn)
                for mem, src, acc in vectors:
                    m, s, a = mem & 255, src & 255, acc & 255
                    if name == "xchg":
                        new_mem, new_src, new_acc, zf, cf, sf = s, (src & ~255) | m, acc, 1, 0, 0
                    elif name == "xadd":
                        total = m + s
                        new_mem, new_src, new_acc = total & 255, (src & ~255) | m, acc
                        zf, cf, sf = int(new_mem == 0), int(total > 255), int(bool(new_mem & 128))
                    else:
                        new_mem, new_src = (s if a == m else m), src
                        new_acc = acc if a == m else (acc & ~255) | m
                        zf, cf, sf = int(a == m), int(a < m), int(bool((a - m) & 128))
                    want = {"memory": (mem & ~255) | new_mem, "source": new_src, "acc": new_acc,
                            "zf": zf, "cf": cf, "sf": sf}[result]
                    with self.subTest(op=name, result=result, mem=mem):
                        self.assertEqual(MicroopInterpreter().run(c, "f", [mem, src, acc]), want)
                        self.assertEqual(_run_materialized_native(c, "f", [mem, src, acc]), want)

    def test_refuses_high_byte_register_and_other_forms(self):
        for raw in ("f0 86 e4 c3", "f0 0f c0 e4 c3", "f0 0f b0 e4 c3",
                    "40 86 e0 c3", "66 86 07 c3", "64 86 07 c3", "0f b0", "86"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift(raw)
        with self.assertRaises(ElfLiftError):
            lift("40 86 37 c3", Target.X86_64Windows)


if __name__ == "__main__":
    unittest.main()
