"""Lift/interpret/materialize authored ELF64 ISA fixtures and check independent oracles."""
import json
import pathlib
import struct
import subprocess
import sys

MASK64 = (1 << 64) - 1


def s64(v: int) -> int:
    v &= MASK64
    return v - (1 << 64) if v >= (1 << 63) else v


def rotl(v: int, bits: int, n: int) -> int:
    mask = (1 << bits) - 1
    c = n % bits
    v &= mask
    return ((v << c) | (v >> (bits - c))) & mask if c else v


def rotr(v: int, bits: int, n: int) -> int:
    mask = (1 << bits) - 1
    c = n % bits
    v &= mask
    return ((v >> c) | (v << (bits - c))) & mask if c else v


def tail_expected(x: int) -> int:
    x += 1
    a = x * 3 + 7
    b = (x ^ 0x1234) * 5 - 11
    c = (a << 2) ^ (b >> 1)
    d = ((c + a) * 7) ^ (b - c)
    e = (d + b) * 3 - (a ^ c)
    f = (e << 1) + (d >> 2) - (a * 9)
    return ((a + b + c + d + e + f) ^ (x * 13)) & MASK64


def main() -> None:
    mantle = pathlib.Path(sys.argv[1]).resolve()
    work = pathlib.Path(sys.argv[2]).resolve()
    sys.path.insert(0, str(mantle))

    from ubeloer_primitives.self_compiler.mom import (
        ElfLiftError,
        MicroopInterpreter,
        lift_elf64_to_mom,
        lift_function_bytes,
    )
    from ubeloer_primitives.self_compiler.mom.microop import MicroopKind
    from ubeloer_primitives.self_compiler.mom.native_materialize import (
        materialize_crate_to_elf64,
    )

    cases = []
    native_seq = 0

    def gcc(args):
        subprocess.run(["gcc", *args], check=True, cwd=work, capture_output=True, text=True)

    gcc(["-c", "isa_ops.s", "-o", "isa_ops.o"])
    gcc([
        "-O2", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
        "-fno-pic", "-mno-sse", "-c", "tail.c", "-o", "tail.o",
    ])
    gcc([
        "-O2", "-mpopcnt", "-fno-asynchronous-unwind-tables",
        "-fno-stack-protector", "-fno-pic", "-mno-sse",
        "-c", "popcnt.c", "-o", "popcnt.o",
    ])
    isa = lift_elf64_to_mom((work / "isa_ops.o").read_bytes(), module_name="isa_ops")
    tail = lift_elf64_to_mom((work / "tail.o").read_bytes(), module_name="tail_fixture")
    pop = lift_elf64_to_mom((work / "popcnt.o").read_bytes(), module_name="popcnt_fixture")

    kinds = {m.kind for mod in isa.modules for fn in mod.functions for m in fn.microops}
    for required in (
        MicroopKind.ROL_R, MicroopKind.ROR_R, MicroopKind.BT_R, MicroopKind.BTS_R,
        MicroopKind.BTR_R, MicroopKind.BTC_R, MicroopKind.MUL_WIDE,
        MicroopKind.IMUL_WIDE, MicroopKind.STRING_MOVS, MicroopKind.STRING_STOS,
    ):
        assert required in kinds, f"missing lifted {required.name}"
    tail_entry = next(fn for fn in tail.modules[0].functions if fn.name == "tail_entry")
    tail_kinds = [m.kind for m in tail_entry.microops]
    assert MicroopKind.CALL_DIRECT in tail_kinds and tail_kinds[-1] == MicroopKind.RET
    pop_kinds = {m.kind for mod in pop.modules for fn in mod.functions for m in fn.microops}
    assert MicroopKind.POPCNT_R in pop_kinds

    self_fn = next(fn for fn in isa.modules[0].functions if fn.name == "self_tail_loop")
    assert MicroopKind.CALL_DIRECT not in [m.kind for m in self_fn.microops]
    assert any(
        m.kind == MicroopKind.BR and m.operands[0].tag == "label" and m.operands[0].value == 0
        for m in self_fn.microops
    )

    def run_native(crate, entry, args):
        nonlocal native_seq
        native_seq += 1
        elf = materialize_crate_to_elf64(crate, entry, list(args))
        path = work / f"native_{native_seq}"
        path.write_bytes(elf)
        path.chmod(0o755)
        proc = subprocess.run([str(path)], capture_output=True, timeout=10)
        assert proc.returncode == 0, (entry, proc.returncode, proc.stderr)
        assert len(proc.stdout) == 8, (entry, len(proc.stdout))
        return struct.unpack("<Q", proc.stdout)[0]

    def add_case(cid, detail):
        cases.append({"id": cid, "passed": True, "detail": detail})

    def check_vectors(cid, crate, entry, vectors, oracle, native=True):
        interp = MicroopInterpreter()
        n_vectors = 0
        for args in vectors:
            exp = oracle(*args) & MASK64
            got_i = interp.run(crate, entry, list(args)) & MASK64
            assert got_i == exp, f"{cid}{args}: interpreter {got_i:#x} != {exp:#x}"
            if native:
                got_n = run_native(crate, entry, args) & MASK64
                assert got_n == exp, f"{cid}{args}: native {got_n:#x} != {exp:#x}"
            n_vectors += 1
        add_case(cid, {"vectors": n_vectors, "oracle": "python+interpreter+native" if native else "python+interpreter"})

    # 1-4: GCC -O2 inter-function E9 tail call (interpreter + native materialized).
    for x, cid in ((0, "tail_call_x0"), (1, "tail_call_x1"), (7, "tail_call_x7"), (42, "tail_call_x42")):
        check_vectors(cid, tail, "tail_entry", [(x,)], lambda v: tail_expected(v))

    # 5-7: forced-E9 self-tail relocation loop stays BR and runs constant-stack.
    for n, cid in ((0, "self_tail_loop_0"), (5, "self_tail_loop_5"), (1000, "self_tail_loop_1000")):
        check_vectors(cid, isa, "self_tail_loop", [(n,)], lambda v: 0)

    # 8-11: ROL/ROR across 64/32/8-bit forms.
    check_vectors("rol64_imm", isa, "rol64_imm", [(0,), (1,), (0x123456789ABCDEF0,)], lambda v: rotl(v, 64, 13))
    check_vectors("ror64_imm", isa, "ror64_imm", [(0,), (1,), (0x123456789ABCDEF0,)], lambda v: rotr(v, 64, 7))
    check_vectors(
        "rol32_cl", isa, "rol32_cl",
        [(0x12345678, 0), (0x12345678, 5), (0x80000001, 33)],
        lambda v, c: rotl(v & 0xFFFFFFFF, 32, c),
    )
    check_vectors(
        "ror8_imm", isa, "ror8_imm",
        [(0x1122334455667788,), (0xFF,), (0x80,)],
        lambda v: (v & ~0xFF) | rotr(v & 0xFF, 8, 3),
    )

    # 12-15: BT/BTS/BTR/BTC register forms.
    check_vectors(
        "bt64", isa, "bt64",
        [(0x0123456789ABCDEF, 0), (0, 63), (0xFFFFFFFFFFFFFFFF, 64)],
        lambda v, i: (v >> (i % 64)) & 1,
    )
    check_vectors(
        "bts64", isa, "bts64",
        [(0, 5), (1, 1), (0x0123456789ABCDEF, 63)],
        lambda v, i: v | (1 << (i % 64)),
    )
    check_vectors(
        "btr64", isa, "btr64",
        [(0xFFFFFFFFFFFFFFFF, 1), (0x8000000000000000, 63), (0x0123456789ABCDEF, 0)],
        lambda v, i: v & ~(1 << (i % 64)),
    )
    check_vectors(
        "btc64", isa, "btc64",
        [(0, 5), (0x0123456789ABCDEF, 0), (0xFFFFFFFFFFFFFFFF, 63)],
        lambda v, i: v ^ (1 << (i % 64)),
    )

    # 16-17: POPCNT 64/32-bit from GCC -mpopcnt.
    check_vectors(
        "popcnt64", pop, "pop64",
        [(0,), (0xFFFFFFFFFFFFFFFF,), (0x0123456789ABCDEF,)],
        lambda v: (v & MASK64).bit_count(),
    )
    check_vectors(
        "popcnt32", pop, "pop32",
        [(0,), (0xFFFFFFFF,), (0x80000001,)],
        lambda v: (v & 0xFFFFFFFF).bit_count(),
    )

    # 18-21: MUL/IMUL_WIDE low/high limbs.
    mul_vectors = [(0x123456789ABCDEF0, 0xFEDCBA9876543210), (1 << 63, 3), (MASK64, MASK64)]
    check_vectors("mul64_lo", isa, "mul64_lo", mul_vectors, lambda a, b: (a * b) & MASK64)
    check_vectors("mul64_hi", isa, "mul64_hi", mul_vectors, lambda a, b: ((a * b) >> 64) & MASK64)
    sim_vectors = [(MASK64, 3), (1 << 63, 3), (0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF)]
    check_vectors("imul64_lo", isa, "imul64_lo", sim_vectors, lambda a, b: (s64(a) * s64(b)) & MASK64)
    check_vectors("imul64_hi", isa, "imul64_hi", sim_vectors, lambda a, b: ((s64(a) * s64(b)) >> 64) & MASK64)

    # 22-23: REP MOVSB/STOSB memory semantics via interpreter stack buffers.
    SRC, DST, BUFSZ = 4096, 4096 + 256, 8192

    class _MemInterp(MicroopInterpreter):
        def __init__(self, buf: bytes) -> None:
            super().__init__()
            self._buf = buf

        def _reset(self) -> None:
            super()._reset()
            self._stack[0:len(self._buf)] = self._buf

    payload = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77])
    buf = bytearray(BUFSZ)
    buf[SRC:SRC + len(payload)] = payload
    buf[DST:DST + 16] = b"\xAA" * 16
    it = _MemInterp(bytes(buf))
    assert it.run(isa, "rep_copy", [DST, SRC, len(payload)]) == len(payload)
    assert bytes(it._stack[DST:DST + len(payload)]) == payload
    assert bytes(it._stack[DST + len(payload):DST + 16]) == b"\xAA" * (16 - len(payload))
    add_case("rep_copy", {"vectors": 1, "oracle": "python+interpreter", "bytes": len(payload)})

    buf = bytearray(BUFSZ)
    buf[DST:DST + 16] = b"\xAA" * 16
    it = _MemInterp(bytes(buf))
    assert it.run(isa, "rep_fill", [DST, 0x7E, 7]) == 7
    assert bytes(it._stack[DST:DST + 7]) == b"\x7E" * 7
    assert bytes(it._stack[DST + 7:DST + 16]) == b"\xAA" * 9
    add_case("rep_fill", {"vectors": 1, "oracle": "python+interpreter", "bytes": 7})

    # 24-25: FS/GS segment overrides.
    check_vectors("fs_roundtrip", isa, "fs_roundtrip", [(0x1234,), (0,), (0xDEADBEEFCAFEBABE,)], lambda v: v)
    check_vectors("gs_roundtrip", isa, "gs_roundtrip", [(0x5678,), (MASK64,)], lambda v: v)

    # 26-29: honest fail-closed boundaries.
    for cid, raw in (
        ("reject_no_rex_high_byte_shift", bytes.fromhex("d0 e4 c3")),
        ("reject_segment_overridden_string", bytes.fromhex("64 f3 a4 c3")),
        ("reject_indirect_register_call", bytes.fromhex("ff d0 c3")),
        ("reject_indirect_memory_jmp", bytes.fromhex("ff 20 c3")),
    ):
        try:
            lift_function_bytes(cid, raw, 0, {}, {}, {})
        except ElfLiftError as exc:
            add_case(cid, {"expected": "ElfLiftError", "message": str(exc)})
        else:
            raise AssertionError(f"{cid} unexpectedly lifted")

    (work / "result.json").write_text(json.dumps({"cases": cases}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
