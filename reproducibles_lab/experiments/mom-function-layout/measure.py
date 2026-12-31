"""Measure Linux MOM function alignment on controlled executable fixtures."""
import hashlib
import json
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    MaterializeError, materialize_crate_to_elf64,
)


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def fixture(count, data):
    leaves = [MicroopFn(name=f"leaf{i}", microops=[
        Microop(K.LOAD_IMM, [g(0), O.imm(i + 10)]), Microop(K.RET, []),
    ]) for i in range(count)]
    main = MicroopFn(name="main", microops=[
        Microop(K.CMP_R, [g(7), O.imm(0), O.imm(64)]),
        Microop(K.BR_IF, [O.label(6), O.cond(0)]),
        Microop(K.CALL_DIRECT, [O.fn_ref(1)]), Microop(K.RET, []),
        Microop(K.RET, []), Microop(K.RET, []),
        Microop(K.LEA_SYM, [g(16), O.sym_ref(f"leaf{count - 1}")]),
        Microop(K.CALL_INDIRECT, [g(16)]), Microop(K.RET, []),
    ])
    return MicroopCrate(name="layout", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[main, *leaves], data_segment=DataSegment(data=data))
    ])


def segments(image):
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", image)
    assert h[0][:7] == b"\x7fELF\x02\x01\x01" and h[1:4] == (2, 62, 1)
    assert h[8:10] == (64, 56) and h[5] == 64
    assert h[6] == 0 and h[12] == 0
    result = []
    for i in range(h[10]):
        p = struct.unpack_from("<IIQQQQQQ", image, h[5] + i * h[9])
        typ, flags, off, va, _, size, mem, align = p
        assert typ == 1 and size <= mem and off + size <= len(image)
        assert align == 4096 and off % align == va % align
        assert flags in (5, 6)
        result.append(p)
    assert result[0][1] == 5 and result[0][3] <= h[4] < result[0][3] + result[0][5]
    for a, b in zip(result, result[1:]):
        assert ((a[3] + a[6] + 4095) & ~4095) <= (b[3] & ~4095)
    return h[4], result


def main():
    assert sys.platform == "linux" and platform.machine() == "x86_64"
    for count, data in ((1, b""), (32, b""), (128, b""), (32, b"DATA" * 8)):
        for arg in (0, 1):
            c = fixture(count, data)
            oracle = MicroopInterpreter().run(c, "main", [arg])
            images = [materialize_crate_to_elf64(c, "main", [arg], function_alignment=a)
                      for a in (16, 1)]
            assert images[0] == materialize_crate_to_elf64(c, "main", [arg])
            parsed = [segments(img) for img in images]
            assert parsed[0][0] == parsed[1][0]
            rx0, rx1 = parsed[0][1][0], parsed[1][1][0]
            assert rx0[:5] == rx1[:5] and rx0[5] == rx0[6] and rx1[5] == rx1[6]
            assert rx0[7] == rx1[7] and parsed[0][1][1:] == parsed[1][1][1:]
            if data:
                for img, (_, ps) in zip(images, parsed):
                    matches = [p for p in ps if p[5] == len(data)]
                    assert len(matches) == 1
                    p = matches[0]
                    assert img[p[2]:p[2]+p[5]] == data
                assert parsed[0][1][1][1:] == parsed[1][1][1][1:] or (
                    parsed[0][1][1][3:] == parsed[1][1][1][3:])
            outputs = []
            with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as td:
                for i, img in enumerate(images):
                    path = Path(td) / f"fixture{i}"
                    path.write_bytes(img)
                    path.chmod(0o755)
                    proc = subprocess.run([str(path)], capture_output=True, timeout=10)
                    assert proc.returncode == 0 and proc.stderr == b"" and len(proc.stdout) == 8
                    outputs.append(struct.unpack("<q", proc.stdout)[0])
            assert outputs == [oracle, oracle]
            print(json.dumps({"functions": count + 1, "data_bytes": len(data), "arg": arg,
                "baseline_bytes": len(images[0]), "unaligned_bytes": len(images[1]),
                "saved_bytes": len(images[0]) - len(images[1]),
                "rx_bytes": [p[1][0][5] for p in parsed],
                "sha256": [hashlib.sha256(img).hexdigest() for img in images],
                "entry": hex(parsed[0][0]), "segments": [p[1] for p in parsed],
                "oracle": oracle, "native": outputs}, sort_keys=True))
    c = fixture(1, b"")
    for kwargs in ({"function_alignment": 2}, {"function_alignment": True},
                   {"function_alignment": 1, "os_profile": "mantleos"}):
        try:
            materialize_crate_to_elf64(c, "main", [], **kwargs)
        except MaterializeError:
            continue
        raise AssertionError(f"accepted {kwargs}")
    print("PASS: native parity, segments, input rejection")


if __name__ == "__main__":
    main()
