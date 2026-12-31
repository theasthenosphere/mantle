#!/usr/bin/env python3
"""Measure adjacent virtual GPR load reuse against the pinned public base."""
import hashlib
import platform
import subprocess
import sys
import types

from mantle_primitives.self_compiler.mom import native_materialize as current
from mantle_primitives.self_compiler.mom.microop import Microop, MicroopKind as K, Operand as O
from mantle_primitives.self_compiler.mom.tests.test_native_virtual_load_reuse import (
    crate, execute, g, moves,
)

BASE = "d2c0bd8ef018bf8c5f3d9ad7af65d27d98a74a8e"
SOURCE = "mantle_primitives/self_compiler/mom/native_materialize.py"


def baseline():
    source = subprocess.check_output(["git", "show", f"{BASE}:{SOURCE}"])
    mod = types.ModuleType("native_baseline")
    sys.modules[mod.__name__] = mod
    exec(compile(source, SOURCE, "exec"), mod.__dict__)
    return mod


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    old = baseline()
    print(f"base={BASE} platform={platform.system()}/{platform.machine()} python={platform.python_version()}")
    cases = {
        "single": moves(16, 0, 9),
        "repeated-20": [op for _ in range(20) for op in moves(16, 0, 9)],
        "mixed-registers": [op for s in range(16, 21) for op in moves(s, 8, 15)],
        "no-reuse": [Microop(K.MOV_R, [g(0), g(16)]),
                     Microop(K.NOP, []), Microop(K.MOV_R, [g(9), g(16)])],
    }
    for name, middle in cases.items():
        ops = [Microop(K.LOAD_IMM, [g(16), O.imm(42)]),
               *([Microop(K.LOAD_IMM, [g(i), O.imm(42)]) for i in range(17, 21)]
                 if name == "mixed-registers" else []),
               *middle, Microop(K.MOV_R, [g(0), g(9)] if name != "mixed-registers"
                                else [g(0), g(15)]), Microop(K.RET, [])]
        c = crate(ops)
        fn = c.modules[0].functions[0]
        a, _ = old._encode_function(fn, {})
        b, _ = current._encode_function(fn, {}, reuse_virtual_loads=True)
        before = old.materialize_crate_to_elf64(c, "f")
        default = current.materialize_crate_to_elf64(c, "f")
        after = current.materialize_crate_to_elf64(c, "f", reuse_virtual_loads=True)
        assert before == default, "default output changed"
        result = "not-run"
        if platform.system() == "Linux" and platform.machine() == "x86_64":
            x, y = execute(before), execute(after)
            assert x == y == 42, (name, x, y)
            result = str(x)
        print(f"{name}: function={len(a)}->{len(b)} saved={len(a)-len(b)} "
              f"elf={len(before)}->{len(after)} saved={len(before)-len(after)} result={result}")
        print(f"  sha256={sha(before)}->{sha(after)}")
        if name == "single":
            print(f"  function_before={a.hex()}\n  function_after={b.hex()}")


if __name__ == "__main__":
    main()
