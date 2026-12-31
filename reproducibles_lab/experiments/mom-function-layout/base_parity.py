"""Compare default output with the materializer at the pinned public base."""
import subprocess
import sys
import types

import measure

BASE = "9153ef1d56006df14352703404f9eed554789569"
SOURCE = "ubeloer_primitives/self_compiler/mom/native_materialize.py"
src = subprocess.check_output(["git", "show", f"{BASE}:{SOURCE}"])
name = "ubeloer_primitives.self_compiler.mom._base_layout_check"
module = types.ModuleType(name)
module.__package__ = name.rpartition(".")[0]
sys.modules[name] = module
exec(compile(src, SOURCE, "exec"), module.__dict__)
for count, data in ((1, b""), (32, b""), (128, b""), (32, b"DATA" * 8)):
    for arg in (0, 1):
        crate = measure.fixture(count, data)
        old = module.materialize_crate_to_elf64(crate, "main", [arg])
        new = measure.materialize_crate_to_elf64(crate, "main", [arg])
        assert old == new
        print(f"base parity functions={count+1} data={len(data)} arg={arg} bytes={len(old)} PASS")
