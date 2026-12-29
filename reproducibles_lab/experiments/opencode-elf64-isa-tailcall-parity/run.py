import argparse
import json
import pathlib
import shutil
import subprocess
import sys

p = argparse.ArgumentParser()
p.add_argument("--mantle", required=True)
p.add_argument("--work", required=True)
p.add_argument("--receipt", required=True)
a = p.parse_args()

w = pathlib.Path(a.work)
h = pathlib.Path(__file__).parent
shutil.copyfile(h / "check.py", w / "check.py")
for name in ("isa_ops.s", "tail.c", "popcnt.c"):
    shutil.copyfile(h / "fixtures" / name, w / name)
subprocess.run([sys.executable, str(w / "check.py"), a.mantle, str(w)], check=True)
data = json.loads((w / "result.json").read_text())
expected_ids = [
    "tail_call_x0", "tail_call_x1", "tail_call_x7", "tail_call_x42",
    "self_tail_loop_0", "self_tail_loop_5", "self_tail_loop_1000",
    "rol64_imm", "ror64_imm", "rol32_cl", "ror8_imm",
    "bt64", "bts64", "btr64", "btc64",
    "popcnt64", "popcnt32",
    "mul64_lo", "mul64_hi", "imul64_lo", "imul64_hi",
    "rep_copy", "rep_fill",
    "fs_roundtrip", "gs_roundtrip",
    "reject_no_rex_high_byte_shift", "reject_segment_overridden_string",
    "reject_indirect_register_call", "reject_indirect_memory_jmp",
]
assert [c["id"] for c in data["cases"]] == expected_ids, data
assert all(c["passed"] for c in data["cases"]), data
assert len([c for c in data["cases"] if c["id"].startswith("reject_")]) == 4
pathlib.Path(a.receipt).write_text(json.dumps({
    "status": "pass",
    "checks": len(data["cases"]),
    "positive_checks": 25,
    "expected_negative_rejections": 4,
    "cases": data["cases"],
}, indent=2))
