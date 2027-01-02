import platform
import re
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "modules/std/alloc/mod.ub"
COMPILER = ROOT / "tools/mantle_compile.py"


def _calloc_source() -> str:
    source = MODULE.read_text(encoding="utf-8")
    match = re.search(r"pub fn calloc\(.*?^}\n", source, re.MULTILINE | re.DOTALL)
    assert match, "stdlib alloc module must expose calloc"
    return match.group(0).replace("pub fn calloc", "fn checked_calloc", 1)


@pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() not in {"x86_64", "amd64"},
    reason="native Mantle compiler test requires Linux x86-64",
)
def test_native_calloc_rejects_size_overflow(tmp_path):
    # Keep this source pinned to the implementation under test; the bootstrap
    # seed embeds an older stdlib and would otherwise hide module regressions.
    source = tmp_path / "calloc_overflow.ub"
    source.write_text(
        _calloc_source()
        + "\n"
        + "fn main() -> i32 {\n"
        + "    let normal: *mut u8 = checked_calloc(4, 8);\n"
        + "    let overflow: *mut u8 = checked_calloc(0x8000000000000004usize, 2);\n"
        + "    if (normal as usize) == 0 { return 1; }\n"
        + "    if (overflow as usize) != 0 { return 2; }\n"
        + "    let mut i: usize = 0;\n"
        + "    while i < 32 {\n"
        + "        let q: *const u8 = ((normal as usize) + i) as *const u8;\n"
        + "        if *q != 0 { return 3; }\n"
        + "        i = i + 1;\n"
        + "    }\n"
        + "    let zero_count: *mut u8 = checked_calloc(0, 8);\n"
        + "    let zero_size: *mut u8 = checked_calloc(8, 0);\n"
        + "    42\n"
        + "}\n",
        encoding="utf-8",
    )
    binary = tmp_path / "calloc_overflow"
    compile = subprocess.run(
        [sys.executable, str(COMPILER), str(source), "-o", str(binary)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert compile.returncode == 0, compile.stdout + compile.stderr
    run = subprocess.run([str(binary)], cwd=ROOT, timeout=10)
    assert run.returncode == 42
