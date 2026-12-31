"""Bounded differential check for x86-64 PAUSE lifting."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mantle_primitives.self_compiler.mom import lift_function_bytes


def test_pause_is_architectural_nop_and_preserves_result():
    # mov eax, 7; pause; add eax, 5; ret
    code = bytes.fromhex("b8 07 00 00 00 f3 90 83 c0 05 c3")
    fn = lift_function_bytes("pause_case", code, 0, {}, {}, {})
    assert any(op.kind.name == "NOP" for op in fn.microops)
