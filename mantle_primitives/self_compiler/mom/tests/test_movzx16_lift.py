"""Focused MOVZX r16,r/m8 lift checks."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[4]))
import pytest

from mantle_primitives.self_compiler.mom import ElfLiftError, MicroopInterpreter, lift_function_bytes
from mantle_primitives.self_compiler.mom.microop import MicroopCrate, MicroopModule, Target


def lift(raw):
    return lift_function_bytes("movzx16", bytes.fromhex(raw), 0, {}, {}, {},
                               target=Target.X86_64Linux)


class Seeded(MicroopInterpreter):
    def _reset(self):
        super()._reset()
        self._gprs[0] = 0x123456789abcdef0
        self._gprs[1] = 0x8877665544332211
        self._gprs[7] = 4096
        self._stack[4096] = 0xa5


@pytest.mark.parametrize(("raw", "expected"), [
    ("66 0f b6 c4 c3", 0x123456789abc00de),  # AH -> AX
    ("66 0f b6 c1 c3", 0x123456789abc0011),  # CL -> AX
    ("66 0f b6 c0 c3", 0x123456789abc00f0),  # AL -> AX
    ("66 0f b6 07 c3", 0x123456789abc00a5),  # [RDI] -> AX
])
def test_movzx16_preserves_upper_bits(raw, expected):
    fn = lift(raw)
    crate = MicroopCrate(name="test", modules=[MicroopModule(name="test", functions=[fn])])
    assert Seeded().run(crate, fn.name, []) & ((1 << 64) - 1) == expected


@pytest.mark.parametrize("raw", ["66 0f b6", "66 0f b6 04", "66 48 0f b6 c1 c3",
                                 "66 66 0f b6 c1 c3"])
def test_movzx16_rejects_unsupported(raw):
    with pytest.raises(ElfLiftError):
        lift(raw)
