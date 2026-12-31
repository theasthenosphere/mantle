import pytest

from mantle_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
from mantle_primitives.self_compiler.mom.microop import Target


@pytest.mark.parametrize("prefix", [b"\x64", b"\x65"])
def test_segment_override_is_rejected_on_nop(prefix):
    with pytest.raises(ElfLiftError, match="segment prefix"):
        lift_function_bytes("prefix_guard", prefix + b"\x90\xc3", 0, {}, {}, {},
                            target=Target.X86_64Linux)


@pytest.mark.parametrize("prefix", [b"\xf2", b"\xf3", b"\x2e"])
def test_xchg_register_rejects_unsupported_prefix(prefix):
    with pytest.raises(ElfLiftError, match="unsupported"):
        lift_function_bytes("prefix_guard", prefix + b"\x91\xc3", 0, {}, {}, {},
                            target=Target.X86_64Linux)
