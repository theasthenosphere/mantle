"""Compare native ELF size and execution against the pinned baseline source."""
import argparse
import platform
import struct
import subprocess
import sys
import tempfile
import types
from pathlib import Path

from mantle_primitives.self_compiler.mom import native_materialize as current
from mantle_primitives.self_compiler.mom.microop import (
    Microop, MicroopCrate, MicroopFn, MicroopKind as K, MicroopModule,
    Operand as O, PhysReg, RegClass, Target,
)

SOURCE = "mantle_primitives/self_compiler/mom/native_materialize.py"


def baseline_module(base):
    source = subprocess.check_output(["git", "show", f"{base}:{SOURCE}"])
    module = types.ModuleType("_native_materialize_baseline")
    sys.modules[module.__name__] = module
    exec(compile(source, SOURCE, "exec"), module.__dict__)
    return module


def program(operations):
    rax = O.reg(PhysReg(RegClass.GPR, 0))
    ops = [Microop(K.MOV_R, [rax, O.imm(0x123456789ABCDEF0)])]
    ops.extend(Microop(kind, [rax, O.imm(imm)]) for kind, imm in operations)
    ops.append(Microop(K.RET, []))
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)])])


def run_image(image):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "program"
        path.write_bytes(image)
        path.chmod(0o700)
        result = subprocess.run([str(path)], capture_output=True, check=True)
        return struct.unpack("<Q", result.stdout)[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="96c3009e94f42f0ff9fbdeef380a505ad558ad90")
    args = parser.parse_args()
    baseline = baseline_module(args.base)
    print(f"base={args.base} platform={platform.system()}/{platform.machine()}")
    cases = {
        "add-128": [(K.ADD_R, 128)],
        "mixed-60": [(kind, imm) for _ in range(4)
                     for kind in (K.ADD_R, K.SUB_R, K.AND_R, K.OR_R, K.XOR_R)
                     for imm in (-129, 128, 2147483647)],
        "short-immediates": [(K.ADD_R, 127), (K.SUB_R, -128)],
        "wide-immediate": [(K.XOR_R, 0x123456789ABCDEF0)],
    }
    for name, operations in cases.items():
        crate = program(operations)
        before = baseline.materialize_crate_to_elf64(crate, "f")
        after = current.materialize_crate_to_elf64(crate, "f")
        result = "not-run"
        if platform.system() == "Linux" and platform.machine() == "x86_64":
            a, b = run_image(before), run_image(after)
            if a != b:
                raise AssertionError(f"{name}: {a:#x} != {b:#x}")
            result = f"equal:{a:#018x}"
        print(f"{name} ops={len(operations)} before={len(before)} after={len(after)} "
              f"saved={len(before)-len(after)} result={result}")


if __name__ == "__main__":
    main()
