#!/usr/bin/env python3
"""Exercise inferred integer locals through the native relocatable-object ABI.

An executable's inlined call can hide an incorrect standalone function body.
Link the emitted object to a C oracle to exercise that body directly.
"""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    cases = [
        ("u64", "uint64_t", "^", 11400714819323198485, 30),
        ("u64", "uint64_t", "|", 9223372036854775808, 33),
        ("u64", "uint64_t", "&", 18446744073709551615, 31),
        ("i64", "int64_t", "^", 12345, 7),
        ("u32", "uint32_t", "^", 2147483648, 17),
    ]
    source, declarations, checks = [], [], []
    for i, (ty, cty, op, constant, shift) in enumerate(cases):
        name = f"probe_{i}"
        source.append(f"fn {name}(x: {ty}) -> {ty} {{ "
                      f"let mut z = x {op} {constant}{ty}; z = z >> {shift}; z }}")
        declarations.append(f"extern {cty} {name}({cty});")
        vals = ["0", "1", "11", f"({cty})-1", f"({cty})(1ULL << {63 if '64' in ty else 31})"]
        checks.append(f"""{{ {cty} xs[] = {{ {', '.join(vals)} }};
          for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
            {cty} expected = ({cty})(xs[j] {op} ({cty}){constant}ULL) >> {shift};
            {cty} actual = {name}(xs[j]);
            if (actual != expected) {{ fprintf(stderr, "{name} case %u failed\\n", j); return 1; }}
          }}
        }}""")
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "probe.ub").write_text("\n".join(source) + "\nfn main() -> i32 { 0 }\n")
        (d / "oracle.c").write_text("#include <stdint.h>\n#include <stdio.h>\n" +
                                  "\n".join(declarations) + "\nint main(void) {\n" +
                                  "\n".join(checks) + "\nreturn 0; }\n")
        subprocess.run([str(args.compiler.resolve()), str(d / "probe.ub"), str(d / "probe.o")], check=True, timeout=120)
        subprocess.run(["objcopy", "--redefine-sym", "main=ubeloer_main", str(d / "probe.o"), str(d / "linked.o")], check=True)
        subprocess.run(["cc", "-no-pie", "-Wl,-z,noexecstack", str(d / "oracle.c"), str(d / "linked.o"), "-o", str(d / "oracle")], check=True)
        subprocess.run([str(d / "oracle")], check=True, timeout=30)
    print(f"INTEGER-INFERENCE: {len(cases) * 5} native oracle cases passed")


if __name__ == "__main__":
    main()
