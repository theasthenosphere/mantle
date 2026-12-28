#!/usr/bin/env python3
"""Exercise inferred integer locals and argument ABI through relocatable objects.

An executable's inlined call can hide an incorrect standalone function body.
Link the emitted object to a C oracle to exercise that body directly, including
sub-64-bit integer parameters whose upper register/stack-slot bits are
unspecified by the SysV ABI.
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
        ("i32", "int32_t", "^", 12345, 7),
        ("u16", "uint16_t", "^", 32768, 5),
        ("i16", "int16_t", "^", 1234, 5),
        ("u8", "uint8_t", "^", 85, 2),
        ("i8", "int8_t", "^", 77, 3),
    ]
    source, declarations, checks = [], [], []
    total_cases = 0
    for i, (ty, cty, op, constant, shift) in enumerate(cases):
        name = f"probe_{i}"
        source.append(f"fn {name}(x: {ty}) -> {ty} {{ "
                      f"let mut z = x {op} {constant}{ty}; z = z >> {shift}; z }}")
        declarations.append(f"extern {cty} {name}({cty});")
        bits = int(ty[1:])
        vals = ["0", "1", "11", f"({cty})-1", f"({cty})(1ULL << {bits - 1})"]
        total_cases += len(vals)
        checks.append(f"""{{ {cty} xs[] = {{ {', '.join(vals)} }};
          for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
            {cty} expected = ({cty})(xs[j] {op} ({cty}){constant}ULL) >> {shift};
            {cty} actual = {name}(xs[j]);
            if (actual != expected) {{ fprintf(stderr, "{name} case %u failed\\n", j); return 1; }}
          }}
        }}""")

    # Exact signed i32 right-shift probe: C passes -1 with a zero-extended upper
    # half in EDI/RDI; the callee must sign-extend the parameter on entry.
    source.append("fn probe_i32_rshift(x: i32) -> i32 { (x >> 7) - 96 }")
    declarations.append("extern int32_t probe_i32_rshift(int32_t);")
    i32_vals = ["-1", "-128", "-129", "127", "128", "INT32_MIN", "INT32_MAX",
                "0", "1", "255", "-65536"]
    total_cases += len(i32_vals)
    checks.append(f"""{{ int32_t xs[] = {{ {', '.join(i32_vals)} }};
      for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
        int32_t expected = (xs[j] >> 7) - 96;
        int32_t actual = probe_i32_rshift(xs[j]);
        if (actual != expected) {{ fprintf(stderr, "probe_i32_rshift case %u failed\\n", j); return 1; }}
      }}
    }}""")

    # Arguments 7 and 8 live in outgoing stack slots (with unspecified upper
    # bits for sub-64-bit types); the callee must normalize them after loading.
    source.append(
        "fn probe_stack_i32(a0: i32, a1: i32, a2: i32, a3: i32, "
        "a4: i32, a5: i32, a6: i32, a7: i32) -> i32 { "
        "(a0 >> 1) ^ (a1 >> 2) ^ (a2 >> 3) ^ (a3 >> 4) ^ "
        "(a4 >> 5) ^ (a5 >> 6) ^ (a6 >> 7) ^ (a7 >> 8) }")
    declarations.append(
        "extern int32_t probe_stack_i32(int32_t,int32_t,int32_t,int32_t,"
        "int32_t,int32_t,int32_t,int32_t);")
    total_cases += len(i32_vals)
    checks.append(f"""{{ int32_t xs[] = {{ {', '.join(i32_vals)} }};
      const unsigned n = sizeof(xs)/sizeof(xs[0]);
      for (unsigned j = 0; j < n; ++j) {{
        int32_t x0 = xs[j], x1 = xs[(j + 1) % n], x2 = xs[(j + 2) % n], x3 = xs[(j + 3) % n];
        int32_t x4 = xs[(j + 4) % n], x5 = xs[(j + 5) % n], x6 = xs[(j + 6) % n], x7 = xs[(j + 7) % n];
        int32_t expected = (x0 >> 1) ^ (x1 >> 2) ^ (x2 >> 3) ^ (x3 >> 4) ^
                           (x4 >> 5) ^ (x5 >> 6) ^ (x6 >> 7) ^ (x7 >> 8);
        int32_t actual = probe_stack_i32(x0, x1, x2, x3, x4, x5, x6, x7);
        if (actual != expected) {{ fprintf(stderr, "probe_stack_i32 case %u failed\\n", j); return 1; }}
      }}
    }}""")

    source.append(
        "fn probe_stack_u32(a0: u32, a1: u32, a2: u32, a3: u32, "
        "a4: u32, a5: u32, a6: u32, a7: u32) -> u32 { "
        "(a0 >> 1) ^ (a1 >> 2) ^ (a2 >> 3) ^ (a3 >> 4) ^ "
        "(a4 >> 5) ^ (a5 >> 6) ^ (a6 >> 7) ^ (a7 >> 8) }")
    declarations.append(
        "extern uint32_t probe_stack_u32(uint32_t,uint32_t,uint32_t,uint32_t,"
        "uint32_t,uint32_t,uint32_t,uint32_t);")
    u32_vals = ["0U", "1U", "0xFFFFFFFFU", "0x80000000U", "0x7FFFFFFFU", "0x12345678U"]
    total_cases += len(u32_vals)
    checks.append(f"""{{ uint32_t xs[] = {{ {', '.join(u32_vals)} }};
      const unsigned n = sizeof(xs)/sizeof(xs[0]);
      for (unsigned j = 0; j < n; ++j) {{
        uint32_t x0 = xs[j], x1 = xs[(j + 1) % n], x2 = xs[(j + 2) % n], x3 = xs[(j + 3) % n];
        uint32_t x4 = xs[(j + 4) % n], x5 = xs[(j + 5) % n], x6 = xs[(j + 6) % n], x7 = xs[(j + 7) % n];
        uint32_t expected = (x0 >> 1) ^ (x1 >> 2) ^ (x2 >> 3) ^ (x3 >> 4) ^
                            (x4 >> 5) ^ (x5 >> 6) ^ (x6 >> 7) ^ (x7 >> 8);
        uint32_t actual = probe_stack_u32(x0, x1, x2, x3, x4, x5, x6, x7);
        if (actual != expected) {{ fprintf(stderr, "probe_stack_u32 case %u failed\\n", j); return 1; }}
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
    print(f"INTEGER-INFERENCE: {total_cases} native oracle cases passed")


if __name__ == "__main__":
    main()
