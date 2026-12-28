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
    source, declarations, checks, definitions = [], [], [], []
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

    # External C-ABI returns: the C callee writes a narrow value in EAX/AL/AX,
    # so our caller must canonicalize the result according to the declared
    # ExternFn return type before using it in 64-bit operations.
    definitions.extend([
        "int32_t oracle_neg_i32(int32_t x) { return (int32_t)(0U - (uint32_t)x); }",
        "int16_t oracle_neg_i16(int16_t x) { return (int16_t)(0U - (uint16_t)x); }",
        "int8_t oracle_neg_i8(int8_t x) { return (int8_t)(0U - (uint8_t)x); }",
        "uint32_t oracle_neg_u32(uint32_t x) { return 0U - x; }",
        "uint16_t oracle_neg_u16(uint16_t x) { return (uint16_t)(0U - x); }",
        "uint8_t oracle_neg_u8(uint8_t x) { return (uint8_t)(0U - x); }",
    ])
    source.extend([
        'extern "C" fn oracle_neg_i32(x: i32) -> i32;',
        'extern "C" fn oracle_neg_i16(x: i16) -> i16;',
        'extern "C" fn oracle_neg_i8(x: i8) -> i8;',
        'extern "C" fn oracle_neg_u32(x: u32) -> u32;',
        'extern "C" fn oracle_neg_u16(x: u16) -> u16;',
        'extern "C" fn oracle_neg_u8(x: u8) -> u8;',
        "fn probe_extern_i32_shift(x: i32) -> i32 { (oracle_neg_i32(x) >> 1) - 7 }",
        "fn probe_extern_i32_cmp(x: i32) -> i32 { if oracle_neg_i32(x) < 0 { -1 } else { 1 } }",
        "fn probe_extern_i32_local(x: i32) -> i32 { let y = oracle_neg_i32(x); y >> 3 }",
        "fn probe_extern_i16_shift(x: i16) -> i16 { oracle_neg_i16(x) >> 2 }",
        "fn probe_extern_i8_shift(x: i8) -> i8 { oracle_neg_i8(x) >> 1 }",
        "fn probe_extern_u32_shift(x: u32) -> u32 { oracle_neg_u32(x) >> 3 }",
        "fn probe_extern_u16_shift(x: u16) -> u16 { oracle_neg_u16(x) >> 3 }",
        "fn probe_extern_u8_shift(x: u8) -> u8 { oracle_neg_u8(x) >> 3 }",
    ])
    declarations.extend([
        "extern int32_t probe_extern_i32_shift(int32_t);",
        "extern int32_t probe_extern_i32_cmp(int32_t);",
        "extern int32_t probe_extern_i32_local(int32_t);",
        "extern int16_t probe_extern_i16_shift(int16_t);",
        "extern int8_t probe_extern_i8_shift(int8_t);",
        "extern uint32_t probe_extern_u32_shift(uint32_t);",
        "extern uint16_t probe_extern_u16_shift(uint16_t);",
        "extern uint8_t probe_extern_u8_shift(uint8_t);",
    ])
    ext_i32_vals = ["-1", "-5", "5", "127", "128", "-129", "0", "1", "255", "-65536", "INT32_MAX", "INT32_MIN"]
    total_cases += len(ext_i32_vals) * 3
    checks.append(f"""{{ int32_t xs[] = {{ {', '.join(ext_i32_vals)} }};
      for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
        int32_t r = (int32_t)(0U - (uint32_t)xs[j]);
        int32_t e_shift = (r >> 1) - 7;
        int32_t e_cmp = r < 0 ? -1 : 1;
        int32_t e_local = r >> 3;
        int32_t a_shift = probe_extern_i32_shift(xs[j]);
        int32_t a_cmp = probe_extern_i32_cmp(xs[j]);
        int32_t a_local = probe_extern_i32_local(xs[j]);
        if (a_shift != e_shift || a_cmp != e_cmp || a_local != e_local) {{
          fprintf(stderr, "probe_extern_i32 case %u failed\\n", j); return 1;
        }}
      }}
    }}""")
    ext_i16_vals = ["-1", "-5", "5", "127", "-128", "32767", "-32768", "0", "1"]
    total_cases += len(ext_i16_vals)
    checks.append(f"""{{ int16_t xs[] = {{ {', '.join(ext_i16_vals)} }};
      for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
        int16_t r = (int16_t)(0U - (uint16_t)xs[j]);
        int16_t expected = (int16_t)(r >> 2);
        int16_t actual = probe_extern_i16_shift(xs[j]);
        if (actual != expected) {{ fprintf(stderr, "probe_extern_i16 case %u failed\\n", j); return 1; }}
      }}
    }}""")
    ext_i8_vals = ["-1", "-5", "5", "127", "-128", "0", "1", "63"]
    total_cases += len(ext_i8_vals)
    checks.append(f"""{{ int8_t xs[] = {{ {', '.join(ext_i8_vals)} }};
      for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
        int8_t r = (int8_t)(0U - (uint8_t)xs[j]);
        int8_t expected = (int8_t)(r >> 1);
        int8_t actual = probe_extern_i8_shift(xs[j]);
        if (actual != expected) {{ fprintf(stderr, "probe_extern_i8 case %u failed\\n", j); return 1; }}
      }}
    }}""")
    ext_u32_vals = ["0U", "1U", "0xFFFFFFFFU", "0x80000000U", "0x12345678U"]
    total_cases += len(ext_u32_vals)
    checks.append(f"""{{ uint32_t xs[] = {{ {', '.join(ext_u32_vals)} }};
      for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
        uint32_t expected = (0U - xs[j]) >> 3;
        uint32_t actual = probe_extern_u32_shift(xs[j]);
        if (actual != expected) {{ fprintf(stderr, "probe_extern_u32 case %u failed\\n", j); return 1; }}
      }}
    }}""")
    ext_u16_vals = ["0U", "1U", "0xFFFFU", "0x8000U", "0x1234U"]
    total_cases += len(ext_u16_vals)
    checks.append(f"""{{ uint16_t xs[] = {{ {', '.join(ext_u16_vals)} }};
      for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
        uint16_t expected = (uint16_t)((uint16_t)(0U - xs[j]) >> 3);
        uint16_t actual = probe_extern_u16_shift(xs[j]);
        if (actual != expected) {{ fprintf(stderr, "probe_extern_u16 case %u failed\\n", j); return 1; }}
      }}
    }}""")
    ext_u8_vals = ["0U", "1U", "0xFFU", "0x80U", "0x12U"]
    total_cases += len(ext_u8_vals)
    checks.append(f"""{{ uint8_t xs[] = {{ {', '.join(ext_u8_vals)} }};
      for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
        uint8_t expected = (uint8_t)((uint8_t)(0U - xs[j]) >> 3);
        uint8_t actual = probe_extern_u8_shift(xs[j]);
        if (actual != expected) {{ fprintf(stderr, "probe_extern_u8 case %u failed\\n", j); return 1; }}
      }}
    }}""")

    # The callee may be an actual C function passed through a fn pointer.
    # Use it before returning so a narrow C result must be extended correctly.
    for ty, cty, shift, values in [
        ("i32", "int32_t", 1, ["-5", "5", "0", "127", "-129", "INT32_MIN", "INT32_MAX"]),
        ("i16", "int16_t", 2, ["-5", "5", "0", "127", "-129", "INT16_MIN", "INT16_MAX"]),
        ("i8", "int8_t", 1, ["-5", "5", "0", "127", "-128"]),
        ("u32", "uint32_t", 3, ["0U", "1U", "0xFFFFFFFFU", "0x80000000U"]),
        ("u16", "uint16_t", 3, ["0U", "1U", "0xFFFFU", "0x8000U"]),
        ("u8", "uint8_t", 3, ["0U", "1U", "0xFFU", "0x80U"]),
    ]:
        apply = f"apply_indirect_{ty}"
        probe = f"probe_indirect_{ty}"
        source.append(f"fn {apply}(g: fn({ty}) -> {ty}, x: {ty}) -> {ty} {{ g(x) >> {shift} }}")
        source.append(f"fn {probe}(x: {ty}) -> {ty} {{ {apply}(oracle_neg_{ty}, x) }}")
        declarations.append(f"extern {cty} {probe}({cty});")
        total_cases += len(values)
        checks.append(f"""{{ {cty} xs[] = {{ {', '.join(values)} }};
          for (unsigned j = 0; j < sizeof(xs)/sizeof(xs[0]); ++j) {{
            {cty} expected = ({cty})(oracle_neg_{ty}(xs[j]) >> {shift});
            {cty} actual = {probe}(xs[j]);
            if (actual != expected) {{ fprintf(stderr, "{probe} case %u failed\\n", j); return 1; }}
          }}
        }}""")

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "probe.ub").write_text("\n".join(source) + "\nfn main() -> i32 { 0 }\n")
        (d / "oracle.c").write_text("#include <stdint.h>\n#include <stdio.h>\n" +
                                  "\n".join(definitions) + "\n" +
                                  "\n".join(declarations) + "\nint main(void) {\n" +
                                  "\n".join(checks) + "\nreturn 0; }\n")
        subprocess.run([str(args.compiler.resolve()), str(d / "probe.ub"), str(d / "probe.o")], check=True, timeout=120)
        subprocess.run(["objcopy", "--redefine-sym", "main=ubeloer_main", str(d / "probe.o"), str(d / "linked.o")], check=True)
        subprocess.run(["cc", "-no-pie", "-Wl,-z,noexecstack", str(d / "oracle.c"), str(d / "linked.o"), "-o", str(d / "oracle")], check=True)
        subprocess.run([str(d / "oracle")], check=True, timeout=30)
    print(f"INTEGER-INFERENCE: {total_cases} native oracle cases passed")


if __name__ == "__main__":
    main()
