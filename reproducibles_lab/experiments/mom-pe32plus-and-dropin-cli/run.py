#!/usr/bin/env python3
"""Reproducible PE32+ structural lifting, 3-North-Star drop-in CLI, and fail-closed boundary checks."""

from __future__ import annotations

import argparse
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List


_MASK64 = 0xFFFFFFFFFFFFFFFF
_MASK32 = 0xFFFFFFFF


def _to_i64(u: int) -> int:
    u &= _MASK64
    return u - (1 << 64) if (u & (1 << 63)) else u


def _rotr32(x: int, n: int) -> int:
    x &= _MASK32
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _oracle_os_alloc_page(bitmap: int, page: int) -> int:
    mask = 1 << (page & 63)
    if bitmap & mask:
        return -1
    return (bitmap | mask) & _MASK64


def _oracle_sha256_round(e: int, f: int, g: int, h: int, k_plus_w: int) -> int:
    e &= _MASK32
    f &= _MASK32
    g &= _MASK32
    h &= _MASK32
    k_plus_w &= _MASK32
    s1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
    ch = (e & f) ^ ((~e & _MASK32) & g)
    return (h + s1 + ch + k_plus_w) & _MASK32


def _oracle_qdot_relu_packed(a_pack: int, b_pack: int) -> int:
    acc = 0
    for i in range(4):
        va = (a_pack >> (i * 16)) & 0xFFFF
        vb = (b_pack >> (i * 16)) & 0xFFFF
        if va >= 0x8000:
            va -= 0x10000
        if vb >= 0x8000:
            vb -= 0x10000
        acc += va * vb
    return 0 if acc < 0 else acc


_NORTH_STAR_C = r"""
#include <stdint.h>
#include <stdatomic.h>

int64_t os_alloc_page(uint64_t initial_bitmap, uint64_t page) {
    _Atomic uint64_t slot;
    atomic_store_explicit(&slot, initial_bitmap, memory_order_seq_cst);
    uint64_t mask = 1ULL << (page & 63ULL);
    uint64_t expected = initial_bitmap;
    if (expected & mask) {
        return -1;
    }
    uint64_t desired = expected | mask;
    if (!atomic_compare_exchange_strong_explicit(
            &slot, &expected, desired, memory_order_seq_cst, memory_order_seq_cst)) {
        return -2;
    }
    return (int64_t)atomic_load_explicit(&slot, memory_order_seq_cst);
}

uint64_t sha256_round(uint64_t e64, uint64_t f64, uint64_t g64, uint64_t h64, uint64_t kw64) {
    uint32_t e = (uint32_t)e64;
    uint32_t f = (uint32_t)f64;
    uint32_t g = (uint32_t)g64;
    uint32_t h = (uint32_t)h64;
    uint32_t kw = (uint32_t)kw64;
    uint32_t s1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7));
    uint32_t ch = (e & f) ^ ((~e) & g);
    return (uint64_t)((uint32_t)(h + s1 + ch + kw));
}

int64_t qdot_relu_packed(uint64_t a_pack, uint64_t b_pack) {
    int64_t acc = 0;
    for (int i = 0; i < 4; i++) {
        int16_t va = (int16_t)((a_pack >> (i * 16)) & 0xFFFFU);
        int16_t vb = (int16_t)((b_pack >> (i * 16)) & 0xFFFFU);
        acc += (int64_t)va * (int64_t)vb;
    }
    return (acc < 0) ? 0 : acc;
}
"""


def _pack_i16x4(vals: List[int]) -> int:
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFF) << (i * 16)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mantle", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--receipt", required=True)
    args = ap.parse_args()

    mantle = Path(args.mantle).resolve()
    work = Path(args.work).resolve()
    cli_path = mantle / "tools" / "mantle_dropin.py"
    sys.path.insert(0, str(mantle))

    from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64
    from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary
    from ubeloer_primitives.self_compiler.mom.pe_lifter import (
        PeLiftError,
        build_minimal_pe32plus,
        lift_pe32plus_to_mom,
        parse_pe32plus,
        run_lifted_pe_function,
    )
    from ubeloer_primitives.self_compiler.mom.tests.test_dropin_runner import _compile_linux_elf_obj
    from ubeloer_primitives.self_compiler.mom.tests.test_pe_lifter import _compile_win64_c_to_pe

    positive_checks: List[Dict[str, Any]] = []
    negative_checks: List[Dict[str, Any]] = []

    def _exec_native(pe_raw: bytes, entry: str, fn_args: List[int], tag: str) -> int:
        elf_bytes = materialize_dropin_binary(pe_raw, entry, fn_args, module_name=f"lab_{tag}")
        exe = work / f"nat_{tag}"
        exe.write_bytes(elf_bytes)
        exe.chmod(0o755)
        proc = subprocess.run([str(exe)], capture_output=True, timeout=15)
        if proc.returncode != 0 or len(proc.stdout) != 8:
            raise RuntimeError(f"native run {tag} failed: rc={proc.returncode} out={len(proc.stdout)}")
        return struct.unpack("<q", proc.stdout)[0]

    def _run_cli(*cli_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(cli_path), *cli_args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    # --- Part A: 11 PE32+ structural parity checks ---
    # A1-A2: Pure ordinal-only exports with unused zero-RVA slot
    fn0 = bytes.fromhex("48 8d 04 11 c3")       # lea rax, [rcx + rdx]; ret
    fn1 = bytes.fromhex("48 8d 44 51 07 c3")    # lea rax, [rcx + rdx*2 + 7]; ret
    pe_ord = build_minimal_pe32plus(fn0 + fn1, exports=None, ordinal_exports={1: 0, 2: None, 3: len(fn0)}, entry_offset=0)
    crate_ord = lift_pe32plus_to_mom(pe_ord, module_name="pe_ord")
    for name, fn_args, expected in [("ordinal_1", [10, 25], 35), ("ordinal_3", [10, 25], 67)]:
        interp_v = run_lifted_pe_function(crate_ord, name, fn_args)
        nat_v = _exec_native(pe_ord, name, fn_args, name)
        assert interp_v == expected and nat_v == expected
        positive_checks.append({"id": f"pe_ordinal_{name}", "expected": expected, "interp": interp_v, "native": nat_v})

    # A3-A4: .pdata + inter-function E9 tail call
    helper_off = 0x20
    entry_code = bytes.fromhex("48 83 c1 0a e9") + struct.pack("<i", helper_off - 9)
    helper_code = bytes.fromhex("48 8d 44 51 05 c3")
    pe_tail = build_minimal_pe32plus(
        entry_code + b"\xcc" * (helper_off - len(entry_code)) + helper_code,
        exports={"entry_tail": 0, "helper": helper_off},
        entry_offset=0,
        pdata_entries=[(0, len(entry_code)), (helper_off, helper_off + len(helper_code))],
    )
    crate_tail = lift_pe32plus_to_mom(pe_tail, module_name="pe_tail")
    for idx, (a, b) in enumerate([(7, 11), (-100, 3)]):
        expected = (a + 10) + b * 2 + 5
        interp_v = run_lifted_pe_function(crate_tail, "entry_tail", [a, b])
        nat_v = _exec_native(pe_tail, "entry_tail", [a, b], f"tail_{idx}")
        assert interp_v == expected and nat_v == expected
        positive_checks.append({"id": f"pe_pdata_e9_tail_{idx}", "expected": expected, "interp": interp_v, "native": nat_v})

    # A5-A7: F3 POPCNT direct RIP-relative .rdata (64-bit & 32-bit) + REP STOSB trailing .rdata
    rdata = struct.pack("<QIIQ", 0xF0F00F0F5555AAAA, 0x800000FF, 0, 1000)
    text_rva, rdata_rva = 0x1000, 0x3000

    def _disp(next_ip: int, rdata_off: int) -> bytes:
        return struct.pack("<i", (rdata_rva + rdata_off) - (text_rva + next_ip))

    code_pop64 = bytes.fromhex("f3 48 0f b8 05") + _disp(9, 0) + b"\xc3"
    code_pop32 = bytes.fromhex("f3 0f b8 05") + _disp(8, 8) + b"\xc3"
    prefix_rep = bytes.fromhex("57 48 83 ec 10 48 89 e7 48 89 c8 b9 08 00 00 00 f3 aa 0f b6 44 24 07")
    code_rep = prefix_rep + bytes.fromhex("48 03 05") + _disp(len(prefix_rep) + 7, 16) + bytes.fromhex("48 83 c4 10 5f c3")
    for label, code, fn_args, expected in [
        ("pop64_rip", code_pop64, [], 32),
        ("pop32_rip", code_pop32, [], 9),
        ("rep_stosb_rip", code_rep, [0x2A], 1042),
    ]:
        pe_rip = build_minimal_pe32plus(code, exports={label: 0}, rdata_bytes=rdata)
        crate_rip = lift_pe32plus_to_mom(pe_rip, module_name=f"pe_{label}")
        interp_v = run_lifted_pe_function(crate_rip, label, fn_args)
        nat_v = _exec_native(pe_rip, label, fn_args, label)
        assert interp_v == expected and nat_v == expected
        positive_checks.append({"id": f"pe_{label}", "expected": expected, "interp": interp_v, "native": nat_v})

    # A8-A9: Multi-block .reloc DIR64 into NOBITS .bss + .rdata
    image_base = 0x140000000
    data_rva, bss_rva = 0x4000, 0x5000
    rdata_bss = struct.pack("<QQ", image_base + bss_rva, 400)
    data_bss = struct.pack("<Q", image_base + rdata_rva + 8)
    code_bss = (
        bytes.fromhex("48 8b 05") + struct.pack("<i", rdata_rva - (text_rva + 7))
        + bytes.fromhex("48 03 08 48 89 08 48 8b 10")
        + bytes.fromhex("4c 8b 05") + struct.pack("<i", data_rva - (text_rva + 23))
        + bytes.fromhex("49 8b 00 48 01 d0 c3")
    )
    pe_bss = build_minimal_pe32plus(
        code_bss,
        exports={"reloc_bss_sum": 0},
        rdata_bytes=rdata_bss,
        data_bytes=data_bss,
        bss_size=32,
        reloc_dir64_rvas=[rdata_rva, data_rva],
    )
    crate_bss = lift_pe32plus_to_mom(pe_bss, module_name="pe_bss")
    for idx, arg in enumerate([42, -100]):
        expected = arg + 400
        interp_v = run_lifted_pe_function(crate_bss, "reloc_bss_sum", [arg])
        nat_v = _exec_native(pe_bss, "reloc_bss_sum", [arg], f"bss_{idx}")
        assert interp_v == expected and nat_v == expected
        positive_checks.append({"id": f"pe_dir64_multiblock_bss_{idx}", "expected": expected, "interp": interp_v, "native": nat_v})

    # A10-A11: Real GCC -O2 -mpopcnt ms_abi Win64 POPCNT + .rdata table wrapped in PE32+
    gcc = shutil.which("gcc")
    assert gcc is not None
    pop_c = work / "pop_weight.c"
    pop_o = work / "pop_weight.o"
    pop_c.write_text(
        "#include <stdint.h>\n"
        "static const uint64_t W[4] = {100ULL, 200ULL, 300ULL, 400ULL};\n"
        "__attribute__((ms_abi)) uint64_t pop_weight(uint64_t x, uint64_t idx) {\n"
        "  return (uint64_t)__builtin_popcountll(x) + W[idx & 3ULL];\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [gcc, "-O2", "-mpopcnt", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
         "-fcf-protection=none", "-c", str(pop_c), "-o", str(pop_o)],
        check=True, capture_output=True, text=True, timeout=30,
    )
    elf_pop = parse_elf64(pop_o.read_bytes())
    tsec = elf_pop.sections_by_name[".text"]
    tbuf = bytearray(tsec.data)
    assert b"\x0f\xb8" in tbuf
    rsec = next(s for name, s in elf_pop.sections_by_name.items() if name.startswith(".rodata"))
    for rel in elf_pop.relocs_by_section.get(tsec.index, []):
        sym = elf_pop.symbols[rel.r_sym]
        if sym.st_shndx == rsec.index:
            struct.pack_into("<i", tbuf, rel.r_offset, (rdata_rva + sym.st_value + rel.r_addend) - (text_rva + rel.r_offset))
    pe_gcc_pop = build_minimal_pe32plus(bytes(tbuf), exports={"pop_weight": 0}, rdata_bytes=rsec.data)
    crate_gcc_pop = lift_pe32plus_to_mom(pe_gcc_pop, module_name="pe_gcc_pop")
    for idx, (x, widx, expected) in enumerate([(0xFF, 1, 208), (0xF0F00F0F5555AAAA, 3, 432)]):
        interp_v = run_lifted_pe_function(crate_gcc_pop, "pop_weight", [x, widx])
        nat_v = _exec_native(pe_gcc_pop, "pop_weight", [x, widx], f"gcc_pop_{idx}")
        assert interp_v == expected and nat_v == expected
        positive_checks.append({"id": f"pe_gcc_msabi_popcnt_{idx}", "expected": expected, "interp": interp_v, "native": nat_v})

    # --- Part B: 6 3-North-Star drop-in CLI checks (ELF64 + PE32+) ---
    elf_ns = work / "northstars.o"
    pe_ns = work / "northstars.dll"
    elf_ns.write_bytes(_compile_linux_elf_obj(_NORTH_STAR_C, "O2"))
    pe_ns.write_bytes(_compile_win64_c_to_pe(_NORTH_STAR_C, "O2", pic=True))

    ns_cases = [
        ("os_alloc_page", [0x15, 3], _oracle_os_alloc_page(0x15, 3)),
        ("sha256_round", [0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19, 0x428A2F98],
         _oracle_sha256_round(0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19, 0x428A2F98)),
        ("qdot_relu_packed", [_pack_i16x4([3, -4, 5, -2]), _pack_i16x4([7, -2, 1, 3])],
         _oracle_qdot_relu_packed(_pack_i16x4([3, -4, 5, -2]), _pack_i16x4([7, -2, 1, 3]))),
    ]
    for fmt_tag, bin_p in [("elf64", elf_ns), ("pe32plus", pe_ns)]:
        ins = _run_cli("inspect", str(bin_p), "--json")
        assert ins.returncode == 0, ins.stderr
        ins_d = json.loads(ins.stdout)
        assert ins_d["status"] == "ok" and ins_d["total_ops"] > 0
        for entry_name, fn_args, expected in ns_cases:
            cli_args = ["run", str(bin_p), "--entry", entry_name, "--verify-mom", "--json"]
            for a in fn_args:
                cli_args.extend(["--arg", str(a)])
            res = _run_cli(*cli_args)
            assert res.returncode == 0, res.stderr
            rd = json.loads(res.stdout)
            assert rd["status"] == "ok" and rd["mom_verified"] is True
            assert rd["rax_u64"] == (expected & _MASK64)
            positive_checks.append({
                "id": f"cli_{fmt_tag}_{entry_name}",
                "expected_u64": expected & _MASK64,
                "rax_u64": rd["rax_u64"],
                "mom_verified": True,
            })

    # --- Part C: 9 expected fail-closed boundary rejections ---
    # C1: External DLL import with concrete IAT diagnostic
    pe_imp = build_minimal_pe32plus(fn0, exports={"f": 0}, imports={"KERNEL32.dll": ["ExitProcess"]})
    try:
        lift_pe32plus_to_mom(pe_imp, module_name="pe_imp")
        raise AssertionError("expected PeLiftError for external imports")
    except PeLiftError as exc:
        assert "KERNEL32.dll!ExitProcess" in str(exc)
        negative_checks.append({"id": "reject_pe_external_imports", "error": str(exc)})

    # C2: Forwarded ordinal-only export
    pe_fwd = bytearray(build_minimal_pe32plus(fn0, exports=None, ordinal_exports={1: 0}, entry_offset=0))
    edata_s = parse_pe32plus(bytes(pe_fwd)).sections_by_name[".edata"]
    struct.pack_into("<I", pe_fwd, edata_s.raw_offset + 40, edata_s.virtual_address + 44)
    try:
        parse_pe32plus(bytes(pe_fwd))
        raise AssertionError("expected PeLiftError for forwarded ordinal")
    except PeLiftError as exc:
        assert "Forwarded PE ordinal export #1" in str(exc)
        negative_checks.append({"id": "reject_pe_forwarded_ordinal", "error": str(exc)})

    # C3: Overlapping section virtual ranges
    base_pe = build_minimal_pe32plus(fn0, exports={"add_fn": 0}, rdata_bytes=b"AAAA\x00" + b"\x00" * 507)
    base_img = parse_pe32plus(base_pe)
    e_lfanew = struct.unpack_from("<I", base_pe, 0x3C)[0]
    sec_tbl = e_lfanew + 24 + struct.unpack_from("<H", base_pe, e_lfanew + 20)[0]
    rdata_hdr = sec_tbl + base_img.sections_by_name[".rdata"].index * 40
    pe_ov = bytearray(base_pe)
    struct.pack_into("<I", pe_ov, rdata_hdr + 12, base_img.sections_by_name[".text"].virtual_address)
    try:
        parse_pe32plus(bytes(pe_ov))
        raise AssertionError("expected PeLiftError for overlapping sections")
    except PeLiftError as exc:
        assert "Overlapping PE32+ section virtual ranges" in str(exc)
        negative_checks.append({"id": "reject_pe_overlapping_sections", "error": str(exc)})

    # C4: Unterminated export name bleeding past .edata raw_size
    edata_hdr = sec_tbl + base_img.sections_by_name[".edata"].index * 40
    ed_sec = base_img.sections_by_name[".edata"]
    pe_bleed = bytearray(base_pe)
    (fn_name_rva,) = struct.unpack_from("<I", pe_bleed, ed_sec.raw_offset + 44)
    struct.pack_into("<I", pe_bleed, edata_hdr + 16, (fn_name_rva - ed_sec.virtual_address) + 3)
    try:
        parse_pe32plus(bytes(pe_bleed))
        raise AssertionError("expected PeLiftError for export name bleed")
    except PeLiftError as exc:
        assert "exceeds section '.edata' raw bounds" in str(exc)
        negative_checks.append({"id": "reject_pe_export_name_bleed", "error": str(exc)})

    # C5: Overlapping 8-byte DIR64 slots
    pe_d_ov = build_minimal_pe32plus(
        fn0, exports={"f": 0}, rdata_bytes=struct.pack("<QQ", image_base + rdata_rva + 8, 99),
        reloc_dir64_rvas=[rdata_rva, rdata_rva + 4],
    )
    try:
        lift_pe32plus_to_mom(pe_d_ov, module_name="pe_d_ov")
        raise AssertionError("expected PeLiftError for overlapping DIR64")
    except PeLiftError as exc:
        assert "Overlapping PE32+ base relocations DIR64 slots" in str(exc)
        negative_checks.append({"id": "reject_pe_overlapping_dir64", "error": str(exc)})

    # C6: DIR64 targeting .text
    pe_d_txt = build_minimal_pe32plus(
        fn0, exports={"f": 0}, rdata_bytes=struct.pack("<QQ", image_base + text_rva, 0),
        reloc_dir64_rvas=[rdata_rva],
    )
    try:
        lift_pe32plus_to_mom(pe_d_txt, module_name="pe_d_txt")
        raise AssertionError("expected PeLiftError for .text DIR64 target")
    except PeLiftError as exc:
        assert "target RVA 0x1000 is outside mapped data sections" in str(exc)
        negative_checks.append({"id": "reject_pe_dir64_text_target", "error": str(exc)})

    # C7: CLI JSON exit 1 (MaterializeError on SYSCALL)
    sys_pe = work / "syscall.dll"
    sys_pe.write_bytes(build_minimal_pe32plus(bytes.fromhex("0f 05 c3"), exports={"_entry": 0}, entry_offset=0))
    r1 = _run_cli("materialize", str(sys_pe), "--entry", "_entry", "-o", str(work / "sys.elf"), "--json")
    assert r1.returncode == 1 and r1.stderr == ""
    d1 = json.loads(r1.stdout)
    assert d1["status"] == "error" and d1["exit_code"] == 1 and d1["error_type"] == "MaterializeError"
    negative_checks.append({"id": "reject_cli_json_exit1_syscall", "exit_code": 1, "error_type": d1["error_type"]})

    # C8: CLI JSON exit 2 (ProcessError on SIGFPE divide-by-zero)
    div0_pe = work / "div0.dll"
    div0_pe.write_bytes(build_minimal_pe32plus(bytes.fromhex("31 c0 31 d2 f7 f8 c3"), exports={"_entry": 0}, entry_offset=0))
    r2 = _run_cli("run", str(div0_pe), "--entry", "_entry", "--json")
    assert r2.returncode == 2 and r2.stderr == ""
    d2 = json.loads(r2.stdout)
    assert d2["status"] == "error" and d2["exit_code"] == 2 and d2["error_type"] == "ProcessError"
    negative_checks.append({"id": "reject_cli_json_exit2_sigfpe", "exit_code": 2, "error_type": d2["error_type"]})

    # C9: CLI JSON exit 124 (TimeoutError on infinite loop)
    loop_pe = work / "loop.dll"
    loop_pe.write_bytes(build_minimal_pe32plus(bytes.fromhex("eb fe"), exports={"_entry": 0}, entry_offset=0))
    r124 = _run_cli("run", str(loop_pe), "--entry", "_entry", "--timeout", "0.2", "--json")
    assert r124.returncode == 124 and r124.stderr == ""
    d124 = json.loads(r124.stdout)
    assert d124["status"] == "error" and d124["exit_code"] == 124 and d124["error_type"] == "TimeoutError"
    negative_checks.append({"id": "reject_cli_json_exit124_timeout", "exit_code": 124, "error_type": d124["error_type"]})

    total = len(positive_checks) + len(negative_checks)
    assert len(positive_checks) == 17 and len(negative_checks) == 9 and total == 26
    receipt = {
        "status": "pass",
        "checks": total,
        "positive_parity_checks": len(positive_checks),
        "expected_negative_rejections": len(negative_checks),
        "positive": positive_checks,
        "negative_boundaries": negative_checks,
    }
    Path(args.receipt).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
