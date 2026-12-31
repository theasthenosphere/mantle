"""Generate a freestanding fixed-length SHA-256 from the native SHA source.

The round constants, initial state, rotate helper and round expressions follow
native_ledger/sha256.ub. Scalar schedule slots replace heap-backed arrays, so
the generated verifier can execute in the MantleOS guest without a runtime.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SHA_SOURCE = ROOT / "ubeloer_primitives/native_ledger/sha256.ub"


def constants(source, name, count):
    pattern = rf"let (?:mut )?{name}: \[u32; {count}\] = \[(.*?)\];"
    found = re.findall(pattern, source, re.S)
    if len(found) != 1:
        raise ValueError("native SHA-256 constant layout changed: " + name)
    values = re.findall(r"0x[0-9a-fA-F]+", found[0])
    if len(values) != count:
        raise ValueError("native SHA-256 constant count changed: " + name)
    return values


def native_sha_unit():
    source = SHA_SOURCE.read_text()
    k, initial = constants(source, "k", 64), constants(source, "h", 8)
    marker = "fn rotr(x: u32, n: u32) -> u32 { (x >> n) | (x << (32 - n)) }"
    if source.count(marker) != 1:
        raise ValueError("native SHA-256 rotation helper changed")
    body = [marker, "pub fn verify_sha256_40(m0: u64, m1: u64, m2: u64, m3: u64, m4: u64, trusted: &[u32; 8]) -> bool {"]
    for i in range(10):
        pieces = []
        for j in range(4):
            pos = 4*i+j
            pieces.append(f"((((m{pos//8} >> {(pos%8)*8}) & 255u64) as u32) << {(3-j)*8})")
        body.append(f"let mut w{i}: u32 = " + " | ".join(pieces) + ";")
    body.append("let mut w10: u32 = 2147483648u32;")
    for i in range(11, 15):
        body.append(f"let mut w{i}: u32 = 0u32;")
    body.append("let mut w15: u32 = 320u32;")
    for var, value in zip(("aa", "bb", "cc", "dd", "ee", "ff", "gg", "hx"), initial):
        body.append(f"let mut {var}: u32 = {value}u32;")
    for var in ("s0", "s1", "bs0", "bs1", "ch", "maj", "t1", "t2"):
        body.append(f"let mut {var}: u32 = 0u32;")
    for i in range(64):
        if i >= 16:
            a, b = (i-15) % 16, (i-2) % 16
            body.extend((f"s0 = rotr(w{a}, 7) ^ rotr(w{a}, 18) ^ (w{a} >> 3);",
                         f"s1 = rotr(w{b}, 17) ^ rotr(w{b}, 19) ^ (w{b} >> 10);",
                         f"w{i%16} = w{i%16}.wrapping_add(s0).wrapping_add(w{(i-7)%16}).wrapping_add(s1);"))
        body.extend(("bs1 = rotr(ee, 6) ^ rotr(ee, 11) ^ rotr(ee, 25);",
                     "ch = (ee & ff) ^ ((!ee) & gg);",
                     f"t1 = hx.wrapping_add(bs1).wrapping_add(ch).wrapping_add({k[i]}u32).wrapping_add(w{i%16});",
                     "bs0 = rotr(aa, 2) ^ rotr(aa, 13) ^ rotr(aa, 22);",
                     "maj = (aa & bb) ^ (aa & cc) ^ (bb & cc);",
                     "t2 = bs0.wrapping_add(maj);",
                     "hx = gg; gg = ff; ff = ee; ee = dd.wrapping_add(t1);",
                     "dd = cc; cc = bb; bb = aa; aa = t1.wrapping_add(t2);"))
    body.append("let mut difference: u32 = 0u32;")
    for i, (var, value) in enumerate(zip(("aa", "bb", "cc", "dd", "ee", "ff", "gg", "hx"), initial)):
        body.append(f"difference = difference | ({var}.wrapping_add({value}u32) ^ trusted[{i}]);")
    body.append("difference == 0u32\n}")
    return "mod native_ledger {\n" + "\n".join(body) + "\n}\n"
