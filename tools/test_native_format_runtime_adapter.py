#!/usr/bin/env python3
"""Differential checks for the standalone native formatter String adapter."""
import argparse, ctypes, hashlib, subprocess, tempfile
from pathlib import Path
from build_native_modules import ROOT, bundle

ADAPTER = ROOT / 'ubeloer_primitives/native_numeric/format_runtime_adapter.ub'
CSRC = ROOT / 'ubeloer_primitives/self_compiler/emit/runtime/fmt_f64_shortest.c'
CASES = [0, 0x8000000000000000, 1, 0x7fefffffffffffff,
         0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000001]

def main():
    p = argparse.ArgumentParser(); p.add_argument('--compiler', required=True, type=Path); a = p.parse_args()
    if hashlib.sha256(CSRC.read_bytes()).hexdigest() != 'd33b588fb7b1c437f77ccc38ff4c94bd57c6943a45d2c8078f93005a0c2ec9e1':
        raise SystemExit('pinned formatter source changed')
    with tempfile.TemporaryDirectory() as td:
        td = Path(td); c = td/'oracle.c'; so = td/'oracle.so'
        c.write_text(f'#include "{CSRC}"\nunsigned char* oracle(uint64_t b,unsigned char*o){{return fmt_f64_str(b,o);}}\n')
        subprocess.run(['cc','-O2','-shared','-fPIC','-fno-builtin',str(c),'-o',str(so)],check=True)
        oracle=ctypes.CDLL(str(so)).oracle; oracle.argtypes=[ctypes.c_uint64,ctypes.POINTER(ctypes.c_ubyte)]; oracle.restype=ctypes.c_void_p
        expected=[]; prefixes=[]
        for bits in CASES:
            buf=(ctypes.c_ubyte*1414)(*([165]*1414))
            if oracle(bits,buf) != ctypes.addressof(buf): raise ValueError('oracle pointer mismatch')
            n=int.from_bytes(bytes(buf[:4]), 'little')
            expected.append(n); prefixes.append(bytes(buf[:5+n]))
        checks = []
        for k, prefix in enumerate(prefixes):
            checks.append(f'if k == {k} {{')
            checks.extend(f'if out[{i}] != {b} {{ return 10; }}' for i,b in enumerate(prefix))
            checks.append('}')
        checks_s = '\n'.join(checks)
        lengths=','.join(str(n) for n in expected)
        entry=f'''fn main() -> i32 {{
    let bits: [u64; 7] = [0,0x8000000000000000u64,1,0x7fefffffffffffffu64,0x7ff0000000000000u64,0xfff0000000000000u64,0x7ff8000000000001u64];
    let lengths: [usize; 7] = [{lengths}]; let mut k: usize = 0;
    while k < 7 {{ let mut out: [u8; 1414] = [0;1414]; let mut init: usize=0; while init<1414 {{ out[init]=165; init=init+1; }} let n=native_numeric::format_binary64_runtime(bits[k],&mut out,1414);
        if n != lengths[k] || out[4+n] != 0 {{ return 1; }}
        {checks_s}
        let mut i: usize=5+n; while i<1414 {{ if out[i]!=165 {{ return 3; }} i=i+1; }} k=k+1; }}
    let mut untouched:[u8;1414]=[0;1414]; let mut init:usize=0;
    while init<1414 {{untouched[init]=7; init=init+1;}}
    if native_numeric::format_binary64_runtime(0,&mut untouched,1413)!=0 {{return 4;}}
    let mut i=0; while i<1414 {{if untouched[i]!=7{{return 5;}} i=i+1;}} 0
}}\n'''
        raw=td/'raw.ub'; src=td/'test.ub'; out=td/'test.elf'; raw.write_text(entry); src.write_text(bundle(raw))
        subprocess.run([str(a.compiler.resolve()),str(src),str(out)],check=True,timeout=120); out.chmod(0o700); subprocess.run([str(out)],check=True,timeout=60)
    print('Passed pinned-format adapter cases plus capacity/no-mutation guard')
if __name__ == '__main__': main()
