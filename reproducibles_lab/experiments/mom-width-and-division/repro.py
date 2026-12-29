"""Run: PYTHONPATH=/path/to/pinned/ubeloer python3 /path/to/repro.py"""
from pathlib import Path
import ctypes as c, subprocess, tempfile
import ubeloer_primitives.self_compiler.mom.tests.test_elf_lifter as t
from ubeloer_primitives.self_compiler.mom import lift_elf64_to_mom, MicroopInterpreter
print(subprocess.check_output(['gcc','--version'],text=True).splitlines()[0])
for opt in ('-O0','-O1','-O2','-Os'):
    try: print(opt, t._run_differential_for_opt(opt))
    except Exception as e: print(opt,type(e).__name__,str(e))
t.test_adversarial_fail_closed()
with tempfile.TemporaryDirectory() as td:
    path=Path(td); lib=path/'lib.c'; lib.write_text(t.C_LIB_SOURCE)
    obj=path/'lib.o'
    subprocess.check_call(['gcc','-O1','-fno-asynchronous-unwind-tables','-fno-stack-protector','-fno-pic','-c',str(lib),'-o',str(obj)])
    disasm=subprocess.check_output(['objdump','-d',str(obj)],text=True)
    print(disasm.split('<sum_to>:')[1].split('\n\n')[0])
    src=Path(__file__).parent/'width.c'; obj=path/'width.o'; so=path/'width.so'
    subprocess.check_call(['gcc','-O1','-fno-pic','-c',str(src),'-o',str(obj)])
    subprocess.check_call(['gcc','-O1','-shared','-fPIC',str(src),'-o',str(so)])
    print(subprocess.check_output(['objdump','-d',str(obj)],text=True))
    crate=lift_elf64_to_mom(obj.read_bytes()); dll=c.CDLL(str(so))
    tc=bad=0
    for name in ('wrap32','mov32','sx32'):
        f=getattr(dll,name); f.argtypes=[c.c_uint64]; f.restype=c.c_int64 if name=='sx32' else c.c_uint64
        for v in (0,1,0x7fffffff,0x80000000,0xffffffff,0x100000000,0x123456789):
            expected=f(v); actual=MicroopInterpreter().run(crate,name,[v])
            tc+=1; bad+=expected!=actual
            print(name,hex(v),expected,actual,'MATCH' if expected==actual else 'FAIL')
    print(f'Width oracle: {tc-bad}/{tc} matches; {bad} accepted mismatches')
