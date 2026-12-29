from pathlib import Path
import ctypes as c, subprocess
from ubeloer_primitives.self_compiler.mom import lift_elf64_to_mom,MicroopInterpreter,ElfLiftError
root=Path(__file__).resolve().parent
for basename, names in [('division_extended', ['quot64','rem64','uquot64','urem64','quot32','rem32']),('wide_div',['wide_quot','wide_rem'])]:
    source=root/(basename+('.c' if basename=='division_extended' else '.S'))
    obj=root/(basename+'.o'); so=root/(basename+'.so')
    subprocess.run(['gcc','-O1','-fno-pic','-c',source,'-o',obj],check=True)
    subprocess.run(['gcc','-shared','-fPIC',source,'-o',so],check=True)
    try: crate=lift_elf64_to_mom(obj.read_bytes())
    except ElfLiftError as e: print(basename,'rejected',e); continue
    lib=c.CDLL(str(so))
    for name in names:
        fn=getattr(lib,name)
        if name.startswith('wide'):
            cases=[(0,1,3),(13,1,7),(0,0,13),(2**64-1,2,19)]
            fn.argtypes=[c.c_uint64]*3;fn.restype=c.c_uint64
        elif name.endswith('32'):
            cases=[(a,b) for a in (0,1,2**31,2**32-1) for b in (1,3,2**31,2**32-1)]
            fn.argtypes=[c.c_uint32]*2;fn.restype=c.c_uint64
        elif name.startswith('u'):
            cases=[(a,b) for a in (0,1,2**63,2**64-1) for b in (1,3,2**63,2**64-1)]
            fn.argtypes=[c.c_uint64]*2;fn.restype=c.c_uint64
        else:
            cases=[(a,b) for a in (-2**63,-101,-1,0,1,101,2**63-1) for b in (-101,-3,-1,1,3,101) if not(a==-2**63 and b==-1)]
            fn.argtypes=[c.c_int64]*2;fn.restype=c.c_int64
        ok=0
        for vals in cases:
            exp=fn(*vals); got=MicroopInterpreter().run(crate,name,list(vals))
            # Normalize signed Python register return into declared oracle width.
            if name.startswith(('u','wide')) or name.endswith('32'): got &= 2**64-1
            if got==exp: ok+=1
            else: print('FAIL',name,vals,exp,got)
        print(name,ok,'/',len(cases))
