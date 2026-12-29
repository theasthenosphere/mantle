from pathlib import Path
from ubeloer_primitives.self_compiler.mom import ElfLiftError, MicroopInterpreter, lift_elf64_to_mom
from ubeloer_primitives.self_compiler.mom.microop import Target
import ctypes,sys
root=Path(sys.argv[1])
print("MOM targets:", [t.name for t in Target])
oracle=ctypes.CDLL(str(root/"geometry.so")).diag_index
oracle.argtypes=[ctypes.c_int64]*3;oracle.restype=ctypes.c_int64
cases=[(bid,gx,gy) for gx,gy in [(1,1),(1,4),(3,2),(2,5),(4,4),(24,4)] for bid in range(gx*gy)]
for lev in ("O0","O1"):
    try:
        c=lift_elf64_to_mom((root/f"geometry_{lev}.o").read_bytes(),module_name="diag")
        interp=MicroopInterpreter()
        ok=0
        for args in cases:
            got=interp.run(c,"diag_index",list(args))
            exp=oracle(*args)
            if got!=exp: print("mismatch",args,got,exp)
            else: ok+=1
        print(lev, f"{ok}/{len(cases)} native C parity")
    except ElfLiftError as e: print(lev,"lift rejected:",e)
