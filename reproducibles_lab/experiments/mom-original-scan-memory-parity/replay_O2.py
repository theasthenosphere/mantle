from pathlib import Path
import struct,sys,ctypes as c
from ubeloer_primitives.self_compiler.mom import lift_elf64_to_mom,MicroopInterpreter
root=Path(sys.argv[1])
crate=lift_elf64_to_mom((root/"scan_gold_O2.o").read_bytes())
lib=c.CDLL(str(root/"gold.so")); f=lib.scanExclusiveHost
f.argtypes=[c.POINTER(c.c_uint32),c.POINTER(c.c_uint32),c.c_uint32,c.c_uint32];f.restype=None
SRC=0x1000; DEST=0x3000; G=16
class Mem(MicroopInterpreter):
    MAX_STEPS=20000
    def __init__(self,src):
        super().__init__();self.src=src
    def _reset(self):
        super()._reset()
        self._stack[SRC-G:SRC+len(self.src)+G]=b'\x93'*G+self.src+b'\x93'*G
        self._stack[DEST-G:DEST+len(self.src)+G]=b'\xa7'*(len(self.src)+2*G)
ok=0; count=0
for n in (4,8,16,32,64):
    for b in (1,2,3):
        for p in (0,1,2):
            k=n*b
            vals=[(i if p==0 else 0xffffffff if p==1 else (i*2654435761+12345)&0xffffffff) for i in range(k)]
            srcb=struct.pack(f'<{k}I',*vals)
            inp=(c.c_uint32*k)(*vals); out=(c.c_uint32*k)()
            f(out,inp,b,n); expected=struct.pack(f'<{k}I',*out)
            interp=Mem(srcb);count+=1
            try:
                interp.run(crate,'scanExclusiveHost',[DEST,SRC,b,n])
                got=bytes(interp._stack[DEST:DEST+len(srcb)])
                guards=(interp._stack[DEST-G:DEST]==b'\xa7'*G and interp._stack[DEST+len(srcb):DEST+len(srcb)+G]==b'\xa7'*G and interp._stack[SRC-G:SRC+len(srcb)+G]==b'\x93'*G+srcb+b'\x93'*G)
                if got==expected and guards: ok+=1
                else:
                    diffs=[i for i,(a,z) in enumerate(zip(struct.unpack(f'<{k}I',got),out)) if a!=z]
                    print('FAIL',n,b,p,'differing cells',len(diffs),'first',diffs[:5],'guards',guards)
            except Exception as e: print('FAIL',n,b,p,type(e).__name__,str(e))
print('O2 lifted memory parity',ok,'/',count)
