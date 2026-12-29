import sys,ctypes as c,struct
from pathlib import Path
from ubeloer_primitives.self_compiler.mom import lift_elf64_to_mom,MicroopInterpreter
root=Path(sys.argv[1])
crate=lift_elf64_to_mom((root/'cmp32_mem.o').read_bytes())
f=c.CDLL(str(root/'cmp32_mem.so')).cmp32_mem
f.argtypes=[c.POINTER(c.c_uint32),c.c_uint32];f.restype=c.c_uint32
class Mem(MicroopInterpreter):
    def __init__(self,first,neighbor):
        super().__init__();self.payload=struct.pack('<II',first,neighbor)
    def _reset(self):
        super()._reset(); self._stack[4096:4104]=self.payload
ok=0;n=0
for first in (1,4,0xffffffff):
    for neighbor in (0,1,0xffffffff):
        for operand in (0,1,4,0xffffffff):
            exp=f((c.c_uint32*2)(first,neighbor),operand)
            got=Mem(first,neighbor).run(crate,'cmp32_mem',[4096,operand]);n+=1
            if exp==got:ok+=1
            else:print('FAIL first',first,'neighbor',neighbor,'operand',operand,'native',exp,'MOM',got)
print('memory CMP32 parity',ok,'/',n)
