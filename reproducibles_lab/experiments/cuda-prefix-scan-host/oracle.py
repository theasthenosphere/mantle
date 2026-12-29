import ctypes as c
from pathlib import Path
import sys
lib=c.CDLL(str(Path(sys.argv[1]).resolve()))
f=lib.scanExclusiveHost
f.argtypes=[c.POINTER(c.c_uint32),c.POINTER(c.c_uint32),c.c_uint32,c.c_uint32]
f.restype=None
expected=[]
total=0
for n in [2**i for i in range(2,19)]:
    b=1024//n if n<1024 else (1 if n>=65536 else 2)
    for p in range(5):
        k=n*b; buf=(c.c_uint32*k)(); out=(c.c_uint32*k)()
        for i in range(k):
            buf[i]=[0,1,0xffffffff,0x80000000 if i%2==0 else 0xffffffff,(i*2654435761+12345)&0xffffffff][p]
        f(out,buf,b,n)
        h=0; acc=0
        for i,v in enumerate(out):
            if i%n==0:acc=0
            assert v==acc
            h=(h*1009+v)%2147483647
            acc=(acc+buf[i])&0xffffffff
        expected.append(f'{n} {b} {p} {h}')
        total+=k
actual=Path(__file__).with_name('actual.txt').read_text().splitlines()
assert actual==expected
print(f'{len(expected)}/{len(expected)} exact native Sigil digest matches vs original NVIDIA C++ host oracle')
print(f'{total:,} individual native assertions; all upstream C++ outputs also compared to independent Python serial prefix')
