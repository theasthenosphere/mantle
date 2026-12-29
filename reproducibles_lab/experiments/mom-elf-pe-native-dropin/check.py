import sys,subprocess,json,pathlib,random,ctypes,hashlib
root=pathlib.Path(sys.argv[1]).resolve();d=pathlib.Path(__file__).parent;sys.path.insert(0,str(root));from ubeloer_primitives.self_compiler.mom.tests.test_dropin_runner import _compile_linux_elf_obj
from ubeloer_primitives.self_compiler.mom.tests.test_pe_lifter import _compile_win64_c_to_pe
src=(d/'fixture.c').read_text();mask=(1<<64)-1;so=d/'fixture.so';subprocess.run(['gcc','-O2','-shared','-fPIC',str(d/'fixture.c'),'-o',str(so)],check=True);lib=ctypes.CDLL(str(so));f=lib.transform;f.argtypes=[ctypes.c_uint64]*3;f.restype=ctypes.c_uint64
rng=random.Random(20261228);cases=[(0,0,0),(mask,0,1),(0,mask,mask),(1<<63,1<<63,1<<63),(0xaaaaaaaaaaaaaaaa,0x5555555555555555,31),(1,2,3)]+[tuple(rng.getrandbits(64)for _ in range(3))for i in range(10)];outs=[]
def oracle(a,b,c):
 x=((a<<7)^~b)&mask;x=(x+c*0x9e3779b1)&mask;return ((x>>3)^(x<<5))&mask
for fmt,blob in [('elf64',_compile_linux_elf_obj(src,'O2')),('pe32plus',_compile_win64_c_to_pe(src,'O2',pic=True))]:
 p=d/(fmt+'.bin');p.write_bytes(blob)
 for args in cases:
  ex=oracle(*args);assert f(*args)==ex;cmd=[sys.executable,str(root/'tools/mantle_dropin.py'),'run',str(p),'--entry','transform','--verify-mom','--json'];
  for a in args:cmd+=['--arg',str(a if a<1<<63 else a-(1<<64))]
  x=subprocess.run(cmd,capture_output=True,text=True,timeout=15);r={'format':fmt,'arguments':[hex(a)for a in args],'expected':hex(ex),'returncode':x.returncode}
  if x.returncode==0:
   y=json.loads(x.stdout);r.update(native=hex(y['rax_u64']),mom=hex(y['mom_u64']),equal=(y['rax_u64']==y['mom_u64']==ex and y['mom_verified']))
  else:r.update(equal=False,stderr=x.stderr[-1000:])
  outs.append(r)
  if not r['equal']:print('FAIL',r,flush=True)
 print('format',fmt,'passing',sum(x['equal']for x in outs if x['format']==fmt),'/16',flush=True)
(d/'result.json').write_text(json.dumps(dict(commit='a6eb9fbbfad82df3c94b0f87d9cdf3063a9c98b4',fixtures=outs,total=len(outs),exact=sum(x['equal']for x in outs),source_c_sha=hashlib.sha256(src.encode()).hexdigest()),indent=2));assert all(x['equal']for x in outs)
