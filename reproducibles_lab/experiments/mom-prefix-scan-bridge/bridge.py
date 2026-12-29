import ctypes, itertools, json, pathlib, random, struct, subprocess, sys
from ubeloer_primitives.self_compiler.mom.dropin_runner import lift_dropin_binary
from ubeloer_primitives.self_compiler.mom.native_materialize import materialize_crate_to_elf64
p=pathlib.Path(__file__).parent
random.seed(20261228)
cases=[(0,0,0,0),(1,2,3,4),(65535,1,2,65535),(32768,32768,32768,32768),(65535,65535,65535,65535),(0,65535,0,1)]
cases += [tuple(random.randrange(65536) for _ in range(4)) for _ in range(26)]
cases32=[(0,0,0,0),(1,2,3,4),(4294967295,1,2,4294967295),(2147483648,)*4,(4294967295,)*4,(0,4294967295,0,1)] + [tuple(random.randrange(2**32) for _ in range(4)) for _ in range(26)]
fixtures32=[(c+(k,), e&0xffffffff) for c in cases32 for k,e in enumerate(itertools.accumulate(c))]
expected=[sum((v&65535)<<(16*i) for i,v in enumerate(itertools.accumulate(c))) for c in cases]
# Every output field is preserved; no digest collisions, no percentage threshold.
src=(p/'scan_body.ub').read_text()+'\nfn main() -> i32 {\n'
for fn in ('scan4','scan4_scalar'):
    for i,(c,e) in enumerate(zip(cases,expected)):
        src+=f'    if {fn}('+','.join(str(a)+'u64' for a in c)+f') != {e}u64 {{ return {1+i}; }}\n'
for c,e in fixtures32:
    src+=f'    if scan32('+','.join(str(a)+'u32' for a in c)+f') != {e}u32 {{ return 33; }}\n'
src+='    42\n}\n'
(p/'scan.ub').write_text(src)
(p/'fixtures.json').write_text(json.dumps([dict(args=c,expected=e) for c,e in zip(cases,expected)],indent=2))
(p/'fixtures32.json').write_text(json.dumps([dict(args=c,expected=e) for c,e in fixtures32],indent=2))
if len(sys.argv)>1 and sys.argv[1]=='--generate':sys.exit()
for opt in ('O0','O1','O2'):
    lib=ctypes.CDLL(str(p/f'scan_{opt}.so'))
    for fn in ('scan4','scan4_scalar','scan32'):
        xs,ys=(zip(*fixtures32) if fn=='scan32' else (cases,expected))
        xs,ys=list(xs),list(ys)
        oracle=getattr(lib,fn); oracle.argtypes=([ctypes.c_uint32]*5 if fn=='scan32' else [ctypes.c_uint64]*4);oracle.restype=(ctypes.c_uint32 if fn=='scan32' else ctypes.c_uint64)
        native=[oracle(*c) for c in xs]
        r=dict(opt=opt,fn=fn,original_c_equal=sum(a==b for a,b in zip(native,ys)),cases=len(xs))
        try:
            _,crate=lift_dropin_binary((p/f'scan_{opt}.o').read_bytes(),fn_filter=[fn])
            r['lift']='OK'
            r['operations']=[m.kind.name for mod in crate.modules for f in mod.functions for m in f.microops]
            results=[]
            for c,e in zip(xs,ys):
                out=p/'rematerialized'
                try:
                    out.write_bytes(materialize_crate_to_elf64(crate,fn,list(c)));out.chmod(0o700)
                    t=subprocess.run([str(out)],timeout=2,capture_output=True)
                    value=struct.unpack('<Q',t.stdout)[0] if len(t.stdout)==8 else None
                    results.append(dict(args=c,expected=e,value=value,exit=t.returncode,correct=(value==e and t.returncode==0)))
                except Exception as exc:
                    r['materialization_error']=f'{type(exc).__name__}: {exc}'
                    break
            r['materialized_cases']=len(results);r['materialized_equal']=sum(x['correct'] for x in results);r['detail']=results
        except Exception as exc:r['lift']=f'{type(exc).__name__}: {exc}'
        print(json.dumps(r),flush=True)
