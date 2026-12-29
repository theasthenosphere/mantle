import json,subprocess,struct,sys
from pathlib import Path
from ubeloer_primitives.self_compiler.mom.dropin_runner import lift_dropin_binary,run_dropin_crate
from ubeloer_primitives.self_compiler.mom.native_materialize import materialize_crate_to_elf64
root=Path(__file__).parent
full=root/'inference-linux'
panels=[(root/'scalar','qdot',[1,2,3,4,4,7]),(root/'fp','fdot',[2,3,6,6]),(full,None,[]),(full,'main',[]),(full,'native_inference::infer_dense',[]),(full,'native_inference::infer_q8_0_vec_dot',[]),(full,'__ubeloer_fmaddsd',[]),(full,'__ubeloer_vpmaddwd',[]),(full,'__ubeloer_syscall0',[]),(root/'compiled_kernels.o','qdot',[1,2,3,4,4,7]),(root/'compiled_kernels.o','fdot',[2,3,6,6]),(root/'compiled_kernels.o','mypid',[])]
for i,(p,fn,args) in enumerate(panels):
 r=dict(path=p.name,entry=fn or '<all>',args=args)
 try:
  _,crate=lift_dropin_binary(p.read_bytes(),fn_filter=[fn] if fn else None)
  r['lift']='OK'; r['operations']=[m.kind.name for mod in crate.modules for f in mod.functions for m in f.microops][:100]
  try:
   result=materialize_crate_to_elf64(crate,fn or 'main',args)
   r['materialize']='OK'; out=root/f'materialized_{i}'; out.write_bytes(result); out.chmod(0o700)
   # Execute only the pure integer trusted fixture (no host syscalls/FP unsupported or untrusted programs).
   if fn=='qdot':
    proc=subprocess.run([str(out)],capture_output=True,timeout=10)
    r['native_exit']=proc.returncode;r['native_value']=struct.unpack('<Q',proc.stdout)[0] if len(proc.stdout)==8 else None
  except Exception as exc: r['materialize']=f'{type(exc).__name__}: {exc}'
 except Exception as exc: r['lift']=f'{type(exc).__name__}: {exc}'
 print(json.dumps(r))

try:
 _,crate=lift_dropin_binary((root/'fp').read_bytes(),fn_filter=['fdot','__ubeloer_fmul','__ubeloer_fadd'])
 print(json.dumps(dict(path='fp',entry='fdot+fmul+fadd',lift='OK')))
except Exception as e: print(json.dumps(dict(path='fp',entry='fdot+fmul+fadd',lift=f'{type(e).__name__}: {e}')))
