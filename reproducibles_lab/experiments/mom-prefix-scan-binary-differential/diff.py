import json, pathlib, re, struct, subprocess, collections, os
from ubeloer_primitives.self_compiler.mom.dropin_runner import lift_dropin_binary
from ubeloer_primitives.self_compiler.mom.native_materialize import materialize_crate_to_elf64,_emit_start_harness
p=pathlib.Path(__file__).parent
b=pathlib.Path(os.environ['BRIDGE_ROOT'])
rows=[]
for opt in ('O0','O1','O2'):
 for fn in ('scan4','scan4_scalar','scan32'):
  args=[65535,1,2,65535] if fn!='scan32' else [4294967295,1,2,4294967295,3]
  _,crate=lift_dropin_binary((b/f'scan_{opt}.o').read_bytes(), fn_filter=[fn])
  elf=materialize_crate_to_elf64(crate,fn,args)
  e_entry=struct.unpack_from('<Q',elf,24)[0]; start_off=e_entry-0x10000000
  stub,call_rel_pos=_emit_start_harness(crate.target,args)
  bodyoff=start_off+((len(stub)+15)//16)*16
  stem=p/f'{opt}-{fn}'
  stem.with_suffix('.elf').write_bytes(elf);stem.with_suffix('.elf').chmod(0o700)
  stem.with_suffix('.body').write_bytes(elf[bodyoff:])
  stem.with_suffix('.stub').write_bytes(elf[start_off:bodyoff])
  def dis(cmd): return subprocess.check_output(cmd,text=True)
  def parse(ins):
   lines=[x for x in ins.splitlines() if re.match(r'^\s+[0-9a-f]+:\s+[0-9a-f]{2} ',x)]
   return len(lines),dict(collections.Counter(x.split('\t')[-1].strip().split()[0] for x in lines if x.split('\t')[-1].strip()))
  momdis=dis(['objdump','-D','-w','-b','binary','-m','i386:x86-64',f'--adjust-vma={0x10000000+bodyoff}',str(stem.with_suffix('.body'))])
  origdis=dis(['objdump','-d','-w',f'--disassemble={fn}',str(b/f'scan_{opt}.o')])
  nd=dis(['objdump','-d','-w',f'--disassemble={fn}',str(b/'scan_mantle')])
  (stem.with_suffix('.mom.txt')).write_text(momdis)
  (stem.with_suffix('.gcc.txt')).write_text(origdis)
  (stem.with_suffix('.stub.txt')).write_text(dis(['objdump','-D','-w','-b','binary','-m','i386:x86-64',f'--adjust-vma={e_entry}',str(stem.with_suffix('.stub'))]))
  (stem.with_suffix('.readelf.txt')).write_text(dis(['readelf','-aW',str(stem.with_suffix('.elf'))]))
  (p/f'{fn}.mantle.txt').write_text(nd)
  nsym=dis(['readelf','-sW',str(b/'scan_mantle')]);gsym=dis(['readelf','-sW',str(b/f'scan_{opt}.o')])
  def sym_size(s): return int(next(x.split()[2] for x in s.splitlines() if x.split() and x.split()[-1]==fn))
  # O0/O1/O2 original disassemblies may contain alignment padding after declared symbol.
  origsize=sym_size(gsym); nativesize=sym_size(nsym)
  origstart=int(next(x.split()[1] for x in gsym.splitlines() if x.split() and x.split()[-1]==fn),16)
  origdis='\n'.join(x for x in origdis.splitlines() if not re.match(r'^\s+[0-9a-f]+:',x) or int(x.split(':')[0],16)<origstart+origsize)
  val=subprocess.check_output([str(stem.with_suffix('.elf'))]);out=struct.unpack('<Q',val)[0]
  r=dict(opt=opt,fn=fn,gcc_bytes=origsize,gcc_insns=parse(origdis)[0],mantle_bytes=nativesize,mantle_insns=parse(nd)[0],mom_body_bytes=len(elf)-bodyoff,mom_body_insns=parse(momdis)[0],mom_stub_bytes=bodyoff-start_off,mom_elf_bytes=len(elf),raw_return=out,mom_mnemonics=parse(momdis)[1])
  rows.append(r); print(json.dumps(r))
(p/'body-stats.json').write_text(json.dumps(rows,indent=2))
