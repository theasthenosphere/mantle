import argparse,json,pathlib,subprocess,sys,shutil,os
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
for f in ('kernels.sigil','kernels.c','kernels.rs','harness.c','bench.py'):shutil.copyfile(h/f,w/f)
def cmd(*args):subprocess.run(list(map(str,args)),cwd=w,check=True)
def out(*args):return subprocess.check_output(list(map(str,args)),cwd=w,text=True)
assert out('gcc','-dumpfullversion').strip()=='14.2.0' and out('g++','-dumpfullversion').strip()=='14.2.0'
assert out('rustc','--version').startswith('rustc 1.85.0 (4d91de4e4')
cmd(seed,'kernels.sigil','mantle.o');cmd('objcopy','--redefine-sym','main=mantle_main','mantle.o','mantle_link.o')
cmd('gcc','-O2','-c','harness.c','-o','harness.o')
cmd('gcc','-no-pie','harness.o','mantle_link.o','-o','mantle_link.bin')
names=['mantle_link']
for mode in ('0','2','3','s'):
 for lang,compiler in [('c','gcc'),('cpp','g++')]:
  n=f'{lang}_O{mode}';cmd(compiler,'-O'+mode,'-c','kernels.c','-o',n+'.o');cmd('gcc','-no-pie','harness.o',n+'.o','-o',n+'.bin');names.append(n)
 n=f'rust_O{mode}'
 common=['rustc','--crate-name','mantle_lab_kernels','--edition=2021','-C','opt-level='+mode,'-C','overflow-checks=off','-C','panic=abort','kernels.rs']
 cmd(*common,'--crate-type','lib','--emit=obj','-o',n+'.o')
 cmd(*common,'--crate-type','staticlib','-o',n+'.a')
 cmd('gcc','-no-pie','harness.o',n+'.a','-ldl','-lpthread','-lm','-o',n+'.bin');names.append(n)
mask=(1<<64)-1
def expected(i):
 a=i-63;b=i%17-8 or 1;u=mask-i*100000027;n=i%31
 acc=sum(j*24+b for j in range(n));poly=sum((j*4+1)*(j*2+3) for j in range(n))
 cls=int(a<b)+(4 if a==b else 8)+16*int(a>0 and b<0)+32*int(a&1!=0)+64*int(a>=0 or b==0)
 q=(abs(a)//abs(b))*(-1 if (a<0)!=(b<0) else 1);x=u
 for j in range(n):x=(x*1664525+1013904223)&mask;x^=x>>13
 return [acc,poly,cls,max(-5,min(a,5)),abs(a-b),q,a-q*b,u//(b+10),u%(b+10),x]
fns={'compute_kernel','dot_poly','classify','clamp','absdiff','div_s','rem_s','div_u','rem_u','lcg'}
rows=[];ref=None
for n in names:
 sizes={}
 for line in out('nm','-S',n+'.o').splitlines():
  a0=line.split()
  if len(a0)==4 and a0[-1] in fns:sizes[a0[-1]]=int(a0[1],16)
 assert set(sizes)==fns,(n,sizes)
 v=[];t={}
 for line in out(w/(n+'.bin'),'10000').splitlines():
  parts=line.split()
  if parts[0]=='V':v.append(list(map(int,parts[1:])))
  elif parts[0]=='T':t[parts[1]]=int(parts[3])
 assert v==[expected(i) for i in range(128)],n
 if ref is None:ref=t
 assert t==ref,(n,t,ref)
 rows.append(dict(configuration=n,functions=sizes,total_function_bytes=sum(sizes.values()),scalar_checks=1280,workload_checksums=t))
 assert len(t)==5
receipt=dict(status="pass",checks=16640,unique_value_coordinates=1280,configurations=rows)
if os.environ.get("MANTLE_LAB_BENCHMARK")=="1":
    cmd(sys.executable,"bench.py",*names)
    receipt["timing"]=json.loads((w/("bench_"+"_".join(names)+".json")).read_text())
pathlib.Path(a.receipt).write_text(json.dumps(receipt,indent=2))
