import argparse,json,pathlib,subprocess,shutil,resource
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
shutil.copytree(h/'probes',w/'probes');(w/'sample.txt').write_text('abc');rows=[]
for exp in json.loads((h/'expected.json').read_text()):
 f=w/'probes'/(exp['name']+'.ub');exe=f.with_suffix('.elf');c=subprocess.run([str(seed),str(f),str(exe)],capture_output=True,text=True,timeout=60,cwd=w)
 assert c.returncode==exp['compile_rc'],(exp['name'],c.returncode,c.stderr)
 r=None
 if c.returncode==0:
  r=subprocess.run([str(exe)],capture_output=True,text=True,timeout=10,cwd=w)
  assert (r.returncode,r.stdout,r.stderr)==(exp['run_rc'],exp['stdout'],exp['stderr']),(exp,r.returncode,r.stdout,r.stderr)
 rows.append(dict(name=exp['name'],compile_rc=c.returncode,run_rc=None if r is None else r.returncode,stdout=None if r is None else r.stdout))
assert len(rows)==31
shutil.copyfile(h/'layout.c',w/'layout.c')
subprocess.run(['gcc','-std=c11',str(w/'layout.c'),'-o',str(w/'layout')],check=True)
c=subprocess.check_output([str(w/'layout')],text=True);assert c.strip()=='4 8 12 4',c
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=32,native_probes=rows,c_layout=c),indent=2))
