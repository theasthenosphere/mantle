import argparse,json,pathlib,subprocess,shutil,resource
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
shutil.copytree(h/'probes',w/'probes');rows=[]
for exp in json.loads((h/'expected.json').read_text()):
 f=w/'probes'/exp['name'];exe=f.with_suffix('.elf')
 c=subprocess.run([str(seed),str(f),str(exe)],capture_output=True,text=True,timeout=60)
 assert c.returncode==exp['compile_rc'],(exp['name'],c.returncode,c.stderr)
 r=None
 if c.returncode==0:
  r=subprocess.run([str(exe)],capture_output=True,text=True,timeout=5)
  assert r.returncode==exp['run_rc'] and r.stdout+r.stderr==exp['output'],(exp['name'],r.returncode,r.stdout+r.stderr,exp)
 else:assert not exe.exists() or exe.stat().st_size==0
 rows.append(dict(name=exp['name'],compile_rc=c.returncode,run_rc=None if r is None else r.returncode,output=None if r is None else r.stdout+r.stderr))
assert len(rows)==25
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=25,rows=rows),indent=2))
