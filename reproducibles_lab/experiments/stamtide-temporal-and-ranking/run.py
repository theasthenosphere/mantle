import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
def run(name,rc,expected=None):
 f=w/(name+'.ub');shutil.copyfile(h/f.name,f);exe=f.with_suffix('.elf')
 subprocess.run([str(seed),str(f),str(exe)],capture_output=True,check=True,timeout=90)
 x=subprocess.run([str(exe)],capture_output=True,text=True,timeout=30)
 assert x.returncode==rc,(name,x.returncode,x.stderr)
 if expected is not None:assert x.stdout==expected,(name,x.stdout)
 return x.stdout
old=run('old-contract',0,'0\n');new=run('new-contract',0,'0\n');cross=run('new-oracle-old-contract',1,'8\n')
retrieval=run('retrieval',0,'2\n1\n');supersession=run('supersession_transition',0,'1\n2\n1\n')
front=run('frontmatter_cases',0,'0\n')
r=run('retrieval384',0);(w/'retrieval384.run.log').write_text(r)
shutil.copyfile(h/'retrieval384_oracle.py',w/'retrieval384_oracle.py')
subprocess.run([sys.executable,str(w/'retrieval384_oracle.py'),str(w/'retrieval384.run.log')],cwd=w,check=True)
rows=json.loads((w/'retrieval384-results.json').read_text());assert len(rows)==80 and all(x['rank_match'] and x['abs_error']<2e-6 for x in rows)
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=866,old_temporal_assertions=256,new_temporal_assertions=256,cross_contract_comparisons=256,expected_cross_mismatches=8,frontmatter_cases=16,retrieval=2,rank_rows=rows),indent=2))
