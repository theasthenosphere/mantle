import argparse,collections,json,pathlib,re,subprocess,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
shutil.copytree(h/'generated',w/'generated');src=sorted((w/'generated').glob('*.ub'));assert len(src)==122
counts=collections.Counter();rows=[]
for f in src:
 s=f.read_text()
 if f.name.startswith('cases_'): kind='session';n=len(re.findall(r'fn case_\d+\(',s))
 elif f.name.startswith('text_'):kind='text';n=len(re.findall(r'fn textcase_\d+\(',s))
 elif f.name.startswith('loop_'):kind='loop';n=len(re.findall(r'fn lc_\d+\(',s))
 elif f.name.startswith('wild_'):kind='wild';n=len(re.findall(r'let s_\d+:Vec<u16>',s))
 elif f.name=='reach.ub':kind='reach';n=len(re.findall(r'if reach\(',s))
 elif f.name=='utf8_native.ub':kind='utf8';n=len(re.findall(r'fn utfcase_\d+\(',s))
 else:raise ValueError(f)
 assert n>0;counts[kind]+=n
 exe=f.with_suffix('.elf')
 c=subprocess.run([str(seed),str(f),str(exe)],capture_output=True,timeout=90)
 assert c.returncode==0,(f.name,c.stderr.decode(errors='replace')[-2000:])
 r=subprocess.run([str(exe)],capture_output=True,timeout=15)
 assert r.returncode==0 and not r.stdout,(f.name,r.returncode,r.stdout[:2000],r.stderr[:2000])
 rows.append(dict(group=f.name,cases=n,compiler=c.returncode,native=r.returncode))
 print(f.name,n,'ok',flush=True)
assert counts==dict(session=450,text=672,loop=135,wild=2353,reach=12,utf8=10),counts
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=sum(counts.values()),groups=len(rows),categories=counts,rows=rows),indent=2))
