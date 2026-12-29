import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
for f in ('test.py','inih.ub','ini.c','ini.h','oracle.c'):shutil.copyfile(h/f,w/f)
subprocess.run([sys.executable,str(w/'test.py'),str(seed)],check=True)
rows=json.loads((w/'results.json').read_text())
assert len(rows)==3800 and all(x['match'] and 'timeout' not in x['oracle'] and 'timeout' not in x['native'] for x in rows)
assert len({(x['mode'],x['case']) for x in rows})==3800
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=3800,modes=8,cases_per_mode=475,rows=rows),indent=2))
