import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
for f in ('tinyexpr.c','tinyexpr.h','smoke.c'):shutil.copyfile(h/f,w/f)
for f in ('unchanged','native-best'):shutil.copytree(h/f,w/f)
subprocess.run(['gcc','-shared','-fPIC','-O2',str(w/'tinyexpr.c'),'-o',str(w/'libtinyexpr.so'),'-lm'],check=True)
out={}
for name in ('unchanged','native-best'):
 subprocess.run([sys.executable,str(w/name/'differential.py'),str(seed)],check=True)
 rows=json.loads((w/name/'differential.json').read_text());assert len(rows)==826 and all(x['equal'] for x in rows);out[name]=rows
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=1652,distinct_expression_cases=826,source_variants=2,rows=out),indent=2))
