import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
for name in ('port','jsmn'):shutil.copytree(h/name,w/name)
subprocess.run([sys.executable,str(w/'port/run.py'),str(seed)],check=True)
rows=json.loads((w/'port/run/result.json').read_text())
assert len(rows)==2184 and all(x['equal'] for x in rows)
assert len({(x['mode'],x['case']) for x in rows})==2184
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=2184,modes=4,cases_per_mode=546,rows=rows),indent=2))
