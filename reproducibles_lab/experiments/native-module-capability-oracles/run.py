import argparse,json,pathlib,subprocess,sys
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed';logs={}
for f,expected in [('test_native_modules.py','Passed 57 native oracle cases plus 6 legacy SHA3 regressions'),('test_north_star_modules.py','Passed 56 north-star capability oracle cases'),('test_north_star_extensions.py','Passed 16 north-star extension cases')]:
 r=subprocess.run([sys.executable,str(repo/'tools'/f),'--compiler',str(seed)],capture_output=True,text=True,check=True);assert expected in r.stdout,r.stdout;logs[f]=r.stdout+r.stderr
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=135,logs=logs),indent=2))
