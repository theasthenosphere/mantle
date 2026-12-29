import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle)
for f in ('transpose.sigil','oracle.py'):shutil.copyfile(h/f,w/f)
subprocess.run([sys.executable,str(repo/'tools/anvil_compile.py'),str(w/'transpose.sigil'),'--compiler',str(repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'),'-o',str(w/'transpose'),'--force'],check=True)
with (w/'actual.txt').open('wb') as out:subprocess.run([str(w/'transpose')],stdout=out,check=True)
x=subprocess.run([sys.executable,str(w/'oracle.py')],capture_output=True,text=True,check=True)
assert '36/36 digests exact; 437040 individual' in x.stdout,x.stdout
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=437040,cases=36,receipt=x.stdout),indent=2))
