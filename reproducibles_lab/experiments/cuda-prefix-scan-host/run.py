import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle)
for f in ('scan.sigil','oracle.py','scan_gold.cpp','scan_common.h'):shutil.copyfile(h/f,w/f)
subprocess.run([sys.executable,str(repo/'tools/anvil_compile.py'),str(w/'scan.sigil'),'--compiler',str(repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'),'-o',str(w/'scan'),'--force'],check=True)
with (w/'actual.txt').open('wb') as out:subprocess.run([str(w/'scan')],stdout=out,check=True)
subprocess.run(['g++','-O2','-shared','-fPIC',str(w/'scan_gold.cpp'),'-o',str(w/'gold.so')],check=True)
x=subprocess.run([sys.executable,str(w/'oracle.py'),str(w/'gold.so')],capture_output=True,text=True,check=True)
assert '85/85 exact' in x.stdout and '2,979,840 individual' in x.stdout,x.stdout
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=2979840,cases=85,receipt=x.stdout),indent=2))
