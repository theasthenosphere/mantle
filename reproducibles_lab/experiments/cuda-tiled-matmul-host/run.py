import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle)
for f in ('tile.sigil','oracle.c','check.py','cases.json'):shutil.copyfile(h/f,w/f)
subprocess.run([sys.executable,str(repo/'tools/anvil_compile.py'),str(w/'tile.sigil'),'--compiler',str(repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'),'-o',str(w/'tile-native'),'--force'],check=True)
subprocess.run(['gcc','-O2','-ffp-contract=off',str(w/'oracle.c'),'-o',str(w/'oracle')],check=True)
x=subprocess.run([sys.executable,str(w/'check.py')],capture_output=True,text=True,check=True)
expected='cases=48 aligned=24 ragged=24 output_cells=56508 value_and_write_checks=113016'
assert expected in x.stdout and 'mismatches=0' in x.stdout,x.stdout
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=113016,cases=48,output_cells=56508,receipt=x.stdout),indent=2))
