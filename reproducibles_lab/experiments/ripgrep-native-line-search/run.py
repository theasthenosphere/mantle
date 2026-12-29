import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
v=subprocess.check_output(['rg','--version'],text=True);assert v.splitlines()[0]=='ripgrep 15.2.0 (rev e89fff89ac)',v
for f in ('rg_native_fixed.ub','rg_native_cap.ub','differential.py'):shutil.copyfile(h/f,w/f)
for name in ('rg_native_fixed','rg_native_cap'):subprocess.run([str(seed),str(w/(name+'.ub')),str(w/(name+'.elf'))],check=True)
subprocess.run([sys.executable,str(w/'differential.py')],cwd=w,check=True)
s=json.loads((w/'summary.json').read_text());assert s=={'fixed':{'n':261,'matches':261,'failures':0},'regex':{'n':348,'matches':194,'failures':154}},s
rows=json.loads((w/'differential-results.json').read_text());assert len(rows)==609
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=609,description='Expected historical partial result reproduced; not 609 passing searches.',summary=s,rows=rows),indent=2))
