import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent
for f in ('check.py','fixture.c'):shutil.copyfile(h/f,w/f)
subprocess.run([sys.executable,str(w/'check.py'),a.mantle],check=True)
d=json.loads((w/'result.json').read_text())
assert d['exact']==d['total']==32
assert len(d['fixtures'])==32 and all(x['equal'] for x in d['fixtures'])
for fmt in ('elf64','pe32plus'):assert sum(x['format']==fmt for x in d['fixtures'])==16
d.update(status='pass',checks=32)
pathlib.Path(a.receipt).write_text(json.dumps(d,indent=2))
