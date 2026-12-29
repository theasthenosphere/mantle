import argparse,json,pathlib,subprocess,sys,shutil,hashlib
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
for f in ('utf8.h','unicode.ub','oracle.c','cases.py','string_surface.py'):shutil.copyfile(h/f,w/f)
subprocess.run([sys.executable,str(w/'cases.py')],check=True)
subprocess.run(['cc','-O2','-Wall','-Wextra','-Werror',str(w/'oracle.c'),'-o',str(w/'oracle')],check=True)
subprocess.run([str(seed),str(w/'unicode.ub'),str(w/'native')],check=True)
c=subprocess.run([str(w/'oracle')],capture_output=True,check=True);n=subprocess.run([str(w/'native')],capture_output=True,check=True)
assert c.stdout==n.stdout
rows=n.stdout.splitlines();assert len(rows)==18326 and len(json.loads((w/'cases.json').read_text()))==410
fields=sum(len(line.split())-1 for line in rows)
subprocess.run([sys.executable,str(w/'string_surface.py'),str(seed)],check=True)
s=json.loads((w/'surface-results.json').read_text());assert len(s)==49 and sum(x['pass'] for x in s)==13
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=len(rows)+len(s),paired_inputs=410,exact_output_rows=len(rows),native_output_sha256=hashlib.sha256(n.stdout).hexdigest(),historical_probes=s),indent=2))
