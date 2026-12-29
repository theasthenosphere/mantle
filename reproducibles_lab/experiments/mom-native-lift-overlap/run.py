import argparse,json,pathlib,subprocess,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent
for f in ('scalar.ub','fp.ub','compiled_kernels.c','probe_overlap.py','rerun.sh'):shutil.copyfile(h/f,w/f)
subprocess.run(['bash',str(w/'rerun.sh'),a.mantle],check=True)
rows=[json.loads(l) for l in (w/'overlap-results.jsonl').read_text().splitlines()];assert len(rows)==13
assert [x['native_value'] for x in rows if 'native_value' in x]==[42,42]
assert [x['entry'] for x in rows if x.get('materialize')=='OK']==['qdot','qdot']
assert any(x['entry']=='mypid' and 'unsupported MicroopKind SYSCALL' in x['materialize'] for x in rows)
assert len([x for x in rows if x['lift']!='OK'])==10
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=13,description='Historical coverage boundaries reproduced',rows=rows),indent=2))
