import argparse,json,pathlib,subprocess,shutil,itertools
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent
for f in ('diff.py','rerun.sh','declared.ub','bounds.ub'):shutil.copyfile(h/f,w/f)
shutil.copytree(h/'bridge',w/'bridge')
subprocess.run(['bash',str(w/'bridge/rerun.sh'),a.mantle],check=True)
subprocess.run(['bash',str(w/'rerun.sh'),a.mantle,str(w/'bridge')],check=True)
rows=json.loads((w/'body-stats.json').read_text());assert len(rows)==9
for x in rows:
 if x['fn']=='scan32':expected=sum([4294967295,1,2,4294967295])&0xffffffff
 else:expected=sum((v&65535)<<(16*i) for i,v in enumerate(itertools.accumulate([65535,1,2,65535])))
 assert x['raw_return']==expected,x
 assert min(x['gcc_bytes'],x['mantle_bytes'],x['mom_body_bytes'])>0
assert 'index out of bounds' in (w/'bounds.stderr').read_text()
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=11,description='Static sizes, not performance',gcc_version=subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],rows=rows),indent=2))
