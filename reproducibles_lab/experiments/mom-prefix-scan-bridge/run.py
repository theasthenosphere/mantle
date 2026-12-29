import argparse,json,os,pathlib,shutil,subprocess
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work); here=pathlib.Path(__file__).parent
for f in ('scan.c','scan_body.ub','bridge.py','rerun.sh'):shutil.copyfile(here/f,w/f)
# Python assertions remain enabled; archived script's return code is insufficient by itself.
env=dict(os.environ);env.pop('PYTHONOPTIMIZE',None)
subprocess.run(['bash',str(w/'rerun.sh'),a.mantle],check=True,env=env)
rows=[json.loads(x) for x in (w/'results.jsonl').read_text().splitlines()]
assert len(rows)==9
assert {(r['opt'],r['fn']) for r in rows}=={(o,f) for o in ('O0','O1','O2') for f in ('scan4','scan4_scalar','scan32')}
for r in rows:
    expected=128 if r['fn']=='scan32' else 32
    assert r['cases']==r['original_c_equal']==r['materialized_cases']==r['materialized_equal']==expected and r['lift']=='OK'
    assert len(r['detail'])==expected and all(x['correct'] for x in r['detail'])
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=192+576+576,native_mantle_checks=192,original_c_cases=576,native_mom_cases=576,rows=rows),indent=2))
