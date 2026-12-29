import argparse,json,pathlib,subprocess,sys,os
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
env=dict(os.environ,PYTHONPATH=str(repo/'tools')+':'+str(repo),UBELOER_TEST_COMPILER=str(seed),PYTHONDONTWRITEBYTECODE='1')
r=subprocess.run([sys.executable,'-m','unittest','-v','test_reference_alias_escape','test_reference_projection_escape'],cwd=repo,env=env,capture_output=True,text=True,check=True)
s=r.stdout+r.stderr;assert 'Ran 5 tests' in s and 'OK' in s and 'skipped' not in s.lower(),s
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=5,log=s,category='verification appendix'),indent=2))
