import argparse,json,pathlib,subprocess,sys,os
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed';corpus=repo/'ubeloer_primitives/self_compiler/bootstrap/tests/selfhost_corpus'
env=dict(os.environ,TMPDIR=str(w),PYTHONDONTWRITEBYTECODE='1');logs={}
for name,cmd,expected in [('corpus',['bash',str(corpus/'run_corpus.sh'),str(seed),str(w/'corpus')],'PROGS=1627  TOTAL-DIFFS=0'),('reject',['bash',str(corpus/'run_reject.sh'),str(seed)],'enforced-reject 182 pass / 0 fail'),('closed_loop',[sys.executable,str(repo/'tools/test_opt_closed_loop.py'),'--compiler',str(seed),'--ext','.sigil'],'SUMMARY: programs=25 cases=950')]:
 r=subprocess.run(cmd,cwd=w,env=env,capture_output=True,text=True,check=True);assert expected in r.stdout,r.stdout[-1500:]
 if name=='closed_loop':assert 'status=PASS' in r.stdout
 logs[name]=r.stdout
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=2759,logs=logs,category='verification appendix, not capability count'),indent=2))
