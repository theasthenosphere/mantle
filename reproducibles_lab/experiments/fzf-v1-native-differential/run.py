import argparse,json,pathlib,subprocess,sys,shutil,os,hashlib,tarfile
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
source=pathlib.Path(os.environ['MANTLE_LAB_INPUT_FZF_SOURCE'])
assert subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip()=='9438a918fbdefe05b1ead1fcfe598d906c3011f1'
assert not subprocess.check_output(['git','-C',str(source),'status','--porcelain','--untracked-files=all'],text=True).strip()
assert subprocess.check_output(['go','version'],text=True).strip()=='go version go1.27.5 linux/amd64'
# Copy tracked public source only, no .git or personal files.
archive=w/'fzf.tar'
with archive.open('wb') as f:subprocess.run(['git','-C',str(source),'archive','HEAD'],stdout=f,check=True)
root=w/'fzf';root.mkdir()
with tarfile.open(archive) as t:t.extractall(root,filter='data')
port=root/'port';port.mkdir();shutil.copytree(h/'cmd/cairn-oracle',root/'cmd/cairn-oracle')
for f in ('fuzzy_v1.ub','test.py','rank_test.py'):shutil.copyfile(h/'port'/f,port/f)
env=dict(os.environ,GOTOOLCHAIN='local',GOPATH=str(w/'gopath'),GOCACHE=str(w/'gocache'),GOPROXY='https://proxy.golang.org',GOSUMDB='sum.golang.org',GOPRIVATE='',GONOPROXY='',GONOSUMDB='')
for pkg,exe in [('./cmd/cairn-oracle','oracle'),('.','fzf')]:subprocess.run(['go','build','-buildvcs=false','-o',str(port/exe),pkg],cwd=root,env=env,check=True,timeout=300)
subprocess.run([str(port/'oracle'),'table'],cwd=port,check=True)
tab=port/'unicode.bin';assert tab.stat().st_size==49792 and hashlib.sha256(tab.read_bytes()).hexdigest()=='dff8e19c9a3a3b98ee314ca6b52fd9772056e52c4dd8b45e5d188b4689bb97e0'
subprocess.run([sys.executable,str(port/'test.py'),str(seed)],cwd=port,check=True)
subprocess.run([sys.executable,str(port/'rank_test.py')],cwd=port,check=True)
raw=json.loads((port/'results.json').read_text());rank=json.loads((port/'rank-results.json').read_text())
assert len(raw)==2208 and all(x['match'] and 'timeout' not in x['oracle'] and 'timeout' not in x['native'] for x in raw)
assert len(rank)==96 and all(x['match'] for x in rank)
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=2304,raw_matches=2208,rank_matches=96,raw=raw,rank=rank),indent=2))
