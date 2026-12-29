#!/usr/bin/env python3
"""Discover independently versioned experiment manifests; never execute implicitly."""
import argparse, json, pathlib, re, subprocess, sys, os, shutil, tempfile, hashlib, importlib.util, datetime
ROOT=pathlib.Path(__file__).resolve().parent
EXP=ROOT/'experiments'
ID=re.compile(r'^[a-z0-9][a-z0-9-]*$')
STATES={'runnable','blocked','historical','draft'}
REQUIRED={'schema','id','title','category','claim','limits','status','mantle','dependencies','expected','provenance'}
def catalog():
    modules={}
    for p in sorted(EXP.glob('*/manifest.json')):
        d=json.loads(p.read_text())
        if not isinstance(d,dict): raise ValueError(f'{p.parent.name}: manifest must be an object')
        if REQUIRED-d.keys(): raise ValueError(f'{p.name}: missing {sorted(REQUIRED-d.keys())}')
        if d['schema']!=1 or d['id']!=p.parent.name or not ID.fullmatch(d['id']): raise ValueError(f'invalid module id: {p.parent.name}')
        if d['id'] in modules or d['status'] not in STATES: raise ValueError(f'invalid status or duplicate: {d["id"]}')
        if not all(isinstance(d[k],str) and d[k].strip() for k in ('title','category','claim','limits','expected')): raise ValueError(f'{d["id"]}: empty/invalid descriptive field')
        if not isinstance(d['mantle'],dict) or not isinstance(d['dependencies'],list) or not all(isinstance(t,str) and t for t in d['dependencies']) or not isinstance(d['provenance'],list): raise ValueError(f'{d["id"]}: invalid field type')
        if not isinstance(d.get('inputs',{}),dict) or not all(re.fullmatch(r'[a-z][a-z0-9_]*',k) and isinstance(v,str) for k,v in d.get('inputs',{}).items()): raise ValueError(f'{d["id"]}: invalid named inputs')
        if not isinstance(d.get('python_packages',[]),list) or not all(isinstance(v,str) and v for v in d.get('python_packages',[])): raise ValueError(f'{d["id"]}: invalid Python packages')
        if d['status']=='runnable':
            if type(d.get('expected_checks')) is not int or d['expected_checks']<=0: raise ValueError(f'{d["id"]}: positive exact expected_checks required')
            if not isinstance(d['mantle'].get('seed_path'),str): raise ValueError(f'{d["id"]}: seed path required')
            if not re.fullmatch('[0-9a-f]{40}',d['mantle'].get('commit','')): raise ValueError(f'{d["id"]}: full commit required')
            if not re.fullmatch('[0-9a-f]{64}',d['mantle'].get('seed_sha256','')): raise ValueError(f'{d["id"]}: seed hash required')
            runner=p.parent/'run.py'
            if not runner.is_file() or runner.is_symlink(): raise ValueError(f'{d["id"]}: missing regular runner')
        modules[d['id']]=(d,p.parent)
    return modules
def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def run(d,p,args):
    if d['status']!='runnable': print(f'NOT RUN: {d["status"]}: {d["limits"]}',file=sys.stderr); return 3
    missing=[x for x in d['dependencies'] if shutil.which(x) is None]+['Python package '+x for x in d.get('python_packages',[]) if importlib.util.find_spec(x) is None]
    if missing: print('Missing tools: '+', '.join(missing),file=sys.stderr);return 4
    if not args.mantle: print('--mantle checkout required',file=sys.stderr);return 4
    inputs={}
    declared=d.get('inputs',{})
    for spec in args.input:
        name,sep,value=spec.partition('=')
        if not sep or name not in declared or name in inputs: print('Invalid or duplicate input: '+name,file=sys.stderr);return 4
        path=pathlib.Path(value).resolve()
        if not path.exists(): print('Missing input: '+name,file=sys.stderr);return 4
        inputs[name]=str(path)
    if set(inputs)!=set(declared): print('Provide --input name=path for: '+', '.join(sorted(set(declared)-set(inputs))),file=sys.stderr);return 4
    checkout=pathlib.Path(args.mantle).resolve()
    if not checkout.is_dir():print('Not a checkout',file=sys.stderr);return 4
    try:
        actual=subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD'],text=True,stderr=subprocess.DEVNULL).strip()
        if actual!=d['mantle']['commit']: raise ValueError(f'Expected {d["mantle"]["commit"]}, got {actual}')
        if subprocess.check_output(['git','-C',str(checkout),'status','--porcelain','--untracked-files=all'],text=True).strip(): raise ValueError('Source must be a clean checkout')
        seed=(checkout/d['mantle']['seed_path']).resolve()
        if not seed.is_relative_to(checkout) or digest(seed)!=d['mantle']['seed_sha256']: raise ValueError('Seed hash mismatch')
    except (OSError,subprocess.CalledProcessError,ValueError) as e: print(f'Pin verification failed: {e}',file=sys.stderr);return 4
    with tempfile.TemporaryDirectory(prefix='mantle-lab-') as w:
        path=pathlib.Path(w)
        receipt=path/'receipt.json'
        cmd=[sys.executable,str(p/'run.py'),'--mantle',str(checkout),'--work',w,'--receipt',str(receipt)]
        env=dict(os.environ)
        for k in ("PYTHONOPTIMIZE","PYTHONHOME","PYTHONPATH","PYTHONSTARTUP"): env.pop(k,None)
        env["PYTHONDONTWRITEBYTECODE"]="1"
        for name,value in inputs.items(): env["MANTLE_LAB_INPUT_"+name.upper()]=value
        try: r=subprocess.run(cmd,cwd=w,timeout=args.timeout,env=env)
        except subprocess.TimeoutExpired: print('TIMEOUT',file=sys.stderr);return 5
        if r.returncode: return r.returncode
        if not receipt.is_file():print('No receipt',file=sys.stderr);return 5
        data=json.loads(receipt.read_text())
        if not isinstance(data,dict) or data.get('status')!='pass' or type(data.get('checks')) is not int or data['checks']!=d['expected_checks']: print('Receipt does not establish success',file=sys.stderr);return 5
        print(json.dumps(data,indent=2))
        if args.receipt: pathlib.Path(args.receipt).write_text(json.dumps(data,indent=2)+'\n')
        if args.record:
            # Compact append-only public-safe result; keep raw receipt separately.
            stamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            raw=json.dumps(data,sort_keys=True,separators=(",",":")).encode()
            fingerprint=hashlib.sha256(raw).hexdigest()
            resultdir=ROOT/'results'/d['id'];resultdir.mkdir(parents=True,exist_ok=True)
            entry=dict(schema=1,id=d['id'],recorded_at=stamp,commit=d['mantle']['commit'],seed_sha256=d['mantle']['seed_sha256'],status="expected-outcome-reproduced",observations=data['checks'],unit=d['expected'],receipt_canonical_sha256=fingerprint)
            rec=resultdir/(stamp+"-"+fingerprint[:12]+".json")
            if not rec.exists(): rec.write_text(json.dumps(entry,indent=2)+'\n')
            print("Recorded",rec.relative_to(ROOT))
    return 0
def main():
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest='command',required=True)
    sub.add_parser('list');sub.add_parser('index');sub.add_parser('render');sub.add_parser('results');sub.add_parser('validate');show=sub.add_parser('show');show.add_argument('id')
    runp=sub.add_parser('run');runp.add_argument('id');runp.add_argument('--mantle');runp.add_argument('--receipt');runp.add_argument('--record',action='store_true',help='save compact append-only result in results/<module>/');runp.add_argument('--input',action='append',default=[],help='named pinned dependency, name=path');runp.add_argument('--timeout',type=int,default=600)
    new=sub.add_parser('new');new.add_argument('id');new.add_argument('--title',required=True);new.add_argument('--category',required=True)
    args=ap.parse_args()
    try:
        mods=catalog()
        if args.command=='render':
            print("# Experiment catalog\n\nGenerated from module manifests. Run `python3 lab.py render` to refresh.\n")
            from collections import defaultdict
            groups=defaultdict(list)
            for d,_ in mods.values():groups[d['category']].append(d)
            for cat,entries in sorted(groups.items()):
                print("## "+cat+"\n")
                for d in entries:
                    print(f"### [{d['title']}](experiments/{d['id']}/manifest.json) — {d['status']}\n")
                    print(d['claim']+"\n\n**Expected:** "+d['expected']+"\n\n**Limits:** "+d['limits']+"\n")
            return 0
        if args.command=='results':
            entries=[]
            for f in sorted((ROOT/'results').glob('*/*.json')):
                entry=json.loads(f.read_text())
                if entry.get('id') not in mods:raise ValueError('Unknown recorded module: '+str(f))
                entries.append(entry)
            print(json.dumps(entries,indent=2));return 0
        if args.command=='index':
            print(json.dumps([d for d,_ in mods.values()],indent=2));return 0
        if args.command=='validate': print(f'{len(mods)} valid manifests');return 0
        if args.command=='list':
            for d,_ in mods.values(): print(f'{d["id"]:35} {d["status"]:10} {d["category"]} — {d["title"]}')
            return 0
        if args.command=='new':
            if not ID.fullmatch(args.id):raise ValueError('Use lowercase letters, digits, hyphens')
            p=EXP/args.id;p.mkdir(parents=True,exist_ok=False)
            d=dict(schema=1,id=args.id,title=args.title,category=args.category,claim='TODO',limits='TODO',status='draft',mantle={},dependencies=[],expected='TODO',provenance=[])
            (p/'manifest.json').write_text(json.dumps(d,indent=2)+'\n')
            (p/'README.md').write_text('# '+args.title+'\n\nDescribe the exact claim, oracle, inputs, limits, and license.\n')
            (p/'run.py').write_text('# TODO: accept --mantle, --work, --receipt; implement independent check.\nraise SystemExit(3) # draft: must not claim success\n')
            print('Created draft',args.id);return 0
        d,p=mods[args.id]
        if args.command=='show':print(json.dumps(d,indent=2));return 0
        return run(d,p,args)
    except (ValueError,KeyError,FileExistsError,json.JSONDecodeError) as e: print(f'Error: {e}',file=sys.stderr);return 2
if __name__=='__main__': sys.exit(main())
