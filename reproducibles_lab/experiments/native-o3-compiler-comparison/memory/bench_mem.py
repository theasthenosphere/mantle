import json,subprocess,os,statistics,random
from pathlib import Path
names=['mantle_link','gcc_O3','clang_O3','gcc_O3native','clang_O3native','gcc_Os','clang_Os']; fns={'dot64','prefix64','hist256'};res={k:{'runs':[],'bytes':{}} for k in names}; ref=None;rng=random.Random(1229);cpu=min(os.sched_getaffinity(0));
for k in names:
 for line in subprocess.check_output(['nm','-S',k+'.o'],text=True).splitlines():
  a=line.split()
  if len(a)==4 and a[-1] in fns:res[k]['bytes'][a[-1]]=int(a[1],16)
 assert set(res[k]['bytes'])==fns
 res[k]['total_function_bytes']=sum(res[k]['bytes'].values())
for rep in range(7):
 order=names[:];rng.shuffle(order)
 for k in order:
  out=subprocess.check_output(['taskset','-c',str(cpu),'./'+k+'.bin'],text=True);t={};c={}
  for l in out.splitlines():
   a=l.split()
   if a[0]=='P':c['oracle_count']=int(a[1]);assert c['oracle_count']==15011319
   elif a[0]=='T':t[a[1]]=float(a[2]);c[a[1]]=int(a[3])
  assert len(t)==6
  if ref is None:ref=c
  assert c==ref,(k,c,ref)
  res[k]['runs'].append(t)
  print(rep,k,t,flush=True)
 for k in names:res[k]['median_s']={x:statistics.median(y[x] for y in res[k]['runs']) for x in res[k]['runs'][0]}
 Path('memory_result.json').write_text(json.dumps({'cpu':cpu,'oracle_and_checksums':ref,'results':res},indent=2))
