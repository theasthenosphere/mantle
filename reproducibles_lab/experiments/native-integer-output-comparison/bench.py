import json,subprocess,os,sys,statistics,random,re
from pathlib import Path
mask=(1<<64)-1
def expected(i):
 a=i-63;b=i%17-8 or 1;u=mask-i*100000027;n=i%31
 acc=sum(j*24+b for j in range(n));poly=sum((j*4+1)*(j*2+3) for j in range(n))
 cls=int(a<b)+(4 if a==b else 8)+16*int(a>0 and b<0)+32*int(a&1!=0)+64*int(a>=0 or b==0)
 q=(abs(a)//abs(b))*(-1 if (a<0)!=(b<0) else 1)
 x=u
 for j in range(n):
  x=(x*1664525+1013904223)&mask;x^=x>>13
 return [acc,poly,cls,max(-5,min(a,5)),abs(a-b),q,a-q*b,u//(b+10),u%(b+10),x]
fns=['compute_kernel','dot_poly','classify','clamp','absdiff','div_s','rem_s','div_u','rem_u','lcg']
names=sys.argv[1:] or ['mantle_link','c_O0','c_O2','c_O3','c_Os','cpp_O2']
res={k:{'runs':[],'bytes':{}}for k in names};refhash=None
for k in names:
 obj=Path(k+'.o');lines=subprocess.check_output(['nm','-S',str(obj)],text=True)
 for line in lines.splitlines():
  a=line.split()
  if len(a)==4 and a[-1] in fns:res[k]['bytes'][a[-1]]=int(a[1],16)
 assert len(res[k]['bytes'])==len(fns),(k,res[k])
 res[k]['total_function_bytes']=sum(res[k]['bytes'].values())
rng=random.Random(650)
for rep in range(7):
 order=names[:];rng.shuffle(order)
 for k in order:
  s=subprocess.check_output(['taskset','-c',str(min(os.sched_getaffinity(0))),'./'+k+'.bin','1000000'],text=True);v=[];tim={};checks={}
  for line in s.splitlines():
   a=line.split()
   if a[0]=='V':v.append(list(map(int,a[1:])))
   else:tim[a[1]]=float(a[2]);checks[a[1]]=int(a[3])
  assert v==[expected(i) for i in range(128)], k
  if refhash is None:refhash=checks
  assert checks==refhash,(k,checks,refhash)
  res[k]['runs'].append(tim)
 for k in names: print(rep,k,res[k]['runs'][-1],flush=True)
 for k in names:res[k]['median_s']={x:statistics.median(q[x]for q in res[k]['runs'])for x in res[k]['runs'][0]}
 Path('bench_'+('_'.join(names))+'.json').write_text(json.dumps(res,indent=2))
