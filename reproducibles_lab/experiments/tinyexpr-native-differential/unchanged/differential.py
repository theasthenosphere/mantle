import ctypes, pathlib, re, random, json, math, subprocess, sys
p=pathlib.Path(__file__).resolve().parent
lib=ctypes.CDLL(str(p.parent/'libtinyexpr.so'))
lib.te_interp.argtypes=[ctypes.c_char_p,ctypes.POINTER(ctypes.c_int)]
lib.te_interp.restype=ctypes.c_double
txt=(p.parent/'smoke.c').read_text()
cases=[]
for name in ('results','syntax','nans','infs','combinatorics','logic','number'):
 section=txt.split('void test_'+name+'() {',1)[1].split('\nvoid ',1)[0]
 section=re.sub(r'#ifdef TE_(?:NAT_LOG|POW_FROM_RIGHT).*?#else(.*?)#endif',r'\1',section,flags=re.S)
 if name in ('results','syntax','combinatorics','logic'):
  es=re.findall(r'\{"([^"\\]*)",',section)
 elif name in ('nans','infs'):
  es=re.findall(r'"([^"\\]*)"',section.split('};')[0])
 else:
  es=['1e','1e+','0x','.','0.3','0.7','867.4','26.06','522.526','1.1','2.675','0.0001','123456.789','9.87654321e-5','4.35e-10','1.5e-22','0.1','0.2','3.14159265358979','0.1+0.2==0.3','0.1+0.2']
 cases.extend((name,e) for e in es)
rng=random.Random(381)
def expr(d):
 if d==0:return str(rng.randint(0,20))
 return '('+expr(d-1)+rng.choice(['+','-','*','/','%','<','>=','==','&&','||',','])+expr(d-1)+')'
cases.extend(('generated',expr(rng.randrange(1,4))) for _ in range(300))
for _ in range(300):
 a=rng.randint(0,99999999); frac=rng.randint(0,999999);e=rng.randint(-320,320)
 cases.append(('decimal-generated',f'{a}.{frac:06d}e{e}'))
source=(p/'tinyexpr.ub').read_text().split('fn main()->i32')[0]
source+='fn main()->i32 {\n'+''.join('let v'+str(i)+':f64=interp('+json.dumps(e)+',0.0,0.0);println!("{}",v'+str(i)+');\n' for i,(_,e) in enumerate(cases))+'0}\n'
(p/'differential.ub').write_text(source)
seed=sys.argv[1]
c=subprocess.run([seed,str(p/'differential.ub'),str(p/'differential.elf')],capture_output=True,text=True)
(p/'diff_compile.log').write_text(c.stdout+c.stderr)
if c.returncode:raise SystemExit(c.returncode)
r=subprocess.run([str(p/'differential.elf')],capture_output=True,text=True,timeout=60)
(p/'diff_stdout.log').write_text(r.stdout+r.stderr)
lines=r.stdout.splitlines()
assert r.returncode==0 and len(lines)==len(cases)
print('native exit',r.returncode,'lines',len(lines),'expected',len(cases))
rows=[]
for (group,e),line in zip(cases,lines):
 err=ctypes.c_int()
 val=lib.te_interp(e.encode(),ctypes.byref(err))
 try: got=float(line)
 except: got=None
 ok=got is not None and ((math.isnan(got) and math.isnan(val)) or got==val or (math.isfinite(got) and math.isfinite(val) and math.isclose(got,val,rel_tol=1e-12,abs_tol=1e-14)))
 rows.append(dict(group=group,expression=e,expected=repr(val),c_error=err.value,got=line,equal=ok))
(p/'differential.json').write_text(json.dumps(rows,indent=2))
for g in dict.fromkeys(g for g,_ in cases):
 rs=[x for x in rows if x['group']==g]
 print(g,sum(x['equal'] for x in rs),'/',len(rs))
bad=[x for x in rows if not x['equal']]
print('Total',len(rows)-len(bad),'/',len(cases))
print(*bad[:30],sep='\n')
