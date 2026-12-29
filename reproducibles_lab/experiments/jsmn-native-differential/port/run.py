import pathlib, sys, json, random, re, ast, subprocess, ctypes, os, collections
P=pathlib.Path(__file__).resolve().parent; ROOT=P.parent
seed=pathlib.Path(sys.argv[1]).resolve(); out=P/'run';out.mkdir(exist_ok=True)
class Parser(ctypes.Structure): _fields_=[('pos',ctypes.c_uint),('next',ctypes.c_uint),('superi',ctypes.c_int)]
class Token4(ctypes.Structure): _fields_=[('kind',ctypes.c_int),('start',ctypes.c_int),('end',ctypes.c_int),('size',ctypes.c_int)]
class Token5(ctypes.Structure): _fields_=Token4._fields_+[('parent',ctypes.c_int)]
cases=[]
def add(s,ops,group):
 if isinstance(s,str): s=s.encode()
 # cap, input prefix length, count-only
 cases.append({'data':list(s),'ops':ops,'group':group})
def once(s,group):
 if isinstance(s,str): s=s.encode()
 add(s,[[len(s),128,False]],group)
 # C NULL tokens size estimation.
 add(s,[[len(s),0,True]],group+'-count')
src=(ROOT/'jsmn/test/tests.c').read_text()
for raw in re.findall(r'(?<![\w])parse\(("(?:[^"\\]|\\.)*")\s*,',src):
 try: s=ast.literal_eval(raw)
 except:continue
 once(s,'upstream-literal')
for s in ['',' ','{}','[]','123','true','false','null','"x"','"é☃🤣"','{"é":"☃","x":1}','{"x":true,"x":false}','{,}','[1,,2]','[1,]','{"x":}',']','{"x":[1,2}','"\\u1234"','"\\u123"','"\\x"','"\\uZZZZ"','"\\\"','{"x":1} trailing','1 2','{"x":{},"y":[{},[]]}','{"x":"\x00"}','[1]\x00 junk']:
 once(s,'edge')
rng=random.Random(826)
def tree(depth=0):
 if depth>3 or rng.randrange(4)<2:return rng.choice([None,False,True,0,-2,3.14159,'é','🧪','quote"slash\\','\n',''])
 if rng.randrange(2):return [tree(depth+1) for _ in range(rng.randrange(5))]
 return {f'k{i}'+rng.choice(['','é','x']):tree(depth+1) for i in range(rng.randrange(4))}
for i in range(96):
 s=json.dumps(tree(),ensure_ascii=bool(i%2),separators=(',',':')).encode()
 if i%3==0: s=b' '+s+b'\n'
 once(s,'generated-valid')
 if len(s)>1:
  k=rng.randrange(len(s));mut=s[:k]+rng.choice([b']',b'}',b'"',b'\\',b'\x01',b'?',b''])+s[k+1:]
  once(mut,'generated-mutated')
for s in ['{"x":"va\\\\ue","y":"value y"}','[ 1, true, [123, "hello"]]','{"a":[1,{"b":2}],"q":"\\u00f1"}','["☃","abc"]']:
 b=s.encode()
 add(b,[[i,128,False] for i in range(1,len(b)+1)],'incremental-prefix')
 for cap in range(7):add(b,[[len(b),cap,False],[len(b),128,False]],'capacity-retry')
result=[]; modes=[(False,False),(True,False),(False,True),(True,True)]
base=(P/'jsmn.ub').read_text()
def one(case,mode,lib,T):
 p=Parser();lib.wrapper_init(ctypes.byref(p));tokens=(T*128)()
 data=bytes(case['data']);rows=[]
 for n,cap,co in case['ops']:
  r=lib.wrapper_parse(ctypes.byref(p),data,n,None if co else tokens,cap)
  state=[r,ctypes.c_int(p.pos).value,p.next,p.superi]
  vals=[[t.kind,t.start,t.end,t.size,t.parent if mode[1] else -1] for t in tokens[:p.next]]
  rows.append([state,vals])
 return rows
def src_case(case,mode,i,func):
 b=','.join(str(v)+'u8' for v in case['data'])
 vec=f'vec![{b}]' if b else 'Vec::new()'
 strict,links=(str(x).lower() for x in mode)
 s=f'fn {func}()->i32 {{let mut p:Parser=jsmn::init();let mut t:Vec<Token>=Vec::new();let data:Vec<u8>={vec};\n'
 for j,(n,cap,co) in enumerate(case['ops']):
  s+=f'let r{j}:i32=jsmn::parse(&mut p,&data,{n},&mut t,{cap},{strict},{links},{str(co).lower()});println!("C {i} {j} {{}} {{}} {{}} {{}}",r{j},p.pos,p.next,p.superi);let mut i{j}:usize=0;while i{j}<t.len() {{println!("T {{}} {{}} {{}} {{}} {{}}",t[i{j}].kind,t[i{j}].start,t[i{j}].end,t[i{j}].size,t[i{j}].parent);i{j}=i{j}+1;}}\n'
 return s+'0}\n'
for mi,mode in enumerate(modes):
 T=Token5 if mode[1] else Token4
 so=out/f'oracle{mi}.so'
 args=['gcc','-shared','-fPIC','-O2']+(['-DJSMN_STRICT=1'] if mode[0] else [])+(['-DJSMN_PARENT_LINKS=1'] if mode[1] else [])+[str(P/'oracle.c'),'-o',str(so)]
 subprocess.run(args,check=True)
 lib=ctypes.CDLL(str(so));lib.wrapper_init.argtypes=[ctypes.POINTER(Parser)];lib.wrapper_parse.argtypes=[ctypes.POINTER(Parser),ctypes.c_char_p,ctypes.c_ulong,ctypes.POINTER(T),ctypes.c_uint];lib.wrapper_parse.restype=ctypes.c_int
 ex=[one(c,mode,lib,T) for c in cases]
 (out/f'expected{mi}.json').write_text(json.dumps(ex))
 batchsize=24
 for offset in range(0,len(cases),batchsize):
  sub=cases[offset:offset+batchsize];src='mod jsmn;\nuse jsmn::Token;\nuse jsmn::Parser;\n'
  funcs=[]
  for k,c in enumerate(sub):
   f=f'case_{k}';funcs.append(f);src+=src_case(c,mode,offset+k,f)
  src+='fn main()->i32 {\n'+''.join(f'let _a{k}:i32={f}();\n' for k,f in enumerate(funcs))+'0}\n'
  stem=f'm{mi}-{offset}'; d=out/stem;d.mkdir(exist_ok=True)
  (d/'main.ub').write_text(src);(d/'jsmn.ub').write_text(base)
  cc=subprocess.run([str(seed),str(d/'main.ub'),str(d/'main.elf')],capture_output=True,text=True,timeout=90)
  (d/'compile.log').write_text(cc.stdout+cc.stderr)
  if cc.returncode: print(stem,'compile fail',cc.returncode,cc.stderr[:200],flush=True);result.extend({'mode':mi,'case':k,'equal':False,'reason':'compile','rc':cc.returncode} for k in range(offset,offset+len(sub)));continue
  try:r=subprocess.run([str(d/'main.elf')],capture_output=True,text=True,timeout=25)
  except subprocess.TimeoutExpired as e:r=None
  if r is None:print(stem,'timeout',flush=True);result.extend({'mode':mi,'case':k,'equal':False,'reason':'timeout'} for k in range(offset,offset+len(sub)));continue
  (d/'run.log').write_text(r.stdout+r.stderr)
  got={};last=None
  for line in r.stdout.splitlines():
   a=line.split()
   if not a:continue
   try:
    if a[0]=='C':
     i,j=map(int,a[1:3]);got.setdefault(i,[]).append([list(map(int,a[3:])),[]]);last=got[i][-1]
    elif a[0]=='T' and last is not None:last[1].append(list(map(int,a[1:])))
   except ValueError:pass
  for i in range(offset,offset+len(sub)):
   # Compare all parser state, return status, token kind/span/size/parent; even on errors.
   actual=got.get(i,[]);expected=ex[i];equal=actual==expected and r.returncode==0
   result.append({'mode':mi,'case':i,'group':cases[i]['group'],'equal':equal,**({} if equal else {'expected':expected,'actual':actual,'run_rc':r.returncode})})
  print(stem,'run',r.returncode,'matched',sum(x['equal'] for x in result[-len(sub):]),'/',len(sub),flush=True)
(out/'cases.json').write_text(json.dumps(cases));(out/'result.json').write_text(json.dumps(result))
for mi in range(4):
 rows=[x for x in result if x['mode']==mi];print('mode',mi,'matched',sum(x['equal'] for x in rows),'/',len(rows))
bad=[x for x in result if not x['equal']]
print('ALL',len(result)-len(bad),'/',len(result),'samples',sum(len(c['ops']) for c in cases)*4)
for x in bad[:8]:print('FAIL',x['mode'],x['case'],cases[x['case']],str(x)[:800])
