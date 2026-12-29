import ctypes,json,pathlib,subprocess,sys,collections
P=pathlib.Path(__file__).resolve().parent; seed=pathlib.Path(sys.argv[1]).resolve(); F=pathlib.Path(sys.argv[2]).resolve(); O=P/'opencode';O.mkdir(exist_ok=True)
class Parser(ctypes.Structure):_fields_=[('pos',ctypes.c_uint),('next',ctypes.c_uint),('superi',ctypes.c_int)]
class Token(ctypes.Structure):_fields_=[('kind',ctypes.c_int),('start',ctypes.c_int),('end',ctypes.c_int),('size',ctypes.c_int),('parent',ctypes.c_int)]
so=O/'oracle.so';subprocess.run(['gcc','-shared','-fPIC','-O2','-DJSMN_STRICT=1','-DJSMN_PARENT_LINKS=1',str(P/'oracle.c'),'-o',str(so)],check=True)
lib=ctypes.CDLL(str(so));lib.wrapper_init.argtypes=[ctypes.POINTER(Parser)];lib.wrapper_parse.argtypes=[ctypes.POINTER(Parser),ctypes.c_char_p,ctypes.c_ulong,ctypes.POINTER(Token),ctypes.c_uint];lib.wrapper_parse.restype=ctypes.c_int
fs=json.loads(F.read_text())['fixtures'];expected=[];rows=[]
for i,f in enumerate(fs):
 b=json.dumps(f['response'],ensure_ascii=False,separators=(',',':')).encode()
 p=Parser();lib.wrapper_init(ctypes.byref(p));t=(Token*4096)();r=lib.wrapper_parse(ctypes.byref(p),b,len(b),t,4096)
 ex=[[r,p.pos,p.next,p.superi],[[x.kind,x.start,x.end,x.size,x.parent] for x in t[:p.next]]]
 expected.append(ex);rows.append(b)
(O/'responses.json').write_text(json.dumps([b.decode() for b in rows],ensure_ascii=False));(O/'expected.json').write_text(json.dumps(expected))
actual={};compile_fail=[]
for off in range(0,len(rows),8):
 d=O/f'b{off}';d.mkdir(exist_ok=True);(d/'jsmn.ub').write_text((P/'jsmn.ub').read_text())
 s='mod jsmn;\nuse jsmn::Parser;use jsmn::Token;\n';funcs=[]
 for i,b in enumerate(rows[off:off+8],off):
  f=f'case_{i}';funcs.append(f);bv=','.join(str(v)+'u8' for v in b)
  s+=f'fn {f}()->i32 {{let mut p:Parser=jsmn::init();let mut t:Vec<Token>=Vec::new();let b:Vec<u8>=vec![{bv}];let r:i32=jsmn::parse(&mut p,&b,{len(b)},&mut t,4096,true,true,false);println!("C {i} {{}} {{}} {{}} {{}}",r,p.pos,p.next,p.superi);let mut j:usize=0;while j<t.len() {{println!("T {{}} {{}} {{}} {{}} {{}}",t[j].kind,t[j].start,t[j].end,t[j].size,t[j].parent);j=j+1;}}0}}\n'
 s+='fn main()->i32 {\n'+''.join(f'let _x{i}:i32={f}();\n' for i,f in enumerate(funcs))+'0}\n'
 (d/'main.ub').write_text(s);c=subprocess.run([str(seed),str(d/'main.ub'),str(d/'main.elf')],capture_output=True,text=True,timeout=90);(d/'compile.log').write_text(c.stdout+c.stderr)
 if c.returncode:compile_fail.append([off,c.returncode]);print(off,'compile failed',c.returncode,flush=True);continue
 r=subprocess.run([str(d/'main.elf')],capture_output=True,text=True,timeout=30);assert r.returncode==0,(off,r.returncode);(d/'run.log').write_text(r.stdout+r.stderr);cur=None
 for line in r.stdout.splitlines():
  a=line.split()
  if a and a[0]=='C':i=int(a[1]);actual[i]=[list(map(int,a[2:])),[]];cur=actual[i]
  elif a and a[0]=='T' and cur is not None:cur[1].append(list(map(int,a[1:])))
 print(off,'run',r.returncode,flush=True)
checks=[actual.get(i)==x for i,x in enumerate(expected)]
(O/'actual.json').write_text(json.dumps(actual));(O/'result.json').write_text(json.dumps({'matched':sum(checks),'total':len(checks),'tokens':sum(len(x[1]) for x in expected),'bytes':sum(map(len,rows)),'compile_fail':compile_fail,'fail_indices':[i for i,v in enumerate(checks) if not v]}))
print((O/'result.json').read_text())
