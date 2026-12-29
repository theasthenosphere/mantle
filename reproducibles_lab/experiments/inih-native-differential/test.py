"""Differential test of pinned inih C against native UBELoER translation."""
import hashlib,itertools,json,os,pathlib,random,subprocess,sys,time
P=pathlib.Path(__file__).resolve().parent
seed=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else P.parent/'ubeloer/ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
assert hashlib.sha256(seed.read_bytes()).hexdigest()=='d0dc0d185fa17c85cc70bf51ecd547850fb1b8edb3eba124a77045308c537563'
os.environ['LC_ALL']='C'
R=P/'runs';R.mkdir(exist_ok=True)
modes={
 'default':(1,1,1,0,0,0),
 'no_multiline':(0,1,1,0,0,0),
 'no_bom':(1,0,1,0,0,0),
 'no_inline':(1,1,0,0,0,0),
 'stop':(1,1,1,1,0,0),
 'no_value':(1,1,1,0,1,0),
 'notify_section':(1,1,1,0,0,1),
 'all_flags':(0,0,0,1,1,1),
}
keys=['INI_ALLOW_MULTILINE','INI_ALLOW_BOM','INI_ALLOW_INLINE_COMMENTS','INI_STOP_ON_FIRST_ERROR','INI_ALLOW_NO_VALUE','INI_CALL_HANDLER_ON_NEW_SECTION']
cases={}
def add(name,src):
    assert b'\0' not in src
    cases[name]=src
for name,src in {
 'empty':b'','blank':b' \t\r\n\n','bare':b'x=1','missing_delim':b'x\n','reject_handler':b'a=1\nreject=2\nnext=3',
 'boms':b'\xef\xbb\xbf[a]\nx=3\n\xef\xbb\xbfb=4\n','bom_only':b'\xef\xbb\xbf',
 'comment':b';abc\n #comment\na=;lit\nb= ;comment\nc=x;y\nd=x ; y\ne=x # y\n',
 'nested':b'[ a  ] trailing ignored\nx:1\n [literal]\n   y=z \n[b]\n  w=q\n',
 'empty_section':b'[]\nx=1\n[   ]\ny=2','empty_key':b'=value\n:foo\n =bar\n',
 'empty_value':b'x=\ny:\nz=  \nkey= \t;', 'bad_section':b'[broken\na=1\n[b ; ignored]\nb=2\n[ok] ; xx\nc=3\n',
 'mixed_ws':b'\vx=\f4\r\n\tcontinuation\n\xffname=\x80\n', 'duplicate':b'[s]\nkey=x\nkey=y\n[s]\nkey=z\n',
 'utf8':"☀=天地\n[日本]\n字=é\n".encode(),
 'prior_persists':b'a=1\n\n#comment\n  continuation\ninvalid\n  followup\n[bad\n  further\n[good]\n  new=3\n',
 'delimiters':b'key:=one\nname=:value\ncolon:name=value\nkey ;ignored=42\n;key=v\n',
}.items(): add(name,src)
for n in (1,48,49,50,51,196,197,198,199,200,201,399):
    add('section_len_'+str(n),b'['+b'a'*n+b']\nx=1\n')
    add('key_len_'+str(n),b'a'*n+b'=x\n  followup\n')
    for suffix,label in ((b'', 'eof'),(b'\n','newline'),(b'\r\n','crlf'),(b'\n[s]\nz=2\n','next')):
        add(f'value_len_{n}_{label}',b'k='+b'v'*n+suffix)
# Factorial cross-product validates key/value trim and comment/delimiter behavior.
for i,(l,d,r) in enumerate(itertools.product([b'',b' ',b'\t',b'\v'],[b'=',b':',b' = ',b' : '],[b'x',b' ;',b';a',b' #a',b'x;y',b'x ;y',b'',b'\t x \r'])):
    add(f'factorial_{i}',l+b'key'+d+r+b'\n')
rng=random.Random(45217)
atoms=[b'',b' ',b'\t',b'abc',b'[section]',b'[]',b'[bad',b'[foo ; bad]',b'v=1',b'key:val',b'a= ;',b'::',b'\xef\xbb\xbf',b'reject=5',b'  x',b';comment',b'\x80',b'#hash',b'\r',b'\v',b'x'*48,b'y'*49,b'z'*198,b'k'*205]
for i in range(256):
    lines=[]
    for j in range(rng.randrange(1,14)):
        lines.append(b''.join(rng.choices(atoms,k=rng.randrange(1,6)))+rng.choice([b'\n',b'\r\n']))
    if rng.randrange(2)==0: lines[-1]=lines[-1].rstrip(b'\r\n')
    add(f'generated_{i}',b''.join(lines))
cases['missing_file']=None
def enc(v):return None if v is None else v.hex()
(P/'cases.json').write_text(json.dumps({k:enc(v) for k,v in cases.items()},indent=2)+'\n')
results=[]
start=time.monotonic()
for mode,settings in modes.items():
    D=R/mode;D.mkdir(exist_ok=True)
    native=P.joinpath('inih.ub').read_text().replace('parse(&v,true,true,true,false,false,false)','parse(&v,'+','.join(['true' if x else 'false' for x in settings])+')')
    (D/'inih.ub').write_text(native)
    c=subprocess.run(['cc','-O2','-DINI_HANDLER_LINENO=1',*[f'-D{k}={v}' for k,v in zip(keys,settings)],str(P/'ini.c'),str(P/'oracle.c'),'-o',str(D/'oracle')],cwd=D,capture_output=True)
    u=subprocess.run([str(seed),str(D/'inih.ub'),str(D/'native')],cwd=D,capture_output=True,timeout=30)
    (D/'build.log').write_text(f'C rc={c.returncode}\n'+(c.stdout+c.stderr).decode(errors='replace')+f'UBELoER rc={u.returncode}\n'+(u.stdout+u.stderr).decode(errors='replace'))
    if c.returncode or u.returncode: raise RuntimeError(mode+' build failed')
    for name,src in cases.items():
        path=D/'input.ini'
        if src is None: path.unlink(missing_ok=True)
        else: path.write_bytes(src)
        record={'mode':mode,'case':name}
        for exe,label in [('oracle','oracle'),('native','native')]:
            try:
                r=subprocess.run([str(D/exe)],cwd=D,capture_output=True,timeout=2)
                record[label]=dict(rc=r.returncode,stdout=r.stdout.decode('ascii','backslashreplace'),stderr=r.stderr.decode('ascii','backslashreplace'))
            except subprocess.TimeoutExpired: record[label]={'timeout':True}
        record['match']=record['oracle']==record['native']
        results.append(record)
    print(mode,sum(x['match'] for x in results if x['mode']==mode),len(cases),flush=True)
(P/'results.json').write_text(json.dumps(results,indent=2)+'\n')
bad=[r for r in results if not r['match']]
(P/'mismatches.json').write_text(json.dumps(bad,indent=2)+'\n')
print('total',len(results),'matched',len(results)-len(bad),'elapsed_s',round(time.monotonic()-start,3))
if bad: sys.exit(1)
