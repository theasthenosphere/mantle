import pathlib,random,subprocess,json,time,hashlib,sys
P=pathlib.Path(__file__).resolve().parent
seed=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else P.parent.parent/'ubeloer/ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
assert hashlib.sha256(seed.read_bytes()).hexdigest()=='d0dc0d185fa17c85cc70bf51ecd547850fb1b8edb3eba124a77045308c537563'
build=subprocess.run([str(seed),str(P/'fuzzy_v1.ub'),str(P/'native')],capture_output=True,timeout=30)
(P/'native-build.log').write_bytes(build.stdout+build.stderr)
assert build.returncode==0
examples=[("",""),("","anything"),("a",""),("ab","aa_bb_ab"),("ab","Alpha/Beta"),("ab","a__b__ab"),("ff","FooFile"),("f2","foo12"),("foo","foo/foo-bar"),("g","xGg"),("bb","a/bb"),("é","cafe café"),("ca","Café"),("e","École"),("ae","Åé"),("k","Kelvin"),("ab","ＡＢ"),("a","ⓐ"),("日","日本語"),("京","東京駅"),("α","Αλφα"),("б","Буква"),("é","e\u0301"),("a","🙂a"),("a🙂","a🙂b🙂"),("e","\u00a0é"),("b","a\tb"),("x","white\r\nx"),("中a","中文a"),("1","one١two"),("ñ","mañana"),("abc","abcdef"),("xyz","foobar"),("aba","ababa"),("ab","ab"*128),("xx","x"+"_"*1000+"x")]
r=random.Random(123671)
alphabet="abABcC123_/,:;| -\tçÇéÉàÅKλΛ日中🙂ßøØϕΦñ١"
for k in range(240):
    n=r.randrange(1,49);text="".join(r.choices(alphabet,k=n))
    if k%2==0:
        pattern="".join(text[i] for i in sorted(r.sample(range(n),k=r.randrange(0,min(9,n)+1))))
    else:pattern="".join(r.choices(alphabet,k=r.randrange(1,8)))
    examples.append((pattern,text))
res=[]
start=time.monotonic()
for flag in range(8):
    for i,(p,t) in enumerate(examples):
        (P/'case.txt').write_bytes((str(flag)+'\n'+p+'\n'+t).encode())
        d={'flag':flag,'i':i,'pattern':p,'text':t}
        for exe in ['oracle','native']:
            try:
                x=subprocess.run([str(P/exe)],cwd=P,capture_output=True,timeout=3)
                d[exe]={"rc":x.returncode,"stdout":x.stdout.decode(errors='replace'),"stderr":x.stderr.decode(errors='replace')}
            except subprocess.TimeoutExpired:d[exe]={"timeout":True}
        d['match']=d['native']==d['oracle']
        res.append(d)
    print(flag,sum(x['match'] for x in res if x['flag']==flag),len(examples),flush=True)
bad=[x for x in res if not x['match']]
(P/'results.json').write_text(json.dumps(res,ensure_ascii=False,indent=2)+'\n')
(P/'mismatches.json').write_text(json.dumps(bad,ensure_ascii=False,indent=2)+'\n')
print('total',len(res),'matched',len(res)-len(bad),'elapsed_s',round(time.monotonic()-start,3))
if bad:sys.exit(1)
