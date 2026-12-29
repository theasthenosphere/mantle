import pathlib,json,subprocess,sys
P=pathlib.Path(__file__).resolve().parent;seed=pathlib.Path(sys.argv[1]).resolve();f=pathlib.Path(sys.argv[2]);O=P/'response-view';O.mkdir(exist_ok=True)
fixtures=json.loads(f.read_text())['fixtures'];expected=[];encoded=[]
for x in fixtures:
 r=x['response'];b=json.dumps(r,separators=(',',':'),ensure_ascii=False).encode();encoded.append(b)
 calls=[c for c in r['message']['content'] if c['type']=='tool-call'];text=sum(c['type']=='text' for c in r['message']['content'])
 expected.append([1 if r['message']['role']=='assistant' else 0,{'tool-calls':1,'length':2}.get(r['finish']['reason'],0),len(calls),text,sum(c['providerExecuted'] for c in calls),sum(c['id'] for c in calls),sum(c['name'] for c in calls),sum(c['input']['id'] for c in calls)])
actual={};fail=[]
for off in range(0,len(encoded),8):
 d=O/f'b{off}';d.mkdir(exist_ok=True);(d/'jsmn.ub').write_text((P/'jsmn.ub').read_text());(d/'response_view.ub').write_text((P/'response_view.ub').read_text());src='mod jsmn;mod response_view;use jsmn::Parser;use jsmn::Token;use response_view::ResponseView;\n';funcs=[]
 for i,b in enumerate(encoded[off:off+8],off):
  f=f'case_{i}';funcs.append(f);bv=','.join(str(v)+'u8' for v in b)
  src+=f'fn {f}()->i32 {{let mut p:Parser=jsmn::init();let mut t:Vec<Token>=Vec::new();let b:Vec<u8>=vec![{bv}];let r:i32=jsmn::parse(&mut p,&b,{len(b)},&mut t,4096,true,true,false);if r<0{{return 1;}}let v:ResponseView=response_view::read(&t,&b);println!("{i} {{}} {{}} {{}} {{}} {{}} {{}} {{}} {{}}",v.role,v.finish,v.calls,v.text,v.executed,v.ids,v.names,v.inputids);0}}\n'
 src+='fn main()->i32 {\n'+''.join(f'let _b{i}:i32={f}();\n' for i,f in enumerate(funcs))+'0}\n'
 (d/'main.ub').write_text(src);c=subprocess.run([str(seed),str(d/'main.ub'),str(d/'main.elf')],capture_output=True,text=True,timeout=90);(d/'compile.log').write_text(c.stdout+c.stderr)
 if c.returncode:fail.append([off,c.returncode]);print(off,'compile',c.returncode,c.stderr[:200],flush=True);continue
 r=subprocess.run([str(d/'main.elf')],capture_output=True,text=True,timeout=30);assert r.returncode==0,(off,r.returncode);(d/'run.log').write_text(r.stdout+r.stderr)
 for line in r.stdout.splitlines():
  try:a=[int(k) for k in line.split()];actual[a[0]]=a[1:]
  except (ValueError,IndexError):pass
 print(off,'run',r.returncode,flush=True)
checks=[actual.get(i)==x for i,x in enumerate(expected)]
(O/'expected.json').write_text(json.dumps(expected));(O/'actual.json').write_text(json.dumps(actual));(O/'result.json').write_text(json.dumps({'matched':sum(checks),'total':len(checks),'fields_per_response':8,'field_matches':sum(sum(a==b for a,b in zip(actual.get(i,[]),x)) for i,x in enumerate(expected)),'compile_fail':fail,'fail_indices':[i for i,v in enumerate(checks) if not v]}))
print((O/'result.json').read_text())
