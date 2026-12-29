import pathlib,subprocess,random,json,hashlib,re
P=pathlib.Path.cwd();D=P/'data';D.mkdir(exist_ok=True)
fixtures={
 'ascii':'alpha\nbeta\nalpha beta\n',
 'empty':'','blank':'\n\n','no_eol':'alpha\nbeta\nalpha beta',
 'crlf':'alpha\r\nbeta\r\nalpha beta\r\n','mixed':'x\n\nalpha\r\nβeta\n',
 'utf8':'café\nCAFÉ\n漢字 alpha\né\n🧪\n','punct':'x.a\n[abc]\na+b\na?\n','tab':'alpha\tβeta\nalpha beta\n',
 'long':('a'*2047)+'alpha\n'+('Z'*2048)+'\n','final_blank':'alpha\n\n',
}
rng=random.Random(11131)
words=['alpha','beta','foo','bar','needle','café','漢字','', 'x.y','[x]','🧪']
for i in range(18):
 lines=[' '.join(rng.choices(words,k=rng.randrange(1,6))) for _ in range(rng.randrange(1,9))]
 fixtures[f'generated-{i:02}']='\n'.join(lines)+('\n' if i%2 else '')
for k,v in fixtures.items():(D/(k+'.txt')).write_bytes(v.encode())
fixed=['alpha','beta','needle','x.y','café','漢字','🧪','', 'Z']
regex=['alpha','^alpha','alpha$','^$','a+','a.*a','[a-z]+','^.+$','café','漢字','\\w+','alpha|beta']
rows=[]
for mode,patterns in [('fixed',fixed),('regex',regex)]:
 for name in fixtures:
  for pat in patterns:
   f=str(D/(name+'.txt'));exe='./rg_native_fixed.elf' if mode=='fixed' else './rg_native_cap.elf'
   cmd=['rg','--no-config','--color','never','--text','-n']
   if mode=='fixed':cmd+=['-F']
   ref=subprocess.run(cmd+['--',pat,f],capture_output=True,timeout=3)
   try:r=subprocess.run([exe,pat,f],capture_output=True,timeout=3)
   except subprocess.TimeoutExpired:
    rows.append(dict(mode=mode,fixture=name,pattern=pat,match=False,error='timeout'));continue
   rows.append(dict(mode=mode,fixture=name,pattern=pat,expected_rc=ref.returncode,native_rc=r.returncode,
     expected_stdout=ref.stdout.decode('utf-8',errors='backslashreplace'),native_stdout=r.stdout.decode('utf-8',errors='backslashreplace'),
     expected_sha=hashlib.sha256(ref.stdout).hexdigest(),actual_sha=hashlib.sha256(r.stdout).hexdigest(),match=ref.returncode==r.returncode and ref.stdout==r.stdout))
summary={}
for mode in ['fixed','regex']:
 a=[r for r in rows if r['mode']==mode];summary[mode]={'n':len(a),'matches':sum(r['match'] for r in a),'failures':sum(not r['match'] for r in a)}
 print(mode,summary[mode])
for m in ['fixed','regex']:
 bad=[r for r in rows if r['mode']==m and not r['match']]
 print(m,'examples',[{k:r.get(k) for k in ['fixture','pattern','expected_rc','native_rc','expected_stdout','native_stdout','error']} for r in bad[:10]])
json.dump(rows,open('differential-results.json','w'),indent=2,ensure_ascii=False)
json.dump(summary,open('summary.json','w'),indent=2)
# missing-file contract only rc, native diagnostic intentionally absent
