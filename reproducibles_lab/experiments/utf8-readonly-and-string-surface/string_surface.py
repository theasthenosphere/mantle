import pathlib,subprocess,sys,json
p=pathlib.Path(__file__).parent
seed=sys.argv[1]
d=p/'surface';d.mkdir(exist_ok=True)
results=[]
def run(name,src,expect):
  file=d/(name+'.ub');exe=d/(name+'.elf')
  file.write_text(src)
  b=subprocess.run([seed,str(file),str(exe)],capture_output=True)
  out={'name':name,'compile_rc':b.returncode,'compile_out':(b.stdout+b.stderr).decode(errors='replace'),'expected':expect}
  if b.returncode==0:
    try:
      r=subprocess.run([str(exe)],capture_output=True,timeout=3)
      out.update(rc=r.returncode,stdout=r.stdout.decode(errors='replace'),stderr=r.stderr.decode(errors='replace'))
    except subprocess.TimeoutExpired:out['timeout']=True
  out['pass']=out.get('rc')==0 and out.get('stdout')==expect
  results.append(out)
samples=['abc','é','猫','🙂','é猫🙂','e\u0301','aé猫🙂z','\u007f\u0080\u07ff\u0800','\ud7ff\ue000\U00010000\U0010ffff']
for i,s in enumerate(samples):
  expected=str(len(s.encode()))+'\n'+''.join(str(ord(x))+'\n' for x in s)
  run(f'literal_chars{i}',f'fn main()->i32{{let s=String::from("{s}");println!("{{}}",s.len());for c in s.chars(){{println!("{{}}",c as i64);}}0}}',expected)
  pushes=''.join(f's.push({ord(c)} as char);' for c in s)
  run(f'push_chars{i}',f'fn main()->i32{{let mut s=String::new();{pushes}println!("{{}}",s.len());for c in s.chars(){{println!("{{}}",c as i64);}}0}}',expected)
  run(f'push_bytes{i}',f'fn main()->i32{{let mut s=String::new();{pushes}println!("{{}}",s.len());let a=s.as_bytes();let mut i:usize=0;while i<s.len(){{println!("{{}}",a[i] as i64);i=i+1;}}0}}',str(len(s.encode()))+'\n'+''.join(str(x)+'\n' for x in s.encode()))
  run(f'byte_view{i}',f'fn main()->i32{{let s=String::from("{s}");let a=s.as_bytes();let mut i:usize=0;while i<s.len(){{println!("{{}}",a[i] as i64);i=i+1;}}0}}',''.join(str(x)+'\n' for x in s.encode()))
  run(f'stored_iter{i}',f'fn main()->i32{{let s=String::from("{s}");let it=s.chars();for c in it{{println!("{{}}",c as i64);}}0}}',''.join(str(ord(x))+'\n' for x in s))
run('mut_out','fn get(o:&mut i32)->usize{*o=128578;4} fn main()->i32{let mut x:i32=0;let n=get(&mut x);println!("{} {}",x,n);0}','128578 4\n')
run('char_literal','fn main()->i32{let c:char=\'猫\';println!("{}",c as i64);0}','29483\n')
run('split_unicode','fn main()->i32{let s=String::from("a猫b猫c");for p in s.split(\'猫\'){println!("{}",p);}0}','a\nb\nc\n')
run('split_unicode_cast','fn main()->i32{let s=String::from("a猫b猫c");for p in s.split(29483 as char){println!("{}",p);}0}','a\nb\nc\n')
p.joinpath('surface-results.json').write_text(json.dumps(results,indent=2,ensure_ascii=False))
for x in results:
 print(x['name'],x['pass'],x.get('compile_rc'),x.get('rc'),repr(x.get('stdout',''))[:240],x['compile_out'][:180] if x['compile_rc'] else '')
print('total',sum(x['pass'] for x in results),len(results))
