import json,subprocess,pathlib,hashlib
D=pathlib.Path(__file__).parent;cases=json.loads((D/'cases.json').read_text())
def av(i,p):return 4 if p==0 else (0 if p==2 and i%7 else (i%2)*16-8 if p==3 else (i*13+p*7)%29-14)
def bv(i,p):return 2 if p==0 else (0 if p==2 and i%5 else 8 if p==3 else (i*17+p*11)%31-15)
rows=[];total=0;aligned=0
for idx,(m,k,n,t,p) in enumerate(cases):
 rows.append(f'CASE {idx}');aligned+=int(m%t==k%t==n%t==0)
 for rr in range(m):
  for cc in range(n): rows.append(str(sum(av(rr*k+q,p)*bv(q*n+cc,p)for q in range(k)))+' 1');total+=1
expected=('\n'.join(rows)+'\n').encode();(D/'expected.txt').write_bytes(expected)
source='\n'.join(' '.join(map(str,(*x,i)))for i,x in enumerate(cases))+'\n'
c=subprocess.run([str(D/'oracle')],input=source.encode(),capture_output=True,check=True,timeout=120);(D/'oracle.txt').write_bytes(c.stdout);assert c.stdout==expected
native=subprocess.run([str(D/'tile-native')],capture_output=True,check=True,timeout=120);(D/'native.txt').write_bytes(native.stdout);(D/'native.stderr').write_bytes(native.stderr);got=native.stdout.splitlines();want=expected.splitlines();mismatches=[(i+1,w,g)for i,(w,g)in enumerate(zip(want,got))if w!=g];print(f'cases={len(cases)} aligned={aligned} ragged={len(cases)-aligned} output_cells={total} value_and_write_checks={2*total} native_lines={len(got)} expected_lines={len(want)} mismatches={len(mismatches)} sha256={hashlib.sha256(native.stdout).hexdigest()}');print('first mismatches',mismatches[:3]);assert native.stdout==expected
