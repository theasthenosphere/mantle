import random,struct,json,pathlib
r=random.Random(251225)
cases=[]
def add(a,b):
    cases.append((a.encode('utf-8'),b.encode('utf-8')))
for a in ['', 'abcdef','éééabc','🦊猫𝄞','a\0ignore','e\u0301é','\u007f\u0080\u07ff\u0800\ud7ff\ue000\uffff\U00010000\U0010ffff','日本語 Ελληνικά العربية','aababa','👩‍💻👩‍💻']:
    for b in ['','a','é','猫','🦊','abc','\0not','\U0010ffff',a]:add(a,b)
pool=['a','b','c','é','è','ß','猫','字','🙂','𝄞','\u0301','\u007f','\u0080','\u07ff','\u0800','\ud7ff','\ue000','\uffff','\U00010000','\U0010ffff',' ', '\n']
for j in range(320):
    a=''.join(r.choices(pool,k=r.randint(0,28)))
    if j%4==0: b=a[r.randrange(len(a)+1):] if a else ''
    elif j%4==1:b=''.join(r.choices(pool,k=r.randint(0,8)))
    elif j%4==2:b=a[:r.randrange(len(a)+1)]
    else:b=''.join(r.choices(pool,k=r.randint(0,4)))+'\0tail'
    if j%11==0:a+='\0ignored'
    add(a,b)
p=pathlib.Path(__file__).parent
p.joinpath('cases.bin').write_bytes(b''.join(struct.pack('<HH',len(a),len(b))+a+b for a,b in cases))
p.joinpath('cases.json').write_text(json.dumps([[a.hex(),b.hex()] for a,b in cases],indent=2))
print(len(cases))
