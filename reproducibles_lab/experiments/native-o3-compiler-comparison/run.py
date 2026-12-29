#!/usr/bin/env python3
"""Compile two native panels and check their correctness; timing is opt-in."""
import argparse, hashlib, json, os, pathlib, shutil, subprocess, sys
P=pathlib.Path(__file__).resolve().parent
NAMES=['mantle_link','gcc_O3','clang_O3','gcc_O3native','clang_O3native','gcc_Os','clang_Os']
FUNCS={'integer':{'compute_kernel','dot_poly','classify','clamp','absdiff','div_s','rem_s','div_u','rem_u','lcg'},'memory':{'dot64','prefix64','hist256'}}
MEMORY_COUNT=15011319

def expected(i):
    mask=(1<<64)-1; a=i-63;b=i%17-8 or 1;u=mask-i*100000027;n=i%31
    acc=sum(j*24+b for j in range(n));poly=sum((j*4+1)*(j*2+3) for j in range(n))
    cls=int(a<b)+(4 if a==b else 8)+16*int(a>0 and b<0)+32*int(a&1!=0)+64*int(a>=0 or b==0)
    q=(abs(a)//abs(b))*(-1 if (a<0)!=(b<0) else 1);x=u
    for j in range(n):x=(x*1664525+1013904223)&mask;x^=x>>13
    return [acc,poly,cls,max(-5,min(a,5)),abs(a-b),q,a-q*b,u//(b+10),u%(b+10),x]

def call(w,*args):
    subprocess.run([str(x) for x in args],cwd=w,check=True)

def output(w,*args):
    return subprocess.check_output([str(x) for x in args],cwd=w,text=True)

def build(w,seed):
    call(w,seed,'kernels.sigil','mantle.o');call(w,'objcopy','--redefine-sym','main=mantle_main','mantle.o','mantle_link.o')
    call(w,'gcc','-O2','-c','harness.c','-o','harness.o');call(w,'gcc','-no-pie','harness.o','mantle_link.o','-o','mantle_link.bin')
    for compiler in ('gcc','clang-19'):
        name='gcc' if compiler=='gcc' else 'clang'
        for opt,flags in (('O3',['-O3','-march=x86-64']),('O3native',['-O3','-march=native']),('Os',['-Os','-march=x86-64'])):
            stem=f'{name}_{opt}';call(w,compiler,*flags,'-c','kernels.c','-o',stem+'.o');call(w,'gcc','-no-pie','harness.o',stem+'.o','-o',stem+'.bin')

def verify(panel,w):
    rows=[]; reference=None
    for name in NAMES:
        sizes={}
        for line in output(w,'nm','-S',name+'.o').splitlines():
            a=line.split()
            if len(a)==4 and a[-1] in FUNCS[panel]:sizes[a[-1]]=int(a[1],16)
        assert set(sizes)==FUNCS[panel],(panel,name,'symbols',sizes)
        results=output(w,w/(name+'.bin'),*(['10000'] if panel=='integer' else []));values=[];checks={};count=None
        for line in results.splitlines():
            a=line.split()
            if a[0]=='V':values.append(list(map(int,a[1:])))
            elif a[0]=='P':count=int(a[1])
            elif a[0]=='T':assert a[1] not in checks;checks[a[1]]=int(a[3])
            else:raise AssertionError((panel,name,'unexpected output',line))
        if panel=='integer':
            assert values==[expected(i) for i in range(128)] and count is None
            assert set(checks)=={'loops','poly','branches','dependent','division'};count=1280
        else:
            assert not values and count==MEMORY_COUNT
            assert set(checks)=={'dot0','prefix0','hist0','dot1','prefix1','hist1'}
        if reference is None:reference=checks
        assert reference==checks,(panel,name,'checksum mismatch',checks,reference)
        rows.append({'panel':panel,'configuration':name,'function_bytes':sizes,'total_function_bytes':sum(sizes.values()),'oracle_coordinates_or_guards':count,'checksums':checks})
    return rows

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--mantle',required=True);parser.add_argument('--work',required=True);parser.add_argument('--receipt',required=True);a=parser.parse_args()
    work=pathlib.Path(a.work).resolve();repo=pathlib.Path(a.mantle).resolve();seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
    gcc=output(work,'gcc','-dumpfullversion').strip();clang=output(work,'clang-19','--version').splitlines()[0]
    assert gcc=='14.2.0' and '19.1.7' in clang,(gcc,clang)
    result={'status':'pass','checks':0,'compiler_seed_sha256':hashlib.sha256(seed.read_bytes()).hexdigest(),'commit':output(work,'git','-C',repo,'rev-parse','HEAD').strip(),'gcc':gcc,'clang':clang,'panels':{}}
    for panel in ('integer','memory'):
        w=work/panel;w.mkdir();files=('kernels.c','kernels.sigil','harness.c','bench.py' if panel=='integer' else 'bench_mem.py')
        for f in files:shutil.copyfile(P/panel/f,w/f)
        build(w,seed);rows=verify(panel,w);result['panels'][panel]={'configurations':rows};result['checks']+=len(rows)
        if os.environ.get('MANTLE_LAB_BENCHMARK')=='1':
            if panel=='integer':call(w,sys.executable,'bench.py',*NAMES);tim=w/('bench_'+'_'.join(NAMES)+'.json')
            else:call(w,sys.executable,'bench_mem.py');tim=w/'memory_result.json'
            result['panels'][panel]['timing_observations']=json.loads(tim.read_text())
    assert result['checks']==14
    pathlib.Path(a.receipt).write_text(json.dumps(result,indent=2)+'\n')

if __name__=='__main__':main()
