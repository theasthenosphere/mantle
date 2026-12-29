import argparse,json,pathlib,subprocess,sys,shutil,os
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;env=dict(os.environ,PYTHONPATH=a.mantle)
for f in ('division_extended.c','division_extended.py','geometry.c','mom_test.py','repro.py','wide_div.S','width.c'):shutil.copyfile(h/f,w/f)
def call(f,*args):
 r=subprocess.run([sys.executable,str(w/f),*args],capture_output=True,text=True,env=env,check=True);return r.stdout
width=call('repro.py');assert 'Width oracle: 21/21 matches; 0 accepted mismatches' in width
div=call('division_extended.py');assert all(f'{n} {c} / {c}' in div for n,c in [('quot64',41),('rem64',41),('uquot64',16),('urem64',16),('quot32',16),('rem32',16),('wide_quot',4),('wide_rem',4)]) and 'FAIL' not in div
for o in ('O0','O1'):subprocess.run(['gcc','-'+o,'-fno-pic','-fno-asynchronous-unwind-tables','-fno-stack-protector','-c',str(w/'geometry.c'),'-o',str(w/f'geometry_{o}.o')],check=True)
subprocess.run(['gcc','-O2','-shared','-fPIC',str(w/'geometry.c'),'-o',str(w/'geometry.so')],check=True)
geo=call('mom_test.py',str(w));assert all(f'{o} 133/133 native C parity' in geo for o in ('O0','O1')) and 'mismatch' not in geo
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=441,width=width,division=div,geometry=geo),indent=2))
