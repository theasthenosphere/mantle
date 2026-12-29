import argparse,json,pathlib,subprocess,sys,shutil,os
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;env=dict(os.environ,PYTHONPATH=a.mantle)
for f in ('scan_gold.cpp','scan_common.h','cmp32_mem.S','cmp32_mem.py','replay_O0.py','replay_O1.py','replay_O2.py'):shutil.copyfile(h/f,w/f)
subprocess.run(['g++','-O2','-shared','-fPIC',str(w/'scan_gold.cpp'),'-o',str(w/'gold.so')],check=True)
for o in ('O0','O1','O2'):subprocess.run(['g++','-'+o,'-fno-pic','-fno-asynchronous-unwind-tables','-fno-stack-protector','-c',str(w/'scan_gold.cpp'),'-o',str(w/f'scan_gold_{o}.o')],check=True)
subprocess.run(['gcc','-c',str(w/'cmp32_mem.S'),'-o',str(w/'cmp32_mem.o')],check=True)
subprocess.run(['gcc','-shared','-fPIC',str(w/'cmp32_mem.S'),'-o',str(w/'cmp32_mem.so')],check=True)
logs={}
for f,expected in [('cmp32_mem.py','memory CMP32 parity 36 / 36')]+[(f'replay_{o}.py',f'{o} lifted memory parity 45 / 45') for o in ('O0','O1','O2')]:
 r=subprocess.run([sys.executable,str(w/f),str(w)],env=env,capture_output=True,text=True,check=True);assert expected in r.stdout and 'FAIL' not in r.stdout,r.stdout;logs[f]=r.stdout
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=171,logs=logs),indent=2))
