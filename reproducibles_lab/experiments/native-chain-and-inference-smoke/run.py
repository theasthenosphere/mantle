import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
shutil.copyfile(h/'smoke.py',w/'smoke.py')
for inputfile,out in [('native_chain/node_cli.ub','node'),('native_inference/llama2_cli.ub','llama')]:
 subprocess.run([sys.executable,str(repo/'tools/build_native_modules.py'),str(repo/'ubeloer_primitives'/inputfile),'--source-out',str(w/(out+'.ub')),'--compiler',str(seed),'--binary-out',str(w/out)],check=True)
x=subprocess.run([sys.executable,str(w/'smoke.py')],capture_output=True,text=True,check=True)
rows=[json.loads(l) for l in x.stdout.splitlines() if l.startswith('{')];assert len(rows)==2
node,llama=rows
assert node['server']==node['client']==0 and node['checkpoint_match'] and 'height=2' in node['server_out'] and 'height=2 bal0=75 bal1=15 bal2=10' in node['client_out']
assert llama['inference_rc']==0 and llama['stdout'].startswith('hi')
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=2,scenarios=rows),indent=2))
