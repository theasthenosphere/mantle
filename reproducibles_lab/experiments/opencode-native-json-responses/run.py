import argparse,json,pathlib,subprocess,sys,shutil
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
w=pathlib.Path(a.work);h=pathlib.Path(__file__).parent;repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
for n in ('port','jsmn'):shutil.copytree(h/n,w/n)
shutil.copyfile(h/'response-fixtures.json',w/'response-fixtures.json')
for script in ('run_opencode.py','run_response_view.py'):subprocess.run([sys.executable,str(w/'port'/script),str(seed),str(w/'response-fixtures.json')],check=True)
a0=json.loads((w/'port/opencode/result.json').read_text());a1=json.loads((w/'port/response-view/result.json').read_text())
assert a0['matched']==a0['total']==135 and a0['tokens']==6315 and a0['bytes']==39483 and not a0['compile_fail'] and not a0['fail_indices']
assert a1['matched']==a1['total']==135 and a1['field_matches']==1080 and not a1['compile_fail'] and not a1['fail_indices']
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=270,unique_responses=135,tokenizer=a0,projection=a1),indent=2))
