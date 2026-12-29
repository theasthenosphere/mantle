import argparse,json,pathlib,subprocess,sys
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
r=subprocess.run([sys.executable,str(pathlib.Path(__file__).with_name('reproduce_checker.py')),a.mantle],capture_output=True,text=True,check=True)
rows=json.loads(r.stdout)
actual=[(x['case'],x['initial']['returncode'],x['warm']['returncode'],x['forced']['returncode'],x['full_compile']['returncode']) for x in rows]
assert actual==[('parse_error',0,0,1,50),('borrow_error',0,0,1,82),('type_error',0,0,1,67),('unresolved_symbol',0,0,0,91)],actual
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=4,description='Historical false acceptance reproduced; not a passing compiler behavior.',cases=rows),indent=2))
