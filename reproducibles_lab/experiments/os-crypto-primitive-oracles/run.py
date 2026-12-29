import argparse,json,pathlib,subprocess,sys,os
p=argparse.ArgumentParser();p.add_argument('--mantle',required=True);p.add_argument('--work',required=True);p.add_argument('--receipt',required=True);a=p.parse_args()
repo=pathlib.Path(a.mantle);seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
names=['os_privileged_intrinsics','volatile_mmio_optimizer','atomic32_intrinsics','atomic_xchg_bitops_intrinsics','volatile_zeroize','constant_time_intrinsics','wide_integer_intrinsics','chacha20_block_intrinsic','chacha20_xor_intrinsic','chacha20_rng']
env=dict(os.environ,PYTHONPATH=str(repo/'tools')+':'+str(repo),UBELOER_TEST_COMPILER=str(seed),PYTHONDONTWRITEBYTECODE='1')
r=subprocess.run([sys.executable,'-m','unittest','-v',*('test_'+n for n in names)],cwd=repo,env=env,capture_output=True,text=True,check=True)
s=r.stdout+r.stderr;assert 'Ran 12 tests' in s and 'OK' in s and 'skipped' not in s.lower(),s
pathlib.Path(a.receipt).write_text(json.dumps(dict(status='pass',checks=12,methods=names,log=s),indent=2))
