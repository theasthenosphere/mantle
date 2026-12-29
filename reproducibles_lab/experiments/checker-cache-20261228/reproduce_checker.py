#!/usr/bin/env python3
"""Independent Mantle/Anvil warm-cache and fresh-check differential repro.
Usage: python3 reproduce_checker.py /path/to/pinned/mantle
Creates only temporary files and executes the audited repository's compiler.
"""
import json, subprocess, sys, tempfile
from pathlib import Path
repo=Path(sys.argv[1]).resolve()
checker=repo/'tools/anvil_check.py'
seed=repo/'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
valid='fn main() -> i32 { let x: &str = "http://example"; 0 }\n'
cases=[('parse_error','let ; 0'),('borrow_error','let mut y: i32 = 0; let r: &mut i32 = &mut y; let t: &mut i32 = &mut y; *r + *t'),('type_error','let z: i32 = "bad"; z'),('unresolved_symbol','missing_function()')]
results=[]
for name,tail in cases:
 with tempfile.TemporaryDirectory(prefix='mantle-cache-audit-') as td:
  root=Path(td); p=root/'main.ub'; cache=root/'cache'; out=root/'program'
  cmd=[sys.executable,str(checker),str(p),'--cache-dir',str(cache),'--json','--jobs','1']
  def check(force=False):
   proc=subprocess.run(cmd+(['--force'] if force else []),capture_output=True,text=True,timeout=30)
   return dict(returncode=proc.returncode,report=json.loads(proc.stdout),stderr=proc.stderr)
  p.write_text(valid); initial=check()
  invalid='fn main() -> i32 { let x: &str = "http://example"; '+tail+' }\n'
  p.write_text(invalid); warm=check(); forced=check(True)
  c=subprocess.run([str(seed),str(p),str(out)],capture_output=True,text=True,timeout=30)
  results.append(dict(case=name,valid_source=valid,invalid_source=invalid,initial=initial,warm=warm,forced=forced,full_compile=dict(returncode=c.returncode,stdout=c.stdout,stderr=c.stderr)))
print(json.dumps(results,indent=2))
