import unittest, tempfile, shutil, subprocess, sys, pathlib, json, hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
class LabTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.p=pathlib.Path(self.t.name)
        shutil.copyfile(ROOT/'lab.py',self.p/'lab.py');(self.p/'experiments').mkdir()
    def tearDown(self):self.t.cleanup()
    def call(self,*args):
        return subprocess.run([sys.executable,str(self.p/'lab.py'),*args],capture_output=True,text=True)
    def test_empty(self):self.assertEqual(self.call('validate').returncode,0)
    def test_create_discover_show(self):
        self.assertEqual(self.call('new','test-module','--title','Test','--category','native').returncode,0)
        self.assertIn('test-module',self.call('list').stdout)
        self.assertEqual(json.loads(self.call('show','test-module').stdout)['status'],'draft')
        self.assertEqual(self.call('run','test-module').returncode,3)
        self.assertEqual(self.call('new','test-module','--title','Test','--category','native').returncode,2)
    def test_id_path_guard(self):self.assertEqual(self.call('new','../escape','--title','X','--category','X').returncode,2)
    def test_invalid_manifest(self):
        a=self.p/'experiments'/'bad';a.mkdir();(a/'manifest.json').write_text('{}')
        self.assertEqual(self.call('validate').returncode,2)
    def test_missing_dependency(self):
        shutil.copytree(ROOT/'experiments'/'checker-cache-20261228',self.p/'experiments'/'checker-cache-20261228')
        f=self.p/'experiments'/'checker-cache-20261228'/'manifest.json';d=json.loads(f.read_text());d['dependencies']=['unlikely-uninstalled-dependency-abcdef'];f.write_text(json.dumps(d))
        self.assertEqual(self.call('run','checker-cache-20261228').returncode,4)
    def test_actual_runner_pin_receipt_and_dirty_guards(self):
        repo=self.p/'sample-repo';repo.mkdir()
        def git(*args):return subprocess.check_output(['git','-C',str(repo),*args],text=True,stderr=subprocess.DEVNULL).strip()
        git('init','-q');(repo/'seed').write_bytes(b'fixture-seed');git('add','seed')
        git('-c','user.name=Lab Test','-c','user.email=test@example.invalid','commit','-qm','isolated fixture')
        commit=git('rev-parse','HEAD')
        self.assertEqual(self.call('new','fake','--title','Fake','--category','test').returncode,0)
        module=self.p/'experiments'/'fake';f=module/'manifest.json';d=json.loads(f.read_text())
        d.update(status='runnable',expected_checks=2,mantle={'commit':commit,'seed_path':'seed','seed_sha256':hashlib.sha256(b'fixture-seed').hexdigest()})
        f.write_text(json.dumps(d))
        def make_runner(n):
            (module/'run.py').write_text("import argparse,json,pathlib\np=argparse.ArgumentParser();p.add_argument('--mantle');p.add_argument('--work');p.add_argument('--receipt');a=p.parse_args();pathlib.Path(a.receipt).write_text(json.dumps({'status':'pass','checks':"+str(n)+"}))")
        make_runner(1)
        self.assertEqual(self.call('run','fake','--mantle',str(repo)).returncode,5)
        for invalid in (None, [], 2, 'pass', True):
            with self.subTest(receipt=invalid):
                (module/'run.py').write_text("import argparse,json,pathlib\np=argparse.ArgumentParser();p.add_argument('--mantle');p.add_argument('--work');p.add_argument('--receipt');a=p.parse_args();pathlib.Path(a.receipt).write_text("+repr(json.dumps(invalid))+")")
                output=self.p/'invalid-receipt.json'
                result=self.call('run','fake','--mantle',str(repo),'--record','--receipt',str(output))
                self.assertEqual(result.returncode,5)
                self.assertIn('Receipt does not establish success',result.stderr)
                self.assertNotIn('Traceback',result.stderr)
                self.assertFalse(output.exists())
                self.assertEqual(json.loads(self.call('results').stdout),[])
        make_runner(2)
        self.assertEqual(self.call('run','fake','--mantle',str(repo),'--record').returncode,0)
        records=json.loads(self.call('results').stdout);self.assertEqual(len(records),1);self.assertEqual(records[0]['observations'],2)
        (repo/'seed').write_bytes(b'mutated')
        self.assertEqual(self.call('run','fake','--mantle',str(repo)).returncode,4)
        git('restore','seed');d['mantle']['commit']='0'*40;f.write_text(json.dumps(d))
        self.assertEqual(self.call('run','fake','--mantle',str(repo)).returncode,4)
if __name__=='__main__': unittest.main()
