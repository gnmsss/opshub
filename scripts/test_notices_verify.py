import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('notices',Path(__file__).with_name('notices_verify.py'))
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
class NoticeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='ce-notice-unit-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);(self.root/'npm').mkdir();(self.root/'npm/LICENSE').write_bytes(b'synthetic permission notice\n')
        data=(self.root/'npm/LICENSE').read_bytes()
        self.m={'schema':1,'entries':[{'path':'npm/LICENSE','source':'npm-tarball','module':'synthetic','version':'1.0','source_path':'package/LICENSE','sha256':hashlib.sha256(data).hexdigest(),'size':len(data),'status':'preserved_license'}]};self.save()
    def save(self): (self.root/'manifest.json').write_text(json.dumps(self.m))
    def reject(self):
        with self.assertRaises((v.Rejected,OSError)):v.verify(self.root)
    def test_positive(self):self.assertEqual(v.verify(self.root)['verified_files'],1)
    def test_versioned_module_path(self):
        n='go-modules/example.org/module@v1.2.3+meta/LICENSE';p=self.root/n;p.parent.mkdir(parents=True);(self.root/'npm/LICENSE').rename(p);(self.root/'npm').rmdir();self.m['entries'][0]['path']=n;self.save();self.assertEqual(v.verify(self.root)['verified_files'],1)
    def test_source_reference_is_not_followed(self):
        self.m['entries'][0]['source_path']='https://invalid.example/not-a-payload';self.save();self.assertEqual(v.verify(self.root)['verified_files'],1)
    def test_hash_size_mismatch(self):
        for key,val in [('sha256','0'*64),('size',1)]:
            m=copy.deepcopy(self.m);self.m['entries'][0][key]=val;self.save();self.reject();self.m=m
    def test_extra_and_missing(self):
        f=self.root/'extra';f.write_bytes(b'x');self.reject();f.unlink();(self.root/'npm/LICENSE').unlink();self.reject()
    def test_extra_directory(self):(self.root/'unlisted').mkdir();self.reject()
    def test_file_directory_and_root_links(self):
        original=self.root/'npm/LICENSE';original.unlink();original.symlink_to('/nonexistent');self.reject();original.unlink()
        (self.root/'npm').rmdir();(self.root/'npm').symlink_to('/nonexistent');self.reject()
        link=self.root/'root-link';link.symlink_to(self.root)
        with self.assertRaises(OSError):v.verify(link)
    def test_hardlink_and_fifo(self):
        f=self.root/'npm/LICENSE';os.link(f,self.root/'linked');self.reject();(self.root/'linked').unlink();f.unlink();os.mkfifo(f);self.reject()
    def test_manifest_link(self):
        p=self.root/'manifest.json';p.unlink();p.symlink_to('/nonexistent');self.reject()
    def test_path_traversal(self):
        for n in ('../LICENSE','/LICENSE','a/../b','a//b','a\\b','a:b','manifest.json','.', 'a\n'):
            self.m['entries'][0]['path']=n;self.save();self.reject()
    def test_schema_duplicates_and_types(self):
        raw=(self.root/'manifest.json').read_text();(self.root/'manifest.json').write_text(raw.replace('"schema": 1','"schema": 1,"schema": 1'));self.reject()
        self.m['entries'].append(copy.deepcopy(self.m['entries'][0]));self.save();self.reject()
        self.m['entries'].pop();self.m['schema']=True;self.save();self.reject()
    def test_limits_and_unknown_fields(self):
        self.m['entries'][0]['size']=v.MAX_FILE+1;self.save();self.reject()
        self.m['entries'][0]['size']=1;self.m['unexpected']='x';self.save();self.reject()
    def test_cli_class_only(self):
        for args in (['--root','/nonexistent/private-value'],['--unknown-private-value']):
            r=subprocess.run(['/usr/bin/python3',str(Path(v.__file__)),*args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=10,env={'PATH':'/usr/bin:/bin','PYTHONDONTWRITEBYTECODE':'1'})
            self.assertEqual(r.returncode,1);self.assertTrue(r.stdout.startswith(b'rejected: '));self.assertNotIn(b'private-value',r.stdout)
if __name__=='__main__':unittest.main()
