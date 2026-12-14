import json
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pbl_project import prepare as p
from pbl_project.fixture import create
from pbl_project.split142 import read_split

def setup(folder,split="sealed_test"):
    root=Path(folder)/split
    create(root,split=split)
    (root/"manifest.json").unlink()
    for n in p.RUNS[split]:
        (root/f"run-{n:02d}"/"run.json").write_text(json.dumps({
            "schema":"cloud-pbl.run.v1","logical_run":n,"split":split,
            "physical_attempt_id":f"supplied-attempt-{n:02d}"}))
    return root

def hashes(root):
    return {str(q.relative_to(root)):sha256(q.read_bytes()).hexdigest()
            for q in root.rglob("*") if q.is_file()}

class Tests(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory()
    def tearDown(self):self.temp.cleanup()
    def test_existing_inputs_unchanged_and_manifest_loadable(self):
        root=setup(self.temp.name);before=hashes(root)
        result=p.prepare(root,"sealed_test",synthetic=True)
        self.assertEqual(result["generated_sidecars"],[])
        self.assertEqual(before,{k:v for k,v in hashes(root).items() if k!="manifest.json"})
        part=read_split(result["manifest"],"sealed_test")
        self.assertEqual(len(part["rows"]),86)
        with self.assertRaises(Exception):p.prepare(root,"sealed_test")
    def test_missing_sidecar_requires_opt_in(self):
        root=setup(self.temp.name);q=root/"run-19/sidecar.jsonl";q.unlink()
        with self.assertRaises(Exception):p.prepare(root,"sealed_test")
        self.assertFalse(q.exists());self.assertFalse((root/"manifest.json").exists())
    def test_generated_only_missing_and_same_labels(self):
        root=setup(self.temp.name);q=root/"run-19/sidecar.jsonl";original=q.read_bytes();q.unlink()
        before=hashes(root);result=p.prepare(root,"sealed_test",generate_missing_sidecars=True,synthetic=True)
        self.assertEqual(q.read_bytes(),original)
        self.assertEqual(result["generated_sidecars"],["run-19/sidecar.jsonl"])
        self.assertTrue(all(hashes(root)[k]==v for k,v in before.items()))
        self.assertEqual(len(read_split(result["manifest"],"sealed_test")["rows"]),86)
    def test_late_invalid_run_does_not_publish_earlier_sidecar(self):
        root=setup(self.temp.name);(root/"run-19/sidecar.jsonl").unlink()
        (root/"run-20/run.json").write_text('{}')
        with self.assertRaises(Exception):p.prepare(root,"sealed_test",generate_missing_sidecars=True)
        self.assertFalse((root/"run-19/sidecar.jsonl").exists())
        self.assertFalse((root/"manifest.json").exists())
    def test_existing_corrupt_sidecar_never_repaired(self):
        root=setup(self.temp.name);q=root/"run-19/sidecar.jsonl";q.write_bytes(b'{}\n')
        with self.assertRaises(Exception):p.prepare(root,"sealed_test",generate_missing_sidecars=True)
        self.assertEqual(q.read_bytes(),b'{}\n');self.assertFalse((root/"manifest.json").exists())
    def test_wrong_split_and_missing_metadata_refused(self):
        root=setup(self.temp.name)
        with self.assertRaises(Exception):p.prepare(root,"train")
        (root/"run-19/run.json").unlink()
        with self.assertRaises(Exception):p.prepare(root,"sealed_test")
    def test_duplicate_attempt_refused(self):
        root=setup(self.temp.name);q=root/"run-20/run.json";d=json.loads(q.read_bytes())
        d["physical_attempt_id"]="supplied-attempt-19";q.write_text(json.dumps(d))
        with self.assertRaises(Exception):p.prepare(root,"sealed_test")
    def test_symlink_input_refused(self):
        root=setup(self.temp.name);raw=root/"run-19/raw.jsonl";copy=root/"copy.jsonl"
        raw.rename(copy);raw.symlink_to(copy)
        with self.assertRaises(Exception):p.prepare(root,"sealed_test")
    def test_output_escape_refused(self):
        root=setup(self.temp.name)
        with self.assertRaises(Exception):p.prepare(root,"sealed_test",output_name="../escape.json")
    def test_all_three_roles_separately(self):
        for split in p.RUNS:
            root=setup(self.temp.name,split);result=p.prepare(root,split,synthetic=True)
            self.assertEqual([r["logical_run"] for r in result["runs"]],list(p.RUNS[split]))
            self.assertEqual(read_split(result["manifest"],split)["scope"]["split"],split)
    def test_only_requested_folder_is_read(self):
        root=setup(self.temp.name);real=p.read_bound;seen=[]
        def tracked(base,rel,*args):
            self.assertEqual(base,root.resolve());seen.append(rel)
            return real(base,rel,*args)
        with patch.object(p,"read_bound",side_effect=tracked):p.prepare(root,"sealed_test",synthetic=True)
        self.assertTrue(all(v.startswith(("run-19/","run-20/")) for v in seen))
    def test_partial_write_failure_keeps_inputs_and_no_manifest(self):
        root=setup(self.temp.name);(root/"run-19/sidecar.jsonl").unlink();(root/"run-20/sidecar.jsonl").unlink()
        before=hashes(root);real=p.create_only;calls=[]
        def fail_second(path,body):
            calls.append(path)
            if len(calls)==2:raise OSError("synthetic write failure")
            return real(path,body)
        with patch.object(p,"create_only",side_effect=fail_second):
            with self.assertRaisesRegex(RuntimeError,"created sidecars retained"):
                p.prepare(root,"sealed_test",generate_missing_sidecars=True)
        self.assertFalse((root/"manifest.json").exists())
        self.assertTrue((root/"run-19/sidecar.jsonl").exists())
        self.assertTrue(all(hashes(root)[k]==v for k,v in before.items()))

if __name__=="__main__":unittest.main()
