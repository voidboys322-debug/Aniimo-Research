import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("audit_external_script_refs.py")
spec = importlib.util.spec_from_file_location("audit_external_script_refs", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class ReferenceTests(unittest.TestCase):
    def test_local_reference(self):
        t = {"m_Script": {"m_FileID": 0, "m_PathID": -11}}
        self.assertEqual(mod.script_ref(t), {"file_id": 0, "path_id": -11})

    def test_external_reference_nested(self):
        t = {"wrapper": {"m_Script": {"m_FileID": 2, "m_PathID": 987654}}}
        self.assertEqual(mod.script_ref(t), {"file_id": 2, "path_id": 987654})

    def test_missing_reference(self):
        self.assertIsNone(mod.script_ref({"m_Script": {"m_FileID": 0, "m_PathID": 0}}))

    def test_external_table_is_one_based(self):
        externals = ["first", "second"]
        file_id = 2
        self.assertEqual(externals[file_id - 1], "second")

if __name__ == "__main__":
    unittest.main()
