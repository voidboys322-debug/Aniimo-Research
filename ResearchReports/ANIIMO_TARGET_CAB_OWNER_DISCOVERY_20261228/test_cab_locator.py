import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("find_target_cab_owner.py")
spec = importlib.util.spec_from_file_location("find_target_cab_owner", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class CabLocatorTests(unittest.TestCase):
    def test_exact_cab_key(self):
        self.assertTrue(mod.is_target_cab_key("cab-4aa1989e5c0c905bf42eb9cf0b4eafa0"))

    def test_archive_style_cab_key(self):
        self.assertTrue(mod.is_target_cab_key("archive:/CAB-4aa1989e5c0c905bf42eb9cf0b4eafa0/CAB-4aa1989e5c0c905bf42eb9cf0b4eafa0"))

    def test_sharedassets_suffix(self):
        self.assertTrue(mod.is_target_cab_key("CAB-4aa1989e5c0c905bf42eb9cf0b4eafa0.sharedAssets"))

    def test_wrong_cab_is_rejected(self):
        self.assertFalse(mod.is_target_cab_key("cab-4aa1989e5c0c905bf42eb9cf0b4eafa1"))

    def test_three_target_script_ids(self):
        self.assertEqual(len(mod.TARGET_SCRIPT_IDS), 3)
        self.assertIn(3829710433768389365, mod.TARGET_SCRIPT_IDS)
        self.assertIn(655924731241630425, mod.TARGET_SCRIPT_IDS)
        self.assertIn(-5512893279437466124, mod.TARGET_SCRIPT_IDS)

if __name__ == "__main__":
    unittest.main()
