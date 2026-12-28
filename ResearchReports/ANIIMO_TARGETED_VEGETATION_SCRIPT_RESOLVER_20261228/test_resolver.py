import importlib.util
import sys
import types
from pathlib import Path

SCRIPT = Path(__file__).with_name("resolve_vegetation_controls.py")
SPEC = importlib.util.spec_from_file_location("vegetation_resolver", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

def test_script_reference_single_level():
    tree = {"m_Script": {"m_FileID": 0, "m_PathID": 123456}}
    assert MODULE.get_script_ref(tree) == {"file_id": 0, "path_id": 123456}

def test_script_reference_nested():
    tree = {
        "m_Fields": [
            {"m_Script": {"m_FileID": 7, "m_PathID": -987654321}}
        ]
    }
    assert MODULE.get_script_ref(tree) == {"file_id": 7, "path_id": -987654321}

def test_missing_script_reference():
    assert MODULE.get_script_ref({"m_Name": "NoScript"}) is None

if __name__ == "__main__":
    test_script_reference_single_level()
    test_script_reference_nested()
    test_missing_script_reference()
    print("RESOLVER_UNIT_TESTS=3_PASS")
