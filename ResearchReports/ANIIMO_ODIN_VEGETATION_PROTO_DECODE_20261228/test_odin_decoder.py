from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parent
decoder = runpy.run_path(str(ROOT / "decode_vegetation_prototypes.py"))

assert decoder["self_test"]() is True
print("ODIN_DECODER_SELF_TEST=PASS")
print("NESTED_LIST_ARRAY_STRUCT_EXTERNAL_REF=PASS")
