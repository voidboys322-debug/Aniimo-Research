import os, sys, json, hashlib, traceback
from pathlib import Path
import UnityPy

ROOT = Path(r"E:\Program Files (x86)\Steam\steamapps\common\Aniimo\Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage")
OUT = Path(sys.argv[1])
TARGET = 6726514711603263213
report = []
found = False
codes = {}

def as_bytes(v):
    if isinstance(v, bytes): return v
    if isinstance(v, bytearray): return bytes(v)
    if isinstance(v, memoryview): return v.tobytes()
    if isinstance(v, list):
        try: return bytes(v)
        except: return None
    return None

def walk_variants(tree):
    variants = tree.get("variants", [])
    for vi, variant in enumerate(variants):
        kernels = variant.get("kernels", [])
        for ki, kernel in enumerate(kernels):
            kname = kernel.get("name", "kernel_%d" % ki)
            for ui, uv in enumerate(kernel.get("uniqueVariants", [])):
                code = as_bytes(uv.get("code"))
                if code:
                    yield vi, ki, ui, kname, code

try:
    bundles = list(ROOT.glob("allshaders_cs_l_*.uab"))
    report.append("CANDIDATE_BUNDLES=%d" % len(bundles))
    for bundle in bundles:
        try:
            env = UnityPy.load(str(bundle))
            for obj in env.objects:
                if int(obj.path_id) != TARGET:
                    continue
                found = True
                report.append("BUNDLE=" + bundle.name)
                report.append("PATH_ID=" + str(obj.path_id))
                tree = obj.read_typetree()
                for vi, ki, ui, name, code in walk_variants(tree):
                    sha = hashlib.sha256(code).hexdigest()
                    key = sha
                    if key not in codes:
                        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in name)
                        fn = "%s_v%d_k%d_u%d_%s.dxbc" % (safe, vi, ki, ui, sha[:12])
                        (OUT / fn).write_bytes(code)
                        codes[key] = {"file": fn, "name": name, "bytes": len(code), "sha256": sha,
                                      "variants": []}
                    codes[key]["variants"].append([vi, ki, ui])
                    report.append("KERNEL=%s VARIANT=%d KERNEL_INDEX=%d UNIQUE=%d SIZE=%d SHA256=%s FILE=%s" %
                                  (name, vi, ki, ui, len(code), sha, codes[key]["file"]))
        except Exception as e:
            report.append("BUNDLE_ERROR=%s | %s" % (bundle.name, repr(e)))
    report.append("TARGET_FOUND=" + str(found))
    report.append("UNIQUE_DXBC=" + str(len(codes)))
    report.append("RECORDS=" + str(sum(len(x["variants"]) for x in codes.values())))
    (OUT / "DXBC_INDEX.json").write_text(json.dumps(list(codes.values()), indent=2), encoding="utf-8")
except Exception:
    report.append(traceback.format_exc())

(OUT / "EXTRACTION_REPORT.txt").write_text("\n".join(report), encoding="utf-8")
print("\n".join(report))
