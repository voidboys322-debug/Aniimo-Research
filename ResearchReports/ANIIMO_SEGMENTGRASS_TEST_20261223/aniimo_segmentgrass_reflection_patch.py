#!/usr/bin/env python3
"""Prepare and reload-validate three targeted Aniimo vegetation shader bundles.

This script writes only staged outputs. The PowerShell wrapper replaces live
bundles only after all outputs have passed reload validation.
"""
from __future__ import annotations
import argparse, copy, hashlib, json, sys
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 100_000_000
SPECS = [
 {"file":"allshaders_cs_r_0f31810f2733bb60e95915dd855746c0.uab","size":763178,"sha256":"018474cbda8f739078aa1a653b8746f215b365e197266c9d7bb52e75567480bc","shader":"SegmentGrassInstanceDataGenerator","old":"GenerateCount","new":"DisabledCount","buffer":"$Globals","offset":92,"type":1,"count":4},
 {"file":"allshaders_cs_l_5c1dae35c80aa8e779cddece14c41dd9.uab","size":624506,"sha256":"a4a8946494236540f49d553e53df01aaebb518a9022c5812925d7fd456989283","shader":"VegetationCull","old":"_DensityScale","new":"_DensityScale_DISABLED","buffer":"$Globals","offset":32,"type":0,"count":2},
 {"file":"allshaders_cs_0_50681c9c1ea5fe7f0f5b5d5b16dbbdce.uab","size":1140988,"sha256":"2b6fc663f8b412cd318d0dfd1b247420efacd93ecb9339b0193faa15a1ac3d5a","shader":"Initialize_Grass_0_FoliageVoxelParticles_0","old":"_FoliageVoxel_GrassParticlesPerVoxel","new":"_FoliageVoxel_GrassParticlesPerVoxel_DISABLED","buffer":"_XParticlesParameters","offset":32,"type":0,"count":2},
]

def walk(tree):
    for vi,v in enumerate(tree.get("variants",[])):
        for bi,cb in enumerate(v.get("constantBuffers",[])):
            for pi,p in enumerate(cb.get("params",[])):
                yield vi,bi,pi,cb,p

def count_name(tree,name):
    return sum(1 for *_x,p in walk(tree) if p.get("name")==name)

def transform(tree,spec):
    if tree.get("m_Name") != spec["shader"]:
        raise ValueError(f"{spec['file']}: expected {spec['shader']}, got {tree.get('m_Name')!r}")
    out=copy.deepcopy(tree); n=0
    for _vi,_bi,_pi,cb,p in walk(out):
        if p.get("name") != spec["old"]: continue
        if cb.get("name") != spec["buffer"] or p.get("offset") != spec["offset"] or p.get("type") != spec["type"]:
            raise ValueError(f"{spec['shader']}: parameter layout changed; refusing patch")
        p["name"]=spec["new"]; n+=1
    if n != spec["count"] or count_name(out,spec["old"]) != 0 or count_name(out,spec["new"]) != n:
        raise ValueError(f"{spec['shader']}: expected {spec['count']} names, transformed {n}")
    return out,n

def find_shader(env,name):
    matches=[]
    for obj in env.objects:
        try:
            if obj.type.name=="ComputeShader" and obj.peek_name()==name: matches.append(obj)
        except Exception: pass
    if len(matches)!=1: raise RuntimeError(f"{name}: expected one shader object, found {len(matches)}")
    return matches[0]

def reverse(tree,spec):
    out=copy.deepcopy(tree)
    for *_x,p in walk(out):
        if p.get("name")==spec["new"]: p["name"]=spec["old"]
    return out

def self_test(root):
    from importlib.metadata import version
    uv=version("UnityPy")
    if uv!="1.25.4": raise RuntimeError(f"Expected UnityPy 1.25.4, got {uv}")
    fixtures=[
      "ResearchReports/ANIIMO_VEGETATION_TARGET_DUMP_20261222_160722/OBJECTS/ComputeShader_SegmentGrassInstanceDataGenerator_neg7323951062196972853/object_typetree.json",
      "ResearchReports/ANIIMO_VEGETATION_TARGET_DUMP_20261222_160722/OBJECTS/ComputeShader_VegetationCull_6726514711603263213/object_typetree.json",
      "ResearchReports/ANIIMO_VEGETATION_TARGET_DUMP_20261222_160722/OBJECTS/ComputeShader_Initialize_Grass_0_FoliageVoxelParticles_0_5450669085432269151/object_typetree.json",
    ]
    for spec,rel in zip(SPECS,fixtures):
        original=json.loads((root/rel).read_text(encoding="utf-8"))
        changed,n=transform(original,spec)
        assert n==spec["count"] and reverse(changed,spec)==original
        print(f"SELF_TEST=PASS SHADER={spec['shader']} RENAMES={n}")
    print(f"UNITYPY_VERSION={uv}")
    print("NON_TARGET_FIELDS_CHANGED=0")
    print("STATIC_FIXTURES=3/3 PASS")
    print("RUNTIME_EFFECT=UNVERIFIED_UNTIL_IN_GAME_TEST")

def patch_one(source,out,spec,UnityPy):
    if not source.is_file(): raise FileNotFoundError(source)
    raw=source.read_bytes()
    if len(raw)!=spec["size"] or hashlib.sha256(raw).hexdigest()!=spec["sha256"]:
        raise RuntimeError(f"{source.name}: source size/hash differs from researched build; refusing")
    env=UnityPy.load(raw)
    bundle=getattr(env,"file",None)
    if bundle is None or not hasattr(bundle,"save"): raise RuntimeError(f"{source.name}: no writable Unity bundle")
    if getattr(bundle,"decryptor",None) is not None: raise RuntimeError(f"{source.name}: encrypted bundle; refusing")
    shader=find_shader(env,spec["shader"])
    original=shader.parse_as_dict()
    changed,n=transform(original,spec)
    shader.patch(changed)
    payload=bytes(bundle.save(packer="original"))
    if not payload or len(payload)>MAX_FILE_BYTES: raise RuntimeError(f"{source.name}: invalid output size")
    out.parent.mkdir(parents=True,exist_ok=True); out.write_bytes(payload)
    check=UnityPy.load(payload)
    check_tree=find_shader(check,spec["shader"]).parse_as_dict()
    if count_name(check_tree,spec["old"])!=0 or count_name(check_tree,spec["new"])!=n or reverse(check_tree,spec)!=original:
        out.unlink(missing_ok=True)
        raise RuntimeError(f"{source.name}: reload verification failed or non-target fields changed")
    return {"file":spec["file"],"output":str(out),"source_sha256":hashlib.sha256(raw).hexdigest(),
            "patched_sha256":hashlib.sha256(payload).hexdigest(),"source_bytes":len(raw),
            "patched_bytes":len(payload),"shader":spec["shader"],"renames":n,"reload":"PASS"}

def prepare(game_root,stage):
    import UnityPy
    from importlib.metadata import version
    uv=version("UnityPy")
    if uv!="1.25.4": raise RuntimeError(f"Expected UnityPy 1.25.4, got {uv}")
    package=game_root/"Aniimo_Data/StreamingAssets/cvs/res/uab/win/DefaultPackage"
    if not package.is_dir(): raise FileNotFoundError(package)
    results=[]
    try:
        for spec in SPECS:
            result=patch_one(package/spec["file"],stage/spec["file"],spec,UnityPy)
            results.append(result)
            print(f"PREPARED={result['file']} SHA256={result['patched_sha256']} BYTES={result['patched_bytes']} RENAMES={result['renames']} RELOAD=PASS")
    except Exception:
        for item in results:
            try: Path(item["output"]).unlink(missing_ok=True)
            except Exception: pass
        raise
    report={"unitypy_version":uv,"package":str(package),"bundles":results,
            "all_reload_validations_pass":len(results)==3 and all(x["reload"]=="PASS" for x in results),
            "live_game_files_modified":False,"runtime_effect":"UNVERIFIED_UNTIL_IN_GAME_TEST"}
    (stage/"PREPARE_REPORT.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print("ALL_THREE_BUNDLES=READY")
    print("LIVE_GAME_FILES_MODIFIED=False")

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--self-test",action="store_true")
    ap.add_argument("--fixture-root",type=Path,default=Path("."))
    ap.add_argument("--prepare",action="store_true")
    ap.add_argument("--game-root",type=Path)
    ap.add_argument("--stage",type=Path)
    a=ap.parse_args()
    try:
        if a.self_test: self_test(a.fixture_root); return 0
        if a.prepare:
            if not a.game_root or not a.stage: ap.error("--prepare needs --game-root and --stage")
            prepare(a.game_root,a.stage); return 0
        ap.error("select --self-test or --prepare")
    except Exception as e:
        print(f"ERROR={type(e).__name__}: {e}",file=sys.stderr); return 2

if __name__=="__main__": raise SystemExit(main())
