#!/usr/bin/env python3
import argparse,csv,json,collections,hashlib,math
from pathlib import Path

MAX_BUNDLE_BYTES=100_000_000
VARIANTS=[0.55,0.70,0.85]

def read_csv(path):
    with Path(path).open("r",encoding="utf-8-sig",newline="") as f:
        return list(csv.DictReader(f))
def write_csv(path,fields,rows):
    with Path(path).open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader();w.writerows(rows)
def sha256_file(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
    return h.hexdigest()
def all_objects(env):
    objs=getattr(env,"objects",[])
    return list(objs.values()) if isinstance(objs,dict) else list(objs)
def obj_type(obj):
    return str(getattr(getattr(obj,"type",None),"name",getattr(obj,"type","")))
def asset_name(obj):
    return str(getattr(getattr(obj,"assets_file",None),"name",""))
def object_index(env):
    idx=collections.defaultdict(list)
    for obj in all_objects(env):
        try:idx[(asset_name(obj),int(obj.path_id))].append(obj)
        except Exception:pass
    return idx
def as_pair(item):
    if isinstance(item,(list,tuple)) and len(item)>=2:return str(item[0]),item[1],"pair"
    if isinstance(item,dict):
        for left in ("first","key","m_First"):
            if left in item:
                for right in ("second","value","m_Second"):
                    if right in item:return str(item[left]),item[right],"dict"
    return None,None,"unknown"
def update_cutoff(tree,new_value):
    saved=tree.get("m_SavedProperties")
    if not isinstance(saved,dict):raise ValueError("MISSING_m_SavedProperties")
    floats=saved.get("m_Floats")
    if not isinstance(floats,(list,tuple)):raise ValueError("INVALID_m_Floats")
    new=[];found=0;old_values=[]
    for item in floats:
        name,value,kind=as_pair(item)
        if name=="_AlphaCutoff":
            old_values.append(float(value))
            found+=1
            if kind=="pair":
                new.append((item[0],float(new_value)) if isinstance(item,tuple) else [item[0],float(new_value)])
            else:
                x=dict(item)
                key=next(k for k in ("second","value","m_Second") if k in x)
                x[key]=float(new_value);new.append(x)
        else:new.append(item)
    if found!=1:raise ValueError("ALPHA_CUTOFF_ENTRY_COUNT={}".format(found))
    saved["m_Floats"]=new
    tree["m_SavedProperties"]=saved
    return old_values[0]
def read_cutoff(tree):
    saved=tree.get("m_SavedProperties",{})
    floats=saved.get("m_Floats",[]) if isinstance(saved,dict) else []
    hits=[]
    for item in floats:
        name,value,_=as_pair(item)
        if name=="_AlphaCutoff":hits.append(float(value))
    if len(hits)!=1:raise ValueError("VERIFY_ALPHA_CUTOFF_COUNT={}".format(len(hits)))
    return hits[0]
def texture_histograms(search_root,material_refs,resolved_rows):
    import UnityPy
    ref_by_key={}
    for r in resolved_rows:
        if r.get("target_class")=="Texture2D" and r.get("resolution_status")=="RESOLVED":
            ref_by_key[(r.get("target_cab","").upper(),str(r.get("path_id","")))]=r
    unique={}
    material_tex={}
    for r in material_refs:
        if r.get("property_name")!="_AlphaMap":continue
        key=(r.get("target_cab","").upper(),str(r.get("path_id","")))
        rr=ref_by_key.get(key)
        if not rr:continue
        material_tex[str(r.get("material_path_id",""))]=key
        unique.setdefault(key,rr)
    histograms={};metadata=[];errors=[]
    byfile=collections.defaultdict(list)
    for key,r in unique.items():byfile[r.get("candidate_file","")].append((key,r))
    for file,items in sorted(byfile.items()):
        p=Path(file)
        if not p.is_file():
            errors.append({"stage":"ALPHA_TEXTURE_FILE","detail":"NOT_FOUND "+file});continue
        try:
            env=UnityPy.load(str(p));idx=object_index(env)
        except Exception as e:
            errors.append({"stage":"ALPHA_TEXTURE_BUNDLE","detail":file+" "+repr(e)});continue
        for key,r in items:
            try:
                objlist=idx.get((r.get("assets_file",""),int(r.get("path_id","0"))),[])
                if not objlist:raise ValueError("TEXTURE_OBJECT_NOT_FOUND")
                data=objlist[0].parse_as_object()
                image=data.image.convert("L")
                hist=image.histogram()
                histograms[key]=hist
                metadata.append({"texture_name":r.get("target_object_name",""),"cab":key[0],"path_id":key[1],
                                 "width":image.size[0],"height":image.size[1],"pixel_count":image.size[0]*image.size[1],
                                 "decoded_luma_sha256":hashlib.sha256(bytes(image.tobytes())).hexdigest()})
            except Exception as e:errors.append({"stage":"ALPHA_TEXTURE_DECODE","detail":r.get("target_object_name","")+" "+repr(e)})
    return histograms,metadata,material_tex,errors
def passing_percent(hist,cutoff):
    if not hist:return None
    threshold=max(0,min(255,int(math.ceil(float(cutoff)*255.0))))
    passed=sum(hist[threshold:])
    return round(100.0*passed/sum(hist),4) if sum(hist) else 0.0
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--search-root",required=True)
    ap.add_argument("--material-csv",required=True)
    ap.add_argument("--material-refs-csv",required=True)
    ap.add_argument("--resolved-csv",required=True)
    ap.add_argument("--bundle-copy-root",required=True)
    ap.add_argument("--out",required=True)
    a=ap.parse_args()
    import UnityPy
    ver=str(getattr(UnityPy,"__version__",""))
    if ver!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+ver)
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    copyroot=Path(a.bundle_copy_root);copyroot.mkdir(parents=True,exist_ok=True)
    materials=[r for r in read_csv(a.material_csv) if r.get("actual_class")=="Material"]
    refs=read_csv(a.material_refs_csv);resolved=read_csv(a.resolved_csv)
    if len(materials)!=22:raise SystemExit("EXPECTED_22_GRASS_MATERIALS_FOUND={}".format(len(materials)))
    bundles=sorted({r.get("bundle","") for r in materials})
    if len(bundles)!=1:raise SystemExit("EXPECTED_ONE_MATERIAL_BUNDLE_FOUND={}".format(len(bundles)))
    bundle_name=bundles[0]
    matches=list(Path(a.search_root).rglob(Path(bundle_name).name))
    if len(matches)!=1:raise SystemExit("EXPECTED_ONE_SOURCE_BUNDLE_FOUND={}".format(len(matches)))
    source=matches[0]
    source_hash_before=sha256_file(source);source_size=source.stat().st_size
    if source_size>MAX_BUNDLE_BYTES:raise SystemExit("SOURCE_BUNDLE_OVER_100MB")
    histograms,texture_metadata,material_tex,tex_errors=texture_histograms(a.search_root,refs,resolved)
    baseline=collections.defaultdict(list)
    env=UnityPy.load(str(source));idx=object_index(env)
    source_obj_count=len(all_objects(env))
    material_records=[]
    target_keys=[]
    for row in materials:
        key=(row.get("assets_file",""),int(row["path_id"]))
        found=idx.get(key,[])
        if len(found)!=1:raise SystemExit("MATERIAL_OBJECT_RESOLUTION_FAILED "+repr(key)+" count="+str(len(found)))
        obj=found[0]
        if obj_type(obj)!="Material":raise SystemExit("MATERIAL_TYPE_MISMATCH "+repr(key))
        tree=obj.read_typetree()
        old=read_cutoff(tree)
        try:csvold=json.loads(row.get("saved_floats_json",""))
        except Exception:csvold=[]
        original_csv=next((float(x[1]) for x in csvold if isinstance(x,(list,tuple)) and len(x)>1 and x[0]=="_AlphaCutoff"),None)
        if original_csv is None or abs(old-original_csv)>0.00001:
            raise SystemExit("BASELINE_ALPHA_CUTOFF_MISMATCH "+row.get("asset_path",""))
        matid=str(row["path_id"]);tkey=material_tex.get(matid)
        if tkey and tkey in histograms:
            hist=histograms[tkey]
            texname=next((x["texture_name"] for x in texture_metadata if (x["cab"],x["path_id"])==tkey),"")
            current_coverage=passing_percent(hist,old)
        else:texname="";current_coverage=None
        material_records.append({"asset_path":row.get("asset_path",""),"assets_file":key[0],"path_id":key[1],
                                 "material_name":Path(row.get("asset_path","")).name,"baseline_cutoff":old,
                                 "alpha_texture":texname,"baseline_alpha_texel_pass_pct":current_coverage})
        target_keys.append(key)
        baseline[matid].append(old)
    # Three independent bundle builds, all sourced from the untouched original.
    patch_rows=[];bundle_rows=[];copy_paths=[]
    for cutoff in VARIANTS:
        label="{:03d}".format(round(cutoff*100))
        variant_dir=copyroot/("ALPHA_CUTOFF_"+label)
        variant_dir.mkdir(parents=True,exist_ok=True)
        target=variant_dir/source.name
        envv=UnityPy.load(str(source));idxv=object_index(envv)
        changed=0
        variant_mat={}
        for row in materials:
            key=(row.get("assets_file",""),int(row["path_id"]))
            found=idxv.get(key,[])
            if len(found)!=1:raise SystemExit("PATCH_OBJECT_RESOLUTION_FAILED "+repr(key))
            obj=found[0];tree=obj.read_typetree()
            old=read_cutoff(tree)
            recorded=update_cutoff(tree,cutoff)
            if abs(old-recorded)>0.000001:raise SystemExit("PATCH_BASELINE_RACE")
            obj.save_typetree(tree)
            changed+=1;variant_mat[str(row["path_id"])]=(old,cutoff)
            tkey=material_tex.get(str(row["path_id"]))
            hist=histograms.get(tkey) if tkey else None
            coverage=passing_percent(hist,cutoff) if hist else None
            patch_rows.append({"variant":label,"cutoff":cutoff,"material_name":Path(row.get("asset_path","")).name,
                               "path_id":row["path_id"],"original_cutoff":old,"patched_cutoff":cutoff,
                               "alpha_texture":next((x["texture_name"] for x in texture_metadata if tkey and (x["cab"],x["path_id"])==tkey),""),
                               "estimated_alpha_texel_pass_pct":coverage})
        if changed!=22:raise SystemExit("PATCHED_MATERIAL_COUNT_MISMATCH")
        raw=envv.file.save(packer="original")
        if not isinstance(raw,(bytes,bytearray)):raw=bytes(raw)
        if len(raw)>MAX_BUNDLE_BYTES:raise SystemExit("TESTCOPY_BUNDLE_OVER_100MB")
        target.write_bytes(raw)
        # Verify independently by reopening the saved bundle.
        verify=UnityPy.load(str(target));verify_idx=object_index(verify)
        verified=0
        for row in materials:
            key=(row.get("assets_file",""),int(row["path_id"]))
            found=verify_idx.get(key,[])
            if len(found)!=1:raise SystemExit("REOPEN_VERIFY_OBJECT_FAILED "+repr(key))
            tree=found[0].read_typetree();actual=read_cutoff(tree)
            if abs(actual-cutoff)>0.00001:raise SystemExit("REOPEN_VERIFY_CUTOFF_MISMATCH "+row.get("asset_path",""))
            verified+=1
        if verified!=22:raise SystemExit("REOPEN_VERIFY_COUNT_MISMATCH")
        bundle_rows.append({"variant":label,"cutoff":cutoff,"source_bundle":source.name,
                            "source_sha256":source_hash_before,"source_bytes":source_size,
                            "testcopy_path":str(target),"testcopy_sha256":hashlib.sha256(raw).hexdigest(),
                            "testcopy_bytes":len(raw),"materials_patched":changed,"materials_reopened_verified":verified,
                            "bundle_objects_before":source_obj_count,"bundle_objects_after":len(all_objects(verify)),
                            "verification":"PASS"})
        copy_paths.append(str(target))
        print("VARIANT={} CUTOFF={} PATCHED={} VERIFIED={} BYTES={}".format(label,cutoff,changed,verified,len(raw)),flush=True)
    source_hash_after=sha256_file(source)
    if source_hash_before!=source_hash_after:raise SystemExit("ORIGINAL_SOURCE_BUNDLE_HASH_CHANGED")
    texture_rows=[]
    for m in material_records:
        matid=str(m["path_id"]);tkey=material_tex.get(matid);hist=histograms.get(tkey) if tkey else None
        texture_rows.append({"material_name":m["material_name"],"baseline_cutoff":m["baseline_cutoff"],
            "alpha_texture":m["alpha_texture"],"baseline_pass_pct":m["baseline_alpha_texel_pass_pct"],
            **{"pass_pct_at_"+str(round(v*100)):passing_percent(hist,v) if hist else "" for v in VARIANTS},
            "coverage_status":"DECODED" if hist else "NO_ALPHA_HISTOGRAM"})
    write_csv(out/"01_MATERIAL_ALPHA_CUTOFF_MATRIX.csv",
        ["variant","cutoff","material_name","path_id","original_cutoff","patched_cutoff","alpha_texture","estimated_alpha_texel_pass_pct"],patch_rows)
    write_csv(out/"02_MATERIAL_ALPHA_TEXTURE_COVERAGE.csv",
        ["material_name","baseline_cutoff","alpha_texture","baseline_pass_pct","pass_pct_at_55","pass_pct_at_70","pass_pct_at_85","coverage_status"],texture_rows)
    write_csv(out/"03_TESTCOPY_BUNDLE_VERIFICATION.csv",
        ["variant","cutoff","source_bundle","source_sha256","source_bytes","testcopy_path","testcopy_sha256","testcopy_bytes","materials_patched","materials_reopened_verified","bundle_objects_before","bundle_objects_after","verification"],bundle_rows)
    write_csv(out/"04_ALPHA_TEXTURE_METADATA.csv",
        ["texture_name","cab","path_id","width","height","pixel_count","decoded_luma_sha256"],texture_metadata)
    write_csv(out/"05_ERRORS.csv",["stage","detail"],tex_errors)
    lines=["ANIIMO GRASS ALPHA-CUTOFF TEST-COPY BUILDER V13","UNITYPY="+ver,
        "SOURCE_BUNDLE="+source.name,"SOURCE_BUNDLE_BYTES="+str(source_size),
        "SOURCE_SHA256_BEFORE="+source_hash_before,"SOURCE_SHA256_AFTER="+source_hash_after,
        "GRASS_MATERIALS_FOUND={}".format(len(materials)),"MATERIALS_PER_VARIANT=22",
        "VARIANTS="+json.dumps(VARIANTS),"ALPHA_TEXTURES_DECODED={}".format(len(texture_metadata)),
        "MATERIALS_WITH_ALPHA_HISTOGRAM={}".format(sum(1 for x in texture_rows if x["coverage_status"]=="DECODED")),
        "TESTCOPY_BUNDLES_CREATED={}".format(len(bundle_rows)),
        "TESTCOPY_BUNDLES_REOPENED_AND_VERIFIED={}".format(sum(1 for x in bundle_rows if x["verification"]=="PASS")),
        "BUNDLE_OBJECTS_BEFORE="+str(source_obj_count),
        "BUNDLE_OBJECTS_AFTER="+json.dumps([x["bundle_objects_after"] for x in bundle_rows]),
        "ALPHA_TEXTURE_ERRORS={}".format(len(tex_errors)),
        "ORIGINAL_BUNDLE_MODIFIED=FALSE","GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE",
        "TESTCOPIES_ONLY=TRUE","PATCH_SCOPE=_AlphaCutoff_ONLY","INSTANCE_DENSITY_MODIFIED=FALSE",
        "VISUAL_ALPHA_CLIP_TEST_NOT_DENSITY_TEST=TRUE","MAX_TESTCOPY_BUNDLE_BYTES={}".format(MAX_BUNDLE_BYTES)]
    (out/"00_REPORT.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
    for p in out.iterdir():
        if p.is_file() and p.stat().st_size>MAX_BUNDLE_BYTES:raise SystemExit("REPORT_OUTPUT_OVER_100MB="+str(p))
    print("\n".join(lines),flush=True)
if __name__=="__main__":main()
