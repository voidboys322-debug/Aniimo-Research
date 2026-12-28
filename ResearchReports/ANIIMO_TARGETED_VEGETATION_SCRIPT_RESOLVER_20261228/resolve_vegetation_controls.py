import argparse
import csv
import json
import re
import traceback
from collections import Counter, defaultdict
from pathlib import Path

TARGET_BUNDLES = [
    "mres_level_runtime_exunity_0_54c5154a00b6982b76c090349c097a67.uab",
    "mres_level_runtime_exunity_1_7ff6d58527998c83fe23364356b4c25d.uab",
    "mres_level_runtime_exunity_2_212e0445ad7e989eb20fedd9b4665b1d.uab",
    "mres_level_runtime_exunity_3_52754e65e50b6042ff6f77b9a8911b9c.uab",
    "mres_level_runtime_exunity_4_3938a42949a704ecb9fb358ac1e89a0a.uab",
    "mres_level_runtime_exunity_5_873930930e4a5a15ccd858d9dc8e9ebb.uab",
    "mres_level_runtime_exunity_6_54ddc8a1fdb6292f2de2145aed0a98cb.uab",
    "mres_level_levelstream_exunity_0_1a75db8da8be1e5bbc5539be36b1cf5a.uab",
    "mres_level_levellayout_exasset_0_a1edd3e59f9347d4f3de6e02ed5c749f.uab",
    "mres_level_levellayout_exasset_1_e14a15872a6a6d50a91560c1f8395665.uab",
    "ar_leve_level_bw_n_global_321683f9_pre_0_bef8587d97594062833f4387793379b1.uab",
    "ar_leve_levellayou_level__77ca6a57_uni_0_9fe6b54bf2b82427d14bbe632da5e73b.uab",
    "ar_leve_levelstrea_level__23aa685f_uni_0_1573261b8c018703dcb1fa43111f83d5.uab",
    "ar_leve_levelstrea_level__4a1d4c15_uni_0_ebb838dbd42348cd9355010aa15bcacc.uab",
    "ar_rexp_entlv_bw_countryoftime_ass_0_c1f9363ad9cab52fb3fbe32eb6ac1974.uab",
    "aexp_wildentlv_fb_home_01_ass_0_1494094003e1226f51814755c4fbb47b.uab",
    "ar_rexp_entlv_bw_grabeggs_ass_0_7dda4d2af22498740ef4671117c2ec00.uab",
    "mexp_level_wildlevel_exasset_0_639dc01df0ea7db255d091d658cfa09d.uab",
    "mexp_level_wildlevel_exasset_1_842f84207e5336441230e80cdb459f9c.uab",
]
TARGET_FIELDS = {
    "m_EnableVegetation", "drawGrass", "drawVegetation",
    "m_GrassCullDistance", "m_TreeCullDistance", "m_ImpostorCullDistance",
    "m_GrassFadeCurve", "m_EnableGrassProxyShadow",
    "m_DetailPrototypes", "m_TreePrototypes",
    "m_WavingGrassStrength", "m_WavingGrassAmount", "m_DetailScatterMode",
    "m_PlantDensity", "m_GrowDensity", "m_MeshSpawnDensity",
    "m_DefaultGroupVegetationIndices", "m_EnableGrass",
    "m_VegetationDensity", "m_GrassDensity", "m_VegetationDensityScale",
    "m_GrassDensityScale"
}
CONTROL_RE = re.compile("|".join(re.escape(x) for x in sorted(TARGET_FIELDS, key=len, reverse=True)), re.I)

def norm(value, depth=0):
    if depth>12:
        return "<MAX_DEPTH>"
    if value is None or isinstance(value,(str,int,float,bool)):
        return value
    if isinstance(value,dict):
        return {str(k):norm(v,depth+1) for k,v in value.items()}
    if isinstance(value,(tuple,list)):
        return [norm(v,depth+1) for v in value[:1000]]
    if hasattr(value,"m_PathID"):
        return {"file_id":int(getattr(value,"m_FileID",0)),"path_id":int(getattr(value,"m_PathID",0))}
    return str(value)[:500]

def walk(value, path="$", depth=0):
    if depth>18:
        return
    if isinstance(value,dict):
        for key,child in value.items():
            p=path+"."+str(key)
            yield str(key),p,child
            yield from walk(child,p,depth+1)
    elif isinstance(value,(list,tuple)):
        for i,child in enumerate(value[:1000]):
            yield from walk(child,path+"["+str(i)+"]",depth+1)

def get_script_ref(tree):
    if not isinstance(tree,dict):
        return None
    refs=[]
    for key,_field_path,value in walk(tree):
        if key=="m_Script" and isinstance(value,dict):
            try:
                refs.append({"file_id":int(value.get("m_FileID",value.get("file_id",0))),
                             "path_id":int(value.get("m_PathID",value.get("path_id",0)))})
            except Exception:
                pass
    return refs[0] if refs else None

def main():
    import UnityPy
    ap=argparse.ArgumentParser()
    ap.add_argument("--root",required=True)
    ap.add_argument("--out",required=True)
    args=ap.parse_args()
    root=Path(args.root)
    out=Path(args.out)
    out.mkdir(parents=True,exist_ok=True)
    unitypy_version=str(getattr(UnityPy,"__version__","unknown"))
    if unitypy_version != "1.25.4":
        raise SystemExit("UNITYPY_VERSION_MISMATCH=" + unitypy_version)
    print("UNITYPY=" + unitypy_version,flush=True)

    matches=[]
    parse_errors=[]
    bundle_summary=[]
    missing=[]
    for bundle_name in TARGET_BUNDLES:
        bundle_path=root/bundle_name
        if not bundle_path.is_file():
            missing.append(bundle_name)
            continue
        print("BUNDLE_START="+bundle_name,flush=True)
        env=None
        script_map={}
        pending=[]
        type_counts=Counter()
        try:
            env=UnityPy.load(str(bundle_path))
            objs=list(env.objects)
            for obj in objs:
                typ=str(getattr(getattr(obj,"type",None),"name",getattr(obj,"type","UNKNOWN")))
                type_counts[typ]+=1
                if typ=="MonoScript":
                    try:
                        st=obj.read_typetree()
                        script_map[int(getattr(obj,"path_id",0))]={
                            "path_id":int(getattr(obj,"path_id",0)),
                            "name":str(st.get("m_Name","")),
                            "class_name":str(st.get("m_ClassName","")),
                            "namespace":str(st.get("m_Namespace","")),
                            "assembly":str(st.get("m_AssemblyName","")),
                            "tree":norm(st)
                        }
                    except Exception as exc:
                        parse_errors.append({"bundle":bundle_name,"type":"MonoScript","path_id":int(getattr(obj,"path_id",0)),"error":repr(exc)})
            for obj in objs:
                typ=str(getattr(getattr(obj,"type",None),"name",getattr(obj,"type","UNKNOWN")))
                if typ not in ("MonoBehaviour","ScriptableObject"):
                    continue
                try:
                    tree=obj.read_typetree()
                except Exception as exc:
                    parse_errors.append({"bundle":bundle_name,"type":typ,"path_id":int(getattr(obj,"path_id",0)),"error":repr(exc)})
                    continue
                found=[]
                for key,field_path,value in walk(tree):
                    if key in TARGET_FIELDS:
                        found.append((key,field_path,value))
                if not found:
                    continue
                script_ref=get_script_ref(tree)
                script=(script_map.get(script_ref["path_id"]) if script_ref and script_ref["file_id"]==0 else None)
                path_id=int(getattr(obj,"path_id",0))
                obj_name=str(tree.get("m_Name",tree.get("name",""))) if isinstance(tree,dict) else ""
                class_hint=str(tree.get("m_EditorClassIdentifier",tree.get("m_ClassName",""))) if isinstance(tree,dict) else ""
                for key,field_path,value in found:
                    matches.append({
                        "bundle":bundle_name,
                        "path_id":path_id,
                        "type":typ,
                        "object_name":obj_name,
                        "class_hint":class_hint,
                        "script_path_id":(script_ref or {}).get("path_id",""),
                        "script_class":(script or {}).get("class_name",""),
                        "script_namespace":(script or {}).get("namespace",""),
                        "script_assembly":(script or {}).get("assembly",""),
                        "script_name":(script or {}).get("name",""),
                        "field":key,
                        "field_path":field_path,
                        "value":json.dumps(norm(value),ensure_ascii=False,separators=(",",":"))[:4000],
                        "script_resolved":bool(script)
                    })
                pending.append(path_id)
            bundle_summary.append({
                "bundle":bundle_name,
                "objects":len(objs),
                "mono_scripts":len(script_map),
                "mono_behaviours_with_target_fields":len(pending),
                "types":json.dumps(type_counts,ensure_ascii=False,sort_keys=True)
            })
            print("BUNDLE_DONE={} OBJECTS={} SCRIPTS={} MATCHING_MONOBEHAVIOURS={} TARGET_ROWS={}".format(
                bundle_name,len(objs),len(script_map),len(pending),sum(1 for r in matches if r["bundle"]==bundle_name)
            ),flush=True)
        except Exception as exc:
            parse_errors.append({
                "bundle":bundle_name,
                "type":"BUNDLE",
                "path_id":"",
                "error":repr(exc),
                "traceback":traceback.format_exc()
            })
            print("BUNDLE_ERROR={} ERROR={}".format(bundle_name,repr(exc)),flush=True)
            print(traceback.format_exc(),flush=True)
        finally:
            try: del env
            except Exception: pass

    def write_csv(path,fields,rows):
        with path.open("w",encoding="utf-8-sig",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)

    fields=["bundle","path_id","type","object_name","class_hint","script_path_id",
            "script_class","script_namespace","script_assembly","script_name",
            "field","field_path","value","script_resolved"]
    matches.sort(key=lambda r:(r["bundle"],r["script_class"],r["field"],r["path_id"]))
    write_csv(out/"01_RESOLVED_VEGETATION_CONTROL_CLASSES.csv",fields,matches)
    write_csv(out/"02_TARGET_BUNDLE_SUMMARY.csv",
              ["bundle","objects","mono_scripts","mono_behaviours_with_target_fields","types"],bundle_summary)
    write_csv(out/"03_PARSE_ERRORS.csv",["bundle","type","path_id","error","traceback"],parse_errors)
    enable_rows=sum(1 for r in matches if r["field"]=="m_EnableVegetation")
    enable_resolved=sum(1 for r in matches if r["field"]=="m_EnableVegetation" and r["script_resolved"])
    report=[
        "ANIIMO TARGETED VEGETATION CONTROL SCRIPT RESOLUTION",
        "UNITYPY="+str(getattr(UnityPy,"__version__","unknown")),
        "BUNDLES_REQUESTED={}".format(len(TARGET_BUNDLES)),
        "BUNDLES_FOUND={}".format(len(bundle_summary)),
        "BUNDLES_MISSING={}".format(len(missing)),
        "BUNDLES_ERRORS={}".format(sum(1 for x in parse_errors if x["type"]=="BUNDLE")),
        "OBJECTS_WITH_TARGET_FIELDS={}".format(len(set((r["bundle"],r["path_id"]) for r in matches))),
        "TARGET_FIELD_ROWS={}".format(len(matches)),
        "SCRIPT_CLASS_RESOLVED_ROWS={}".format(sum(1 for r in matches if r["script_resolved"])),
        "ENABLE_VEGETATION_ROWS={}".format(enable_rows),
        "ENABLE_VEGETATION_SCRIPT_RESOLVED_ROWS={}".format(enable_resolved),
        "",
        "FIELD COUNTS:"
    ]
    field_counts=Counter(r["field"] for r in matches)
    report.extend("{}={}".format(k,v) for k,v in field_counts.most_common())
    report += ["","CLASS COUNTS:"]
    class_counts=Counter((r["script_class"] or r["class_hint"] or "<UNRESOLVED>") for r in matches)
    report.extend("{}={}".format(k,v) for k,v in class_counts.most_common(100))
    report += ["","MISSING BUNDLES:"]+missing
    (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    bundle_error_count=sum(1 for x in parse_errors if x["type"]=="BUNDLE")
    successful_bundle_count=len(bundle_summary)
    print("TARGETED_RESOLUTION_DONE="+str(successful_bundle_count>0 and bundle_error_count==0),flush=True)
    print("BUNDLES_SUCCEEDED="+str(successful_bundle_count),flush=True)
    print("BUNDLES_FAILED="+str(bundle_error_count),flush=True)
    print("TARGET_ROWS="+str(len(matches)),flush=True)
    print("SCRIPT_RESOLVED="+str(sum(1 for r in matches if r["script_resolved"])),flush=True)
    print("REPORT="+str(out/"00_REPORT.txt"),flush=True)
    if successful_bundle_count==0:
        raise SystemExit("NO_TARGET_BUNDLES_PROCESSED")
    if bundle_error_count>0:
        raise SystemExit("TARGET_BUNDLE_PROCESSING_ERRORS="+str(bundle_error_count))
    if missing:
        raise SystemExit("TARGET_BUNDLES_MISSING="+str(len(missing)))
    if enable_rows < 100:
        raise SystemExit("EXPECTED_M_ENABLE_VEGETATION_ROWS_NOT_FOUND="+str(enable_rows))

if __name__=="__main__":
    main()
