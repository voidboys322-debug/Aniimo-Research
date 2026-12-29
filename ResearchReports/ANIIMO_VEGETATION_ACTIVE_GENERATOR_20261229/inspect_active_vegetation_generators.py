import argparse,csv,gc,json,traceback
from collections import Counter
from pathlib import Path

UNITYPY_EXPECTED="1.25.4"
SCRIPT_BUNDLE="allscripts_defaultpackage_4f55a8b93cd4acada67c84c74dda9f32.uab"
TARGET_BUNDLES=[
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
"mexp_level_wildlevel_exasset_1_842f84207e5336441230e80cdb459f9c.uab"]
KEYS={"m_SpawnParamsList","m_DensityScale","m_DensityTex","m_DensityOffset","m_VegetationFolder","m_VegetationFolderRaw","chunkIndexList","previous_chunkIndexList","drawGrass","drawVegetation","m_EnableVegetation","m_GrassParticlesPerVoxel","m_SegmentGrassInstanceBufferGenerateShader","m_DensityDamping","m_DensityTexture","m_DrawTreesAndFoliage","m_GrassCullDistance","m_GrassFadeCurve"}

def typ(o): return str(getattr(getattr(o,"type",None),"name",getattr(o,"type","UNKNOWN")))
def pptr(v):
    if isinstance(v,dict) and "m_PathID" in v:
        try:return int(v.get("m_FileID",0)),int(v.get("m_PathID",0))
        except Exception:pass
    return None
def norm(v,d=0):
    if d>12:return "<DEPTH_LIMIT>"
    p=pptr(v)
    if p is not None:return {"m_FileID":p[0],"m_PathID":p[1],"__PPtr__":True}
    if v is None or isinstance(v,(str,bool,int,float)):return v
    if isinstance(v,dict):return {str(k):norm(x,d+1) for k,x in v.items()}
    if isinstance(v,(list,tuple)):
        a=[norm(x,d+1) for x in v[:64]]
        if len(v)>64:a.append({"__omitted_items__":len(v)-64})
        return a
    return repr(v)[:300]
def short(v,n=4000):
    s=json.dumps(norm(v),ensure_ascii=False,separators=(",",":"),allow_nan=False)
    return s if len(s)<=n else s[:n]+"...<TRUNCATED total_chars={}>".format(len(s))
def nodes(v,path="$",d=0):
    if d>16:return
    if isinstance(v,dict):
        for k,x in v.items():
            p=path+"."+str(k);yield str(k),p,x
            yield from nodes(x,p,d+1)
    elif isinstance(v,(list,tuple)):
        for i,x in enumerate(v[:5000]):yield from nodes(x,path+"[{}]".format(i),d+1)
def externals(o):
    a=getattr(o,"assets_file",None); ex=getattr(a,"externals",None)
    if ex is None:ex=getattr(getattr(a,"file",None),"externals",None)
    out={}
    try:
        for i,x in enumerate(ex or [],1):out[i]=str(getattr(x,"path",getattr(x,"name","")))
    except Exception:pass
    return out
def script_map(path):
    import UnityPy
    env=UnityPy.load(str(path)); out=[]; byid={}
    try:
        for o in env.objects:
            if typ(o)!="MonoScript":continue
            try:t=o.read_typetree()
            except Exception:continue
            if not isinstance(t,dict):continue
            row={"path_id":int(o.path_id),"class_name":str(t.get("m_ClassName","")),"namespace":str(t.get("m_Namespace","")),"assembly_name":str(t.get("m_AssemblyName","")),"name":str(t.get("m_Name",""))}
            out.append(row);byid[row["path_id"]]=row
    finally:del env;gc.collect()
    return byid,out
def go_info(tree,local):
    ref=pptr(tree.get("m_GameObject"))
    if not ref or ref[0]!=0:return (ref[1] if ref else "", "", "")
    go=local.get(ref[1])
    if not go:return ref[1],"",""
    try:g=go.read_typetree()
    except Exception:return ref[1],"",""
    name=str(g.get("m_Name",""))
    tr_id=0
    for ent in g.get("m_Component",[]) if isinstance(g,dict) else []:
        r=pptr(ent.get("component")) if isinstance(ent,dict) else None
        if r and r[0]==0 and r[1] in local and typ(local[r[1]])=="Transform":tr_id=r[1];break
    chain=[];seen=set()
    for _ in range(8):
        if not tr_id or tr_id in seen:break
        seen.add(tr_id)
        try:tt=local[tr_id].read_typetree()
        except Exception:break
        f=pptr(tt.get("m_Father"))
        if not f or f[0]!=0 or not f[1] or f[1] not in local:break
        try:ft=local[f[1]].read_typetree(); fg=pptr(ft.get("m_GameObject"))
        except Exception:break
        if not fg or fg[0]!=0 or fg[1] not in local:break
        try:parent=str(local[fg[1]].read_typetree().get("m_Name",""))
        except Exception:parent=""
        if parent:chain.append(parent)
        tr_id=f[1]
    return ref[1],name," / ".join(chain)
def writecsv(p,fields,rows):
    with p.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--root",required=True);ap.add_argument("--out",required=True);a=ap.parse_args()
    import UnityPy
    ver=str(getattr(UnityPy,"__version__","unknown"))
    if ver!=UNITYPY_EXPECTED:raise SystemExit("UNITYPY_VERSION_MISMATCH="+ver)
    root=Path(a.root);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    for n in TARGET_BUNDLES+[SCRIPT_BUNDLE]:
        p=root/n
        if not p.is_file():raise SystemExit("REQUIRED_BUNDLE_MISSING="+n)
        if p.stat().st_size>100_000_000:raise SystemExit("INPUT_OVER_100MB="+n)
    smap,srows=script_map(root/SCRIPT_BUNDLE)
    comps=[];spawns=[];ptrs=[];errors=[];kc=Counter();sc=Counter();bundle_count=0;object_count=0
    for bi,name in enumerate(TARGET_BUNDLES,1):
        print("BUNDLE_START={}/{} {}".format(bi,len(TARGET_BUNDLES),name),flush=True)
        env=None
        try:
            env=UnityPy.load(str(root/name));objs=list(env.objects);local={int(o.path_id):o for o in objs}
            for o in objs:
                if typ(o)!="MonoBehaviour":continue
                pid=int(o.path_id)
                try:t=o.read_typetree()
                except Exception as e:errors.append({"bundle":name,"path_id":pid,"error":repr(e),"traceback":""});continue
                if not isinstance(t,dict):continue
                hits=[(k,p,v) for k,p,v in nodes(t) if k in KEYS]
                if not hits:continue
                sr=pptr(t.get("m_Script"));sf,si=sr if sr else (0,0);ex=externals(o);script=smap.get(si,{})
                gid,gname,parents=go_info(t,local)
                fmap={}
                for k,p,v in hits:
                    fmap.setdefault(k,[]).append({"path":p,"value":norm(v)})
                    kc[k]+=1
                    if k=="m_SpawnParamsList" and isinstance(v,(list,tuple)):
                        for idx,item in enumerate(v[:500]):
                            spawns.append({"bundle":name,"owner_path_id":pid,"script_path_id":si,"script_class":script.get("class_name",""),"gameobject_name":gname,"item_index":idx,"list_length":len(v),"item_type":type(item).__name__,"item_json":short(item,3500)})
                        if len(v)>500:
                            spawns.append({"bundle":name,"owner_path_id":pid,"script_path_id":si,"script_class":script.get("class_name",""),"gameobject_name":gname,"item_index":"OMITTED","list_length":len(v),"item_type":"TRUNCATED","item_json":"omitted_count={}".format(len(v)-500)})
                    pr=pptr(v)
                    if pr is not None:
                        ptrs.append({"bundle":name,"owner_path_id":pid,"owner_name":gname,"field_path":p,"file_id":pr[0],"path_id":pr[1],"external_path":ex.get(pr[0],"") if pr[0] else ""})
                comps.append({"bundle":name,"component_path_id":pid,"script_file_id":sf,"script_path_id":si,"script_external_path":ex.get(sf,"") if sf else "","script_class":script.get("class_name",""),"script_namespace":script.get("namespace",""),"script_assembly":script.get("assembly_name",""),"gameobject_path_id":gid,"gameobject_name":gname,"parent_chain":parents,"matched_keys":";".join(sorted(fmap)),"field_values_json":json.dumps(fmap,ensure_ascii=False,separators=(",",":"),allow_nan=False)})
                sc[str(si)]+=1
            bundle_count+=1;object_count+=len(objs)
            print("BUNDLE_DONE={} OBJECTS={} MATCHED_COMPONENTS={}".format(name,len(objs),len(comps)),flush=True)
        except Exception as e:
            errors.append({"bundle":name,"path_id":"","error":repr(e),"traceback":traceback.format_exc()})
        finally:
            if env is not None:del env
            gc.collect()
    writecsv(out/"01_ACTIVE_GENERATOR_COMPONENTS.csv",["bundle","component_path_id","script_file_id","script_path_id","script_external_path","script_class","script_namespace","script_assembly","gameobject_path_id","gameobject_name","parent_chain","matched_keys","field_values_json"],comps)
    writecsv(out/"02_SPAWN_PARAMS_ITEMS.csv",["bundle","owner_path_id","script_path_id","script_class","gameobject_name","item_index","list_length","item_type","item_json"],spawns)
    writecsv(out/"03_MONOSCRIPT_CLASS_MAP.csv",["path_id","class_name","namespace","assembly_name","name"],srows)
    writecsv(out/"04_COMPONENT_POINTERS.csv",["bundle","owner_path_id","owner_name","field_path","file_id","path_id","external_path"],ptrs)
    writecsv(out/"05_SCAN_ERRORS.csv",["bundle","path_id","error","traceback"],errors)
    report=["ANIIMO ACTIVE VEGETATION GENERATOR DIAGNOSTIC","MODE=READ_ONLY_FIXED_BUNDLE_COMPONENT_SCAN","UNITYPY="+ver,"BUNDLES_REQUESTED="+str(len(TARGET_BUNDLES)),"BUNDLES_SCANNED="+str(bundle_count),"OBJECTS_SEEN="+str(object_count),"SCRIPT_BUNDLE="+SCRIPT_BUNDLE,"MONOSCRIPT_OBJECTS="+str(len(srows)),"COMPONENTS_WITH_TARGET_FIELDS="+str(len(comps)),"SPAWN_PARAM_ROWS="+str(len(spawns)),"POINTER_ROWS="+str(len(ptrs)),"PARSE_ERRORS="+str(len(errors)),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","FULL_14336_BUNDLE_SCAN=FALSE","","TARGET FIELD COUNTS:"]
    report += ["{}={}".format(k,v) for k,v in kc.most_common()]
    report += ["","SCRIPT ID COUNTS:"]+["{}={}".format(k,v) for k,v in sc.most_common()]
    report += ["","INTERPRETATION:","- Fixed scan of 19 previously identified bundles plus one known allscripts bundle.","- MonoScript path IDs are resolved to class/namespace/assembly when present in the allscripts bundle.","- Component rows include GameObject names, parent chain, selected fields and script identity.","- Spawn list elements and PPtrs are summarized for focused follow-up.","- This scan does not access the game process or modify any game files."]
    (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    print("DIAGNOSTIC_COMPLETE=TRUE","COMPONENTS="+str(len(comps)),"MONOSCRIPT_OBJECTS="+str(len(srows)),"SPAWN_ROWS="+str(len(spawns)),"ERRORS="+str(len(errors)),flush=True)
if __name__=="__main__":main()
