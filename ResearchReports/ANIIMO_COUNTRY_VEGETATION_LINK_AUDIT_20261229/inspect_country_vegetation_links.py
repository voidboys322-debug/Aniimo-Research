import argparse,csv,gc,json,os,re,traceback
from pathlib import Path
from collections import Counter

UNITYPY_EXPECTED="1.25.4"
SCRIPT_BUNDLE="allscripts_defaultpackage_4f55a8b93cd4acada67c84c74dda9f32.uab"
COUNTRY_BUNDLE="ar_rexp_entlv_bw_countryoftime_ass_0_c1f9363ad9cab52fb3fbe32eb6ac1974.uab"
BUNDLES=[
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
COUNTRY_BUNDLE,
"aexp_wildentlv_fb_home_01_ass_0_1494094003e1226f51814755c4fbb47b.uab",
"ar_rexp_entlv_bw_grabeggs_ass_0_7dda4d2af22498740ef4671117c2ec00.uab",
"mexp_level_wildlevel_exasset_0_639dc01df0ea7db255d091d658cfa09d.uab",
"mexp_level_wildlevel_exasset_1_842f84207e5336441230e80cdb459f9c.uab"]
CLASS_KEYS={"VegetationSystemComponent","VegetationStorageAsset","PlacementPatternArray","InputParamComponent","XGILightComponent","XCameraData"}
TERM=re.compile(r"vegetation|grass|density|chunk|storage|spawn|prototype|prefab|instance|draw|countryoftime",re.I)

def typ(o):
    return str(getattr(getattr(o,"type",None),"name",getattr(o,"type","UNKNOWN")))
def pptr(v):
    if isinstance(v,dict) and "m_PathID" in v:
        try:return int(v.get("m_FileID",0)),int(v.get("m_PathID",0))
        except Exception:pass
    return None
def norm(v,d=0):
    if d>14:return "<DEPTH_LIMIT>"
    if isinstance(v,bytes):return {"__bytes_len__":len(v)}
    if v is None or isinstance(v,(bool,int,float)):return v
    if isinstance(v,str):return v if len(v)<=1600 else v[:1600]+"...<TRUNCATED>"
    if isinstance(v,dict):
        out={}
        for k,x in v.items():
            if str(k)=="SerializedBytes":
                try:n=len(x)
                except Exception:n=-1
                out[str(k)]={"__omitted_binary_or_array__":True,"length":n}
            else:out[str(k)]=norm(x,d+1)
        return out
    if isinstance(v,(list,tuple)):
        lim=180
        out=[norm(x,d+1) for x in v[:lim]]
        if len(v)>lim:out.append({"__omitted_items__":len(v)-lim})
        return out
    if hasattr(v,"tolist"):
        try:return norm(v.tolist(),d+1)
        except Exception:pass
    return repr(v)[:500]
def walk(v,path="$",d=0):
    if d>18:return
    if isinstance(v,dict):
        for k,x in v.items():
            p=path+"."+str(k)
            yield str(k),p,x
            yield from walk(x,p,d+1)
    elif isinstance(v,(list,tuple)):
        for i,x in enumerate(v[:10000]):
            yield from walk(x,path+"[{}]".format(i),d+1)
def externals(o):
    a=getattr(o,"assets_file",None)
    ex=getattr(a,"externals",None)
    if ex is None:ex=getattr(getattr(a,"file",None),"externals",None)
    out={}
    try:
        for i,x in enumerate(ex or [],1):out[i]=str(getattr(x,"path",getattr(x,"name","")))
    except Exception:pass
    return out
def writecsv(path,fields,rows):
    with path.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader();w.writerows(rows)
def script_map(path):
    import UnityPy
    env=UnityPy.load(str(path));m={}
    try:
        for o in env.objects:
            if typ(o)!="MonoScript":continue
            try:t=o.read_typetree()
            except Exception:continue
            if isinstance(t,dict):
                m[int(o.path_id)]={"class_name":str(t.get("m_ClassName","")),"namespace":str(t.get("m_Namespace","")),"assembly":str(t.get("m_AssemblyName",""))}
    finally:
        del env;gc.collect()
    return m
def class_for(t,smap):
    r=pptr(t.get("m_Script")) if isinstance(t,dict) else None
    return (r[0],r[1],smap.get(r[1],{})) if r else (0,0,{})
def go_info(t,local):
    r=pptr(t.get("m_GameObject"))
    if not r or r[0]!=0 or r[1] not in local:return ("","","")
    try:g=local[r[1]].read_typetree()
    except Exception:return (str(r[1]),"","")
    name=str(g.get("m_Name",""))
    tr=0
    for e in g.get("m_Component",[]) if isinstance(g,dict) else []:
        pr=pptr(e.get("component")) if isinstance(e,dict) else None
        if pr and pr[0]==0 and pr[1] in local and typ(local[pr[1]])=="Transform":
            tr=pr[1];break
    chain=[];seen=set()
    for _ in range(10):
        if not tr or tr in seen or tr not in local:break
        seen.add(tr)
        try:tt=local[tr].read_typetree()
        except Exception:break
        fr=pptr(tt.get("m_Father"))
        if not fr or fr[0]!=0 or fr[1] not in local:break
        try:ft=local[fr[1]].read_typetree();gr=pptr(ft.get("m_GameObject"))
        except Exception:break
        if not gr or gr[0]!=0 or gr[1] not in local:break
        try:pn=str(local[gr[1]].read_typetree().get("m_Name",""))
        except Exception:pn=""
        if pn:chain.append(pn)
        tr=fr[1]
    return (str(r[1]),name," / ".join(chain))
def target_storage_ids(root,smap):
    import UnityPy
    env=UnityPy.load(str(root/COUNTRY_BUNDLE));rows=[];ids=set()
    try:
        for o in env.objects:
            if typ(o)!="MonoBehaviour":continue
            try:t=o.read_typetree()
            except Exception:continue
            sf,si,sc=class_for(t,smap)
            if sc.get("class_name")=="VegetationStorageAsset":
                ids.add(int(o.path_id))
                rows.append({"bundle":COUNTRY_BUNDLE,"path_id":int(o.path_id),"script_path_id":si,"class_name":sc.get("class_name"),"namespace":sc.get("namespace"),"assembly":sc.get("assembly"),"tree_json":json.dumps(norm(t),ensure_ascii=False,separators=(",",":"),allow_nan=False)})
    finally:
        del env;gc.collect()
    return ids,rows
def filesystem_survey(game_root,out):
    root=game_root/"Aniimo_Data"/"StreamingAssets"/"cvs"/"res"
    rows=[];visited=0;truncated=False
    if root.exists():
        for cur,dirs,files in os.walk(root):
            visited+=1
            dirs.sort()
            name=Path(cur).name.lower()
            if any(k in name for k in ("countryoftime","vegetation","chunk","samples")) or name.startswith("pack"):
                rows.append({"kind":"DIRECTORY","path":cur,"bytes":"","name":Path(cur).name})
            for fn in files:
                low=fn.lower()
                if low.endswith(".pack") or low.endswith(".pak") or "countryoftime" in low or (("vegetation" in low or "chunk" in low) and len(rows)<5000):
                    fp=Path(cur)/fn
                    try:size=fp.stat().st_size
                    except Exception:size=-1
                    rows.append({"kind":"FILE","path":str(fp),"bytes":size,"name":fn})
            if len(rows)>=5000:
                truncated=True;break
    writecsv(out/"07_FILESYSTEM_VEGETATION_PATHS.csv",["kind","path","bytes","name"],rows)
    return visited,len(rows),truncated,rows
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--root",required=True);ap.add_argument("--game-root",required=True);ap.add_argument("--out",required=True)
    a=ap.parse_args()
    import UnityPy
    ver=str(getattr(UnityPy,"__version__","unknown"))
    if ver!=UNITYPY_EXPECTED:raise SystemExit("UNITYPY_VERSION_MISMATCH="+ver)
    root=Path(a.root);game_root=Path(a.game_root);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    required=BUNDLES+[SCRIPT_BUNDLE]
    for n in required:
        p=root/n
        if not p.is_file():raise SystemExit("REQUIRED_BUNDLE_MISSING="+n)
        if p.stat().st_size>100_000_000:raise SystemExit("INPUT_OVER_100MB="+n)
    print("UNITYPY="+ver,flush=True)
    smap=script_map(root/SCRIPT_BUNDLE)
    storage_ids,storage_rows=target_storage_ids(root,smap)
    print("COUNTRY_STORAGE_ASSETS="+str(len(storage_rows)),flush=True)
    comp_rows=[];ptr_rows=[];string_rows=[];container_rows=[];errors=[]
    counts=Counter();bundle_objects=0;mb_seen=0
    for bi,name in enumerate(BUNDLES,1):
        print("BUNDLE_START={}/{} {}".format(bi,len(BUNDLES),name),flush=True)
        env=None
        try:
            env=UnityPy.load(str(root/name));objs=list(env.objects);local={int(o.path_id):o for o in objs}
            for o in objs:
                tname=typ(o)
                if tname not in ("MonoBehaviour","AssetBundle","ResourceManager"):continue
                try:t=o.read_typetree()
                except Exception as e:
                    errors.append({"bundle":name,"path_id":int(o.path_id),"type":tname,"error":repr(e)});continue
                if not isinstance(t,dict):continue
                if tname=="MonoBehaviour":
                    mb_seen+=1
                    sf,si,sc=class_for(t,smap);cl=sc.get("class_name","")
                    gid,gname,parents=go_info(t,local)
                    fields=[(k,p,v) for k,p,v in walk(t) if TERM.search(k)]
                    folder_text=[]
                    for k,p,v in walk(t):
                        if isinstance(v,str) and TERM.search(v):
                            folder_text.append({"path":p,"value":v[:1600]})
                    if cl in CLASS_KEYS or any("CountryOfTime" in x["value"] for x in folder_text):
                        comp_rows.append({"bundle":name,"path_id":int(o.path_id),"script_path_id":si,"script_class":cl,"script_namespace":sc.get("namespace",""),"script_assembly":sc.get("assembly",""),"gameobject_path_id":gid,"gameobject_name":gname,"parent_chain":parents,"matched_field_paths":";".join(p for _,p,_ in fields),"tree_json":json.dumps(norm(t),ensure_ascii=False,separators=(",",":"),allow_nan=False)})
                    for k,p,v in walk(t):
                        pr=pptr(v)
                        if pr and (pr[1] in storage_ids or "countryoftime" in externals(o).get(pr[0],"").lower()):
                            ptr_rows.append({"bundle":name,"owner_path_id":int(o.path_id),"owner_type":tname,"owner_class":cl,"owner_name":gname,"field_path":p,"file_id":pr[0],"path_id":pr[1],"external_path":externals(o).get(pr[0],""),"matches_country_storage_pathid":pr[1] in storage_ids})
                    for x in folder_text:
                        string_rows.append({"bundle":name,"owner_path_id":int(o.path_id),"owner_class":cl,"owner_name":gname,"field_path":x["path"],"value":x["value"]})
                    counts[cl or ("SCRIPT_"+str(si))]+=1
                else:
                    for k,p,v in walk(t):
                        if isinstance(v,str) and TERM.search(v):
                            string_rows.append({"bundle":name,"owner_path_id":int(o.path_id),"owner_class":tname,"owner_name":"","field_path":p,"value":v[:1600]})
                    # Capture bundle resource container entries without exporting raw object payloads.
                    cont=t.get("m_Container")
                    if isinstance(cont,(list,tuple)):
                        for idx,item in enumerate(cont[:20000]):
                            container_rows.append({"bundle":name,"owner_path_id":int(o.path_id),"entry_index":idx,"entry_json":json.dumps(norm(item),ensure_ascii=False,separators=(",",":"))})
            bundle_objects+=len(objs)
            print("BUNDLE_DONE={} OBJECTS={} MONOBEHAVIOURS={}".format(name,len(objs),sum(1 for o in objs if typ(o)=="MonoBehaviour")),flush=True)
        except Exception as e:
            errors.append({"bundle":name,"path_id":"","type":"BUNDLE","error":repr(e)+" "+traceback.format_exc()})
        finally:
            if env is not None:del env
            gc.collect()
    writecsv(out/"01_COUNTRY_COMPONENT_FULL_TREES.csv",["bundle","path_id","script_path_id","script_class","script_namespace","script_assembly","gameobject_path_id","gameobject_name","parent_chain","matched_field_paths","tree_json"],comp_rows)
    writecsv(out/"02_COUNTRY_STORAGE_ASSETS_FULL_TREES.csv",["bundle","path_id","script_path_id","class_name","namespace","assembly","tree_json"],storage_rows)
    writecsv(out/"03_COUNTRY_STORAGE_POINTER_XREFS.csv",["bundle","owner_path_id","owner_type","owner_class","owner_name","field_path","file_id","path_id","external_path","matches_country_storage_pathid"],ptr_rows)
    writecsv(out/"04_COUNTRY_VEGETATION_STRINGS.csv",["bundle","owner_path_id","owner_class","owner_name","field_path","value"],string_rows)
    writecsv(out/"05_ASSETBUNDLE_CONTAINER_ENTRIES.csv",["bundle","owner_path_id","entry_index","entry_json"],container_rows)
    writecsv(out/"06_SCRIPT_CLASS_COUNTS.csv",["script_class","count"],[{"script_class":k,"count":v} for k,v in counts.most_common()])
    writecsv(out/"08_SCAN_ERRORS.csv",["bundle","path_id","type","error"],errors)
    dirs,fsrows,fs_truncated,fs_matches=filesystem_survey(game_root,out)
    report=[
"ANIIMO COUNTRY OF TIME VEGETATION LINK AUDIT",
"MODE=READ_ONLY_FOCUSED_COMPONENT_AND_REFERENCE_SCAN",
"UNITYPY="+ver,
"BUNDLES_SCANNED="+str(len(BUNDLES)),
"OBJECTS_SEEN="+str(bundle_objects),
"MONOBEHAVIOURS_SEEN="+str(mb_seen),
"MONOSCRIPT_CLASSES="+str(len(smap)),
"COUNTRY_STORAGE_ASSETS="+str(len(storage_rows)),
"COMPONENT_TREE_ROWS="+str(len(comp_rows)),
"POINTER_XREF_ROWS="+str(len(ptr_rows)),
"COUNTRY_VEGETATION_STRING_ROWS="+str(len(string_rows)),
"ASSETBUNDLE_CONTAINER_ROWS="+str(len(container_rows)),
"PARSE_ERRORS="+str(len(errors)),
"FILESYSTEM_DIRECTORIES_VISITED="+str(dirs),
"FILESYSTEM_MATCH_ROWS="+str(fsrows),
"FILESYSTEM_MATCH_TRUNCATED="+str(fs_truncated),
"GAME_FILES_MODIFIED=FALSE",
"GAME_PROCESS_ACCESSED=FALSE",
"FULL_14336_BUNDLE_SCAN=FALSE",
"",
"COUNTRY-RELATED COMPONENTS:"
]
    for r in comp_rows:
        if r["script_class"]=="VegetationSystemComponent":
            report.append("{} | path_id={} | GO={} | parent={} | bundle={}".format(r["script_class"],r["path_id"],r["gameobject_name"],r["parent_chain"],r["bundle"]))
    report += ["","STORAGE POINTER XREFS:"]+[json.dumps(r,ensure_ascii=False) for r in ptr_rows[:200]]
    report += ["","FILESYSTEM MATCHES:"]+[r["path"] for r in fs_matches[:250]]
    (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    print("AUDIT_COMPLETE=TRUE","COMPONENT_TREES="+str(len(comp_rows)),"STORAGE_ASSETS="+str(len(storage_rows)),"POINTER_XREFS="+str(len(ptr_rows)),"STRINGS="+str(len(string_rows)),"CONTAINERS="+str(len(container_rows)),"ERRORS="+str(len(errors)),flush=True)
if __name__=="__main__":main()
