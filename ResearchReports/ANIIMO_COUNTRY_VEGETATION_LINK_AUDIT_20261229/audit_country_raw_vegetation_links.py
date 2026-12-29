import argparse,csv,gc,hashlib,json,re,traceback,collections,os,struct
from pathlib import Path

SCRIPT_BUNDLE="allscripts_defaultpackage_4f55a8b93cd4acada67c84c74dda9f32.uab"
PATTERNS=[
"ar_rexp_entlv_bw_countryoftime_ass_*.uab",
"ar_leve_xrenderdat_xchunk_*.uab",
"mres_level_levelstream_exunity_0_*.uab",
"mres_level_runtime_exunity_2_*.uab",
"mres_common_vegetation*.uab",
"mexp_*chunk*.uab",
"mexp_xrenderchunkdata*.uab",
]
KEEP_CLASSES={
"VegetationSystemComponent","VegetationStorageAsset","PlacementPatternArray",
"HISMChunkStorageData","XChunkStorageLoader","XSerializableChunkStorageLoader",
"XBatchStorageLoader","XTerrainStorage","InputParamComponent","XGILightComponent",
"XCameraData","HLodLoader"
}
TERM=re.compile(r"countryoftime|vegetation|grass|storage\.bin|/chunk|xchunk|placementpattern|density|spawnparam|prototyp",re.I)
FIELD_TERM=re.compile(r"vegetation|grass|storage|chunk|placement|density|spawn|proto|prefab|cull|draw",re.I)

def typ(o):
    return str(getattr(getattr(o,"type",None),"name",getattr(o,"type","UNKNOWN")))
def pptr(v):
    if isinstance(v,dict) and "m_FileID" in v and "m_PathID" in v:
        try:return int(v.get("m_FileID",0)),int(v.get("m_PathID",0))
        except Exception:return None
    return None
def walk(v,path="$",depth=0):
    if depth>20:return
    if isinstance(v,dict):
        for k,x in v.items():
            p=path+"."+str(k)
            yield str(k),p,x
            yield from walk(x,p,depth+1)
    elif isinstance(v,(list,tuple)):
        for i,x in enumerate(v[:30000]):
            yield from walk(x,path+"[{}]".format(i),depth+1)
def simplify(v,depth=0):
    if depth>16:return "<DEPTH_LIMIT>"
    if isinstance(v,bytes):return {"__binary_len__":len(v)}
    if v is None or isinstance(v,(bool,int,float)):return v
    if isinstance(v,str):return v if len(v)<2000 else v[:2000]+"<TRUNCATED>"
    if isinstance(v,dict):
        return {str(k):({"__binary_len__":len(x)} if isinstance(x,(bytes,bytearray)) else simplify(x,depth+1)) for k,x in v.items()}
    if isinstance(v,(list,tuple)):
        seq=[simplify(x,depth+1) for x in v[:300]]
        if len(v)>300:seq.append({"__omitted_items__":len(v)-300})
        return seq
    return repr(v)[:500]
def script_map(path):
    import UnityPy
    env=UnityPy.load(str(path));out={}
    try:
        for o in env.objects:
            if typ(o)!="MonoScript":continue
            try:t=o.read_typetree()
            except Exception:continue
            if isinstance(t,dict):
                out[int(o.path_id)]={"class":str(t.get("m_ClassName","")),"namespace":str(t.get("m_Namespace","")),"assembly":str(t.get("m_AssemblyName",""))}
    finally:
        del env;gc.collect()
    return out
def extmap(sf):
    result={}
    for i,x in enumerate(getattr(sf,"externals",[]) or [],1):
        path=str(getattr(x,"path",getattr(x,"m_PathName",getattr(x,"name",""))))
        result[i]=path
    return result
def writecsv(path,fields,rows):
    with path.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader();w.writerows(rows)
def scan_text_bytes(raw):
    out=[]
    if not raw:return out
    for m in re.finditer(rb"[\x20-\x7e]{5,}",raw):
        out.append({"encoding":"ASCII","offset":m.start(),"text":m.group().decode("ascii","replace")[:300]})
        if len(out)>=5000:return out
    try:
        s=raw.decode("utf-16le","ignore")
        for m in re.finditer(r"[\x20-\x7e]{5,}",s):
            out.append({"encoding":"UTF16LE","offset":m.start()*2,"text":m.group()[:300]})
            if len(out)>=5000:break
    except Exception:pass
    return out
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--root",required=True);ap.add_argument("--out",required=True)
    ap.add_argument("--prior-report",required=True)
    a=ap.parse_args()
    import UnityPy
    if str(getattr(UnityPy,"__version__",""))!="1.25.4":
        raise SystemExit("UNITYPY_VERSION_MISMATCH="+str(getattr(UnityPy,"__version__","unknown")))
    root=Path(a.root);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    if not (root/SCRIPT_BUNDLE).is_file():raise SystemExit("ALLSCRIPTS_BUNDLE_MISSING")
    selected={}
    for pat in PATTERNS:
        for p in root.glob(pat):selected[p.name]=p
    # The main level-stream bundle is essential for mapping component fileIDs.
    level=[p for p in root.glob("mres_level_levelstream_exunity_0_*.uab")]
    for p in level:selected[p.name]=p
    if len(selected)<55:raise SystemExit("TARGET_BUNDLE_DISCOVERY_TOO_SMALL="+str(len(selected)))
    too=[p.name for p in selected.values() if p.stat().st_size>100_000_000]
    if too:raise SystemExit("INPUT_BUNDLE_OVER_100MB="+",".join(too))
    print("UNITYPY=1.25.4",flush=True)
    print("TARGET_BUNDLES="+str(len(selected)),flush=True)
    smap=script_map(root/SCRIPT_BUNDLE)
    comp_rows=[];ext_rows=[];ptr_rows=[];container_rows=[];object_rows=[];class_rows=[];errors=[];raw_rows=[];strings=[]
    class_counts=collections.Counter();bundle_summary=[]
    raw_written=0;objects_seen=0
    for bi,(name,path) in enumerate(sorted(selected.items()),1):
        print("BUNDLE_START={}/{} {}".format(bi,len(selected),name),flush=True)
        env=None
        try:
            env=UnityPy.load(str(path))
            objs=list(env.objects);objects_seen+=len(objs)
            local={}
            cont_by_pid=collections.defaultdict(list)
            # Resolve AssetBundle container names to object pathIDs.
            for o in objs:
                if typ(o)!="AssetBundle":continue
                try:bt=o.read_typetree()
                except Exception:continue
                for idx,item in enumerate(bt.get("m_Container",[]) or []):
                    if not isinstance(item,(list,tuple)) or len(item)<2:continue
                    cname=str(item[0]);info=item[1] if isinstance(item[1],dict) else {}
                    target=pptr(info.get("asset")) if isinstance(info,dict) else None
                    if target and target[0]==0:
                        cont_by_pid[target[1]].append(cname)
                    if TERM.search(cname):
                        container_rows.append({"bundle":name,"assetbundle_path_id":int(o.path_id),"entry_index":idx,"container_path":cname,"asset_file_id":target[0] if target else "","asset_path_id":target[1] if target else "","entry_json":json.dumps(simplify(item),ensure_ascii=False,separators=(",",":"))})
            sf_seen=set();pointers_bundle=0;components_bundle=0;hits_bundle=0
            for o in objs:
                tname=typ(o)
                sf=getattr(o,"assets_file",None)
                if sf is not None and id(sf) not in sf_seen:
                    sf_seen.add(id(sf))
                    em=extmap(sf)
                    for fileid,ep in em.items():
                        ext_rows.append({"bundle":name,"source_assets_file":str(getattr(sf,"name","")),"file_id":fileid,"external_path":ep,"external_basename":ep.replace("\\","/").rsplit("/",1)[-1]})
                if tname not in ("MonoBehaviour","TextAsset","AssetBundle","ResourceManager","MonoScript"):continue
                if tname=="TextAsset":
                    try:objname=str(o.peek_name())
                    except Exception:objname=""
                    cnames=cont_by_pid.get(int(o.path_id),[])
                    if TERM.search(objname+" "+" ".join(cnames)):
                        try:
                            at=o.read_typetree()
                            script=at.get("m_Script","") if isinstance(at,dict) else ""
                            if isinstance(script,bytes):blob=script
                            else:blob=str(script).encode("utf-8","replace")
                            object_rows.append({"bundle":name,"path_id":int(o.path_id),"type":tname,"name":objname,"container_paths":";".join(cnames),"data_length":len(blob),"data_sha256":hashlib.sha256(blob).hexdigest(),"preview":blob[:160].decode("utf-8","replace")})
                        except Exception as e:
                            errors.append({"bundle":name,"path_id":int(o.path_id),"type":tname,"error":repr(e)})
                    continue
                if tname!="MonoBehaviour":continue
                try:t=o.read_typetree()
                except Exception as e:
                    errors.append({"bundle":name,"path_id":int(o.path_id),"type":tname,"error":repr(e)});continue
                if not isinstance(t,dict):continue
                sp=pptr(t.get("m_Script"));sid=sp[1] if sp else 0
                sm=smap.get(sid,{})
                cl=sm.get("class","")
                class_counts[cl or ("SCRIPT_"+str(sid))]+=1
                # Collect candidate component trees, not all thousands of unrelated scripts.
                strings_in=[str(v) for k,pp,v in walk(t) if isinstance(v,str) and TERM.search(v)]
                field_hits=[(k,pp,v) for k,pp,v in walk(t) if FIELD_TERM.search(k)]
                is_candidate=(cl in KEEP_CLASSES or bool(strings_in) or any(k in t for k in ("m_StoragePathRaw","m_VegetationFolderRaw","m_StorageDataBinaryPaths","m_PCStorageDataPaths")))
                if is_candidate:
                    components_bundle+=1;hits_bundle+=len(strings_in)
                    gid=pptr(t.get("m_GameObject"))
                    comp_rows.append({"bundle":name,"path_id":int(o.path_id),"class":cl,"namespace":sm.get("namespace",""),"assembly":sm.get("assembly",""),"script_path_id":sid,"gameobject_path_id":gid[1] if gid else "","gameobject_file_id":gid[0] if gid else "","gameobject_name":"","container_paths":";".join(cont_by_pid.get(int(o.path_id),[])),"matched_strings":";".join(strings_in[:40]),"field_paths":";".join(pp for _,pp,_ in field_hits[:100]),"tree_json":json.dumps(simplify(t),ensure_ascii=False,separators=(",",":"),allow_nan=False)})
                # Preserve every PPtr in candidate components and every vegetation/chunk-related reference.
                if is_candidate:
                    em=extmap(sf) if sf is not None else {}
                    for k,ppath,v in walk(t):
                        pr=pptr(v)
                        if not pr or pr[1]==0:continue
                        ep=em.get(pr[0],"SELF" if pr[0]==0 else "")
                        if is_candidate or TERM.search(ep):
                            ptr_rows.append({"bundle":name,"owner_path_id":int(o.path_id),"owner_class":cl,"field_path":ppath,"file_id":pr[0],"path_id":pr[1],"external_path":ep,"external_basename":ep.replace("\\","/").rsplit("/",1)[-1] if ep else ""})
                            pointers_bundle+=1
                # Preserve the custom serialized storage payload as a separate binary for inspection.
                if cl=="VegetationStorageAsset":
                    sd=t.get("serializationData",{})
                    raw=sd.get("SerializedBytes") if isinstance(sd,dict) else None
                    if isinstance(raw,(bytes,bytearray)) and len(raw):
                        outname="RAW_STORAGE_"+re.sub(r"[^A-Za-z0-9_.-]","_",Path(name).stem)+"_PID_"+str(o.path_id)+".bin"
                        dest=out/outname;dest.write_bytes(raw);raw_written+=1
                        sha=hashlib.sha256(raw).hexdigest()
                        for match in scan_text_bytes(raw):
                            strings.append({"file":outname,**match})
                        raw_rows.append({"bundle":name,"path_id":int(o.path_id),"asset_name":str(t.get("m_Name","")),"serialized_format":sd.get("SerializedFormat"),"raw_bytes":len(raw),"sha256":sha,"referenced_unity_objects":len(sd.get("ReferencedUnityObjects",[]) or []),"proto_order_count":len(t.get("m_ProtoOrder",[]) or []),"default_vegetation_indices":len((t.get("m_VisibilityGroupStorage") or {}).get("m_DefaultGroupVegetationIndices",[]) or []),"grass_cull_distance":t.get("m_GrassCullDistance"),"tree_cull_distance":t.get("m_TreeCullDistance"),"impostor_cull_distance":t.get("m_ImpostorCullDistance"),"is_in_bundle":t.get("m_IsInBundle"),"extracted_file":outname})
            bundle_summary.append({"bundle":name,"file_bytes":path.stat().st_size,"objects":len(objs),"mono_behaviours":sum(1 for o in objs if typ(o)=="MonoBehaviour"),"candidate_components":components_bundle,"candidate_string_hits":hits_bundle,"candidate_pptrs":pointers_bundle,"externals":len(extmap(getattr(objs[0],"assets_file",None))) if objs and getattr(objs[0],"assets_file",None) is not None else 0,"parse_errors":sum(1 for e in errors if e["bundle"]==name)})
            print("BUNDLE_DONE={} OBJECTS={} CANDIDATES={} PPTRS={} ERRORS={}".format(name,len(objs),components_bundle,pointers_bundle,sum(1 for e in errors if e["bundle"]==name)),flush=True)
        except Exception as e:
            errors.append({"bundle":name,"path_id":"","type":"BUNDLE","error":repr(e)+" "+traceback.format_exc()})
            print("BUNDLE_ERROR={} {}".format(name,repr(e)),flush=True)
        finally:
            if env is not None:del env
            gc.collect()
    writecsv(out/"01_BUNDLE_SUMMARY.csv",["bundle","file_bytes","objects","mono_behaviours","candidate_components","candidate_string_hits","candidate_pptrs","externals","parse_errors"],bundle_summary)
    writecsv(out/"02_EXTERNAL_FILEID_MAP.csv",["bundle","source_assets_file","file_id","external_path","external_basename"],ext_rows)
    writecsv(out/"03_COUNTRY_CHUNK_COMPONENTS.csv",["bundle","path_id","class","namespace","assembly","script_path_id","gameobject_path_id","gameobject_file_id","gameobject_name","container_paths","matched_strings","field_paths","tree_json"],comp_rows)
    writecsv(out/"04_TARGETED_PPTR_XREFS.csv",["bundle","owner_path_id","owner_class","field_path","file_id","path_id","external_path","external_basename"],ptr_rows)
    writecsv(out/"05_RELEVANT_CONTAINER_ENTRIES.csv",["bundle","assetbundle_path_id","entry_index","container_path","asset_file_id","asset_path_id","entry_json"],container_rows)
    writecsv(out/"06_RELEVANT_TEXT_ASSETS.csv",["bundle","path_id","type","name","container_paths","data_length","data_sha256","preview"],object_rows)
    writecsv(out/"07_STORAGE_SERIALIZED_PAYLOADS.csv",["bundle","path_id","asset_name","serialized_format","raw_bytes","sha256","referenced_unity_objects","proto_order_count","default_vegetation_indices","grass_cull_distance","tree_cull_distance","impostor_cull_distance","is_in_bundle","extracted_file"],raw_rows)
    writecsv(out/"08_STORAGE_PAYLOAD_STRINGS.csv",["file","encoding","offset","text"],strings)
    writecsv(out/"09_CLASS_COUNTS.csv",["class","count"],[{"class":k,"count":v} for k,v in class_counts.most_common()])
    writecsv(out/"10_SCAN_ERRORS.csv",["bundle","path_id","type","error"],errors)
    prior=Path(a.prior_report)
    prior_text=prior.read_text(encoding="utf-8-sig",errors="replace") if prior.exists() else ""
    report=[
"ANIIMO COUNTRY OF TIME RAW VEGETATION / XCHUNK LINK AUDIT",
"MODE=READ_ONLY_TARGETED_EXTERNAL_REFERENCE_AND_SERIALIZED_PAYLOAD_SCAN",
"UNITYPY=1.25.4",
"TARGET_BUNDLES="+str(len(selected)),
"OBJECTS_SEEN="+str(objects_seen),
"COMPONENT_ROWS="+str(len(comp_rows)),
"EXTERNAL_FILEID_ROWS="+str(len(ext_rows)),
"TARGETED_PPTR_ROWS="+str(len(ptr_rows)),
"RELEVANT_CONTAINER_ENTRIES="+str(len(container_rows)),
"RELEVANT_TEXT_ASSETS="+str(len(object_rows)),
"STORAGE_SERIALIZED_PAYLOADS="+str(len(raw_rows)),
"STORAGE_PAYLOAD_BINARIES_WRITTEN="+str(raw_written),
"PARSE_ERRORS="+str(len(errors)),
"GAME_FILES_MODIFIED=FALSE",
"GAME_PROCESS_ACCESSED=FALSE",
"FULL_14336_BUNDLE_SCAN=FALSE",
"",
"KNOWN COUNTRY COMPONENT CONFIG:"
]
    report += [
"Level_BW_CountryOfTime: VegetationSystemComponent m_UseRaw=1, m_StoragePathRaw=Level_BW_CountryOfTime/Vegetation/Storage.bin, m_VegetationFolderRaw=Level_BW_CountryOfTime/Vegetation/Chunk, m_StorageAsset=null, m_PlacementPattern fileID=4.",
"Level_BW_CountryOfTime_Water has its own parallel Storage.bin and Chunk path.",
"",
"COUNTRY-RELATED VEGETATION SYSTEM / STORAGE COMPONENTS:"
]
    for r in comp_rows:
        if r["class"] in ("VegetationSystemComponent","VegetationStorageAsset","PlacementPatternArray","HISMChunkStorageData"):
            report.append("{} | {} | pid={} | GO={} | strings={}".format(r["bundle"],r["class"],r["path_id"],r["gameobject_name"],r["matched_strings"][:500]))
    report += ["","PLACEMENT / STORAGE EXTERNAL FILE IDS:"]
    for r in ptr_rows:
        if r["field_path"].endswith("m_PlacementPattern") or "ReferencedUnityObjects" in r["field_path"] or "Storage" in r["field_path"]:
            report.append("{} owner={} field={} fileID={} pathID={} -> {}".format(r["bundle"],r["owner_path_id"],r["field_path"],r["file_id"],r["path_id"],r["external_path"]))
    report += ["","STORAGE PAYLOADS:"]
    report += [json.dumps(r,ensure_ascii=False) for r in raw_rows]
    report += ["","BUNDLE SUMMARY:"]
    report += [json.dumps(r,ensure_ascii=False) for r in bundle_summary]
    (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    if errors:
        print("AUDIT_COMPLETE_WITH_ERRORS=TRUE",flush=True)
    else:print("AUDIT_COMPLETE=TRUE",flush=True)
    print("BUNDLES="+str(len(selected)),"OBJECTS="+str(objects_seen),"COMPONENTS="+str(len(comp_rows)),"EXTERNALS="+str(len(ext_rows)),"PPTRS="+str(len(ptr_rows)),"CONTAINERS="+str(len(container_rows)),"RAW_PAYLOADS="+str(len(raw_rows)),"ERRORS="+str(len(errors)),flush=True)

if __name__=="__main__":main()
