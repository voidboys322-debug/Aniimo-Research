import argparse,csv,gc,hashlib,json,os,re,concurrent.futures,collections,traceback
from pathlib import Path

COUNTRY_STORAGE="ar_rexp_entlv_bw_countryoftime_ass_0_c1f9363ad9cab52fb3fbe32eb6ac1974.uab"
REFERENCE_BUNDLE="mexp_level_chunklevel_exyaml_0_f44011671e53db1a9ac23082064d5570.uab"
TARGET_CAB="CAB-84832e6233f92c16d666ba0c2d80cf61"
COUNTRY_LEVELSTREAM="mres_level_levelstream_exunity_0_1a75db8da8be1e5bbc5539be36b1cf5a.uab"
RUNTIME_LEVELSTREAM="mres_level_runtime_exunity_2_212e0445ad7e989eb20fedd9b4665b1d.uab"

def typ(o):
    return str(getattr(getattr(o,"type",None),"name",getattr(o,"type","UNKNOWN")))
def pptr(v):
    if isinstance(v,dict) and "m_FileID" in v and "m_PathID" in v:
        try:return int(v["m_FileID"]),int(v["m_PathID"])
        except Exception:pass
    return None
def walk(v,path="$",depth=0):
    if depth>24:return
    if isinstance(v,dict):
        if "m_FileID" in v and "m_PathID" in v:
            yield path,v
        for k,x in v.items():yield from walk(x,path+"."+str(k),depth+1)
    elif isinstance(v,(list,tuple)):
        for i,x in enumerate(v[:500000]):yield from walk(x,path+"[{}]".format(i),depth+1)
def as_bytes(v):
    if isinstance(v,(bytes,bytearray,memoryview)):return bytes(v),"bytes"
    if isinstance(v,(list,tuple)):
        if all(isinstance(x,int) and 0<=x<=255 for x in v):return bytes(v),"int-list"
    if hasattr(v,"tobytes"):
        try:return v.tobytes(),"tobytes"
        except Exception:pass
    return None,type(v).__name__
def extmap(sf):
    m={}
    for i,x in enumerate(getattr(sf,"externals",[]) or [],1):
        m[i]=str(getattr(x,"path",getattr(x,"m_PathName",getattr(x,"name",""))))
    return m
def safe_tree(t):
    def clean(v,d=0):
        if d>20:return "<DEPTH_LIMIT>"
        if isinstance(v,(bytes,bytearray,memoryview)):return {"__binary_len__":len(v)}
        if isinstance(v,dict):return {str(k):clean(x,d+1) for k,x in v.items()}
        if isinstance(v,(list,tuple)):
            if v and all(isinstance(x,int) and 0<=x<=255 for x in v):return {"__byte_array__":True,"length":len(v),"first32":list(v[:32])}
            a=[clean(x,d+1) for x in v[:200]]
            if len(v)>200:a.append({"__omitted_items__":len(v)-200})
            return a
        if isinstance(v,str):return v if len(v)<=2000 else v[:2000]+"<TRUNCATED>"
        if v is None or isinstance(v,(int,float,bool)):return v
        return repr(v)[:300]
    return clean(t)
def writecsv(p,fields,rows):
    with p.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def strings(raw):
    out=[]
    for enc,pat,mult in [
        ("ASCII",rb"[\x20-\x7e]{5,}",1),
        ("UTF16LE",rb"(?:[\x20-\x7e]\x00){5,}",1)
    ]:
        for m in re.finditer(pat,raw):
            try:s=m.group().decode("ascii" if enc=="ASCII" else "utf-16le","replace")
            except Exception:continue
            if re.search(r"vegetation|grass|prefab|proto|density|tree|storage|chunk|country|level",s,re.I):
                out.append({"encoding":enc,"offset":m.start(),"text":s[:500]})
                if len(out)>=20000:return out
    return out
def get_files(env):
    fs=getattr(env,"files",None)
    values=[]
    if isinstance(fs,dict):values=list(fs.values())
    elif fs is not None:
        try:values=list(fs)
        except Exception:values=[]
    # Fallback when this UnityPy build exposes no file collection or an empty one.
    if not values:
        seen=set()
        for o in env.objects:
            sf=getattr(o,"assets_file",None)
            if sf is not None and id(sf) not in seen:
                seen.add(id(sf));values.append(sf)
    return values
def cab_worker(arg):
    pstr,targets=arg;p=Path(pstr)
    try:
        import UnityPy
        env=UnityPy.load(str(p))
        found=[]
        for sf in get_files(env):
            name=str(getattr(sf,"name",""))
            if any(t in name for t in targets):
                found.append({"bundle":p.name,"bundle_path":str(p),"assets_file_name":name,"target_matches":";".join(t for t in targets if t in name),"externals_count":len(getattr(sf,"externals",[]) or [])})
        del env
        return {"bundle":p.name,"bytes":p.stat().st_size,"files_checked":1,"hits":found,"error":""}
    except Exception as e:
        return {"bundle":p.name,"bytes":p.stat().st_size,"files_checked":1,"hits":[],"error":repr(e)}
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--root",required=True);ap.add_argument("--out",required=True)
    a=ap.parse_args()
    import UnityPy
    ver=str(getattr(UnityPy,"__version__",""))
    if ver!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+ver)
    root=Path(a.root);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    for n in [COUNTRY_STORAGE,REFERENCE_BUNDLE,COUNTRY_LEVELSTREAM,RUNTIME_LEVELSTREAM]:
        if not (root/n).is_file():raise SystemExit("REQUIRED_BUNDLE_MISSING="+n)
    if (root/COUNTRY_STORAGE).stat().st_size>100_000_000:raise SystemExit("COUNTRY_STORAGE_BUNDLE_OVER_100MB")
    errors=[];storage_rows=[];ref_rows=[];ptr_rows=[];payload_strings=[];container_rows=[]
    # Extract the full custom storage payload, including UnityPy's integer-list representation.
    env=UnityPy.load(str(root/COUNTRY_STORAGE))
    try:
        objs=list(env.objects);local={int(o.path_id):o for o in objs}
        for o in objs:
            if typ(o)!="MonoBehaviour":continue
            try:t=o.read_typetree()
            except Exception as e:errors.append({"stage":"STORAGE","path_id":int(o.path_id),"error":repr(e)});continue
            sp=pptr(t.get("m_Script")) if isinstance(t,dict) else None
            if not sp or sp[1] != -5512893279437466124:
                continue
            if not isinstance(t,dict) or "serializationData" not in t:continue
            sd=t["serializationData"];v=sd.get("SerializedBytes")
            raw,kind=as_bytes(v)
            outname=""
            if raw is not None and len(raw):
                outname="COUNTRY_VEGETATION_STORAGE_PAYLOAD_PID_"+str(o.path_id)+".bin"
                (out/outname).write_bytes(raw)
                payload_strings.extend([{"file":outname,**x} for x in strings(raw)])
            em=extmap(getattr(o,"assets_file",None))
            refs=sd.get("ReferencedUnityObjects",[]) or []
            for i,r in enumerate(refs):
                pr=pptr(r)
                if not pr:continue
                ptr_rows.append({"bundle":COUNTRY_STORAGE,"owner_path_id":int(o.path_id),"owner_class":"VegetationStorageAsset","reference_index":i,"file_id":pr[0],"path_id":pr[1],"external_path":em.get(pr[0],"SELF" if pr[0]==0 else "")})
            storage_rows.append({
                "bundle":COUNTRY_STORAGE,"path_id":int(o.path_id),"asset_name":str(t.get("m_Name","")),
                "serialized_format":sd.get("SerializedFormat"),"serialized_bytes_python_type":type(v).__name__,
                "serialized_bytes_length":len(v) if hasattr(v,"__len__") else "",
                "converted_bytes_kind":kind,"converted_bytes_length":len(raw) if raw is not None else "",
                "extracted_file":outname,"sha256":hashlib.sha256(raw).hexdigest() if raw is not None else "",
                "referenced_unity_objects":len(refs),"proto_order_count":len(t.get("m_ProtoOrder",[]) or []),
                "default_indices":len((t.get("m_VisibilityGroupStorage") or {}).get("m_DefaultGroupVegetationIndices",[]) or []),
                "grass_cull":t.get("m_GrassCullDistance"),"tree_cull":t.get("m_TreeCullDistance"),"impostor_cull":t.get("m_ImpostorCullDistance"),
                "serialized_bytes_sample":repr(v[:48]) if hasattr(v,"__getitem__") else repr(v)[:300],
                "tree_json":json.dumps(safe_tree(t),ensure_ascii=False,separators=(",",":"))
            })
    finally:del env;gc.collect()
    # Extract the complete ReferenceList TextAsset rather than only its preview.
    env=UnityPy.load(str(root/REFERENCE_BUNDLE))
    try:
        for o in env.objects:
            if typ(o)!="TextAsset":continue
            try:t=o.read_typetree()
            except Exception as e:errors.append({"stage":"REFERENCE_LIST","path_id":int(o.path_id),"error":repr(e)});continue
            if not isinstance(t,dict):continue
            nm=str(t.get("m_Name",""))
            if nm!="ReferenceList":continue
            v=t.get("m_Script",b"")
            raw,kind=as_bytes(v)
            if raw is None and isinstance(v,str):raw=v.encode("utf-8")
            if raw is None:errors.append({"stage":"REFERENCE_LIST","path_id":int(o.path_id),"error":"UNSUPPORTED_TEXT_TYPE="+type(v).__name__});continue
            # YAML TextAsset is normally UTF-8. Try UTF-8 first, then Unity's common UTF-16LE.
            try:content=raw.decode("utf-8-sig")
            except UnicodeDecodeError:content=raw.decode("utf-16le","replace")
            dest=out/"COUNTRY_OF_TIME_ReferenceList.yaml";dest.write_text(content,encoding="utf-8")
            lines=content.splitlines()
            for i,line in enumerate(lines):
                if re.search(r"vegetation|grass|storage\.bin|/vegetation/chunk|xchunk|countryoftime",line,re.I):
                    ref_rows.append({"line":i+1,"text":line[:2000],"context":" | ".join(lines[max(0,i-1):min(len(lines),i+2)])[:4000]})
            break
    finally:del env;gc.collect()
    if not storage_rows:raise SystemExit("COUNTRY_VEGETATION_STORAGE_ASSET_NOT_FOUND")
    if not (out/"COUNTRY_OF_TIME_ReferenceList.yaml").is_file():raise SystemExit("COUNTRY_OF_TIME_REFERENCE_LIST_NOT_EXPORTED")
    # Resolve whether the shared CAB holding PlacementPatternArray exists in any installed .uab.
    targets=[TARGET_CAB]
    uabs=[p for p in root.glob("*.uab") if p.stat().st_size<=100_000_000]
    print("UNITYPY="+ver,"PACKAGE_UAB_FILES="+str(len(uabs)),flush=True)
    cab_results=[];cab_errors=0;cab_hits=[]
    max_workers=6
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs=[pool.submit(cab_worker,(str(p),targets)) for p in uabs]
        done=0
        for fut in concurrent.futures.as_completed(futs):
            r=fut.result();done+=1
            if r["error"]:cab_errors+=1;errors.append({"stage":"CAB_FINDER","path_id":r["bundle"],"error":r["error"]})
            if r["hits"]:cab_hits.extend(r["hits"])
            if done%250==0 or done==len(uabs):print("CAB_SCAN_PROGRESS={}/{} HITS={} ERRORS={}".format(done,len(uabs),len(cab_hits),cab_errors),flush=True)
    writecsv(out/"01_STORAGE_ASSET_METADATA.csv",["bundle","path_id","asset_name","serialized_format","serialized_bytes_python_type","serialized_bytes_length","converted_bytes_kind","converted_bytes_length","extracted_file","sha256","referenced_unity_objects","proto_order_count","default_indices","grass_cull","tree_cull","impostor_cull","serialized_bytes_sample","tree_json"],storage_rows)
    writecsv(out/"02_STORAGE_REFERENCE_XREFS.csv",["bundle","owner_path_id","owner_class","reference_index","file_id","path_id","external_path"],ptr_rows)
    writecsv(out/"03_REFERENCE_LIST_MATCHES.csv",["line","text","context"],ref_rows)
    writecsv(out/"04_PLACEMENT_CAB_FINDER_HITS.csv",["bundle","bundle_path","assets_file_name","target_matches","externals_count"],cab_hits)
    writecsv(out/"05_STORAGE_PAYLOAD_STRINGS.csv",["file","encoding","offset","text"],payload_strings)
    writecsv(out/"06_AUDIT_ERRORS.csv",["stage","path_id","error"],errors)
    summary=[
"ANIIMO COUNTRY OF TIME STORAGE PAYLOAD + PLACEMENT CAB AUDIT",
"MODE=READ_ONLY_SERIALIZED_STORAGE_EXTRACTION_REFERENCE_LIST_EXPORT_AND_PACKAGE_CAB_LOOKUP",
"UNITYPY="+ver,
"COUNTRY_STORAGE_ASSET_ROWS="+str(len(storage_rows)),
"STORAGE_REFERENCE_XREF_ROWS="+str(len(ptr_rows)),
"STORAGE_RAW_BINARIES="+str(sum(1 for x in storage_rows if x.get("extracted_file"))),
"REFERENCE_LIST_MATCH_LINES="+str(len(ref_rows)),
"REFERENCE_LIST_EXPORTED="+str((out/"COUNTRY_OF_TIME_ReferenceList.yaml").exists()),
"PACKAGE_UAB_FILES="+str(len(uabs)),
"CAB_SCAN_WORKERS="+str(max_workers),
"PLACEMENT_CAB_TARGET="+TARGET_CAB,
"PLACEMENT_CAB_HITS="+str(len(cab_hits)),
"CAB_SCAN_ERRORS="+str(cab_errors),
"OTHER_ERRORS="+str(len(errors)-cab_errors),
"GAME_FILES_MODIFIED=FALSE",
"GAME_PROCESS_ACCESSED=FALSE",
"FULL_OBJECT_PARSE_ALL_BUNDLES=FALSE",
"",
"STORAGE METADATA:"
]+[json.dumps(x,ensure_ascii=False) for x in storage_rows]+["","STORAGE REFERENCES:"]+[json.dumps(x,ensure_ascii=False) for x in ptr_rows]+["","REFERENCE LIST MATCHES:"]+[json.dumps(x,ensure_ascii=False) for x in ref_rows]+["","PLACEMENT CAB HITS:"]+[json.dumps(x,ensure_ascii=False) for x in cab_hits]
    (out/"00_REPORT.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
    print("RAW_STORAGE_AUDIT_COMPLETE=TRUE","STORAGE_ASSETS="+str(len(storage_rows)),"STORAGE_REFS="+str(len(ptr_rows)),"REFERENCE_MATCHES="+str(len(ref_rows)),"CAB_HITS="+str(len(cab_hits)),"ERRORS="+str(len(errors)),flush=True)
if __name__=="__main__":main()
