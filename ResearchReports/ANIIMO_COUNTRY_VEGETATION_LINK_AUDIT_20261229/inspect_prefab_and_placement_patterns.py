#!/usr/bin/env python3
import argparse, collections, concurrent.futures, csv, hashlib, json, os, re, struct, traceback
from pathlib import Path

EXPECTED_BUNDLES = [
    "paccom_runt_modules_vegeta_6b79f6c7_7f25855716a2bde518118597728162b7.uab",
    "mexp_environment_prefab_exprefab_0_951d6b59b5756abbbfe629ca3abfb19e.uab",
    "mexp_environment_prefab_exprefab_1_abdbdb7d1bf4bfbc8bce46441185454b.uab",
    "xpt24_mexp_exprefab_0_490690b28157b0934c95b9a17b712957.uab",
]
STORAGE_BUNDLE = "ar_rexp_entlv_bw_countryoftime_ass_0_c1f9363ad9cab52fb3fbe32eb6ac1974.uab"
STORAGE_SCRIPT_ID = -5512893279437466124
PLACEMENT_PATH_ID = 6675825702353143427
CAB_TARGETS = [
    "CAB-84832e6233f92c16d666ba0c2d80cf61",
    "CAB-62c5c67bdf38d59bbda1d518cb8f9646",
    "CAB-57eff1d536aa601625aeb8d7071dbcbd",
    "CAB-9749afd3c630d969b6dd8c324b83bc2b",
]
MAX_OUTPUT = 100_000_000

def typ(o):
    return str(getattr(getattr(o, "type", None), "name", getattr(o, "type", "UNKNOWN")))

def pptr(v):
    if isinstance(v, dict) and "m_FileID" in v and "m_PathID" in v:
        try: return int(v["m_FileID"]), int(v["m_PathID"])
        except Exception: return None
    return None

def safe(v, depth=0):
    if depth > 28: return "<DEPTH_LIMIT>"
    if isinstance(v, dict): return {str(k): safe(x, depth+1) for k,x in v.items()}
    if isinstance(v, (list,tuple)): return [safe(x,depth+1) for x in v]
    if isinstance(v, (bytes,bytearray,memoryview)):
        b=bytes(v)
        if len(b)>4096: return {"$bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"first_hex":b[:64].hex()}
        return {"$bytes":b.hex()}
    if isinstance(v,(str,int,float,bool)) or v is None: return v
    return repr(v)[:500]

def writecsv(path, fields, rows):
    with path.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader()
        for row in rows: w.writerow(row)

def asset_files(env):
    fs=getattr(env,"files",None)
    values=list(fs.values()) if isinstance(fs,dict) else []
    if not values and fs is not None:
        try: values=list(fs)
        except Exception: values=[]
    if not values:
        seen=set()
        for ob in getattr(env,"objects",[]) or []:
            sf=getattr(ob,"assets_file",None)
            if sf is not None and id(sf) not in seen:
                seen.add(id(sf));values.append(sf)
    return values

def objects(env):
    values=getattr(env,"objects",[])
    if isinstance(values,dict): return list(values.values())
    try: return list(values)
    except Exception: return []

def build_raw_regex(pathids, names):
    patterns=collections.defaultdict(list)
    def add(blob,kind,term,encoding):
        if blob: patterns[blob].append({"kind":kind,"term":str(term),"encoding":encoding})
    for cab in CAB_TARGETS:
        add(cab.encode("ascii"),"CAB_NAME",cab,"ASCII")
        add(cab.encode("utf-16le"),"CAB_NAME",cab,"UTF16LE")
    for pid in pathids:
        add(struct.pack("<q",int(pid)),"PREFAB_PATH_ID",pid,"INT64_LE")
    for name in names:
        add(name.encode("ascii","ignore"),"PREFAB_NAME",name,"ASCII")
        add(name.encode("utf-16le"),"PREFAB_NAME",name,"UTF16LE")
    add(b"Storage.bin","STORAGE_FILE_NAME","Storage.bin","ASCII")
    add("Storage.bin".encode("utf-16le"),"STORAGE_FILE_NAME","Storage.bin","UTF16LE")
    specs=list(patterns.items())
    parts=[]; group_map={}
    for i,(blob,labels) in enumerate(specs):
        group="g{:04d}".format(i)
        parts.append(b"(?P<"+group.encode("ascii")+b">"+re.escape(blob)+b")")
        group_map[group]=(blob,labels)
    return re.compile(b"|".join(parts)),group_map,max((len(x[0]) for x in specs),default=1)

def raw_file_scan(arg):
    path,rx,group_map,max_pattern=arg
    counts=collections.Counter();offsets=collections.defaultdict(list)
    try:
        with open(path,"rb") as f:
            offset=0;tail=b""
            while True:
                chunk=f.read(8*1024*1024)
                if not chunk: break
                data=tail+chunk
                base=offset-len(tail)
                for m in rx.finditer(data):
                    absolute=base+m.start()
                    labels=group_map.get(m.lastgroup)
                    if not labels: continue
                    blob, _ = group_map[m.lastgroup]
                    # Ignore matches already complete in the preceding chunk; retain cross-boundary matches.
                    if absolute + len(blob) <= offset: continue
                    for label in labels:
                        key=(label["kind"],label["term"],label["encoding"])
                        counts[key]+=1
                        if len(offsets[key])<5: offsets[key].append(absolute)
                offset+=len(chunk)
                keep=max_pattern-1
                tail=data[-keep:] if keep else b""
        rows=[]
        for key,count in counts.items():
            kind,term,encoding=key
            rows.append({"file":str(path),"kind":kind,"term":term,"encoding":encoding,"hit_count":count,"first_offsets":";".join(map(str,offsets[key]))})
        return rows,""
    except Exception as e:
        return [],repr(e)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--bundle-root",required=True)
    ap.add_argument("--search-root",required=True)
    ap.add_argument("--out",required=True)
    ap.add_argument("--workers",type=int,default=6)
    a=ap.parse_args()
    import UnityPy
    ver=str(getattr(UnityPy,"__version__",""))
    if ver!="1.25.4": raise SystemExit("UNITYPY_VERSION_MISMATCH="+ver)
    bundle_root,search_root,out=Path(a.bundle_root),Path(a.search_root),Path(a.out)
    out.mkdir(parents=True,exist_ok=True)
    storage_path=bundle_root/STORAGE_BUNDLE
    if not storage_path.is_file(): raise SystemExit("STORAGE_BUNDLE_MISSING")
    errors=[];reference_rows=[];prefab_names=[];pathids=set()
    # Recover the exact reference table from the known StorageAsset, not from a copied CSV.
    env=UnityPy.load(str(storage_path))
    try:
        storage_tree=None
        storage_ob=None
        for ob in objects(env):
            if typ(ob)!="MonoBehaviour": continue
            try: tree=ob.read_typetree()
            except Exception as e: errors.append({"stage":"STORAGE_READ","detail":repr(e)});continue
            script=pptr(tree.get("m_Script")) if isinstance(tree,dict) else None
            if script and script[1]==STORAGE_SCRIPT_ID and "serializationData" in tree:
                storage_tree=tree;storage_ob=ob;break
        if storage_tree is None: raise SystemExit("VEGETATION_STORAGE_MONOBEHAVIOUR_MISSING")
        refs=storage_tree["serializationData"].get("ReferencedUnityObjects",[]) or []
        em={}
        # PPtr file IDs are indices into the owning AssetFile's externals table.
        for i,ext in enumerate(getattr(getattr(storage_ob,"assets_file",None),"externals",[]) or [],1):
            em[i]=str(getattr(ext,"path",getattr(ext,"m_PathName",getattr(ext,"name",""))))
        for i,v in enumerate(refs):
            pr=pptr(v);fid,pid=pr if pr else (None,None)
            external=em.get(fid,"")
            reference_rows.append({"reference_index":i,"file_id":fid,"path_id":pid,"external_path":external})
            if pid is not None:pathids.add(pid)
        # The Odin proto metadata supplies names; correlate by index to the referenced PPtr table.
        # read_typetree does not expose the Odin payload, so derive names from the storage tree's fields when possible.
        # Names are also recovered from the source asset's serialized binary using its UTF-16 name stream.
        encoded=storage_tree["serializationData"].get("SerializedBytes",[])
        if isinstance(encoded,(bytes,bytearray,memoryview)): payload=bytes(encoded)
        else: payload=bytes(encoded)
        # The Odin Binary payload stores its strings as UTF-16LE; decode at the native character width.
        decoded=payload.decode("utf-16le",errors="ignore")
        prefab_names=re.findall(r"EPrefab_[A-Za-z0-9_+-]{4,120}",decoded)
    finally:
        del env

    # Unique prefab-name strings are recovered from the authoritative payload exported in earlier audit
    # by parsing the same serialized byte stream's printable UTF-16 runs.
    # The path/name search remains supplementary and cannot alter the source bundle.
    prefab_names=sorted(set(prefab_names))
    rx,group_map,max_pattern=build_raw_regex(pathids,prefab_names)

    # Inspect the four bundles proven by raw CAB-name hits, independently of CAB label matching.
    candidate_rows=[];object_rows=[];pattern_rows=[];pattern_json=None
    wanted=set(pathids);wanted.add(PLACEMENT_PATH_ID)
    for filename in EXPECTED_BUNDLES:
        path=bundle_root/filename
        if not path.is_file():
            errors.append({"stage":"CANDIDATE_BUNDLE","detail":"MISSING="+str(path)})
            continue
        try:
            env=UnityPy.load(str(path))
            afs=asset_files(env);obs=objects(env)
            by_type=collections.Counter(typ(o) for o in obs)
            sf_rows=[]
            for sf in afs:
                ext=[str(getattr(x,"path",getattr(x,"m_PathName",getattr(x,"name","")))) for x in (getattr(sf,"externals",[]) or [])]
                sf_rows.append({"assets_file":str(getattr(sf,"name","")),"object_count":len(getattr(sf,"objects",{}) or {}),"externals_count":len(ext),"external_paths":" | ".join(ext)})
            digest=hashlib.sha256()
            with path.open("rb") as hash_file:
                for block in iter(lambda:hash_file.read(8*1024*1024),b""): digest.update(block)
            candidate_rows.append({
                "bundle":filename,"bytes":path.stat().st_size,"sha256":digest.hexdigest(),
                "assets_file_count":len(afs),"object_count":len(obs),"object_types_json":json.dumps(dict(by_type),sort_keys=True),
                "assets_files_json":json.dumps(sf_rows,ensure_ascii=False,separators=(",",":"))[:30000]
            })
            found=set()
            for ob in obs:
                pid=int(getattr(ob,"path_id",0))
                if pid not in wanted: continue
                found.add(pid)
                try:
                    tree=ob.read_typetree()
                    tname=str(tree.get("m_Name","")) if isinstance(tree,dict) else ""
                    object_rows.append({"bundle":filename,"assets_file":str(getattr(getattr(ob,"assets_file",None),"name","")),"path_id":pid,"class":typ(ob),"object_name":tname,"tree_bytes":len(json.dumps(safe(tree),ensure_ascii=False,default=str))})
                    if pid==PLACEMENT_PATH_ID:
                        pattern_json=safe(tree)
                        patterns=tree.get("m_Patterns",[]) if isinstance(tree,dict) else []
                        if not isinstance(patterns,(list,tuple)): patterns=[]
                        for pi,pattern in enumerate(patterns):
                            points=pattern.get("m_Points",[]) if isinstance(pattern,dict) else []
                            pattern_rows.append({
                                "pattern_index":pi,"point_count":len(points) if isinstance(points,(list,tuple)) else 0,
                                "pattern_fields":",".join(sorted(pattern.keys())) if isinstance(pattern,dict) else type(pattern).__name__,
                                "first_points_json":json.dumps(safe(list(points[:8])) if isinstance(points,(list,tuple)) else [],ensure_ascii=False,separators=(",",":")),
                                "last_points_json":json.dumps(safe(list(points[-8:])) if isinstance(points,(list,tuple)) else [],ensure_ascii=False,separators=(",",":"))
                            })
                except Exception as e:
                    object_rows.append({"bundle":filename,"path_id":pid,"class":typ(ob),"error":repr(e)})
            for pid in sorted(wanted):
                if pid not in found:
                    object_rows.append({"bundle":filename,"path_id":pid,"status":"NOT_FOUND_IN_ENV_OBJECTS"})
            del env
        except Exception as e:
            errors.append({"stage":"BUNDLE_INSPECT","detail":filename+" :: "+repr(e)})

    if pattern_json is not None:
        (out/"PLACEMENT_PATTERNS_FULL.json").write_text(json.dumps(pattern_json,ensure_ascii=False,indent=2),encoding="utf-8")

    # Full recursive file-name search for raw Storage.bin candidates and related names.
    storage_files=[]
    for p in search_root.rglob("*"):
        if not p.is_file(): continue
        nm=p.name.lower()
        if "storage" in nm or nm=="storage.bin":
            storage_files.append({"file":str(p),"bytes":p.stat().st_size,"suffix":p.suffix})
    writecsv(out/"01_STORAGE_BIN_CANDIDATES.csv",["file","bytes","suffix"],storage_files)

    # One-pass binary regex search across all installed files for CAB labels, prefab PathIDs and names.
    files=[p for p in search_root.rglob("*") if p.is_file()]
    raw_hits=[];scan_errors=0;workers=max(2,a.workers)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs=[pool.submit(raw_file_scan,(p,rx,group_map,max_pattern)) for p in files]
        for n,fut in enumerate(concurrent.futures.as_completed(futs),1):
            rows,err=fut.result()
            if rows: raw_hits.extend(rows)
            if err:scan_errors+=1;errors.append({"stage":"RAW_BINARY_SCAN","detail":err})
            if n%1000==0 or n==len(futs):
                print("REFERENCE_BINARY_SCAN_PROGRESS={}/{} HITS={} ERRORS={}".format(n,len(futs),len(raw_hits),scan_errors),flush=True)

    writecsv(out/"02_STORAGE_REFERENCE_TABLE.csv",["reference_index","file_id","path_id","external_path"],reference_rows)
    writecsv(out/"03_CANDIDATE_BUNDLE_MANIFEST.csv",["bundle","bytes","sha256","assets_file_count","object_count","object_types_json","assets_files_json"],candidate_rows)
    writecsv(out/"04_CANDIDATE_OBJECT_RESOLUTION.csv",["bundle","assets_file","path_id","class","object_name","tree_bytes","status","error"],object_rows)
    writecsv(out/"05_PATTERN_LAYOUT_SUMMARY.csv",["pattern_index","point_count","pattern_fields","first_points_json","last_points_json"],pattern_rows)
    writecsv(out/"06_RAW_REFERENCE_HITS.csv",["file","kind","term","encoding","hit_count","first_offsets"],raw_hits)
    writecsv(out/"07_FOCUSED_ERRORS.csv",["stage","detail"],errors)

    report=[
        "ANIIMO FOCUSED PREFAB + PLACEMENT PATTERN AUDIT",
        "UNITYPY="+ver,"CANDIDATE_BUNDLES_EXPECTED="+str(len(EXPECTED_BUNDLES)),
        "CANDIDATE_BUNDLES_INSPECTED="+str(len(candidate_rows)),
        "STORAGE_REFERENCE_COUNT="+str(len(reference_rows)),
        "UNIQUE_REFERENCED_PATHIDS="+str(len(pathids)),
        "PREFAB_NAME_TERMS_IN_PAYLOAD="+str(len(prefab_names)),
        "PLACEMENT_PATH_ID="+str(PLACEMENT_PATH_ID),
        "PLACEMENT_OBJECT_FOUND="+str(pattern_json is not None),
        "PLACEMENT_PATTERN_COUNT="+str(len(pattern_rows)),
        "PLACEMENT_TOTAL_POINTS="+str(sum(x["point_count"] for x in pattern_rows)),
        "STORAGE_BIN_CANDIDATE_FILES="+str(len(storage_files)),
        "SEARCH_FILES="+str(len(files)),
        "RAW_REFERENCE_HIT_ROWS="+str(len(raw_hits)),
        "RAW_SCAN_ERRORS="+str(scan_errors),
        "AUDIT_ERRORS="+str(len(errors)),
        "GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","INPUT_FILES_MODIFIED=FALSE",
        "MAX_OUTPUT_FILE_BYTES="+str(MAX_OUTPUT),"FILES:"
    ]
    for p in sorted(out.iterdir()):
        if p.is_file():
            sz=p.stat().st_size
            if sz>MAX_OUTPUT: raise SystemExit("OUTPUT_OVER_100MB="+p.name)
            report.append("{}\t{}".format(p.name,sz))
    (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    print("FOCUSED_AUDIT_COMPLETE=TRUE BUNDLES={} REFS={} PATTERNS={} POINTS={} RAW_HITS={} STORAGE_FILES={} ERRORS={}".format(len(candidate_rows),len(reference_rows),len(pattern_rows),sum(x["point_count"] for x in pattern_rows),len(raw_hits),len(storage_files),len(errors)),flush=True)

if __name__=="__main__":
    main()
