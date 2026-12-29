#!/usr/bin/env python3
import argparse, csv, json, collections, hashlib, time, traceback
from pathlib import Path

BUNDLES = {
 "xpt24_mexp_exprefab_0_490690b28157b0934c95b9a17b712957.uab":"CAB-62c5c67bdf38d59bbda1d518cb8f9646",
 "mexp_environment_prefab_exprefab_0_951d6b59b5756abbbfe629ca3abfb19e.uab":"CAB-9749afd3c630d969b6dd8c324b83bc2b",
 "mexp_environment_prefab_exprefab_1_abdbdb7d1bf4bfbc8bce46441185454b.uab":"CAB-57eff1d536aa601625aeb8d7071dbcbd",
 "paccom_runt_modules_vegeta_6b79f6c7_7f25855716a2bde518118597728162b7.uab":"CAB-84832e6233f92c16d666ba0c2d80cf61",
}
PLACEMENT_PID=6675825702353143427
MAX_OUTPUT=100_000_000

def typ(ob):
    return str(getattr(getattr(ob,"type",None),"name",getattr(ob,"type","UNKNOWN")))

def safe(v, depth=0):
    if depth>5: return "<DEPTH>"
    if isinstance(v,dict):
        out={}
        for k,x in list(v.items())[:80]:
            out[str(k)]=safe(x,depth+1)
        return out
    if isinstance(v,(list,tuple)):
        return [safe(x,depth+1) for x in v[:100]]
    if isinstance(v,(str,int,float,bool)) or v is None: return v
    return repr(v)[:300]

def assets_files(env):
    fs=getattr(env,"files",None)
    vals=list(fs.values()) if isinstance(fs,dict) else []
    if not vals and fs is not None:
        try: vals=list(fs)
        except Exception: vals=[]
    if not vals:
        seen=set()
        for ob in getattr(env,"objects",[]) or []:
            sf=getattr(ob,"assets_file",None)
            if sf is not None and id(sf) not in seen:
                seen.add(id(sf)); vals.append(sf)
    return vals

def csv_write(path, fields, rows):
    with path.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

def obj_index(env, afs):
    by_pid=collections.defaultdict(list)
    by_sf_pid={}
    for sf in afs:
        table=getattr(sf,"objects",None)
        vals=list(table.values()) if isinstance(table,dict) else []
        if not vals and table is not None:
            try: vals=list(table)
            except Exception: vals=[]
        sf_map={}
        for ob in vals:
            try:
                pid=int(getattr(ob,"path_id",0))
                if pid:
                    sf_map[pid]=ob
                    by_pid[pid].append(ob)
            except Exception: pass
        by_sf_pid[id(sf)]=sf_map
    # UnityPy compatibility fallback: include all env objects not present in SerializedFile.objects.
    try: env_obs=list(env.objects)
    except Exception: env_obs=[]
    seen={(id(getattr(o,"assets_file",None)),int(getattr(o,"path_id",0))) for rows in by_pid.values() for o in rows}
    for ob in env_obs:
        try:
            pid=int(getattr(ob,"path_id",0)); sf=getattr(ob,"assets_file",None)
            key=(id(sf),pid)
            if pid and key not in seen:
                by_pid[pid].append(ob); seen.add(key)
                by_sf_pid.setdefault(id(sf),{})[pid]=ob
        except Exception: pass
    return by_pid,by_sf_pid

def component_summary(ob, sfmap):
    rows=[]
    try: tree=ob.read_typetree()
    except Exception as e:
        return rows,{"error":repr(e)}
    if not isinstance(tree,dict): return rows,{"tree_type":type(tree).__name__}
    comps=tree.get("m_Component",[]) or []
    for ent in comps:
        p=ent.get("component",ent) if isinstance(ent,dict) else {}
        if not isinstance(p,dict): continue
        try: pid=int(p.get("m_PathID",0))
        except Exception: pid=0
        cob=sfmap.get(pid)
        if cob is None:
            rows.append({"component_path_id":pid,"component_class":"NOT_RESOLVED"})
            continue
        try: ct=cob.read_typetree()
        except Exception as e:
            rows.append({"component_path_id":pid,"component_class":typ(cob),"read_error":repr(e)})
            continue
        if not isinstance(ct,dict): ct={}
        script=ct.get("m_Script",{}) if isinstance(ct.get("m_Script",{}),dict) else {}
        rows.append({
            "component_path_id":pid,"component_class":typ(cob),
            "component_name":str(ct.get("m_Name","")),
            "enabled":ct.get("m_Enabled",""),
            "script_path_id":script.get("m_PathID",""),
            "mesh":safe(ct.get("m_Mesh")) if "m_Mesh" in ct else "",
            "materials":safe(ct.get("m_Materials")) if "m_Materials" in ct else "",
            "renderer_enabled":ct.get("m_Enabled","") if typ(cob).endswith("Renderer") else ""
        })
    return rows,{"gameobject_name":tree.get("m_Name",""),"component_count":len(comps),"active":tree.get("m_IsActive","")}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--bundle-root",required=True)
    ap.add_argument("--reference-csv",required=True)
    ap.add_argument("--out",required=True)
    a=ap.parse_args()
    import UnityPy
    ver=str(getattr(UnityPy,"__version__",""))
    if ver!="1.25.4": raise SystemExit("UNITYPY_VERSION_MISMATCH="+ver)
    root=Path(a.bundle_root); refpath=Path(a.reference_csv); out=Path(a.out)
    out.mkdir(parents=True,exist_ok=True)
    refs=list(csv.DictReader(refpath.open("r",encoding="utf-8-sig",newline="")))
    # Deduplicate by (CAB, PathID), retaining every prefab name in the reference table.
    targets=collections.defaultdict(list)
    for r in refs:
        cab=""
        ext=r.get("external_path","")
        for value in BUNDLES.values():
            if value in ext: cab=value; break
        try: pid=int(r.get("pptr_path_id",""))
        except Exception: continue
        targets[(cab,pid)].append(r)
    object_rows=[]; component_rows=[]; bundle_rows=[]; errors=[]
    placement_summary=[]; placement_json=None
    start=time.time()
    print("MODE=READ_ONLY_FOUR_CAB_PREFAB_OBJECT_RESOLUTION_V2",flush=True)
    print("UNITYPY="+ver,flush=True)
    print("REFERENCE_ROWS="+str(len(refs))+" UNIQUE_TARGETS="+str(len(targets)),flush=True)
    for bi,(filename,cab) in enumerate(BUNDLES.items(),1):
        path=root/filename
        print("BUNDLE_START={}/{} FILE={}".format(bi,len(BUNDLES),filename),flush=True)
        if not path.is_file():
            errors.append({"stage":"BUNDLE","bundle":filename,"detail":"MISSING"})
            print("BUNDLE_MISSING="+filename,flush=True)
            continue
        try:
            env=UnityPy.load(str(path))
            afs=assets_files(env)
            by_pid,by_sf_pid=obj_index(env,afs)
            types=collections.Counter(typ(o) for rows in by_pid.values() for o in rows)
            digest=hashlib.sha256()
            with path.open("rb") as f:
                for block in iter(lambda:f.read(8*1024*1024),b""): digest.update(block)
            extcount=sum(len(getattr(sf,"externals",[]) or []) for sf in afs)
            bundle_rows.append({
                "bundle":filename,"cab":cab,"bytes":path.stat().st_size,
                "sha256":digest.hexdigest(),"assets_file_count":len(afs),
                "indexed_objects":sum(len(x) for x in by_sf_pid.values()),
                "unique_path_ids":len(by_pid),"external_entries":extcount,
                "object_types_json":json.dumps(dict(types),sort_keys=True)
            })
            target_rows=[(pid,rr) for (target_cab,pid),rr in targets.items() if target_cab==cab]
            resolved=0
            for pid,rr in target_rows:
                obs=by_pid.get(pid,[])
                if not obs:
                    object_rows.append({
                        "cab":cab,"bundle":filename,"path_id":pid,
                        "prefab_names":";".join(x.get("prefab_name","") for x in rr),
                        "status":"NOT_FOUND"
                    })
                    continue
                for ob in obs:
                    sf=getattr(ob,"assets_file",None)
                    sfmap=by_sf_pid.get(id(sf),{})
                    try:
                        tree=ob.read_typetree()
                        if not isinstance(tree,dict): tree={}
                        name=str(tree.get("m_Name",tree.get("name","")))
                        comp_info={}
                        if typ(ob)=="GameObject":
                            cr,comp_info=component_summary(ob,sfmap)
                            for x in cr:
                                x.update({"cab":cab,"bundle":filename,"gameobject_path_id":pid})
                                component_rows.append(x)
                        script=tree.get("m_Script",{}) if isinstance(tree.get("m_Script",{}),dict) else {}
                        object_rows.append({
                            "cab":cab,"bundle":filename,
                            "assets_file":str(getattr(sf,"name","")),
                            "path_id":pid,"class":typ(ob),"object_name":name,
                            "prefab_names":";".join(x.get("prefab_name","") for x in rr),
                            "component_count":comp_info.get("component_count",""),
                            "script_path_id":script.get("m_PathID",""),
                            "tree_top_fields":",".join(sorted(tree.keys())),
                            "status":"RESOLVED"
                        })
                        resolved+=1
                    except Exception as e:
                        object_rows.append({"cab":cab,"bundle":filename,"path_id":pid,"class":typ(ob),"status":"READ_ERROR","error":repr(e)})
            # Placement pattern array lives in the vegetation runtime bundle and is independent of prefab CAB.
            if filename.startswith("paccom_"):
                for pid,obs in by_pid.items():
                    if pid!=PLACEMENT_PID: continue
                    for ob in obs:
                        tree=ob.read_typetree()
                        ps=tree.get("m_Patterns",[]) if isinstance(tree,dict) else []
                        point_counts=[len(p.get("m_Points",[]) or []) for p in ps if isinstance(p,dict)]
                        allpts=[q for p in ps if isinstance(p,dict) for q in (p.get("m_Points",[]) or [])]
                        xs=[float(q.get("x",0)) for q in allpts]
                        ys=[float(q.get("y",0)) for q in allpts]
                        placement_summary.append({
                            "path_id":pid,"object_name":tree.get("m_Name",""),
                            "pattern_count":len(ps),"total_points":len(allpts),
                            "min_points_per_pattern":min(point_counts) if point_counts else 0,
                            "max_points_per_pattern":max(point_counts) if point_counts else 0,
                            "min_x":min(xs) if xs else "","max_x":max(xs) if xs else "",
                            "min_y":min(ys) if ys else "","max_y":max(ys) if ys else ""
                        })
                        placement_json=safe(tree)
            print("BUNDLE_DONE={}/{} OBJECT_IDS={} TARGETS={} RESOLVED={} ELAPSED_S={}".format(
                bi,len(BUNDLES),sum(len(x) for x in by_sf_pid.values()),len(target_rows),resolved,round(time.time()-start,1)),flush=True)
            del env
        except Exception as e:
            errors.append({"stage":"BUNDLE_INSPECT","bundle":filename,"detail":repr(e)})
            print("BUNDLE_ERROR="+filename+" :: "+repr(e),flush=True)
    csv_write(out/"01_PREFAB_TARGET_RESOLUTION.csv",
        ["cab","bundle","assets_file","path_id","class","object_name","prefab_names","component_count","script_path_id","tree_top_fields","status","error"],object_rows)
    csv_write(out/"02_PREFAB_COMPONENT_SUMMARY.csv",
        ["cab","bundle","gameobject_path_id","component_path_id","component_class","component_name","enabled","script_path_id","mesh","materials","renderer_enabled","read_error"],component_rows)
    csv_write(out/"03_CANDIDATE_BUNDLE_INDEX.csv",
        ["bundle","cab","bytes","sha256","assets_file_count","indexed_objects","unique_path_ids","external_entries","object_types_json"],bundle_rows)
    csv_write(out/"04_PLACEMENT_PATTERN_SUMMARY.csv",
        ["path_id","object_name","pattern_count","total_points","min_points_per_pattern","max_points_per_pattern","min_x","max_x","min_y","max_y"],placement_summary)
    csv_write(out/"05_INSPECTION_ERRORS.csv",["stage","bundle","detail"],errors)
    if placement_json is not None:
        (out/"PLACEMENT_PATTERNS_V2.json").write_text(json.dumps(placement_json,ensure_ascii=False,indent=2),encoding="utf-8")
    found=sum(1 for x in object_rows if x.get("status")=="RESOLVED")
    notfound=sum(1 for x in object_rows if x.get("status")=="NOT_FOUND")
    report=[
      "ANIIMO COUNTRY VEGETATION FOUR-CAB PREFAB TARGET RESOLUTION V2",
      "UNITYPY="+ver,"REFERENCE_ROWS="+str(len(refs)),
      "UNIQUE_CAB_PATHID_TARGETS="+str(len(targets)),
      "BUNDLES_INSPECTED="+str(len(bundle_rows)),
      "PREFAB_OBJECT_ROWS="+str(len(object_rows)),
      "PREFAB_OBJECTS_RESOLVED="+str(found),
      "PREFAB_OBJECTS_NOT_FOUND="+str(notfound),
      "COMPONENT_ROWS="+str(len(component_rows)),
      "PLACEMENT_PATTERN_OBJECT_ROWS="+str(len(placement_summary)),
      "PLACEMENT_PATTERN_COUNT="+str(placement_summary[0]["pattern_count"] if placement_summary else 0),
      "PLACEMENT_TOTAL_POINTS="+str(placement_summary[0]["total_points"] if placement_summary else 0),
      "ERROR_ROWS="+str(len(errors)),
      "GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","INPUT_FILES_MODIFIED=FALSE",
      "MAX_OUTPUT_FILE_BYTES="+str(MAX_OUTPUT),"FILES:"
    ]
    for p in sorted(out.iterdir()):
        if p.is_file():
            if p.stat().st_size>MAX_OUTPUT: raise SystemExit("OUTPUT_OVER_100MB="+p.name)
            report.append("{}\t{}".format(p.name,p.stat().st_size))
    (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    for line in report: print(line,flush=True)
    print("FOUR_CAB_PREFAB_RESOLUTION_COMPLETE=TRUE",flush=True)

if __name__=="__main__":
    main()
