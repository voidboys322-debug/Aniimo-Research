#!/usr/bin/env python3
import argparse, csv, json, collections, hashlib, time, traceback
from pathlib import Path

BUNDLES = {
 "xpt24_mexp_exprefab_0_490690b28157b0934c95b9a17b712957.uab":"CAB-62c5c67bdf38d59bbda1d518cb8f9646",
 "mexp_environment_prefab_exprefab_0_951d6b59b5756abbbfe629ca3abfb19e.uab":"CAB-9749afd3c630d969b6dd8c324b83bc2b",
 "mexp_environment_prefab_exprefab_1_abdbdb7d1bf4bfbc8bce46441185454b.uab":"CAB-57eff1d536aa601625aeb8d7071dbcbd",
 "paccom_runt_modules_vegeta_6b79f6c7_7f25855716a2bde518118597728162b7.uab":"CAB-84832e6233f92c16d666ba0c2d80cf61",
}
MAX_OUTPUT=100_000_000
INTEREST=("grass","vegetation","density","mesh","material","render","lod","cull","scale","height","spawn","pattern","foliage","enable","shadow","prefab","instance","batch","wind","bend","shader","color","texture","normal")

def typ(ob):
    return str(getattr(getattr(ob,"type",None),"name",getattr(ob,"type","UNKNOWN")))

def pptr(v):
    if isinstance(v,dict) and "m_PathID" in v:
        try:return int(v.get("m_FileID",0)),int(v["m_PathID"])
        except Exception:return None
    return None

def values(v, depth=0):
    if depth>4:return "<DEPTH>"
    if isinstance(v,dict):
        return {str(k):values(x,depth+1) for k,x in list(v.items())[:100]}
    if isinstance(v,(list,tuple)):
        return [values(x,depth+1) for x in v[:100]]
    if isinstance(v,(str,int,float,bool)) or v is None:return v
    if isinstance(v,(bytes,bytearray,memoryview)):
        b=bytes(v);return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
    return repr(v)[:250]

def asset_files(env):
    fs=getattr(env,"files",None); vals=list(fs.values()) if isinstance(fs,dict) else []
    if not vals and fs is not None:
        try:vals=list(fs)
        except Exception:vals=[]
    if not vals:
        seen=set()
        for ob in getattr(env,"objects",[]) or []:
            sf=getattr(ob,"assets_file",None)
            if sf is not None and id(sf) not in seen:seen.add(id(sf));vals.append(sf)
    return vals

def objmap(env,afs):
    maps={};allobjs=[]
    for sf in afs:
        tab=getattr(sf,"objects",None)
        vals=list(tab.values()) if isinstance(tab,dict) else []
        if not vals and tab is not None:
            try:vals=list(tab)
            except Exception:vals=[]
        m={}
        for ob in vals:
            try:
                pid=int(ob.path_id);m[pid]=ob;allobjs.append(ob)
            except Exception:pass
        maps[id(sf)]=m
    try: envobs=list(env.objects)
    except Exception:envobs=[]
    seen={(id(getattr(o,"assets_file",None)),int(getattr(o,"path_id",0))) for o in allobjs}
    for ob in envobs:
        try:
            sf=getattr(ob,"assets_file",None);pid=int(ob.path_id);k=(id(sf),pid)
            if pid and k not in seen:
                maps.setdefault(id(sf),{})[pid]=ob;allobjs.append(ob);seen.add(k)
        except Exception:pass
    return maps,allobjs

def resolve(pp,m):
    if not pp:return None
    fid,pid=pp
    if fid!=0:return None
    return m.get(pid)

def csvout(path,fields,rows):
    with path.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def interesting(tree):
    out={}
    if not isinstance(tree,dict):return out
    for k,v in tree.items():
        if any(term in str(k).lower() for term in INTEREST):
            out[str(k)]=values(v)
    return out

def mono_script_info(tree, m):
    p=pptr(tree.get("m_Script")) if isinstance(tree,dict) else None
    if not p:return {"script_file_id":"","script_path_id":"","script_name":"","script_namespace":"","script_assembly":""}
    fid,pid=p;ob=resolve(p,m)
    if ob is None:
        return {"script_file_id":fid,"script_path_id":pid,"script_name":"NOT_RESOLVED_LOCAL","script_namespace":"","script_assembly":""}
    try:t=ob.read_typetree()
    except Exception as e:return {"script_file_id":fid,"script_path_id":pid,"script_name":"READ_ERROR:"+repr(e),"script_namespace":"","script_assembly":""}
    return {"script_file_id":fid,"script_path_id":pid,"script_name":str(t.get("m_ClassName","")) if isinstance(t,dict) else "",
            "script_namespace":str(t.get("m_Namespace","")) if isinstance(t,dict) else "",
            "script_assembly":str(t.get("m_AssemblyName","")) if isinstance(t,dict) else ""}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--bundle-root",required=True)
    ap.add_argument("--reference-csv",required=True)
    ap.add_argument("--out",required=True)
    a=ap.parse_args()
    import UnityPy
    ver=str(getattr(UnityPy,"__version__",""))
    if ver!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+ver)
    root=Path(a.bundle_root);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    with Path(a.reference_csv).open("r",encoding="utf-8-sig",newline="") as f:refs=list(csv.DictReader(f))
    targets=collections.defaultdict(list)
    for r in refs:
        ext=r.get("external_path","")
        cab=next((c for c in BUNDLES.values() if c in ext),"")
        try:pid=int(r.get("pptr_path_id",""))
        except Exception:continue
        if cab:targets[(cab,pid)].append(r)
    hierarchy=[];components=[];mbrows=[];scripts={};bundle_rows=[];errors=[]
    start=time.time()
    print("MODE=READ_ONLY_PREFAB_HIERARCHY_AND_RENDERER_V3",flush=True)
    print("UNITYPY="+ver+" PREFAB_REFERENCE_ROWS="+str(len(refs))+" UNIQUE_ROOTS="+str(len(targets)),flush=True)
    for bi,(filename,cab) in enumerate(BUNDLES.items(),1):
        path=root/filename
        print("BUNDLE_START={}/{} {}".format(bi,len(BUNDLES),filename),flush=True)
        if not path.is_file():
            errors.append({"stage":"BUNDLE","bundle":filename,"detail":"MISSING"});continue
        try:
            env=UnityPy.load(str(path));afs=asset_files(env);maps,allobjs=objmap(env,afs)
            flat={}
            for m in maps.values():flat.update(m)
            classcounts=collections.Counter(typ(o) for o in allobjs)
            digest=hashlib.sha256()
            with path.open("rb") as f:
                for block in iter(lambda:f.read(8*1024*1024),b""):digest.update(block)
            bundle_rows.append({"bundle":filename,"cab":cab,"bytes":path.stat().st_size,"sha256":digest.hexdigest(),
                "assets_files":len(afs),"object_count":len(allobjs),"class_counts_json":json.dumps(dict(classcounts),sort_keys=True)})
            roots=[(pid,rr) for (c,pid),rr in targets.items() if c==cab]
            bundle_nodes=0
            for ri,(rootpid,rr) in enumerate(roots,1):
                rootob=flat.get(rootpid)
                names=";".join(x.get("prefab_name","") for x in rr)
                if rootob is None:
                    errors.append({"stage":"ROOT","bundle":filename,"path_id":rootpid,"detail":"ROOT_NOT_FOUND"});continue
                sf=getattr(rootob,"assets_file",None);m=maps.get(id(sf),flat)
                visited=set();stack=[(rootob,0,-1)]
                while stack:
                    gob,depth,parent=stack.pop()
                    gpid=int(getattr(gob,"path_id",0))
                    if gpid in visited or depth>24:continue
                    visited.add(gpid);bundle_nodes+=1
                    try:gt=gob.read_typetree()
                    except Exception as e:
                        errors.append({"stage":"GAMEOBJECT_READ","bundle":filename,"path_id":gpid,"detail":repr(e)});continue
                    if not isinstance(gt,dict):continue
                    gname=str(gt.get("m_Name",""))
                    cmptrs=gt.get("m_Component",[]) or []
                    active=gt.get("m_IsActive","")
                    hierarchy.append({"cab":cab,"bundle":filename,"root_path_id":rootpid,"root_prefab_names":names,
                        "depth":depth,"parent_gameobject_path_id":parent,"gameobject_path_id":gpid,
                        "gameobject_name":gname,"active":active,"component_count":len(cmptrs)})
                    child_transforms=[]
                    for entry in cmptrs:
                        pp=pptr(entry.get("component",entry) if isinstance(entry,dict) else None)
                        cob=resolve(pp,m)
                        if cob is None:
                            components.append({"cab":cab,"bundle":filename,"root_path_id":rootpid,"gameobject_path_id":gpid,
                                "gameobject_name":gname,"component_file_id":pp[0] if pp else "","component_path_id":pp[1] if pp else "",
                                "component_class":"NOT_RESOLVED"})
                            continue
                        ctype=typ(cob);cpid=int(getattr(cob,"path_id",0))
                        try:ct=cob.read_typetree()
                        except Exception as e:
                            components.append({"cab":cab,"bundle":filename,"root_path_id":rootpid,"gameobject_path_id":gpid,
                                "gameobject_name":gname,"component_path_id":cpid,"component_class":ctype,"read_error":repr(e)})
                            continue
                        if not isinstance(ct,dict):ct={}
                        row={"cab":cab,"bundle":filename,"root_path_id":rootpid,"gameobject_path_id":gpid,
                             "gameobject_name":gname,"component_path_id":cpid,"component_class":ctype,
                             "enabled":ct.get("m_Enabled",""),"top_fields":",".join(sorted(ct.keys()))}
                        if ctype=="MonoBehaviour":
                            si=mono_script_info(ct,m);row.update(si)
                            sig=(si.get("script_file_id"),si.get("script_path_id"))
                            scripts[sig]=si
                            fielddata=interesting(ct)
                            mbrows.append({"cab":cab,"bundle":filename,"root_path_id":rootpid,"gameobject_path_id":gpid,
                                "gameobject_name":gname,"component_path_id":cpid,**si,
                                "top_fields":",".join(sorted(ct.keys())),
                                "interesting_fields_json":json.dumps(fielddata,ensure_ascii=False,separators=(",",":"))[:12000],
                                "all_fields_json":json.dumps(values(ct),ensure_ascii=False,separators=(",",":"))[:20000]})
                        if "Renderer" in ctype or ctype in ("MeshFilter","SkinnedMeshRenderer"):
                            for k in ("m_Mesh","m_Materials","m_Enabled","m_CastShadows","m_ReceiveShadows","m_LightmapIndex","m_RenderingLayerMask","m_SortingLayerID"):
                                if k in ct:row[k]=json.dumps(values(ct[k]),ensure_ascii=False,separators=(",",":"))[:5000]
                        components.append(row)
                        if ctype=="Transform":
                            for child in (ct.get("m_Children",[]) or []):
                                childpp=pptr(child)
                                childtr=resolve(childpp,m)
                                if childtr is None:continue
                                try:childtree=childtr.read_typetree()
                                except Exception:continue
                                if not isinstance(childtree,dict):continue
                                childgo=resolve(pptr(childtree.get("m_GameObject")),m)
                                if childgo is not None:child_transforms.append(childgo)
                    for childgo in reversed(child_transforms):stack.append((childgo,depth+1,gpid))
                if ri%25==0 or ri==len(roots):
                    print("BUNDLE_PREFAB_PROGRESS={}/{} ROOTS={} HIERARCHY_NODES={} COMPONENTS={} ELAPSED_S={}".format(
                        bi,len(BUNDLES),ri,bundle_nodes,len(components),round(time.time()-start,1)),flush=True)
            print("BUNDLE_DONE={}/{} ROOTS={} HIERARCHY_NODES={} ELAPSED_S={}".format(
                bi,len(BUNDLES),len(roots),bundle_nodes,round(time.time()-start,1)),flush=True)
            del env
        except Exception as e:
            errors.append({"stage":"BUNDLE_INSPECT","bundle":filename,"detail":repr(e)})
            print("BUNDLE_ERROR="+filename+" :: "+repr(e),flush=True)
    csvout(out/"01_PREFAB_HIERARCHY.csv",["cab","bundle","root_path_id","root_prefab_names","depth","parent_gameobject_path_id","gameobject_path_id","gameobject_name","active","component_count"],hierarchy)
    csvout(out/"02_DESCENDANT_COMPONENTS.csv",["cab","bundle","root_path_id","gameobject_path_id","gameobject_name","component_path_id","component_class","enabled","top_fields","script_file_id","script_path_id","script_name","script_namespace","script_assembly","m_Mesh","m_Materials","m_CastShadows","m_ReceiveShadows","m_LightmapIndex","m_RenderingLayerMask","m_SortingLayerID","read_error"],components)
    csvout(out/"03_MONOBEHAVIOUR_FIELDS.csv",["cab","bundle","root_path_id","gameobject_path_id","gameobject_name","component_path_id","script_file_id","script_path_id","script_name","script_namespace","script_assembly","top_fields","interesting_fields_json","all_fields_json"],mbrows)
    csvout(out/"04_SCRIPT_INVENTORY.csv",["script_file_id","script_path_id","script_name","script_namespace","script_assembly"],list(scripts.values()))
    csvout(out/"05_BUNDLE_INDEX.csv",["bundle","cab","bytes","sha256","assets_files","object_count","class_counts_json"],bundle_rows)
    csvout(out/"06_ERRORS.csv",["stage","bundle","path_id","detail"],errors)
    classcount=collections.Counter(x["component_class"] for x in components)
    report=["ANIIMO FOUR-CAB PREFAB HIERARCHY + RENDERER AUDIT V3","UNITYPY="+ver,
      "REFERENCE_ROWS="+str(len(refs)),"UNIQUE_PREFAB_ROOTS="+str(len(targets)),
      "BUNDLES_INSPECTED="+str(len(bundle_rows)),"HIERARCHY_GAMEOBJECT_ROWS="+str(len(hierarchy)),
      "DESCENDANT_COMPONENT_ROWS="+str(len(components)),"MONOBEHAVIOUR_ROWS="+str(len(mbrows)),
      "UNIQUE_SCRIPT_IDS="+str(len(scripts)),"COMPONENT_CLASS_COUNTS="+json.dumps(dict(classcount),sort_keys=True),
      "ERROR_ROWS="+str(len(errors)),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE",
      "INPUT_FILES_MODIFIED=FALSE","MAX_OUTPUT_FILE_BYTES="+str(MAX_OUTPUT),"FILES:"]
    for p in sorted(out.iterdir()):
        if p.is_file():
            if p.stat().st_size>MAX_OUTPUT:raise SystemExit("OUTPUT_OVER_100MB="+p.name)
            report.append("{}\t{}".format(p.name,p.stat().st_size))
    (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    for line in report:print(line,flush=True)
    print("PREFAB_HIERARCHY_AUDIT_COMPLETE=TRUE",flush=True)

if __name__=="__main__":main()
