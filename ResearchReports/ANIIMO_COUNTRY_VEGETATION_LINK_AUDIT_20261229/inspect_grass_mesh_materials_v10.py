#!/usr/bin/env python3
import argparse,csv,json,collections,hashlib
from pathlib import Path

def csvread(p):
    with Path(p).open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def csvwrite(p,fields,rows):
    with Path(p).open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def safe(v,depth=0):
    if depth>8:return "<DEPTH_LIMIT>"
    if isinstance(v,dict):return {str(k):safe(x,depth+1) for k,x in v.items()}
    if isinstance(v,(list,tuple)):return [safe(x,depth+1) for x in v]
    if isinstance(v,(str,int,float,bool)) or v is None:return v
    if isinstance(v,(bytes,bytearray,memoryview)):
        b=bytes(v);return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"head":b[:32].hex()}
    return repr(v)[:200]
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--pointer-csv",required=True);ap.add_argument("--out",required=True)
    a=ap.parse_args()
    import UnityPy
    if str(getattr(UnityPy,"__version__",""))!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH")
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    src=csvread(a.pointer_csv)
    rows=[r for r in src if ("grass" in r.get("asset_path","").lower())]
    groups=collections.defaultdict(list)
    for r in rows:groups[r["candidate_file"]].append(r)
    details=[];errors=[];bundles=0;objects=0
    print("MODE=READ_ONLY_GRASS_MESH_MATERIAL_INSPECTION_V10",flush=True)
    print("GRASS_POINTER_ROWS={} UNIQUE_BUNDLES={}".format(len(rows),len(groups)),flush=True)
    for bi,(file,items) in enumerate(sorted(groups.items()),1):
        print("BUNDLE={}/{} {}".format(bi,len(groups),Path(file).name),flush=True)
        try:
            env=UnityPy.load(file);bundles+=1
            objs=getattr(env,"objects",[])
            if isinstance(objs,dict):objs=list(objs.values())
            else:objs=list(objs)
            objects+=len(objs)
            bykey=collections.defaultdict(list)
            for ob in objs:
                sf=getattr(ob,"assets_file",None)
                key=(str(getattr(sf,"name","")),int(getattr(ob,"path_id",0)))
                bykey[key].append(ob)
            for r in items:
                key=(r.get("assets_file",""),int(r.get("path_id","0")))
                found=bykey.get(key,[])
                if not found:
                    details.append({"asset_path":r["asset_path"],"expected_class":r["expected_class"],"bundle":Path(file).name,"path_id":r["path_id"],"status":"OBJECT_NOT_FOUND"});continue
                ob=found[0]
                try:
                    tree=ob.read_typetree()
                    if not isinstance(tree,dict):tree={}
                    typ=str(getattr(getattr(ob,"type",None),"name",getattr(ob,"type","")))
                    rec={"asset_path":r["asset_path"],"expected_class":r["expected_class"],"bundle":Path(file).name,"assets_file":r["assets_file"],"path_id":r["path_id"],"object_name":str(getattr(ob,"name","")),"actual_class":typ,"status":"RESOLVED"}
                    if typ=="Mesh":
                        vd=tree.get("m_VertexData",{}) or {}
                        rec.update({"vertex_count":vd.get("m_VertexCount") if isinstance(vd,dict) else None,"vertex_data_size":len(vd.get("m_DataSize",b"")) if isinstance(vd,dict) and isinstance(vd.get("m_DataSize"),(bytes,bytearray)) else (len(vd.get("m_Data",b"")) if isinstance(vd,dict) and isinstance(vd.get("m_Data"),(bytes,bytearray)) else None),"index_buffer_bytes":len(tree.get("m_IndexBuffer",b"")) if isinstance(tree.get("m_IndexBuffer"),(bytes,bytearray)) else None,"submeshes_json":json.dumps(safe(tree.get("m_SubMeshes",[])),separators=(",",":")),"mesh_bounds_json":json.dumps(safe(tree.get("m_LocalAABB",{})),separators=(",",":"))})
                    elif typ=="Material":
                        sp=tree.get("m_SavedProperties",{}) or {}
                        rec.update({"shader_ptr_json":json.dumps(safe(tree.get("m_Shader")),separators=(",",":")),"shader_keywords":str(tree.get("m_ShaderKeywords",tree.get("m_ValidKeywords",""))),"custom_render_queue":tree.get("m_CustomRenderQueue"),"enable_instancing":tree.get("m_EnableInstancing"),"double_sided_gi":tree.get("m_DoubleSidedGI"),"saved_floats_json":json.dumps(safe(sp.get("m_Floats",[])),separators=(",",":")),"saved_colors_json":json.dumps(safe(sp.get("m_Colors",[])),separators=(",",":")),"saved_texenv_json":json.dumps(safe(sp.get("m_TexEnvs",[])),separators=(",",":"))})
                    details.append(rec)
                except Exception as e:
                    errors.append({"bundle":Path(file).name,"asset_path":r["asset_path"],"path_id":r["path_id"],"error":repr(e)})
        except Exception as e:errors.append({"bundle":Path(file).name,"error":repr(e)})
    fields=sorted(set(k for x in details for k in x))
    csvwrite(out/"01_GRASS_OBJECT_DETAILS.csv",fields,details)
    csvwrite(out/"02_ERRORS.csv",["bundle","asset_path","path_id","error"],errors)
    classes=collections.Counter(x.get("actual_class","") for x in details)
    resolved=sum(x.get("status")=="RESOLVED" for x in details)
    report=["ANIIMO GRASS MESH/MATERIAL OBJECT INSPECTION V10","UNITYPY=1.25.4","GRASS_POINTER_ROWS={}".format(len(rows)),"UNIQUE_GRASS_BUNDLES={}".format(len(groups)),"BUNDLES_PARSED={}".format(bundles),"TOTAL_BUNDLE_OBJECTS={}".format(objects),"DETAIL_ROWS={}".format(len(details)),"RESOLVED_OBJECTS={}".format(resolved),"CLASS_COUNTS="+json.dumps(classes,sort_keys=True),"ERROR_ROWS={}".format(len(errors)),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","INPUT_FILES_MODIFIED=FALSE","MAX_OUTPUT_FILE_BYTES=100000000"]
    (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    for p in out.iterdir():
        if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("OUTPUT_TOO_LARGE="+str(p))
    print("\n".join(report),flush=True)
if __name__=="__main__":main()
