#!/usr/bin/env python3
import argparse,csv,json,collections,concurrent.futures,hashlib,re
from pathlib import Path
from concurrent.futures import FIRST_COMPLETED,wait

MAX_OUTPUT=100_000_000
HEADER_BYTES=65536
CAB_RE=re.compile(r"(CAB-[0-9a-f]{32})",re.I)
INTERESTING=re.compile(r"grass|foliage|vegetation|density|alpha|cutoff|wind|cull|instance|blade|leaf|texture|transparen",re.I)

def csvread(p):
    with Path(p).open("r",encoding="utf-8-sig",newline="") as f:
        return list(csv.DictReader(f))
def csvwrite(p,fields,rows):
    with Path(p).open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader();w.writerows(rows)
def objs_of(env):
    vals=getattr(env,"objects",[])
    if isinstance(vals,dict):return list(vals.values())
    try:return list(vals)
    except Exception:return []
def typ(ob):
    return str(getattr(getattr(ob,"type",None),"name",getattr(ob,"type","UNKNOWN")))
def as_int(v):
    try:return int(v)
    except Exception:return None
def sf_name(ob):
    sf=getattr(ob,"assets_file",None)
    return str(getattr(sf,"name",""))
def cab_from(v):
    m=CAB_RE.search(str(v or ""))
    return m.group(1).upper() if m else ""
def ext_path(sf,file_id):
    if file_id==0:return str(getattr(sf,"name","")),"LOCAL"
    exts=getattr(sf,"externals",[]) or []
    ix=file_id-1
    if 0<=ix<len(exts):
        x=exts[ix]
        if isinstance(x,dict):p=x.get("path",x.get("m_PathName",x.get("name",x)))
        else:p=getattr(x,"path",getattr(x,"m_PathName",x))
        return str(p),"EXTERNAL"
    return "","EXTERNAL_INDEX_OUT_OF_RANGE"
def pptr(v):
    if not isinstance(v,dict):return None
    f=as_int(v.get("m_FileID"));p=as_int(v.get("m_PathID"))
    if f is None or p is None or p==0:return None
    return f,p
def safe(v,depth=0):
    if depth>10:return "<DEPTH_LIMIT>"
    if isinstance(v,dict):return {str(k):safe(x,depth+1) for k,x in v.items()}
    if isinstance(v,(list,tuple)):return [safe(x,depth+1) for x in v]
    if isinstance(v,(str,int,float,bool)) or v is None:return v
    if isinstance(v,(bytes,bytearray,memoryview)):
        b=bytes(v)
        return {"$bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"head":b[:32].hex()}
    return repr(v)[:200]
def walk(v,path="$",depth=0):
    if depth>18:return
    if isinstance(v,dict):
        yield path,"DICT",v
        for k,x in v.items():yield from walk(x,path+"."+str(k),depth+1)
    elif isinstance(v,(list,tuple)):
        yield path,"LIST",v
        for i,x in enumerate(v):yield from walk(x,path+"["+str(i)+"]",depth+1)
    elif isinstance(v,(bytes,bytearray,memoryview)):
        yield path,"BYTES",v
    elif isinstance(v,(str,int,float,bool)) or v is None:
        yield path,type(v).__name__.upper(),v
def name_from(tree,ob):
    if isinstance(tree,dict):
        for k in ("m_Name","m_name","name"):
            if isinstance(tree.get(k),str) and tree[k]:return tree[k]
    return str(getattr(ob,"name","") or "")
def collect_refs(tree,ob,source_bundle,source_bundle_path):
    sf=getattr(ob,"assets_file",None)
    matname=name_from(tree,ob)
    out=[]
    def add(field,prop,ptr):
        p=pptr(ptr)
        if p is None:return
        fid,pid=p;ep,status=ext_path(sf,fid);cab=cab_from(ep)
        if fid==0:cab=cab_from(getattr(sf,"name",""))
        out.append({"material_name":matname,"material_path_id":str(getattr(ob,"path_id","")),
                    "source_bundle":source_bundle,"source_bundle_path":source_bundle_path,"source_assets_file":str(getattr(sf,"name","")),"pointer_field":field,
                    "property_name":prop,"file_id":fid,"path_id":pid,"reference_type":status,
                    "external_path":ep,"target_cab":cab,"target_object_class":"","target_object_name":"",
                    "resolution_status":"PENDING"})
    add("m_Shader","<shader>",tree.get("m_Shader"))
    saved=tree.get("m_SavedProperties",{})
    texenvs=saved.get("m_TexEnvs",[]) if isinstance(saved,dict) else []
    if isinstance(texenvs,(list,tuple)):
        for i,e in enumerate(texenvs):
            prop="";value=None
            if isinstance(e,(list,tuple)) and len(e)>=2:
                prop=str(e[0]);value=e[1]
            elif isinstance(e,dict):
                prop=str(e.get("first",e.get("key",e.get("name",""))))
                value=e.get("second",e.get("value",e))
            if isinstance(value,dict):
                add("m_SavedProperties.m_TexEnvs[{}].m_Texture".format(i),prop,value.get("m_Texture"))
    return out
def blobs(v,path="$",depth=0):
    if depth>15:return []
    out=[]
    if isinstance(v,(bytes,bytearray,memoryview)):
        b=bytes(v)
        if b:out.append({"field_path":path,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()})
    elif isinstance(v,dict):
        for k,x in v.items():out.extend(blobs(x,path+"."+str(k),depth+1))
    elif isinstance(v,(list,tuple)):
        if v and len(v)>32 and all(isinstance(x,int) and 0<=x<=255 for x in v):
            b=bytes(v);out.append({"field_path":path,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"representation":"byte-list"})
        else:
            for i,x in enumerate(v):out.extend(blobs(x,path+"["+str(i)+"]",depth+1))
    return out
def key_paths(v,path="$",depth=0,limit=300):
    out=[]
    if depth>8:return out
    if isinstance(v,dict):
        for k,x in v.items():
            out.append(path+"."+str(k))
            if len(out)<limit:out.extend(key_paths(x,path+"."+str(k),depth+1,limit-len(out)))
            if len(out)>=limit:break
    elif isinstance(v,(list,tuple)) and v:
        out.extend(key_paths(v[0],path+"[0]",depth+1,limit))
    return out[:limit]
def first_values(v,wanted,path="$",depth=0,out=None):
    if out is None:out=[]
    if depth>12 or len(out)>=120:return out
    if isinstance(v,dict):
        for k,x in v.items():
            if str(k) in wanted:
                out.append({"field_path":path+"."+str(k),"value":safe(x)})
            else:first_values(x,wanted,path+"."+str(k),depth+1,out)
    elif isinstance(v,(list,tuple)):
        for i,x in enumerate(v):first_values(x,wanted,path+"["+str(i)+"]",depth+1,out)
    return out
def interesting_strings(v,path="$",depth=0,out=None):
    if out is None:out=[]
    if depth>12 or len(out)>=120:return out
    if isinstance(v,dict):
        for k,x in v.items():
            if isinstance(k,str) and INTERESTING.search(k):
                out.append({"field_path":path,"value":"<KEY:"+k+">"})
            interesting_strings(x,path+"."+str(k),depth+1,out)
    elif isinstance(v,(list,tuple)):
        for i,x in enumerate(v):interesting_strings(x,path+"["+str(i)+"]",depth+1,out)
    elif isinstance(v,str) and INTERESTING.search(v):
        out.append({"field_path":path,"value":v[:300]})
    return out
def channel_rows(mesh_row,vd):
    rows=[]
    channels=vd.get("m_Channels",[]) if isinstance(vd,dict) else []
    if not isinstance(channels,(list,tuple)):return rows
    names={0:"Position",1:"Normal",2:"Color",3:"TexCoord0",4:"TexCoord1",5:"TexCoord2",6:"TexCoord3",7:"Tangent",8:"BlendWeight",9:"BlendIndices"}
    for i,c in enumerate(channels):
        if isinstance(c,dict):
            row={"asset_path":mesh_row["asset_path"],"path_id":mesh_row["path_id"],"channel_index":i,
                 "semantic":names.get(as_int(c.get("channel")),"Unknown"),
                 "channel":c.get("channel"),"stream":c.get("stream"),"offset":c.get("offset"),
                 "format":c.get("format"),"dimension":c.get("dimension"),"raw_json":json.dumps(safe(c),separators=(",",":"))}
            rows.append(row)
        else:rows.append({"asset_path":mesh_row["asset_path"],"path_id":mesh_row["path_id"],"channel_index":i,"raw_json":json.dumps(safe(c),separators=(",",":"))})
    return rows
def read_header(arg):
    p,needles=arg
    try:
        with p.open("rb") as f:b=f.read(HEADER_BYTES).lower()
        return str(p),[(cab,b.find(pattern)) for cab,pattern in needles.items() if b.find(pattern)>=0],""
    except Exception as e:return str(p),[],repr(e)
def find_cab_files(root,cabs,workers):
    if not cabs:return [],[]
    files=sorted(p for p in Path(root).rglob("*.uab") if p.is_file())
    needles={cab:cab.encode("ascii").lower() for cab in cabs}
    rows=[];errors=[];done=0;inflight=set();it=iter(files)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        def fill():
            while len(inflight)<workers*3:
                try:p=next(it)
                except StopIteration:break
                inflight.add(pool.submit(read_header,(p,needles)))
        fill()
        while inflight:
            finished,_=wait(inflight,return_when=FIRST_COMPLETED)
            for fut in finished:
                inflight.remove(fut);path,hits,err=fut.result();done+=1
                for cab,offset in hits:rows.append({"target_cab":cab,"candidate_file":path,"header_offset":offset})
                if err:errors.append({"stage":"CAB_HEADER_SCAN","bundle":path,"detail":err})
            fill()
            if done%1500==0 or done==len(files):
                print("CAB_SCAN_PROGRESS={}/{} MATCH_ROWS={} ERRORS={}".format(done,len(files),len(rows),len(errors)),flush=True)
    return rows,errors,len(files)
def inspect_target_object(ob,request_rows):
    try:
        tree=ob.read_typetree()
        if not isinstance(tree,dict):tree={}
        t=typ(ob);nm=name_from(tree,ob)
        interesting=interesting_strings(tree)
        values=first_values(tree,{"m_Width","m_Height","m_TextureFormat","m_MipCount","m_CompleteImageSize","m_ColorSpace","m_TextureDimension","m_StreamData","m_Name","m_PropInfo","m_ShaderIsBaked"})
        binary=blobs(tree)
        return {"target_class":t,"target_object_name":nm,"target_tree_keys_json":json.dumps(key_paths(tree),separators=(",",":")),
                "target_interesting_fields_json":json.dumps(interesting,separators=(",",":")),
                "target_selected_values_json":json.dumps(values,separators=(",",":")),
                "target_binary_payloads_json":json.dumps(binary,separators=(",",":")),
                "target_payload_bytes":sum(x["bytes"] for x in binary),"resolution_status":"RESOLVED"}
    except Exception as e:
        return {"target_class":typ(ob),"target_object_name":str(getattr(ob,"name","") or ""),
                "target_tree_keys_json":"[]","target_interesting_fields_json":"[]","target_selected_values_json":"[]",
                "target_binary_payloads_json":"[]","target_payload_bytes":0,"resolution_status":"TYPETREE_ERROR","error":repr(e)}
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--search-root",required=True);ap.add_argument("--detail-csv",required=True)
    ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=10)
    a=ap.parse_args()
    import UnityPy
    version=str(getattr(UnityPy,"__version__",""))
    if version!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+version)
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    src=csvread(a.detail_csv)
    materials=[r for r in src if r.get("actual_class")=="Material" or r.get("expected_class")=="Material"]
    meshes=[r for r in src if r.get("actual_class")=="Mesh" or r.get("expected_class")=="Mesh"]
    grouped=collections.defaultdict(list)
    for r in materials+meshes:grouped[r.get("bundle","")].append(r)
    print("MODE=READ_ONLY_GRASS_SHADER_TEXTURE_AND_GEOMETRY_V11",flush=True)
    print("MATERIAL_INPUT_ROWS={} MESH_INPUT_ROWS={} SOURCE_BUNDLES={}".format(len(materials),len(meshes),len(grouped)),flush=True)
    refs=[];mesh_summary=[];channels=[];errors=[];bundles_loaded={}
    for bi,(bundle,rows) in enumerate(sorted(grouped.items()),1):
        p=Path(a.search_root).joinpath(*Path(bundle).parts[-1:])
        # Locate the exact bundle by filename; input rows contain only its basename.
        matches=list(Path(a.search_root).rglob(Path(bundle).name))
        if matches:p=matches[0]
        if not p.is_file():
            errors.append({"stage":"SOURCE_BUNDLE_LOOKUP","bundle":bundle,"detail":"BUNDLE_NOT_FOUND"});continue
        print("SOURCE_BUNDLE={}/{} {}".format(bi,len(grouped),p.name),flush=True)
        try:
            env=__import__("UnityPy").load(str(p));bundles_loaded[bundle]=(env,p)
            obs=objs_of(env);idx=collections.defaultdict(list)
            for ob in obs:
                try:idx[(sf_name(ob),int(ob.path_id))].append(ob)
                except Exception:pass
            for r in rows:
                key=(r.get("assets_file",""),as_int(r.get("path_id")))
                found=idx.get(key,[])
                if not found:
                    errors.append({"stage":"SOURCE_OBJECT_LOOKUP","bundle":p.name,"detail":"NOT_FOUND {} {}".format(key[0],key[1])});continue
                ob=found[0]
                try:tree=ob.read_typetree()
                except Exception as e:
                    errors.append({"stage":"SOURCE_TYPETREE","bundle":p.name,"detail":"{} {} {}".format(key[0],key[1],repr(e))});continue
                if typ(ob)=="Material":
                    refs.extend(collect_refs(tree,ob,p.name,str(p)))
                elif typ(ob)=="Mesh":
                    vd=tree.get("m_VertexData",{}) if isinstance(tree,dict) else {}
                    if not isinstance(vd,dict):vd={}
                    idxbuf=tree.get("m_IndexBuffer") if isinstance(tree,dict) else None
                    vblobs=blobs(vd);iblobs=blobs(idxbuf)
                    vertex_count=vd.get("m_VertexCount")
                    datasize=vd.get("m_DataSize")
                    row={"asset_path":r.get("asset_path",""),"bundle":p.name,"assets_file":key[0],"path_id":key[1],
                         "object_name":name_from(tree,ob),"vertex_count":vertex_count,"vertex_data_declared_size":datasize,
                         "vertex_data_field_keys_json":json.dumps(sorted(vd.keys()),separators=(",",":")),
                         "vertex_data_binary_payloads_json":json.dumps(vblobs,separators=(",",":")),
                         "vertex_data_payload_bytes":sum(x["bytes"] for x in vblobs),
                         "index_buffer_type":type(idxbuf).__name__,"index_buffer_declared_value":idxbuf if isinstance(idxbuf,(int,str)) else "",
                         "index_buffer_binary_payloads_json":json.dumps(iblobs,separators=(",",":")),
                         "index_buffer_payload_bytes":sum(x["bytes"] for x in iblobs),
                         "submeshes_json":json.dumps(safe(tree.get("m_SubMeshes",[])),separators=(",",":")),
                         "mesh_bounds_json":json.dumps(safe(tree.get("m_LocalAABB",{})),separators=(",",":")),
                         "top_level_keys_json":json.dumps(sorted(tree.keys()) if isinstance(tree,dict) else [],separators=(",",":"))}
                    mesh_summary.append(row);channels.extend(channel_rows(row,vd))
        except Exception as e:errors.append({"stage":"SOURCE_BUNDLE_LOAD","bundle":p.name,"detail":repr(e)})
    # Deduplicate requested PPtrs while preserving the material/property provenance.
    unique={}
    for r in refs:
        k=(r["target_cab"],r["path_id"],r["file_id"],r["external_path"],r["source_bundle"])
        unique.setdefault(k,[]).append(r)
    pointer_rows=[]
    for k,provenance in unique.items():
        first=provenance[0];pointer_rows.append(dict(first,reference_count=len(provenance),provenance_json=json.dumps([{"material":x["material_name"],"material_path_id":x["material_path_id"],"field":x["pointer_field"],"property":x["property_name"]} for x in provenance],separators=(",",":"))))
    all_target_cabs=sorted({r["target_cab"] for r in pointer_rows if r["target_cab"]})
    external_cabs=sorted({r["target_cab"] for r in pointer_rows if r["target_cab"] and r["file_id"]!=0})
    print("UNIQUE_POINTERS={} ALL_TARGET_CABS={} EXTERNAL_TARGET_CABS={}".format(len(pointer_rows),len(all_target_cabs),len(external_cabs)),flush=True)
    cab_hits,scan_errors,scanned=find_cab_files(a.search_root,external_cabs,a.workers);errors.extend(scan_errors)
    hit_by_cab=collections.defaultdict(list)
    for h in cab_hits:hit_by_cab[h["target_cab"]].append(h["candidate_file"])
    # Include local references in the candidate bundle map.
    for r in pointer_rows:
        if r["file_id"]==0 and r["target_cab"]:
            local_path=Path(r["source_bundle_path"])
            if local_path.is_file():hit_by_cab[r["target_cab"]].append(str(local_path))
    requested=collections.defaultdict(set)
    for r in pointer_rows:
        if r["target_cab"]:requested[r["target_cab"]].add(r["path_id"])
    resolved={};layout=[]
    parse_files=sorted({f for cab,fs in hit_by_cab.items() for f in fs})
    for fi,file in enumerate(parse_files,1):
        try:
            env=__import__("UnityPy").load(file);obs=objs_of(env)
            file_cabs=collections.Counter(sf_name(ob).upper() for ob in obs if sf_name(ob))
            for cab in all_target_cabs:
                if cab not in hit_by_cab or file not in hit_by_cab[cab]:continue
                matched=0;available=0
                for ob in obs:
                    sfn=sf_name(ob).upper()
                    if cab not in sfn and len(file_cabs)>1:continue
                    try:pid=int(ob.path_id)
                    except Exception:continue
                    if pid not in requested[cab]:continue
                    available+=1
                    k=(cab,pid)
                    if k not in resolved:
                        resolved[k]=inspect_target_object(ob,[])
                    resolved[k]["candidate_file"]=file;resolved[k]["assets_file"]=sf_name(ob);matched+=1
                layout.append({"candidate_file":file,"target_cab":cab,"object_count":len(obs),"assets_file_count":len(file_cabs),"target_pathid_matches":matched,"candidate_pathids_seen":available})
            print("TARGET_BUNDLE={}/{} {} OBJECTS={}".format(fi,len(parse_files),Path(file).name,len(obs)),flush=True)
        except Exception as e:errors.append({"stage":"TARGET_BUNDLE_PARSE","bundle":file,"detail":repr(e)})
    object_rows=[]
    for r in pointer_rows:
        k=(r["target_cab"],r["path_id"])
        ob=resolved.get(k)
        if ob:
            object_rows.append(dict(r,**{k:v for k,v in ob.items()}))
        else:
            object_rows.append(dict(r,target_class="",target_object_name="",target_tree_keys_json="[]",
                target_interesting_fields_json="[]",target_selected_values_json="[]",target_binary_payloads_json="[]",
                target_payload_bytes=0,resolution_status=("NO_TARGET_CAB" if not r["target_cab"] else ("NO_HEADER_MATCH" if not hit_by_cab.get(r["target_cab"]) else "PATH_ID_NOT_FOUND")),
                candidate_file="",assets_file=""))
    resolution_map={}
    for r in object_rows:
        k=(r["target_cab"],r["path_id"],r["file_id"],r["external_path"],r["source_bundle"])
        resolution_map[k]=r
    for r in refs:
        k=(r["target_cab"],r["path_id"],r["file_id"],r["external_path"],r["source_bundle"])
        hit=resolution_map.get(k,{})
        r["target_object_class"]=hit.get("target_class","")
        r["target_object_name"]=hit.get("target_object_name","")
        r["resolution_status"]=hit.get("resolution_status","NOT_RESOLVED")
    csvwrite(out/"01_MATERIAL_REFERENCES.csv",
             ["material_name","material_path_id","source_bundle","source_bundle_path","source_assets_file","pointer_field","property_name","file_id","path_id","reference_type","external_path","target_cab","target_object_class","target_object_name","resolution_status"],refs)
    csvwrite(out/"02_REFERENCE_POINTERS.csv",
             ["material_name","material_path_id","source_bundle","source_bundle_path","source_assets_file","pointer_field","property_name","file_id","path_id","reference_type","external_path","target_cab","reference_count","provenance_json"],pointer_rows)
    csvwrite(out/"03_EXTERNAL_CAB_SCAN.csv",["target_cab","candidate_file","header_offset"],cab_hits)
    csvwrite(out/"04_RESOLVED_SHADER_TEXTURE_OBJECTS.csv",
             ["material_name","material_path_id","source_bundle","source_bundle_path","source_assets_file","pointer_field","property_name","file_id","path_id","reference_type","external_path","target_cab","reference_count","provenance_json","target_class","target_object_name","target_tree_keys_json","target_interesting_fields_json","target_selected_values_json","target_binary_payloads_json","target_payload_bytes","resolution_status","candidate_file","assets_file"],object_rows)
    csvwrite(out/"05_MESH_VERTEX_BUFFER_SUMMARY.csv",
             ["asset_path","bundle","assets_file","path_id","object_name","vertex_count","vertex_data_declared_size","vertex_data_field_keys_json","vertex_data_binary_payloads_json","vertex_data_payload_bytes","index_buffer_type","index_buffer_declared_value","index_buffer_binary_payloads_json","index_buffer_payload_bytes","submeshes_json","mesh_bounds_json","top_level_keys_json"],mesh_summary)
    csvwrite(out/"06_MESH_VERTEX_CHANNELS.csv",
             ["asset_path","path_id","channel_index","semantic","channel","stream","offset","format","dimension","raw_json"],channels)
    csvwrite(out/"07_ERRORS.csv",["stage","bundle","detail"],errors)
    byclass=collections.Counter(x.get("target_class","") for x in object_rows if x.get("resolution_status")=="RESOLVED")
    statuses=collections.Counter(x.get("resolution_status","") for x in object_rows)
    mesh_payload=sum(int(x.get("vertex_data_payload_bytes") or 0) for x in mesh_summary)
    lines=["ANIIMO GRASS SHADER/TEXTURE + GEOMETRY INSPECTION V11","UNITYPY="+version,
           "MATERIAL_INPUT_ROWS={}".format(len(materials)),"MESH_INPUT_ROWS={}".format(len(meshes)),
           "SOURCE_BUNDLES_PARSED={}".format(len(bundles_loaded)),"MATERIAL_REFERENCE_ROWS={}".format(len(refs)),
           "UNIQUE_REFERENCE_POINTERS={}".format(len(pointer_rows)),"UNIQUE_ALL_TARGET_CABS={}".format(len(all_target_cabs)),"UNIQUE_EXTERNAL_CABS={}".format(len(external_cabs)),
           "UAB_FILES_HEADER_SCANNED={}".format(scanned),"EXTERNAL_CAB_HEADER_MATCH_ROWS={}".format(len(cab_hits)),
           "TARGET_CANDIDATE_BUNDLES_PARSED={}".format(len(parse_files)),
           "RESOLVED_REFERENCE_OBJECTS={}".format(sum(1 for x in object_rows if x.get("resolution_status")=="RESOLVED")),
           "REFERENCE_RESOLUTION_STATUSES="+json.dumps(statuses,sort_keys=True),
           "RESOLVED_TARGET_CLASS_COUNTS="+json.dumps(byclass,sort_keys=True),
           "MESH_VERTEX_SUMMARY_ROWS={}".format(len(mesh_summary)),"MESH_VERTEX_CHANNEL_ROWS={}".format(len(channels)),
           "MESH_VERTEX_BINARY_PAYLOAD_BYTES={}".format(mesh_payload),
           "ERROR_ROWS={}".format(len(errors)),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE",
           "INPUT_FILES_MODIFIED=FALSE","MAX_OUTPUT_FILE_BYTES={}".format(MAX_OUTPUT)]
    (out/"00_REPORT.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
    for p in out.iterdir():
        if p.is_file() and p.stat().st_size>MAX_OUTPUT:raise SystemExit("OUTPUT_TOO_LARGE="+str(p))
    print("\n".join(lines),flush=True)
if __name__=="__main__":main()
