#!/usr/bin/env python3
import argparse,csv,json,collections,concurrent.futures,re,hashlib
from pathlib import Path
from concurrent.futures import FIRST_COMPLETED,wait

MAX_OUTPUT=100_000_000
HEADER_BYTES=65536
CAB_RE=re.compile(r"(CAB-[0-9a-f]{32})",re.I)

def csvread(path):
 with Path(path).open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def csvwrite(path,fields,rows):
 with Path(path).open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def as_int(v):
 try:return int(str(v).strip())
 except Exception:return None
def get_objects(env):
 vals=getattr(env,"objects",[])
 if isinstance(vals,dict):return list(vals.values())
 try:return list(vals)
 except Exception:return []
def get_files(env):
 fs=getattr(env,"files",None)
 if isinstance(fs,dict):return list(fs.values())
 if fs is not None:
  try:return list(fs)
  except Exception:pass
 seen=set();out=[]
 for ob in get_objects(env):
  sf=getattr(ob,"assets_file",None)
  if sf is not None and id(sf) not in seen:seen.add(id(sf));out.append(sf)
 return out
def typ(ob):
 return str(getattr(getattr(ob,"type",None),"name",getattr(ob,"type","UNKNOWN")))
def pptr(v):
 if isinstance(v,dict) and "m_FileID" in v and "m_PathID" in v:
  f=as_int(v["m_FileID"]);p=as_int(v["m_PathID"])
  if f is not None and p is not None:return f,p
 return None
def all_pptrs(v,path="$",depth=0):
 out=[]
 if depth>20:return out
 if isinstance(v,dict):
  p=pptr(v)
  if p is not None:out.append({"field_path":path,"file_id":p[0],"path_id":p[1]})
  else:
   for k,x in v.items():out.extend(all_pptrs(x,path+"."+str(k),depth+1))
 elif isinstance(v,(list,tuple)):
  for i,x in enumerate(v):out.extend(all_pptrs(x,path+"["+str(i)+"]",depth+1))
 return out
def all_strings(v,path="$",depth=0):
 out=[]
 if depth>20:return out
 if isinstance(v,dict):
  for k,x in v.items():out.extend(all_strings(x,path+"."+str(k),depth+1))
 elif isinstance(v,(list,tuple)):
  for i,x in enumerate(v):out.extend(all_strings(x,path+"["+str(i)+"]",depth+1))
 elif isinstance(v,str):out.append({"field_path":path,"value":v})
 return out
def safe(v,depth=0):
 if depth>12:return "<DEPTH_LIMIT>"
 if isinstance(v,dict):return {str(k):safe(x,depth+1) for k,x in v.items()}
 if isinstance(v,(list,tuple)):return [safe(x,depth+1) for x in v]
 if isinstance(v,(str,int,float,bool)) or v is None:return v
 if isinstance(v,(bytes,bytearray,memoryview)):
  b=bytes(v);return {"$bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"head":b[:48].hex()}
 return repr(v)[:250]
def cab_from(v):
 m=CAB_RE.search(str(v or ""))
 return m.group(1).upper() if m else ""
def ext_target(sf,file_id):
 if file_id==0:return str(getattr(sf,"name","")), "LOCAL"
 ext=getattr(sf,"externals",[]) or []
 idx=file_id-1
 if 0<=idx<len(ext):
  x=ext[idx]
  path=str(getattr(x,"path",getattr(x,"m_PathName",x)))
  return path,"EXTERNAL"
 return "","EXTERNAL_INDEX_OUT_OF_RANGE"
def container_entries(v):
 if isinstance(v,(list,tuple)):
  for i,e in enumerate(v):yield i,e
 elif isinstance(v,dict):
  for i,(k,e) in enumerate(v.items()):yield k,e
def read_header(arg):
 p,needles=arg
 try:
  with p.open("rb") as f:b=f.read(HEADER_BYTES).lower()
  hits=[]
  for cab,pattern in needles.items():
   ix=b.find(pattern)
   if ix>=0:hits.append((cab,ix))
  return str(p),hits,""
 except Exception as e:return str(p),[],repr(e)
def locate_external_cabs(search_root,cabs,workers):
 if not cabs:return [],[]
 files=sorted(p for p in Path(search_root).rglob("*.uab") if p.is_file())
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
    if err:errors.append({"stage":"EXTERNAL_CAB_HEADER_SCAN","bundle":path,"detail":err})
   fill()
   if done%1000==0 or done==len(files):
    print("EXTERNAL_CAB_SCAN_PROGRESS={}/{} MATCH_ROWS={} ERRORS={}".format(done,len(files),len(rows),len(errors)),flush=True)
 return rows,errors
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--search-root",required=True)
 ap.add_argument("--resource-index",required=True)
 ap.add_argument("--container-hits",required=True)
 ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=10)
 a=ap.parse_args()
 import UnityPy
 version=str(getattr(UnityPy,"__version__",""))
 if version!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+version)
 out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 resource_rows=csvread(a.resource_index);prior=csvread(a.container_hits)
 target_paths=collections.defaultdict(list)
 for r in resource_rows:
  path=r.get("resource_path","").strip()
  if path:target_paths[path.lower()].append(r)
 files=sorted(set(r.get("candidate_file","") for r in prior if r.get("candidate_file")))
 if not files:raise SystemExit("NO_ASSETBUNDLE_CONTAINER_CANDIDATES")
 print("MODE=READ_ONLY_ASSETBUNDLE_CONTAINER_PPTR_RESOLUTION_V9",flush=True)
 print("UNITYPY="+version+" RESOURCE_PATHS="+str(len(target_paths))+" CONTAINER_HIT_ROWS="+str(len(prior))+" UNIQUE_CONTAINER_BUNDLES="+str(len(files)),flush=True)
 container_rows=[];local_rows=[];bundle_rows=[];errors=[];external_targets=collections.defaultdict(list);total_objects=0
 for bi,file in enumerate(files,1):
  print("CONTAINER_POINTER_PROBE_START={}/{} {}".format(bi,len(files),Path(file).name),flush=True)
  try:
   env=UnityPy.load(file);obs=get_objects(env);sfs=get_files(env);total_objects+=len(obs)
   bypid=collections.defaultdict(list)
   for ob in obs:
    try:bypid[int(ob.path_id)].append(ob)
    except Exception:pass
   assetbundles=[ob for ob in obs if typ(ob)=="AssetBundle"]
   matched=0;no_ptr=0
   for ab in assetbundles:
    try:tree=ab.read_typetree()
    except Exception as e:
     errors.append({"stage":"ASSETBUNDLE_TYPETREE","bundle":file,"detail":repr(e)});continue
    if not isinstance(tree,dict):continue
    cont=tree.get("m_Container",[])
    sf=getattr(ab,"assets_file",None)
    sf_name=str(getattr(sf,"name",""))
    ext_count=len(getattr(sf,"externals",[]) or [])
    for entry_key,entry in container_entries(cont):
     strings=all_strings(entry,"$entry")
     hit_strings=[s for s in strings if s["value"].lower() in target_paths]
     if not hit_strings:continue
     ptrs=all_pptrs(entry,"$entry")
     for sp in hit_strings:
      path=sp["value"];meta=target_paths[path.lower()]
      if not ptrs:
       no_ptr+=1
       container_rows.append({"candidate_file":file,"assets_file":sf_name,"assetbundle_path_id":str(getattr(ab,"path_id","")),"entry_key":str(entry_key),"asset_path":path,"path_field":sp["field_path"],"file_id":"","path_id":"","expected_class":meta[0].get("class",""),"pointer_status":"NO_PPTR_IN_ENTRY","pointer_field":"","target_external":"","target_cab":"","local_object_class":"","local_object_name":"","local_object_status":"NOT_TESTED","entry_shape_json":json.dumps(safe(entry),ensure_ascii=False,separators=(",",":"))[:12000]})
      for pp in ptrs:
       fid,pid=pp["file_id"],pp["path_id"]
       ext_path,ext_status=ext_target(sf,fid)
       target_cab=cab_from(sf_name) if fid==0 else cab_from(ext_path)
       status="MAPPED_LOCAL" if fid==0 else ("MAPPED_EXTERNAL" if target_cab else ext_status)
       matches=bypid.get(pid,[])
       match_ob=None
       for candidate in matches:
        c_sf=getattr(candidate,"assets_file",None);c_name=str(getattr(c_sf,"name",""))
        if fid==0 and c_name.upper()==sf_name.upper():match_ob=candidate;break
        if target_cab and target_cab in c_name.upper():match_ob=candidate;break
       obj_class=typ(match_ob) if match_ob is not None else ""
       obj_name="";obj_status="NOT_IN_CURRENT_ENV"
       if match_ob is not None:
        try:
         ot=match_ob.read_typetree()
         if isinstance(ot,dict):obj_name=str(ot.get("m_Name",ot.get("name","")))
         obj_status="RESOLVED_IN_CURRENT_ENV"
        except Exception as e:obj_status="LOCAL_TYPETREE_ERROR:"+repr(e)[:300]
       row={"candidate_file":file,"assets_file":sf_name,"assetbundle_path_id":str(getattr(ab,"path_id","")),"entry_key":str(entry_key),"asset_path":path,"path_field":sp["field_path"],"file_id":fid,"path_id":pid,"expected_class":meta[0].get("class",""),"pointer_status":status,"pointer_field":pp["field_path"],"target_external":ext_path,"target_cab":target_cab,"local_object_class":obj_class,"local_object_name":obj_name,"local_object_status":obj_status,"entry_shape_json":json.dumps(safe(entry),ensure_ascii=False,separators=(",",":"))[:12000]}
       container_rows.append(row);matched+=1
       if fid>0 and target_cab:
        external_targets[(target_cab,pid)].append({"source_bundle":Path(file).name,"source_assets_file":sf_name,"resource_path":path,"expected_class":meta[0].get("class",""),"file_id":fid})
       local_rows.append({"resource_path":path,"expected_class":meta[0].get("class",""),"source_bundle":Path(file).name,"source_assets_file":sf_name,"file_id":fid,"path_id":pid,"target_cab":target_cab,"local_object_class":obj_class,"local_object_name":obj_name,"local_object_status":obj_status})
   bundle_rows.append({"candidate_file":file,"assets_file_count":len(sfs),"assets_files":";".join(str(getattr(x,"name","")) for x in sfs),"object_count":len(obs),"assetbundle_objects":len(assetbundles),"matched_container_entries":matched,"entries_without_pptr":no_ptr,"external_count":sum(len(getattr(x,"externals",[]) or []) for x in sfs)})
   print("CONTAINER_POINTER_PROBE_DONE={}/{} ASSETBUNDLES={} MATCHED_POINTERS={} NO_PPTR={}".format(bi,len(files),len(assetbundles),matched,no_ptr),flush=True)
   del env
  except Exception as e:
   errors.append({"stage":"BUNDLE_LOAD","bundle":file,"detail":repr(e)})
   print("CONTAINER_POINTER_PROBE_ERROR="+Path(file).name+" :: "+repr(e),flush=True)
 target_keys=sorted(external_targets)
 target_cabs=sorted(set(k[0] for k in target_keys))
 print("CONTAINER_POINTER_ROWS="+str(len(container_rows))+" EXTERNAL_TARGET_PAIRS="+str(len(target_keys))+" EXTERNAL_TARGET_CABS="+str(len(target_cabs)),flush=True)
 cab_headers,cab_errors=locate_external_cabs(a.search_root,target_cabs,max(2,a.workers))
 errors.extend(cab_errors)
 cab_files=collections.defaultdict(list)
 for x in cab_headers:cab_files[x["target_cab"]].append(x["candidate_file"])
 needed_files=sorted(set(f for values in cab_files.values() for f in values))
 external_objects=[];external_layout=[]
 wanted=collections.defaultdict(list)
 for (cab,pid),sources in external_targets.items():wanted[cab].append((pid,sources))
 for i,file in enumerate(needed_files,1):
  try:
   env=UnityPy.load(file);obs=get_objects(env);sfs=get_files(env)
   bypid=collections.defaultdict(list)
   for ob in obs:
    try:bypid[int(ob.path_id)].append(ob)
    except Exception:pass
   names=[str(getattr(x,"name","")) for x in sfs]
   owned=[cab for cab in target_cabs if any(cab in n.upper() for n in names)]
   matched=0
   for cab in owned:
    for pid,sources in wanted.get(cab,[]):
     for ob in bypid.get(pid,[]):
      sf=getattr(ob,"assets_file",None);sfname=str(getattr(sf,"name",""))
      try:
       tree=ob.read_typetree();tree=tree if isinstance(tree,dict) else {"$value":safe(tree)}
       name=str(tree.get("m_Name",tree.get("name","")));fields=",".join(sorted(tree.keys()))
       tree_json=json.dumps(safe(tree),ensure_ascii=False,separators=(",",":"))[:180000]
       st="RESOLVED_EXPECTED_CAB"
      except Exception as e:
       name="";fields="";tree_json="";st="READ_ERROR";err=repr(e)
      else:err=""
      external_objects.append({"target_cab":cab,"candidate_file":file,"assets_file":sfname,"path_id":pid,"class":typ(ob),"object_name":name,"status":st,"source_count":len(sources),"source_resources_json":json.dumps(sources,ensure_ascii=False,separators=(",",":"))[:16000],"top_fields":fields,"tree_json":tree_json,"error":err})
      matched+=1
   external_layout.append({"candidate_file":file,"cab_hits":";".join(sorted({x["target_cab"] for x in cab_headers if x["candidate_file"]==file})),"owned_target_cabs":";".join(owned),"assets_files":";".join(names),"object_count":len(obs),"assets_file_count":len(sfs),"target_pathid_matches":matched})
   print("EXTERNAL_OBJECT_PROBE={}/{} MATCHES={} FILE={}".format(i,len(needed_files),matched,Path(file).name),flush=True)
   del env
  except Exception as e:
   errors.append({"stage":"EXTERNAL_OBJECT_LOAD","bundle":file,"detail":repr(e)})
 csvwrite(out/"01_CONTAINER_RESOURCE_POINTERS.csv",["candidate_file","assets_file","assetbundle_path_id","entry_key","asset_path","path_field","file_id","path_id","expected_class","pointer_status","pointer_field","target_external","target_cab","local_object_class","local_object_name","local_object_status","entry_shape_json"],container_rows)
 csvwrite(out/"02_LOCAL_POINTER_RESOLUTION.csv",["resource_path","expected_class","source_bundle","source_assets_file","file_id","path_id","target_cab","local_object_class","local_object_name","local_object_status"],local_rows)
 csvwrite(out/"03_EXTERNAL_CAB_TARGETS.csv",["target_cab","target_path_id","source_count","source_resources_json"],[{"target_cab":cab,"target_path_id":pid,"source_count":len(src),"source_resources_json":json.dumps(src,ensure_ascii=False,separators=(",",":"))[:16000]} for (cab,pid),src in sorted(external_targets.items())])
 csvwrite(out/"04_EXTERNAL_CAB_HEADER_MATCHES.csv",["target_cab","candidate_file","header_offset"],cab_headers)
 csvwrite(out/"05_EXTERNAL_OBJECT_RESOLUTION.csv",["target_cab","candidate_file","assets_file","path_id","class","object_name","status","source_count","source_resources_json","top_fields","tree_json","error"],external_objects)
 csvwrite(out/"06_EXTERNAL_BUNDLE_LAYOUT.csv",["candidate_file","cab_hits","owned_target_cabs","assets_files","object_count","assets_file_count","target_pathid_matches"],external_layout)
 csvwrite(out/"07_ERRORS.csv",["stage","bundle","detail"],errors)
 resolved_local=sum(1 for x in container_rows if x.get("local_object_status")=="RESOLVED_IN_CURRENT_ENV")
 resolved_external=sum(1 for x in external_objects if x.get("status")=="RESOLVED_EXPECTED_CAB")
 report=["ANIIMO ASSETBUNDLE CONTAINER POINTER RESOLUTION V9","UNITYPY="+version,"RESOURCE_PATHS="+str(len(target_paths)),"CONTAINER_SOURCE_BUNDLES="+str(len(files)),"CONTAINER_POINTER_ROWS="+str(len(container_rows)),"CONTAINER_PATHS_WITH_POINTER="+str(sum(1 for x in container_rows if x.get("file_id")!="")),"CONTAINER_ENTRIES_WITHOUT_PPTR="+str(sum(1 for x in container_rows if x.get("pointer_status")=="NO_PPTR_IN_ENTRY")),"LOCAL_OBJECTS_RESOLVED="+str(resolved_local),"EXTERNAL_TARGET_PAIRS="+str(len(target_keys)),"EXTERNAL_TARGET_CABS="+str(len(target_cabs)),"EXTERNAL_CAB_HEADER_MATCH_ROWS="+str(len(cab_headers)),"EXTERNAL_CANDIDATE_FILES="+str(len(needed_files)),"EXTERNAL_OBJECT_RESOLUTION_ROWS="+str(len(external_objects)),"EXTERNAL_OBJECTS_RESOLVED="+str(resolved_external),"ERROR_ROWS="+str(len(errors)),"TOTAL_CONTAINER_BUNDLE_OBJECTS="+str(total_objects),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","INPUT_FILES_MODIFIED=FALSE","MAX_OUTPUT_FILE_BYTES="+str(MAX_OUTPUT),"FILES:"]
 for f in sorted(out.iterdir()):
  if f.is_file():
   if f.stat().st_size>MAX_OUTPUT:raise SystemExit("OUTPUT_OVER_100MB="+f.name)
   report.append(f.name+"\t"+str(f.stat().st_size))
 (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
 for line in report:print(line,flush=True)
 print("ASSETBUNDLE_CONTAINER_POINTER_RESOLUTION_V9_COMPLETE=TRUE",flush=True)
if __name__=="__main__":main()
