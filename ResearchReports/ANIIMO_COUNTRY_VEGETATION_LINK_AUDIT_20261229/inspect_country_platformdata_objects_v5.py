#!/usr/bin/env python3
import argparse,csv,json,collections,concurrent.futures,hashlib,re,struct,time,os
from pathlib import Path
from concurrent.futures import FIRST_COMPLETED,wait

MAX_OUTPUT=100_000_000
HEADER_BYTES=65536
SCRIPT_IDS={-297981977325111461,-1830543138117040792}
SOURCE_BUNDLES={
 "xpt24_mexp_exprefab_0_490690b28157b0934c95b9a17b712957.uab",
 "mexp_environment_prefab_exprefab_0_951d6b59b5756abbbfe629ca3abfb19e.uab",
 "mexp_environment_prefab_exprefab_1_abdbdb7d1bf4bfbc8bce46441185454b.uab",
}

def pptr(v):
 if isinstance(v,dict) and "m_FileID" in v and "m_PathID" in v:
  try:return int(v["m_FileID"]),int(v["m_PathID"])
  except Exception:return None
 return None

def typ(o):
 return str(getattr(getattr(o,"type",None),"name",getattr(o,"type","UNKNOWN")))

def csvread(path):
 with Path(path).open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))

def csvwrite(path,fields,rows):
 with Path(path).open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def safe(v,depth=0):
 if depth>18:return "<DEPTH_LIMIT>"
 if isinstance(v,dict):return {str(k):safe(x,depth+1) for k,x in v.items()}
 if isinstance(v,(list,tuple)):return [safe(x,depth+1) for x in v]
 if isinstance(v,(str,int,float,bool)) or v is None:return v
 if isinstance(v,(bytes,bytearray,memoryview)):
  b=bytes(v);return {"$bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"first_hex":b[:64].hex()}
 return repr(v)[:500]

def nested_pptrs(v,path="$",depth=0):
 out=[]
 if depth>18:return out
 if isinstance(v,dict):
  p=pptr(v)
  if p is not None:out.append({"field_path":path,"file_id":p[0],"path_id":p[1]})
  else:
   for k,x in v.items():out.extend(nested_pptrs(x,path+"."+str(k),depth+1))
 elif isinstance(v,(list,tuple)):
  for i,x in enumerate(v):out.extend(nested_pptrs(x,path+"["+str(i)+"]",depth+1))
 return out

def objects(env):
 vals=getattr(env,"objects",[])
 if isinstance(vals,dict):return list(vals.values())
 try:return list(vals)
 except Exception:return []

def assetfiles(env):
 fs=getattr(env,"files",None)
 vals=list(fs.values()) if isinstance(fs,dict) else []
 if not vals and fs is not None:
  try:vals=list(fs)
  except Exception:vals=[]
 if not vals:
  seen=set()
  for ob in objects(env):
   sf=getattr(ob,"assets_file",None)
   if sf is not None and id(sf) not in seen:seen.add(id(sf));vals.append(sf)
 return vals

def scan_header(arg):
 p,needles=arg
 try:
  with p.open("rb") as f:b=f.read(HEADER_BYTES)
  low=b.lower()
  hits=[]
  for cab,pat in needles.items():
   pos=low.find(pat)
   if pos>=0:hits.append((cab,pos))
  return str(p),hits,""
 except Exception as e:return str(p),[],repr(e)

def find_targets(search_root,needles,workers):
 files=sorted(p for p in Path(search_root).rglob("*.uab") if p.is_file())
 results=[];errors=0;done=0;inflight=set();it=iter(files)
 with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
  def fill():
   while len(inflight)<workers*3:
    try:p=next(it)
    except StopIteration:break
    inflight.add(pool.submit(scan_header,(p,needles)))
  fill()
  while inflight:
   finished,_=wait(inflight,return_when=FIRST_COMPLETED)
   for fut in finished:
    inflight.remove(fut);path,hits,err=fut.result();done+=1
    if hits:results.append({"file":path,"hits":hits})
    if err:errors+=1
   fill()
   if done%1000==0 or done==len(files):
    print("CAB_HEADER_SCAN_PROGRESS={}/{} FILE_HITS={} ERRORS={}".format(done,len(files),len(results),errors),flush=True)
 return files,results,errors

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--search-root",required=True)
 ap.add_argument("--platform-csv",required=True)
 ap.add_argument("--externals-csv",required=True)
 ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=10)
 a=ap.parse_args()
 import UnityPy
 version=str(getattr(UnityPy,"__version__",""))
 if version!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+version)
 out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 mono=csvread(a.platform_csv);extrows=csvread(a.externals_csv)
 extmap={(x["bundle"],int(x["external_index"])):x["external"] for x in extrows}
 targets=collections.defaultdict(list);script_targets=collections.defaultdict(list)
 for row in mono:
  try:tree=json.loads(row.get("all_fields_json") or "{}")
  except Exception:continue
  sp=pptr(tree.get("m_Script"))
  if sp and sp[1] in SCRIPT_IDS:
   ext=extmap.get((row["bundle"],sp[0]),"") if sp[0] else ""
   m=re.search(r"(CAB-[0-9a-f]{32})",ext,re.I)
   if m:script_targets[(m.group(1).upper(),sp[1])].append({"bundle":row["bundle"],"gameobject_path_id":row.get("gameobject_path_id",""),"script_path_id":sp[1]})
  if row.get("script_path_id")!=-297981977325111461:continue
  pd=pptr(tree.get("m_PlatformData"))
  if not pd:continue
  fid,pid=pd
  if fid==0:
   cab=""
  else:
   target=extmap.get((row["bundle"],fid),"")
   m=re.search(r"(CAB-[0-9a-f]{32})",target,re.I)
   cab=m.group(1).upper() if m else ""
  if cab:targets[(cab,pid)].append({"source_bundle":row["bundle"],"prefab_name":row.get("gameobject_name",""),"gameobject_path_id":row.get("gameobject_path_id",""),"file_id":fid})
  elif fid==0:
   targets[("LOCAL:"+row["bundle"],pid)].append({"source_bundle":row["bundle"],"prefab_name":row.get("gameobject_name",""),"gameobject_path_id":row.get("gameobject_path_id",""),"file_id":fid})
 target_rows=[]
 for (cab,pid),sources in targets.items():
  target_rows.append({"target_cab":cab,"target_path_id":pid,"target_kind":"PLATFORM_DATA","source_count":len(sources),"source_prefabs":";".join(sorted(set(s["prefab_name"] for s in sources if s["prefab_name"])))[:12000],"source_rows_json":json.dumps(sources,ensure_ascii=False,separators=(",",":"))[:20000]})
 for (cab,pid),sources in script_targets.items():
  target_rows.append({"target_cab":cab,"target_path_id":pid,"target_kind":"MONOSCRIPT","source_count":len(sources),"source_prefabs":"","source_rows_json":json.dumps(sources,ensure_ascii=False,separators=(",",":"))[:20000]})
 cab_ids=sorted(set(c for c,p in list(targets.keys())+list(script_targets.keys()) if not c.startswith("LOCAL:")))
 needles={cab:cab.encode("ascii").lower() for cab in cab_ids}
 print("MODE=READ_ONLY_PLATFORMDATA_CAB_OBJECT_RESOLUTION_V5",flush=True)
 print("UNITYPY="+version,flush=True)
 print("SOURCE_MONOBEHAVIOURS="+str(len(mono))+" PLATFORMDATA_UNIQUE_TARGETS="+str(len(targets))+" PLATFORMDATA_CABS="+str(len(set(c for c,p in targets if not c.startswith("LOCAL:")))),flush=True)
 print("MONOSCRIPT_UNIQUE_TARGETS="+str(len(script_targets))+" ALL_TARGET_CABS="+str(len(cab_ids)),flush=True)
 search_files,header_hits,header_errors=find_targets(a.search_root,needles,max(2,a.workers))
 cab_to_files=collections.defaultdict(list)
 for hit in header_hits:
  for cab,offset in hit["hits"]:cab_to_files[cab].append((hit["file"],offset))
 header_rows=[]
 for cab in cab_ids:
  for f,offset in cab_to_files.get(cab,[]):
   header_rows.append({"target_cab":cab,"candidate_file":f,"header_offset":offset,"header_bytes_scanned":HEADER_BYTES})
 candidate_files=sorted(set(f for f,hs in [(x["file"],x["hits"]) for x in header_hits]))
 wanted=collections.defaultdict(list)
 for (cab,pid),sources in targets.items():
  if not cab.startswith("LOCAL:"):wanted[cab].append((pid,"PLATFORM_DATA",sources))
 for (cab,pid),sources in script_targets.items():wanted[cab].append((pid,"MONOSCRIPT",sources))
 object_rows=[];pointer_rows=[];bundle_rows=[];errors=[]
 for bi,file in enumerate(candidate_files,1):
  path=Path(file);cabs=[cab for cab in cab_ids if any(x[0]==file for x in cab_to_files.get(cab,[]))]
  print("BUNDLE_INSPECT_START={}/{} FILE={} CAB_HITS={}".format(bi,len(candidate_files),path.name,";".join(cabs)),flush=True)
  try:
   env=UnityPy.load(str(path));obs=objects(env);afs=assetfiles(env)
   bypid=collections.defaultdict(list)
   for ob in obs:
    try:bypid[int(ob.path_id)].append(ob)
    except Exception:pass
   afnames=[str(getattr(sf,"name","")) for sf in afs]
   afext=[]
   for sf in afs:
    for i,e in enumerate(getattr(sf,"externals",[]) or [],1):
     afext.append({"assets_file":str(getattr(sf,"name","")),"external_index":i,"external":str(getattr(e,"path",getattr(e,"m_PathName","")))})
   actual_names={n.upper() for n in afnames}
   owned_cabs=[cab for cab in cabs if any(cab in n for n in actual_names)]
   if owned_cabs:
    bundle_rows.append({"candidate_file":file,"cab_hits":";".join(cabs),"owned_target_cabs":";".join(owned_cabs),"assets_files":";".join(afnames),"object_count":len(obs),"assets_file_count":len(afs),"external_count":len(afext),"assetsfile_external_json":json.dumps(afext,ensure_ascii=False,separators=(",",":"))[:20000]})
   for cab in owned_cabs:
    targetlist=wanted.get(cab,[])
    if not targetlist:continue
    cab_name_match=True
    for pid,kind,sources in targetlist:
     matches=bypid.get(pid,[])
     if not matches:
      object_rows.append({"target_cab":cab,"candidate_file":file,"assets_files":";".join(afnames),"path_id":pid,"target_kind":kind,"status":"PATHID_NOT_FOUND","assetsfile_name_match":cab_name_match,"source_count":len(sources)})
      continue
     for ob in matches:
      sf=getattr(ob,"assets_file",None)
      try:tree=ob.read_typetree();tree=tree if isinstance(tree,dict) else {"$value":safe(tree)}
      except Exception as e:
       object_rows.append({"target_cab":cab,"candidate_file":file,"assets_file":str(getattr(sf,"name","")),"path_id":pid,"target_kind":kind,"class":typ(ob),"status":"READ_ERROR","error":repr(e)})
       continue
      tree_safe=safe(tree)
      ptrs=nested_pptrs(tree_safe)
      for p in ptrs:
       pointer_rows.append({"target_cab":cab,"candidate_file":file,"owner_path_id":pid,"owner_class":typ(ob),"target_kind":kind,"field_path":p["field_path"],"file_id":p["file_id"],"path_id":p["path_id"]})
      object_rows.append({"target_cab":cab,"candidate_file":file,"assets_file":str(getattr(sf,"name","")),"path_id":pid,
       "target_kind":kind,"class":typ(ob),"object_name":str(tree.get("m_Name",tree.get("name",""))),
       "status":"RESOLVED","assetsfile_name_match":cab_name_match,"source_count":len(sources),
       "top_fields":",".join(sorted(tree.keys())),
       "tree_json":json.dumps(tree_safe,ensure_ascii=False,separators=(",",":"))[:250000],
       "nested_pptr_count":len(ptrs)})
   del env
   print("BUNDLE_INSPECT_DONE={}/{} OBJECT_ROWS={} POINTER_ROWS={} ASSETSFILES={}".format(bi,len(candidate_files),len(object_rows),len(pointer_rows),len(afnames)),flush=True)
  except Exception as e:
   errors.append({"stage":"BUNDLE_INSPECT","bundle":file,"detail":repr(e)})
   print("BUNDLE_INSPECT_ERROR="+path.name+" :: "+repr(e),flush=True)
 csvwrite(out/"01_TARGET_REFERENCE_INDEX.csv",["target_cab","target_path_id","target_kind","source_count","source_prefabs","source_rows_json"],target_rows)
 csvwrite(out/"02_CAB_HEADER_MATCHES.csv",["target_cab","candidate_file","header_offset","header_bytes_scanned"],header_rows)
 csvwrite(out/"03_CANDIDATE_BUNDLE_LAYOUT.csv",["candidate_file","cab_hits","owned_target_cabs","assets_files","object_count","assets_file_count","external_count","assetsfile_external_json"],bundle_rows)
 csvwrite(out/"04_PLATFORMDATA_OBJECT_RESOLUTION.csv",["target_cab","candidate_file","assets_file","path_id","target_kind","class","object_name","status","assetsfile_name_match","source_count","top_fields","nested_pptr_count","tree_json","error"],object_rows)
 csvwrite(out/"05_PLATFORMDATA_NESTED_REFERENCES.csv",["target_cab","candidate_file","owner_path_id","owner_class","target_kind","field_path","file_id","path_id"],pointer_rows)
 csvwrite(out/"06_ERRORS.csv",["stage","bundle","detail"],errors)
 found=sum(1 for x in object_rows if x.get("status")=="RESOLVED")
 report=["ANIIMO PLATFORMDATA CAB + OBJECT RESOLUTION V5","UNITYPY="+version,
  "SOURCE_MONOBEHAVIOURS="+str(len(mono)),"PLATFORMDATA_UNIQUE_TARGETS="+str(len(targets)),
  "PLATFORMDATA_UNIQUE_CABS="+str(len(set(c for c,p in targets if not c.startswith("LOCAL:")))),
  "MONOSCRIPT_UNIQUE_TARGETS="+str(len(script_targets)),"ALL_TARGET_CABS="+str(len(cab_ids)),
  "SEARCH_UAB_FILES="+str(len(search_files)),"HEADER_HIT_FILES="+str(len(header_hits)),
  "HEADER_SCAN_ERRORS="+str(header_errors),"HEADER_MATCH_ROWS="+str(len(header_rows)),
  "CANDIDATE_BUNDLES_INSPECTED="+str(len(bundle_rows)),"OBJECT_RESOLUTION_ROWS="+str(len(object_rows)),
  "OBJECTS_RESOLVED="+str(found),"OBJECTS_PATHID_NOT_FOUND="+str(sum(1 for x in object_rows if x.get("status")=="PATHID_NOT_FOUND")),
  "NESTED_POINTER_ROWS="+str(len(pointer_rows)),"ERROR_ROWS="+str(len(errors)),
  "GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","INPUT_FILES_MODIFIED=FALSE",
  "MAX_OUTPUT_FILE_BYTES="+str(MAX_OUTPUT),"FILES:"]
 for p in sorted(out.iterdir()):
  if p.is_file():
   if p.stat().st_size>MAX_OUTPUT:raise SystemExit("OUTPUT_OVER_100MB="+p.name)
   report.append("{}\t{}".format(p.name,p.stat().st_size))
 (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
 for line in report:print(line,flush=True)
 print("PLATFORMDATA_OBJECT_RESOLUTION_COMPLETE=TRUE",flush=True)

if __name__=="__main__":main()
