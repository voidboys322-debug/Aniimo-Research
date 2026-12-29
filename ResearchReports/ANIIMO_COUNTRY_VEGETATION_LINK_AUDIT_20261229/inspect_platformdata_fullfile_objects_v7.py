#!/usr/bin/env python3
import argparse,csv,json,collections,concurrent.futures,hashlib
from pathlib import Path
from concurrent.futures import FIRST_COMPLETED,wait

MAX_OUTPUT=100_000_000
CHUNK=8*1024*1024

def csvread(path):
 with Path(path).open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def csvwrite(path,fields,rows):
 with Path(path).open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def as_int(v):
 try:return int(str(v).strip())
 except Exception:return None
def safe(v,depth=0):
 if depth>18:return "<DEPTH_LIMIT>"
 if isinstance(v,dict):return {str(k):safe(x,depth+1) for k,x in v.items()}
 if isinstance(v,(list,tuple)):return [safe(x,depth+1) for x in v]
 if isinstance(v,(str,int,float,bool)) or v is None:return v
 if isinstance(v,(bytes,bytearray,memoryview)):
  b=bytes(v);return {"$bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"first_hex":b[:64].hex()}
 return repr(v)[:500]
def pptr(v):
 if isinstance(v,dict) and "m_FileID" in v and "m_PathID" in v:
  fid=as_int(v["m_FileID"]);pid=as_int(v["m_PathID"])
  if fid is not None and pid is not None:return fid,pid
 return None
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
def get_objects(env):
 vals=getattr(env,"objects",[])
 if isinstance(vals,dict):return list(vals.values())
 try:return list(vals)
 except Exception:return []
def get_files(env):
 fs=getattr(env,"files",None)
 if isinstance(fs,dict):return list(fs.values()),"dict",list(fs.keys())
 if fs is not None:
  try:return list(fs),type(fs).__name__,[]
  except Exception:pass
 seen=set();vals=[]
 for ob in get_objects(env):
  sf=getattr(ob,"assets_file",None)
  if sf is not None and id(sf) not in seen:seen.add(id(sf));vals.append(sf)
 return vals,"derived_from_objects",[]
def scan_file(arg):
 path,patterns=arg
 try:
  size=path.stat().st_size;counts={cab:0 for cab,_ in patterns};positions={cab:[] for cab,_ in patterns}
  maxlen=max(len(p) for _,p in patterns);tail=b"";offset=0
  with path.open("rb") as f:
   while True:
    chunk=f.read(CHUNK)
    if not chunk:break
    data=tail+chunk;low=data.lower();base=offset-len(tail)
    for cab,pat in patterns:
     start=0
     while True:
      pos=low.find(pat,start)
      if pos<0:break
      absolute=base+pos
      if absolute>=offset:
       counts[cab]+=1
       if len(positions[cab])<8:positions[cab].append(absolute)
      start=pos+1
    offset+=len(chunk);tail=data[-(maxlen-1):] if maxlen>1 else b""
  hits=[{"cab":cab,"occurrences":counts[cab],"offsets":";".join(map(str,positions[cab]))} for cab,_ in patterns if counts[cab]]
  return str(path),size,hits,""
 except Exception as e:return str(path),0,[],repr(e)
def full_scan(root,cab_ids,workers):
 files=sorted(p for p in Path(root).rglob("*.uab") if p.is_file())
 patterns=[(cab,cab.encode("ascii").lower()) for cab in cab_ids]
 rows=[];errors=[];done=0;inflight=set();it=iter(files)
 with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
  def fill():
   while len(inflight)<workers*2:
    try:p=next(it)
    except StopIteration:break
    inflight.add(pool.submit(scan_file,(p,patterns)))
  fill()
  while inflight:
   finished,_=wait(inflight,return_when=FIRST_COMPLETED)
   for fut in finished:
    inflight.remove(fut);path,size,hits,err=fut.result();done+=1
    if hits:rows.append({"candidate_file":path,"file_size":size,"cab_hits":";".join(x["cab"] for x in hits),"match_counts_json":json.dumps(hits,separators=(",",":"))})
    if err:errors.append({"stage":"FULL_FILE_CAB_SCAN","bundle":path,"detail":err})
   fill()
   if done%500==0 or done==len(files):print("FULLFILE_SCAN_PROGRESS={}/{} MATCH_FILES={} ERRORS={}".format(done,len(files),len(rows),len(errors)),flush=True)
 return files,rows,errors
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--search-root",required=True);ap.add_argument("--target-csv",required=True);ap.add_argument("--header-csv",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=8)
 a=ap.parse_args()
 import UnityPy
 version=str(getattr(UnityPy,"__version__",""))
 if version!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+version)
 out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 target_rows=csvread(a.target_csv);header_rows=csvread(a.header_csv)
 targets=collections.defaultdict(list);cab_ids=set()
 for r in target_rows:
  cab=r.get("target_cab","").upper();pid=as_int(r.get("target_path_id"))
  if cab and pid is not None:targets[pid].append(r);cab_ids.add(cab)
 if not targets:raise SystemExit("NO_VALID_TARGETS")
 old_candidates={r["candidate_file"] for r in header_rows if r.get("candidate_file")}
 print("MODE=READ_ONLY_PLATFORMDATA_FULLFILE_AND_OBJECT_PROBE_V7",flush=True)
 print("UNITYPY="+version+" TARGET_PATHIDS="+str(len(targets))+" TARGET_CABS="+str(len(cab_ids))+" PRIOR_HEADER_CANDIDATES="+str(len(old_candidates)),flush=True)
 all_files,full_rows,errors=full_scan(a.search_root,sorted(cab_ids),max(2,a.workers))
 full_candidates={r["candidate_file"] for r in full_rows}
 candidates=sorted(old_candidates|full_candidates)
 print("FULLFILE_MATCH_FILES="+str(len(full_candidates))+" UNION_CANDIDATE_BUNDLES="+str(len(candidates)),flush=True)
 object_rows=[];pointer_rows=[];layouts=[];load_errors=[];objects_total=0;files_total=0
 for i,file in enumerate(candidates,1):
  p=Path(file);header_hits=next((r["cab_hits"] for r in full_rows if r["candidate_file"]==file),"")
  print("BUNDLE_PROBE_START={}/{} {}".format(i,len(candidates),p.name),flush=True)
  try:
   env=UnityPy.load(str(p));obs=get_objects(env);sfs,fs_type,fs_keys=get_files(env);objects_total+=len(obs);files_total+=len(sfs)
   sf_names=[str(getattr(sf,"name","")) for sf in sfs]
   sf_rows=[]
   for sf in sfs:
    ext=getattr(sf,"externals",[]) or []
    sf_rows.append({"name":str(getattr(sf,"name","")),"type":type(sf).__name__,"path":str(getattr(sf,"path","")),"object_count":len(getattr(sf,"objects",{}) or {}) if hasattr(getattr(sf,"objects",{}),"__len__") else None,"external_count":len(ext)})
   bypid=collections.defaultdict(list)
   for ob in obs:
    pid=as_int(getattr(ob,"path_id",None))
    if pid is not None and pid in targets:bypid[pid].append(ob)
   matched_asset_names=[cab for cab in cab_ids if any(cab in n.upper() for n in sf_names)]
   layouts.append({"candidate_file":file,"file_size":p.stat().st_size,"cab_hits_fullfile":header_hits,"env_files_type":fs_type,"env_file_keys_sample":";".join(str(x) for x in fs_keys[:20]),"assets_file_count":len(sfs),"assets_file_names_json":json.dumps(sf_rows,ensure_ascii=False,separators=(",",":"))[:50000],"object_count":len(obs),"target_pathid_matches":sum(len(v) for v in bypid.values()),"cab_name_matches":";".join(matched_asset_names)})
   for pid,obs_match in bypid.items():
    for ob in obs_match:
     sf=getattr(ob,"assets_file",None);sf_name=str(getattr(sf,"name","")) if sf is not None else ""
     expected=targets[pid];expected_cabs=sorted(set(x["target_cab"].upper() for x in expected))
     verified=[cab for cab in expected_cabs if cab in sf_name.upper()]
     try:
      tree=ob.read_typetree();tree=tree if isinstance(tree,dict) else {"$value":safe(tree)}
      tree=safe(tree);ptrs=nested_pptrs(tree)
      status="RESOLVED_EXPECTED_ASSETFILE" if verified else "PATHID_MATCH_ASSETFILE_UNCONFIRMED"
      tree_json=json.dumps(tree,ensure_ascii=False,separators=(",",":"))[:250000]
      fields=",".join(sorted(tree.keys()))
     except Exception as e:
      ptrs=[];status="READ_ERROR";tree_json="";fields="";err=repr(e)
     else:err=""
     object_rows.append({"candidate_file":file,"path_id":pid,"expected_cabs":";".join(expected_cabs),"matched_assets_file":sf_name,"verified_cab_names":";".join(verified),"class":str(getattr(getattr(ob,"type",None),"name",getattr(ob,"type","UNKNOWN"))),"object_name":str(tree.get("m_Name",tree.get("name",""))) if status!="READ_ERROR" else "","status":status,"source_prefabs":";".join(sorted(set(x.get("source_prefabs","") for x in expected if x.get("source_prefabs"))))[:12000],"top_fields":fields,"nested_pptr_count":len(ptrs),"tree_json":tree_json,"error":err})
     for q in ptrs:pointer_rows.append({"candidate_file":file,"owner_path_id":pid,"owner_class":str(getattr(getattr(ob,"type",None),"name",getattr(ob,"type","UNKNOWN"))),"field_path":q["field_path"],"file_id":q["file_id"],"path_id":q["path_id"]})
   print("BUNDLE_PROBE_DONE={}/{} ASSETSFILES={} OBJECTS={} TARGET_MATCHES={}".format(i,len(candidates),len(sfs),len(obs),sum(len(v) for v in bypid.values())),flush=True)
   del env
  except Exception as e:
   load_errors.append({"stage":"UNITYPY_LOAD_OR_ENUM","bundle":file,"detail":repr(e)})
   print("BUNDLE_PROBE_ERROR="+p.name+" :: "+repr(e),flush=True)
 csvwrite(out/"01_TARGET_INDEX.csv",["target_cab","target_path_id","target_kind","source_count","source_prefabs","source_rows_json"],target_rows)
 csvwrite(out/"02_FULLFILE_CAB_MATCHES.csv",["candidate_file","file_size","cab_hits","match_counts_json"],full_rows)
 csvwrite(out/"03_BUNDLE_LAYOUT_DIAGNOSTICS.csv",["candidate_file","file_size","cab_hits_fullfile","env_files_type","env_file_keys_sample","assets_file_count","assets_file_names_json","object_count","target_pathid_matches","cab_name_matches"],layouts)
 csvwrite(out/"04_TARGET_OBJECT_PATHID_MATCHES.csv",["candidate_file","path_id","expected_cabs","matched_assets_file","verified_cab_names","class","object_name","status","source_prefabs","top_fields","nested_pptr_count","tree_json","error"],object_rows)
 csvwrite(out/"05_NESTED_POINTERS.csv",["candidate_file","owner_path_id","owner_class","field_path","file_id","path_id"],pointer_rows)
 csvwrite(out/"06_ERRORS.csv",["stage","bundle","detail"],errors+load_errors)
 resolved=sum(1 for r in object_rows if r["status"]=="RESOLVED_EXPECTED_ASSETFILE")
 report=["ANIIMO PLATFORMDATA FULL FILE + OBJECT PROBE V7","UNITYPY="+version,"TARGET_PATHIDS="+str(len(targets)),"TARGET_CABS="+str(len(cab_ids)),"SEARCH_UAB_FILES="+str(len(all_files)),"FULLFILE_MATCH_FILES="+str(len(full_candidates)),"PRIOR_64K_HEADER_CANDIDATES="+str(len(old_candidates)),"UNION_CANDIDATE_BUNDLES="+str(len(candidates)),"BUNDLES_PARSED="+str(len(layouts)),"BUNDLE_LOAD_ERRORS="+str(len(load_errors)),"TOTAL_ENV_OBJECTS_ENUMERATED="+str(objects_total),"TOTAL_SERIALIZED_FILES_ENUMERATED="+str(files_total),"TARGET_OBJECT_MATCH_ROWS="+str(len(object_rows)),"OBJECTS_VERIFIED_BY_CAB_NAME="+str(resolved),"OBJECTS_PATHID_ONLY_UNCONFIRMED="+str(sum(1 for r in object_rows if r["status"]=="PATHID_MATCH_ASSETFILE_UNCONFIRMED")),"NESTED_POINTER_ROWS="+str(len(pointer_rows)),"FULL_SCAN_ERRORS="+str(len(errors)),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","MAX_OUTPUT_FILE_BYTES="+str(MAX_OUTPUT),"FILES:"]
 for f in sorted(out.iterdir()):
  if f.is_file():
   if f.stat().st_size>MAX_OUTPUT:raise SystemExit("OUTPUT_OVER_100MB="+f.name)
   report.append(f.name+"\t"+str(f.stat().st_size))
 (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
 for line in report:print(line,flush=True)
 print("PLATFORMDATA_FULLFILE_OBJECT_PROBE_V7_COMPLETE=TRUE",flush=True)
if __name__=="__main__":main()
