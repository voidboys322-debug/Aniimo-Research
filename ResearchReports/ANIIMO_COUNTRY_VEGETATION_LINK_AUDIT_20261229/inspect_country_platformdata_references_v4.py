#!/usr/bin/env python3
import argparse,csv,json,collections,hashlib
from pathlib import Path

BUNDLES=[
 "xpt24_mexp_exprefab_0_490690b28157b0934c95b9a17b712957.uab",
 "mexp_environment_prefab_exprefab_0_951d6b59b5756abbbfe629ca3abfb19e.uab",
 "mexp_environment_prefab_exprefab_1_abdbdb7d1bf4bfbc8bce46441185454b.uab",
]
SCRIPT_IDS={-297981977325111461,-1830543138117040792}
MAX_OUTPUT=100_000_000

def typ(o):
 return str(getattr(getattr(o,"type",None),"name",getattr(o,"type","UNKNOWN")))

def pptr(v):
 if isinstance(v,dict) and "m_FileID" in v and "m_PathID" in v:
  try:return int(v["m_FileID"]),int(v["m_PathID"])
  except Exception:return None
 return None

def simple(v,depth=0):
 if depth>4:return "<DEPTH>"
 if v is None or isinstance(v,(str,int,float,bool)):return v
 if isinstance(v,dict):return {str(k):simple(x,depth+1) for k,x in list(v.items())[:30]}
 if isinstance(v,(list,tuple)):return [simple(x,depth+1) for x in v[:30]]
 for k in ("path","name","m_PathName","file_name","flags","guid","type"):
  try:
   x=getattr(v,k)
   if isinstance(x,(str,int,float,bool)):return {k:x}
  except Exception:pass
 return repr(v)[:300]

def getattrs(obj,terms):
 out={}
 for k in dir(obj):
  if k.startswith("_") or not any(t in k.lower() for t in terms):continue
  try:
   v=getattr(obj,k)
   if callable(v):continue
   if isinstance(v,(str,int,float,bool,type(None))):out[k]=v
   elif isinstance(v,(list,tuple)):
    out[k]=[simple(x) for x in v[:100]]
   elif isinstance(v,dict):
    out[k]={"count":len(v),"sample":[[simple(a),simple(b)] for a,b in list(v.items())[:20]]}
   else:out[k]=repr(v)[:500]
  except Exception as e:out[k]="<ERROR "+repr(e)+">"
 return out

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--bundle-root",required=True)
 ap.add_argument("--out",required=True)
 a=ap.parse_args()
 import UnityPy
 ver=str(getattr(UnityPy,"__version__",""))
 if ver!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+ver)
 root=Path(a.bundle_root);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 overview=[];externals=[];platform=[];scriptrefs=[];assetbundle=[];objects_report=[];errors=[]
 print("MODE=READ_ONLY_PLATFORMDATA_AND_SERIALIZEDFILE_REFERENCE_AUDIT_V4",flush=True)
 print("UNITYPY="+ver,flush=True)
 for bi,filename in enumerate(BUNDLES,1):
  p=root/filename
  print("BUNDLE_START={}/{} {}".format(bi,len(BUNDLES),filename),flush=True)
  if not p.is_file():
   errors.append({"bundle":filename,"stage":"OPEN","detail":"FILE_MISSING"});continue
  try:
   env=UnityPy.load(str(p))
   ef=getattr(env,"files",None)
   envfiles=list(ef.items()) if isinstance(ef,dict) else []
   if not envfiles and ef is not None:
    try:envfiles=[(str(i),x) for i,x in enumerate(ef)]
    except Exception:pass
   obs=list(getattr(env,"objects",[]) or [])
   afs=[];seen=set()
   for ob in obs:
    sf=getattr(ob,"assets_file",None)
    if sf is not None and id(sf) not in seen:seen.add(id(sf));afs.append(sf)
   if not afs:
    for _,x in envfiles:
     if id(x) not in seen:seen.add(id(x));afs.append(x)
   file_summ=[]
   localmaps={}
   for fi,sf in enumerate(afs,1):
    ext=getattr(sf,"externals",[]) or []
    objects=getattr(sf,"objects",{}) or {}
    if isinstance(objects,dict): vals=list(objects.values())
    else:
     try:vals=list(objects)
     except Exception:vals=[]
    mp={}
    for ob in vals:
     try:mp[int(ob.path_id)]=ob
     except Exception:pass
    localmaps[id(sf)]=mp
    file_summ.append({"assets_file_index":fi,"assets_file_name":str(getattr(sf,"name","")),
      "object_count":len(vals),"externals_count":len(ext),
      "attributes_json":json.dumps(getattrs(sf,("external","file","ref","bundle","container","metadata")),ensure_ascii=False),
      "external_names":" | ".join(str(getattr(x,"path",getattr(x,"m_PathName",repr(x)))) for x in ext)})
    for ei,x in enumerate(ext,1):
     externals.append({"bundle":filename,"assets_file":str(getattr(sf,"name","")),
       "external_index":ei,"external":str(getattr(x,"path",getattr(x,"m_PathName",repr(x)))),
       "external_attributes_json":json.dumps(getattrs(x,("path","name","guid","type")),ensure_ascii=False)})
   # Capture all platform refs and script refs on the selected root prefabs' main wrapper MonoBehaviours.
   for ob in obs:
    if typ(ob)!="MonoBehaviour":continue
    try:t=ob.read_typetree()
    except Exception as e:continue
    if not isinstance(t,dict):continue
    sp=pptr(t.get("m_Script"))
    if sp and sp[1] in SCRIPT_IDS:
     gp=pptr(t.get("m_GameObject"));pd=pptr(t.get("m_PlatformData"))
     sf=getattr(ob,"assets_file",None);mp=localmaps.get(id(sf),{})
     script_local=mp.get(sp[1])
     platform_local=mp.get(pd[1]) if pd and pd[0]==0 else None
     scriptrefs.append({"bundle":filename,"gameobject_path_id":gp[1] if gp else "",
       "script_file_id":sp[0],"script_path_id":sp[1],
       "script_pathid_local_match":bool(script_local),
       "script_local_class":typ(script_local) if script_local else "",
       "platform_file_id":pd[0] if pd else "","platform_path_id":pd[1] if pd else "",
       "platform_pathid_local_match":bool(platform_local),
       "platform_local_class":typ(platform_local) if platform_local else ""})
     if pd:
      platform.append({"bundle":filename,"gameobject_path_id":gp[1] if gp else "",
        "script_path_id":sp[1],"platform_file_id":pd[0],"platform_path_id":pd[1],
        "is_local_reference":pd[0]==0,"local_match":bool(platform_local)})
   # Inspect AssetBundle serialized object(s), often contains container/preload data that explains references.
   for ob in obs:
    if typ(ob)=="AssetBundle":
     try:
      t=ob.read_typetree()
      if not isinstance(t,dict):t={}
      cont=t.get("m_Container",[]) or [];pre=t.get("m_PreloadTable",[]) or []
      assetbundle.append({"bundle":filename,"path_id":int(getattr(ob,"path_id",0)),
       "top_fields":",".join(sorted(t.keys())),"container_count":len(cont),"preload_count":len(pre),
       "container_sample_json":json.dumps(simple(cont[:40]),ensure_ascii=False,separators=(",",":"))[:12000],
       "preload_sample_json":json.dumps(simple(pre[:20]),ensure_ascii=False,separators=(",",":"))[:6000],
       "all_fields_json":json.dumps(simple(t),ensure_ascii=False,separators=(",",":"))[:20000]})
     except Exception as e:errors.append({"bundle":filename,"stage":"ASSETBUNDLE_READ","detail":repr(e)})
   # Look for MonoScript objects whose PathID equals the two external script targets.
   for ob in obs:
    try:pid=int(getattr(ob,"path_id",0))
    except Exception:continue
    if pid in SCRIPT_IDS:
     try:tree=ob.read_typetree()
     except Exception as e:tree={"error":repr(e)}
     objects_report.append({"bundle":filename,"path_id":pid,"class":typ(ob),
       "tree_json":json.dumps(simple(tree),ensure_ascii=False,separators=(",",":"))[:8000]})
   digest=hashlib.sha256()
   with p.open("rb") as f:
    for block in iter(lambda:f.read(8*1024*1024),b""):digest.update(block)
   overview.append({"bundle":filename,"bytes":p.stat().st_size,"sha256":digest.hexdigest(),
     "env_files_count":len(envfiles),"env_files_keys":" | ".join(str(k) for k,_ in envfiles[:30]),
     "env_file_value_types":" | ".join(type(x).__name__ for _,x in envfiles[:30]),
     "assets_file_count":len(afs),"object_count":len(obs),
     "environment_attributes_json":json.dumps(getattrs(env,("file","container","bundle","asset","external","ref")),ensure_ascii=False)})
   print("BUNDLE_DONE={}/{} ASSETFILES={} OBJECTS={} EXTERNALS={} PLATFORM_REFS={} SCRIPT_REFS={}".format(
    bi,len(BUNDLES),len(afs),len(obs),sum(len(getattr(sf,"externals",[]) or []) for sf in afs),
    sum(1 for x in platform if x["bundle"]==filename),sum(1 for x in scriptrefs if x["bundle"]==filename)),flush=True)
   del env
  except Exception as e:
   errors.append({"bundle":filename,"stage":"BUNDLE_INSPECT","detail":repr(e)})
   print("BUNDLE_ERROR="+filename+" "+repr(e),flush=True)
 csvout(out/"01_BUNDLE_REFERENCE_LAYOUT.csv",["bundle","bytes","sha256","env_files_count","env_files_keys","env_file_value_types","assets_file_count","object_count","environment_attributes_json"],overview)
 csvout(out/"02_SERIALIZEDFILE_EXTERNALS.csv",["bundle","assets_file","external_index","external","external_attributes_json"],externals)
 csvout(out/"03_PLATFORMDATA_POINTERS.csv",["bundle","gameobject_path_id","script_path_id","platform_file_id","platform_path_id","is_local_reference","local_match"],platform)
 csvout(out/"04_SCRIPT_REFERENCE_PROBES.csv",["bundle","gameobject_path_id","script_file_id","script_path_id","script_pathid_local_match","script_local_class","platform_file_id","platform_path_id","platform_pathid_local_match","platform_local_class"],scriptrefs)
 csvout(out/"05_ASSETBUNDLE_CONTAINER.csv",["bundle","path_id","top_fields","container_count","preload_count","container_sample_json","preload_sample_json","all_fields_json"],assetbundle)
 csvout(out/"06_LOCAL_SCRIPT_OBJECTS.csv",["bundle","path_id","class","tree_json"],objects_report)
 csvout(out/"07_ERRORS.csv",["bundle","stage","detail"],errors)
 report=["ANIIMO PLATFORMDATA + SERIALIZEDFILE REFERENCE LAYOUT AUDIT V4","UNITYPY="+ver,
  "BUNDLES_INSPECTED="+str(len(overview)),"ASSETFILE_EXTERNAL_ROWS="+str(len(externals)),
  "PLATFORMDATA_POINTER_ROWS="+str(len(platform)),"UNIQUE_PLATFORM_FILEIDS="+json.dumps(sorted(set(x["platform_file_id"] for x in platform))),
  "PLATFORMDATA_LOCAL_MATCHES="+str(sum(1 for x in platform if x["local_match"])),
  "SCRIPT_REFERENCE_ROWS="+str(len(scriptrefs)),"LOCAL_SCRIPT_PATHID_MATCHES="+str(sum(1 for x in scriptrefs if x["script_pathid_local_match"])),
  "ASSETBUNDLE_OBJECT_ROWS="+str(len(assetbundle)),"LOCAL_SCRIPT_OBJECT_ROWS="+str(len(objects_report)),
  "ERROR_ROWS="+str(len(errors)),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","INPUT_FILES_MODIFIED=FALSE","MAX_OUTPUT_FILE_BYTES="+str(MAX_OUTPUT),"FILES:"]
 for f in sorted(out.iterdir()):
  if f.is_file():
   if f.stat().st_size>MAX_OUTPUT:raise SystemExit("OUTPUT_OVER_100MB="+f.name)
   report.append("{}\t{}".format(f.name,f.stat().st_size))
 (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
 for x in report:print(x,flush=True)
 print("PLATFORMDATA_AUDIT_COMPLETE=TRUE",flush=True)

if __name__=="__main__":main()
