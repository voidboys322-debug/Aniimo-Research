#!/usr/bin/env python3
import argparse,csv,json,collections,hashlib,re
from pathlib import Path

MAX_OUTPUT=100_000_000
TOKENS=("mesh","material","vegetation","grass","flower","plant","shrub","tree","platformdata","xrenderdat","mres_","mexp_","aex_","xpt24_mexp_exasset")
def csvread(path):
 with Path(path).open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def csvwrite(path,fields,rows):
 with Path(path).open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def basekeys(path):
 n=Path(path).name.lower()
 stem=Path(n).stem
 out={stem}
 if stem.endswith("_c"):out.add(stem[:-2])
 return out
def get_type(o):
 return str(getattr(getattr(o,"type",None),"name",getattr(o,"type","UNKNOWN")))
def get_objects(env):
 vals=getattr(env,"objects",[])
 if isinstance(vals,dict):return list(vals.values())
 try:return list(vals)
 except Exception:return []
def pptr(v):
 if isinstance(v,dict) and "m_FileID" in v and "m_PathID" in v:
  try:return int(v["m_FileID"]),int(v["m_PathID"])
  except Exception:return None
 return None
def walk_paths(v,path="$",depth=0):
 out=[]
 if depth>20:return out
 if isinstance(v,dict):
  p=pptr(v)
  for k,x in v.items():
   if isinstance(x,str) and (x.lower().endswith(".asset") or x.lower().endswith(".mat")):
    out.append({"field_path":path+"."+str(k),"asset_path":x,"file_id":p[0] if p else None,"path_id":p[1] if p else None})
   else:out.extend(walk_paths(x,path+"."+str(k),depth+1))
 elif isinstance(v,(list,tuple)):
  for i,x in enumerate(v):out.extend(walk_paths(x,path+"["+str(i)+"]",depth+1))
 elif isinstance(v,str) and (v.lower().endswith(".asset") or v.lower().endswith(".mat")):
  out.append({"field_path":path,"asset_path":v,"file_id":None,"path_id":None})
 return out
def name_from_tree(tree):
 for k in ("m_Name","name","m_NameString"):
  v=tree.get(k) if isinstance(tree,dict) else None
  if isinstance(v,str) and v:return v
 return ""
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--search-root",required=True);ap.add_argument("--platform-csv",required=True);ap.add_argument("--bundle-hits-csv",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 import UnityPy
 version=str(getattr(UnityPy,"__version__",""))
 if version!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+version)
 out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 platform=csvread(a.platform_csv);prior=csvread(a.bundle_hits_csv)
 targets=collections.defaultdict(list);target_paths={}
 for row in platform:
  try:tree=json.loads(row.get("tree_json") or "{}")
  except Exception:continue
  pname=str(tree.get("m_Name",""))
  for config_key in ("m_DefaultConfig","m_MobileConfig"):
   cfg=tree.get(config_key) or {}
   for li,lod in enumerate(cfg.get("m_Lods") or []):
    for ri,renderer in enumerate(lod.get("m_Renderers") or []):
     mp=renderer.get("m_MeshPath") or {}
     path=mp.get("m_Path") if isinstance(mp,dict) else None
     if isinstance(path,str) and path:
      targets[("Mesh",path.lower())].append({"platformdata":pname,"config":config_key,"lod":li,"renderer":ri})
      target_paths[("Mesh",path.lower())]=path
     for mat in renderer.get("m_MaterialList") or []:
      path=mat.get("m_Path") if isinstance(mat,dict) else None
      if isinstance(path,str) and path:
       targets[("Material",path.lower())].append({"platformdata":pname,"config":config_key,"lod":li,"renderer":ri})
       target_paths[("Material",path.lower())]=path
 if not targets:raise SystemExit("NO_MESH_OR_MATERIAL_PATHS")
 bybase=collections.defaultdict(list)
 for (kind,path),uses in targets.items():
  for k in basekeys(path):bybase[(kind,k)].append((path,uses))
 root=Path(a.search_root)
 all_files=sorted(p for p in root.rglob("*.uab") if p.is_file())
 old=set()
 for r in prior:
  p=r.get("candidate_file","")
  if p:old.add(str(Path(p)))
 candidates=[]
 for p in all_files:
  if str(p) in old or any(tok in p.name.lower() for tok in TOKENS):candidates.append(p)
 candidate_set=set(candidates)
 print("MODE=READ_ONLY_PLATFORMDATA_MESH_MATERIAL_PATH_RESOLUTION_V8",flush=True)
 print("UNITYPY="+version+" UAB_TOTAL="+str(len(all_files)),flush=True)
 print("PLATFORMDATA_ROWS="+str(len(platform))+" UNIQUE_RESOURCE_PATHS="+str(len(targets))+" UNIQUE_MESH_PATHS="+str(sum(1 for k in targets if k[0]=="Mesh"))+" UNIQUE_MATERIAL_PATHS="+str(sum(1 for k in targets if k[0]=="Material")),flush=True)
 print("PRIOR_CAB_MATCH_BUNDLES="+str(len(old))+" FILENAME_FILTER_CANDIDATES="+str(len(candidates)),flush=True)
 matches=[];bundle_rows=[];container_rows=[];errors=[];class_counts=collections.Counter();parsed=0;total_objects=0
 for i,p in enumerate(sorted(candidates),1):
  try:
   env=UnityPy.load(str(p));obs=get_objects(env);parsed+=1;total_objects+=len(obs)
   counts=collections.Counter();mesh_material=0;bundle_obj=0;local_matches=0
   for ob in obs:
    typ=get_type(ob);counts[typ]+=1
    if typ=="AssetBundle":bundle_obj+=1
    if typ not in ("Mesh","Material","AssetBundle"):continue
    try:
     tree=ob.read_typetree()
     if not isinstance(tree,dict):continue
    except Exception:continue
    name=name_from_tree(tree)
    if typ in ("Mesh","Material"):
     keys=basekeys(name) if name else set()
     found=[]
     for k in keys:
      found.extend(bybase.get((typ,k),[]))
     # Also compare against the complete target filename stem.
     seen=set()
     for path,uses in found:
      if path in seen:continue
      seen.add(path);local_matches+=1
      extras={}
      if typ=="Mesh":
       vd=tree.get("m_VertexData") or {}
       extras={"vertex_count":vd.get("m_VertexCount") if isinstance(vd,dict) else None,"submesh_count":len(tree.get("m_SubMeshes") or []) if isinstance(tree.get("m_SubMeshes"),list) else None}
      elif typ=="Material":
       extras={"shader":str((tree.get("m_Shader") or {}).get("m_PathID","")) if isinstance(tree.get("m_Shader"),dict) else ""}
      matches.append({"candidate_file":str(p),"assets_file":str(getattr(getattr(ob,"assets_file",None),"name","")),"object_path_id":str(getattr(ob,"path_id","")),"class":typ,"object_name":name,"resource_path":path,"platformdata_uses_json":json.dumps(uses,ensure_ascii=False,separators=(",",":"))[:12000],"top_fields":",".join(sorted(tree.keys())),**extras})
    if typ=="AssetBundle":
     for item in walk_paths(tree.get("m_Container",tree)):
      low=item["asset_path"].lower()
      if low in {k[1] for k in target_paths}:
       container_rows.append({"candidate_file":str(p),"assets_file":str(getattr(getattr(ob,"assets_file",None),"name","")),"assetbundle_path_id":str(getattr(ob,"path_id","")),"field_path":item["field_path"],"asset_path":item["asset_path"],"file_id":item["file_id"],"path_id":item["path_id"]})
   class_counts.update(counts)
   bundle_rows.append({"candidate_file":str(p),"file_size":p.stat().st_size,"object_count":len(obs),"assetbundle_objects":bundle_obj,"mesh_objects":counts.get("Mesh",0),"material_objects":counts.get("Material",0),"texture_objects":counts.get("Texture2D",0),"sprite_objects":counts.get("Sprite",0),"matched_target_objects":local_matches,"object_classes_json":json.dumps({k:v for k,v in counts.items() if k in ("AssetBundle","Mesh","Material","Texture2D","Sprite","MonoBehaviour")},separators=(",",":"))})
   del env
   if i%100==0 or i==len(candidates):print("BUNDLE_PATH_SCAN_PROGRESS={}/{} MATCHED_OBJECTS={} ERRORS={}".format(i,len(candidates),len(matches),len(errors)),flush=True)
  except Exception as e:
   errors.append({"bundle":str(p),"detail":repr(e)})
   print("BUNDLE_PATH_SCAN_ERROR="+p.name+" :: "+repr(e),flush=True)
 csvwrite(out/"01_RESOURCE_PATH_INDEX.csv",["class","resource_path","use_count","platformdata_uses_json"],[{"class":k[0],"resource_path":v,"use_count":len(targets[k]),"platformdata_uses_json":json.dumps(targets[k],ensure_ascii=False,separators=(",",":"))[:12000]} for k,v in sorted(target_paths.items())])
 csvwrite(out/"02_MATCHED_MESH_MATERIAL_OBJECTS.csv",["candidate_file","assets_file","object_path_id","class","object_name","resource_path","platformdata_uses_json","top_fields","vertex_count","submesh_count","shader"],matches)
 csvwrite(out/"03_ASSETBUNDLE_CONTAINER_PATH_MATCHES.csv",["candidate_file","assets_file","assetbundle_path_id","field_path","asset_path","file_id","path_id"],container_rows)
 csvwrite(out/"04_CANDIDATE_BUNDLE_CLASS_SUMMARY.csv",["candidate_file","file_size","object_count","assetbundle_objects","mesh_objects","material_objects","texture_objects","sprite_objects","matched_target_objects","object_classes_json"],bundle_rows)
 csvwrite(out/"05_ERRORS.csv",["bundle","detail"],errors)
 report=["ANIIMO PLATFORMDATA MESH/MATERIAL RESOURCE PATH RESOLUTION V8","UNITYPY="+version,"UAB_TOTAL="+str(len(all_files)),"PLATFORMDATA_ROWS="+str(len(platform)),"UNIQUE_RESOURCE_PATHS="+str(len(targets)),"UNIQUE_MESH_PATHS="+str(sum(1 for k in targets if k[0]=="Mesh")),"UNIQUE_MATERIAL_PATHS="+str(sum(1 for k in targets if k[0]=="Material")),"PRIOR_CAB_MATCH_BUNDLES="+str(len(old)),"FILENAME_FILTER_CANDIDATES="+str(len(candidates)),"BUNDLES_PARSED="+str(parsed),"TOTAL_OBJECTS_ENUMERATED="+str(total_objects),"MESH_MATERIAL_OBJECT_MATCHES="+str(len(matches)),"ASSETBUNDLE_CONTAINER_PATH_MATCHES="+str(len(container_rows)),"ERROR_ROWS="+str(len(errors)),"CLASS_TOTALS="+json.dumps({k:v for k,v in class_counts.items() if k in ("AssetBundle","Mesh","Material","Texture2D","Sprite")},sort_keys=True),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","INPUT_FILES_MODIFIED=FALSE","MAX_OUTPUT_FILE_BYTES="+str(MAX_OUTPUT),"FILES:"]
 for f in sorted(out.iterdir()):
  if f.is_file():
   if f.stat().st_size>MAX_OUTPUT:raise SystemExit("OUTPUT_OVER_100MB="+f.name)
   report.append(f.name+"\t"+str(f.stat().st_size))
 (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
 for line in report:print(line,flush=True)
 print("PLATFORMDATA_PATH_RESOLUTION_V8_COMPLETE=TRUE",flush=True)
if __name__=="__main__":main()
