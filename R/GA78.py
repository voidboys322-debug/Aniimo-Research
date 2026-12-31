#!/usr/bin/env python3
import argparse,csv,hashlib,json,os,glob,traceback
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import UnityPy
from importlib.metadata import version as package_version

EXPECTED={
 "allshaders_cs_l_5c1dae35c80aa8e779cddece14c41dd9.uab":"a4a8946494236540f49d553e53df01aaebb518a9022c5812925d7fd456989283",
 "allshaders_cs_r_0f31810f2733bb60e95915dd855746c0.uab":"018474cbda8f739078aa1a653b8746f215b365e197266c9d7bb52e75567480bc",
 "allshaders_cs_0_50681c9c1ea5fe7f0f5b5d5b16dbbdce.uab":"2b6fc663f8b412cd318d0dfd1b247420efacd93ecb9339b0193faa15a1ac3d5a",
 "allshaders_sh_s_dcfa571b93d9614ada3b4da8ada6dda4.uab":"cbbca594d49ef2abc38d309a8cd8d1ddbf1e24e99e3f1ae4e05d5633b3c84329",
 "allshaders_sh_e_7f1119e33301f83dd203d22db4910087.uab":"ba96bb3537965ddfe0e8714ee539f4da55999037da07f9b71477f1272e8f7304",
 "allshaders_sh_d_23cf9e16467d45ad36f22bcb2b618eb3.uab":"b5f5a1d8aab41f93eb6683a9a6187fa2956efea8113aca016e7cb75d3e4285eb",
}
KEYS=("grass","foliage","vegetation","density","segment","instance","cull","leaf","compress","generate","wind","particle")
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for block in iter(lambda:f.read(1<<20),b""):h.update(block)
 return h.hexdigest()
def seqbytes(v):
 return isinstance(v,(bytes,bytearray)) or (isinstance(v,(list,tuple)) and bool(v) and all(isinstance(x,int) and 0<=x<=255 for x in v))
def get_name(v):
 if v is None:return ""
 if isinstance(v,(str,int,float,bool)):return str(v)
 return str(v)[:180]
def collect_kernels(node,path="$",inherited="",out=None):
 if out is None:out=[]
 if isinstance(node,dict):
  name=get_name(node.get("name") or node.get("m_Name")) or inherited
  if "code" in node:
   code=node.get("code")
   out.append({"path":path,"name":name,"code_bytes":len(code) if seqbytes(code) else -1,
    "threads":node.get("threadGroupSize"),"cbs":len(node.get("cbs") or []),
    "inputs":len(node.get("inBuffers") or []),"outputs":len(node.get("outBuffers") or []),
    "textures":len(node.get("textures") or [])})
  for k,v in node.items():collect_kernels(v,path+"."+str(k),name,out)
 elif isinstance(node,(list,tuple)):
  for i,v in enumerate(node):collect_kernels(v,"{}[{}]".format(path,i),inherited,out)
 return out
def collect_cbs(node,path="$",out=None):
 if out is None:out=[]
 if isinstance(node,dict):
  if "byteSize" in node and "params" in node:
   out.append({"path":path,"name":get_name(node.get("name")),"bytes":node.get("byteSize"),"params":node.get("params") or []})
  for k,v in node.items():collect_cbs(v,path+"."+str(k),out)
 elif isinstance(node,(list,tuple)):
  for i,v in enumerate(node):collect_cbs(v,"{}[{}]".format(path,i),out)
 return out
def collect_props(node,path="$",out=None):
 if out is None:out=[]
 if isinstance(node,dict):
  props=node.get("m_Props")
  if isinstance(props,list):
   for p in props:
    if isinstance(p,dict):
     out.append({"path":path+".m_Props","name":p.get("m_Name"),
      "description":p.get("m_Description"),"type":p.get("m_Type"),
      "default":[p.get("m_DefValue_0_"),p.get("m_DefValue_1_"),p.get("m_DefValue_2_"),p.get("m_DefValue_3_")]})
  for k,v in node.items():collect_props(v,path+"."+str(k),out)
 elif isinstance(node,(list,tuple)):
  for i,v in enumerate(node):collect_props(v,"{}[{}]".format(path,i),out)
 return out
def contains_key(s):
 z=str(s).lower()
 return any(k in z for k in KEYS)
def parse_bundle(path):
 bundle=os.path.basename(path)
 result={"bundle":bundle,"size":os.path.getsize(path),"sha256":sha(path),
  "expected_sha256":EXPECTED.get(bundle,""),"hash_match":"",
  "compute":[],"shaders":[],"objects":0,"errors":[]}
 if bundle in EXPECTED:result["hash_match"]=str(result["sha256"]==EXPECTED[bundle]).upper()
 try:
  env=UnityPy.load(path)
  objs=list(env.objects);result["objects"]=len(objs)
  for obj in objs:
   typ=getattr(obj.type,"name",str(obj.type))
   if typ not in ("ComputeShader","Shader"):continue
   try:
    name=obj.peek_name() or ""
   except Exception:name=""
   try:tree=obj.parse_as_dict()
   except Exception as e:
    result["errors"].append("OBJECT_PARSE "+typ+" "+str(obj.path_id)+" "+repr(e)[:240]);continue
   if typ=="ComputeShader":
    kernels=collect_kernels(tree)
    if not name:
     for k in ("m_Name","name"):
      if isinstance(tree,dict) and tree.get(k):name=get_name(tree.get(k));break
    cbs=collect_cbs(tree)
    kernel_names=[x["name"] for x in kernels if x["name"]]
    params=[]
    for cb in cbs:
     for p in cb["params"]:
      if isinstance(p,dict):
       pn=get_name(p.get("name") or p.get("m_Name"))
       if pn:params.append(pn)
    if name or kernels:
     result["compute"].append({"path_id":str(obj.path_id),"name":name,"kernels":kernel_names,
      "kernel_info":kernels,"constant_buffers":cbs,"parameter_names":sorted(set(params))})
   elif typ=="Shader":
    props=collect_props(tree)
    if not name:
     for k in ("m_Name","name"):
      if isinstance(tree,dict) and tree.get(k):name=get_name(tree.get(k));break
    names=[get_name(x["name"]) for x in props if x.get("name")]
    if name or props:
     result["shaders"].append({"path_id":str(obj.path_id),"name":name,"properties":props,
      "property_names":names})
 except Exception as e:
  result["errors"].append("BUNDLE_LOAD "+repr(e)[:500])
 return result
def writecsv(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--uab-root",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);root=Path(a.uab_root);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 dh=sha(dll);mh=sha(meta)
 if dh!="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936":raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+dh)
 if mh!="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5":raise SystemExit("METADATA_HASH_CHANGED="+mh)
 if not root.is_dir():raise SystemExit("UAB_ROOT_MISSING="+str(root))
 paths=sorted(glob.glob(str(root/"allshaders_cs_*.uab"))+glob.glob(str(root/"allshaders_sh_*.uab")))
 if not paths:raise SystemExit("SHADER_BUNDLES_NOT_FOUND")
 files_over=[os.path.basename(x) for x in paths if os.path.getsize(x)>100_000_000]
 if files_over:raise SystemExit("BUNDLE_OVER_100MB="+",".join(files_over[:10]))
 results=[]
 with ThreadPoolExecutor(max_workers=3) as ex:
  fut={ex.submit(parse_bundle,p):p for p in paths}
  for f in as_completed(fut):
   try:results.append(f.result())
   except Exception as e:results.append({"bundle":os.path.basename(fut[f]),"size":0,"sha256":"",
    "expected_sha256":EXPECTED.get(os.path.basename(fut[f]),""),"hash_match":"",
    "compute":[],"shaders":[],"objects":0,"errors":[repr(e)]})
 results.sort(key=lambda x:x["bundle"])
 hashes=[];computes=[];shaders=[];details=[];errs=[]
 for r in results:
  hashes.append({"bundle":r["bundle"],"size":r["size"],"sha256":r["sha256"],
   "expected_sha256":r["expected_sha256"],"hash_match":r["hash_match"],
   "objects":r["objects"],"compute_objects":len(r["compute"]),
   "shader_objects":len(r["shaders"]),"errors":len(r["errors"])})
  for obj in r["compute"]:
   allk=" | ".join(obj["kernels"])
   allp=" | ".join(obj["parameter_names"])
   candidate=contains_key(obj["name"]) or contains_key(allk) or contains_key(allp)
   computes.append({"bundle":r["bundle"],"bundle_sha256":r["sha256"],
    "path_id":obj["path_id"],"name":obj["name"],"kernel_count":len(obj["kernels"]),
    "kernel_names":allk,"parameter_names":allp,"candidate":str(candidate).upper()})
   if candidate:
    details.append("COMPUTE BUNDLE="+r["bundle"]+" SHA256="+r["sha256"]+
     " PATH_ID="+obj["path_id"]+" NAME="+obj["name"])
    for k in obj["kernel_info"]:
     details.append("  KERNEL="+k["name"]+" THREADS="+str(k["threads"])+" CODE_BYTES="+str(k["code_bytes"]))
    for cb in obj["constant_buffers"]:
     details.append("  CB="+cb["name"]+" BYTES="+str(cb["bytes"]))
     for p in cb["params"]:
      if isinstance(p,dict):
       details.append("    PARAM="+get_name(p.get("name") or p.get("m_Name"))+
        " OFFSET="+str(p.get("offset"))+" TYPE="+str(p.get("type")))
  for obj in r["shaders"]:
   for p in obj["properties"]:
    pname=get_name(p.get("name"))
    if pname:
     shaders.append({"bundle":r["bundle"],"bundle_sha256":r["sha256"],
      "path_id":obj["path_id"],"shader_name":obj["name"],"property_name":pname,
      "description":p.get("description") or "","type":p.get("type")})
     if contains_key(pname) or contains_key(obj["name"]):
      details.append("SHADER BUNDLE="+r["bundle"]+" PATH_ID="+obj["path_id"]+
       " NAME="+obj["name"]+" PROPERTY="+pname+" DESC="+str(p.get("description") or ""))
  for e in r["errors"]:errs.append(r["bundle"]+": "+e)
 writecsv(out/"01_bundle_hashes.csv",["bundle","size","sha256","expected_sha256","hash_match","objects","compute_objects","shader_objects","errors"],hashes)
 writecsv(out/"02_compute_catalog.csv",["bundle","bundle_sha256","path_id","name","kernel_count","kernel_names","parameter_names","candidate"],computes)
 writecsv(out/"03_shader_properties.csv",["bundle","bundle_sha256","path_id","shader_name","property_name","description","type"],shaders)
 (out/"04_reflection_candidates.txt").write_text("\n".join(details)+"\n",encoding="utf-8")
 (out/"05_errors.txt").write_text("\n".join(errs)+"\n",encoding="utf-8")
 match=[x for x in hashes if x["expected_sha256"] and x["hash_match"]=="TRUE"]
 mis=[x for x in hashes if x["expected_sha256"] and x["hash_match"]=="FALSE"]
 summary=[
  "ANIIMO GA78 SHADER BUNDLE / KERNEL REFLECTION CROSSCHECK (READ ONLY)",
  "GAMEASSEMBLY_SHA256="+dh,"METADATA_SHA256="+mh,
  "UNITYPY_VERSION="+package_version("UnityPy"),
  "UAB_ROOT="+str(root),"SHADER_BUNDLES_SCANNED="+str(len(paths)),
  "BUNDLES_WITH_EXPECTED_HASH="+str(len(match)+len(mis)),
  "EXPECTED_HASH_MATCHES="+str(len(match)),"EXPECTED_HASH_MISMATCHES="+str(len(mis)),
  "TOTAL_ASSET_OBJECTS="+str(sum(x["objects"] for x in results)),
  "COMPUTE_SHADER_OBJECTS="+str(len(computes)),
  "SHADER_PROPERTY_ROWS="+str(len(shaders)),
  "REFLECTION_CANDIDATE_LINES="+str(len(details)),
  "BUNDLE_LOAD_ERRORS="+str(len(errs)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=6"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary))
 print("\n===== EXPECTED BUNDLE HASH CHECKS =====")
 for x in hashes:
  if x["expected_sha256"]:print(x["bundle"],"MATCH="+x["hash_match"],"SHA256="+x["sha256"])
 print("\n===== COMPUTE CANDIDATES =====")
 for x in computes:
  if x["candidate"]=="TRUE":print(x["bundle"],x["name"],"KERNELS="+str(x["kernel_count"]),"|".join(x["kernel_names"]))
 print("\n===== GRASS / FOLIAGE SHADER PROPERTIES =====")
 for x in shaders:
  if contains_key(x["property_name"]) or contains_key(x["shader_name"]):
   print(x["shader_name"],x["property_name"],x["description"])
if __name__=="__main__":main()
