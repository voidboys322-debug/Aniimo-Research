$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$uab=Join-Path $root 'Aniimo_Data\StreamingAssets\cvs\res\uab\win'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$branchSrc='ga50-261229_190609'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G51_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA51.py'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
foreach($p in @($dll,$meta,$uab)){if(!(Test-Path -LiteralPath $p)){throw ('PATH_MISSING='+$p)}}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$actual=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($actual -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$actual)}
$metaActual=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($metaActual -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$metaActual)}
$bundles=@(Get-ChildItem -LiteralPath $uab -File -Recurse | Where-Object {$_.Extension -ieq '.uab' -and $_.Name -match '(?i)allshaders_cs'} | Sort-Object FullName)
if($bundles.Count -lt 1){throw 'ALLSHADERS_CS_BUNDLES_NOT_FOUND'}
Write-Host ('CANDIDATE_BUNDLES='+$bundles.Count)
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
$scanner = @'
#!/usr/bin/env python3
import argparse,csv,hashlib,importlib.metadata,os,time,traceback
from concurrent.futures import ProcessPoolExecutor,as_completed
from pathlib import Path

EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
EXPECTED_UNITYPY="1.25.4"
TARGETS={
 "groupinstancecompress","calculateblockoffset","calculateblockoffset1",
 "calculateblockoffset2","sortinstancecompress","generateleafaabbcompress",
 "reduceaabbonlyreadback","clearintbufferaligned","generatequadtreeleaf"
}
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
  w.writeheader();w.writerows(rows)
def seq(v):
 if v is None:return []
 if isinstance(v,(list,tuple)):return list(v)
 try:return list(v)
 except Exception:return []
def text_name(v):
 if v is None:return ""
 if isinstance(v,str):return v
 for a in ("name","m_Name","value","_name"):
  try:
   x=getattr(v,a)
   if isinstance(x,str) and x:return x
  except Exception:pass
 try:return str(v)
 except Exception:return ""
def get(o,k,default=None):
 try:return getattr(o,k)
 except Exception:return default
def scalar(v):
 if v is None:return ""
 if isinstance(v,(str,int,float,bool)):return str(v)
 return text_name(v)
def kernel_rows(data,bundle,obj_name,path_id):
 rows=[]
 def add(k,source,variant_index="",parent_name=""):
  name=text_name(get(k,"name"))
  rows.append({"bundle":bundle,"asset_name":obj_name,"path_id":path_id,
   "kernel_name":name,"source":source,"variant_index":variant_index,
   "parent_name":parent_name,"thread_group_size":scalar(get(k,"threadGroupSize"))})
 for i,k in enumerate(seq(get(data,"kernels"))):
  add(k,"base",str(i))
 for vi,v in enumerate(seq(get(data,"variants"))):
  for pi,parent in enumerate(seq(get(v,"kernels"))):
   pn=text_name(get(parent,"name"))
   add(parent,"variant_parent",str(vi),pn)
   for ui,k in enumerate(seq(get(parent,"uniqueVariants"))):
    add(k,"unique_variant",f"{vi}:{pi}:{ui}",pn)
   for mi,pair in enumerate(seq(get(parent,"variantMap"))):
    if isinstance(pair,(tuple,list)) and len(pair)>1:
     add(pair[1],"variant_map",f"{vi}:{pi}:{mi}",pn)
  for ki,k in enumerate(seq(get(v,"kernels"))):
   if get(k,"name") is not None and not get(k,"uniqueVariants"):
    # Platform variants can hold direct kernels rather than parent wrappers.
    if not any(r["variant_index"]==str(vi) and r["kernel_name"]==text_name(get(k,"name")) for r in rows):
     add(k,"platform_kernel",f"{vi}:{ki}")
 return rows
def resource_rows(data,bundle,obj_name,path_id,hit_names):
 rows=[]
 def add(kind,owner,items):
  for i,x in enumerate(seq(items)):
   name=text_name(get(x,"name"))
   rows.append({"bundle":bundle,"asset_name":obj_name,"path_id":path_id,
    "matched_kernel":owner,"resource_kind":kind,"resource_name":name,
    "bind_point":scalar(get(x,"bindPoint")),"secondary_bind_point":scalar(get(x,"secondaryBindPoint")),
    "res_type":scalar(get(x,"resType")),"tex_dimension":scalar(get(x,"texDimension"))})
 for v in seq(get(data,"variants")):
  for parent in seq(get(v,"kernels")):
   pn=text_name(get(parent,"name"))
   kernels=seq(get(parent,"uniqueVariants"))
   for pair in seq(get(parent,"variantMap")):
    if isinstance(pair,(tuple,list)) and len(pair)>1:kernels.append(pair[1])
   for k in kernels:
    kn=text_name(get(k,"name")) or pn
    if kn.lower() in hit_names:
     add("inBuffer",kn,get(k,"inBuffers"));add("outBuffer",kn,get(k,"outBuffers"))
     add("texture",kn,get(k,"textures"));add("constantBuffer",kn,get(k,"cbs"))
 for k in seq(get(data,"kernels")):
  kn=text_name(get(k,"name"))
  if kn.lower() in hit_names:
   add("inBuffer",kn,get(k,"inBuffers"));add("outBuffer",kn,get(k,"outBuffers"))
   add("texture",kn,get(k,"textures"));add("constantBuffer",kn,get(k,"cbs"))
 for cb in seq(get(data,"constantBuffers")):
  cbname=text_name(get(cb,"name"))
  for p in seq(get(cb,"params")):
   rows.append({"bundle":bundle,"asset_name":obj_name,"path_id":path_id,
    "matched_kernel":"<shader-global>","resource_kind":"constantParam",
    "resource_name":cbname+"."+text_name(get(p,"name")),
    "bind_point":"","secondary_bind_point":"","res_type":scalar(get(p,"type")),
    "tex_dimension":"offset="+scalar(get(p,"offset"))})
 return rows
def scan_one(path_text):
 import UnityPy
 p=Path(path_text);bundle=p.name
 result={"bundle":{"bundle":bundle,"path":str(p),"size":p.stat().st_size,
  "objects":0,"compute_shaders":0,"status":"OK","error":""},
  "compute":[],"kernels":[],"resources":[],"errors":[]}
 started=time.time()
 try:
  env=UnityPy.load(str(p))
  for obj in env.objects:
   result["bundle"]["objects"]+=1
   try:typ=obj.type.name
   except Exception:typ=""
   if typ!="ComputeShader":continue
   result["bundle"]["compute_shaders"]+=1
   try:
    data=obj.parse_as_object()
    name=text_name(get(data,"m_Name")) or text_name(get(data,"name")) or text_name(obj.peek_name())
    path_id=str(get(obj,"path_id",""))
    kr=kernel_rows(data,bundle,name,path_id)
    kn=[r["kernel_name"] for r in kr if r["kernel_name"]]
    hits=sorted({n for n in kn if n.lower() in TARGETS})
    result["compute"].append({"bundle":bundle,"path":str(p),"asset_name":name,
     "path_id":path_id,"kernel_count":len(kn),"matched_kernels":";".join(hits),
     "all_kernel_names":";".join(kn)})
    result["kernels"].extend(kr)
    if hits:result["resources"].extend(resource_rows(data,bundle,name,path_id,{x.lower() for x in hits}))
   except Exception as e:
    result["errors"].append({"bundle":bundle,"stage":"parse_compute_shader",
     "path_id":str(get(obj,"path_id","")),"error":repr(e)[:500]})
 except Exception as e:
  result["bundle"]["status"]="ERROR"
  result["bundle"]["error"]=repr(e)[:700]
  result["errors"].append({"bundle":bundle,"stage":"load_bundle","path_id":"","error":repr(e)[:700]})
 result["bundle"]["elapsed_s"]=round(time.time()-started,3)
 return result
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--root",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=6)
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 a=ap.parse_args()
 out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(a.dll);ms=sha(a.meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 try:uv=importlib.metadata.version("UnityPy")
 except Exception as e:raise SystemExit("UNITYPY_NOT_INSTALLED="+repr(e))
 if uv!=EXPECTED_UNITYPY:raise SystemExit("UNITYPY_VERSION_MISMATCH="+uv)
 root=Path(a.root)
 paths=sorted(str(p) for p in root.rglob("*") if p.is_file() and p.suffix.lower()==".uab" and "allshaders_cs" in p.name.lower())
 if not paths:raise SystemExit("NO_ALLSHADERS_CS_BUNDLES")
 workers=max(1,min(a.workers,len(paths)))
 print("UNITYPY_VERSION="+uv)
 print("CANDIDATE_BUNDLES="+str(len(paths)))
 print("WORKERS="+str(workers))
 bundle_rows=[];compute_rows=[];kernel_all=[];resource_all=[];error_rows=[]
 with ProcessPoolExecutor(max_workers=workers) as ex:
  futures=[ex.submit(scan_one,p) for p in paths]
  done=0
  for f in as_completed(futures):
   r=f.result();done+=1
   bundle_rows.append(r["bundle"]);compute_rows.extend(r["compute"])
   kernel_all.extend(r["kernels"]);resource_all.extend(r["resources"])
   error_rows.extend(r["errors"])
   if done%10==0 or done==len(futures):
    print("PROGRESS="+str(done)+"/"+str(len(futures)))
 bundle_rows.sort(key=lambda x:x["bundle"])
 compute_rows.sort(key=lambda x:(x["bundle"],x["asset_name"],x["path_id"]))
 kernel_all.sort(key=lambda x:(x["bundle"],x["asset_name"],x["kernel_name"],x["source"]))
 resource_all.sort(key=lambda x:(x["bundle"],x["asset_name"],x["matched_kernel"],x["resource_kind"],x["resource_name"]))
 error_rows.sort(key=lambda x:(x["bundle"],x["stage"]))
 csvout(out/"01_bundles.csv",["bundle","path","size","objects","compute_shaders","status","error","elapsed_s"],bundle_rows)
 csvout(out/"02_compute.csv",["bundle","path","asset_name","path_id","kernel_count","matched_kernels","all_kernel_names"],compute_rows)
 csvout(out/"03_kernels.csv",["bundle","asset_name","path_id","kernel_name","source","variant_index","parent_name","thread_group_size"],kernel_all)
 csvout(out/"04_resources.csv",["bundle","asset_name","path_id","matched_kernel","resource_kind","resource_name","bind_point","secondary_bind_point","res_type","tex_dimension"],resource_all)
 csvout(out/"05_errors.csv",["bundle","stage","path_id","error"],error_rows)
 hits=[r for r in compute_rows if r["matched_kernels"]]
 hit_names=sorted({x for r in hits for x in r["matched_kernels"].split(";") if x})
 failed=sum(1 for x in bundle_rows if x["status"]!="OK")
 summary=[
 "ANIIMO GA51 SERIALIZED COMPUTESHADER BUNDLE CORRELATION (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
 "UNITYPY_VERSION="+uv,"CANDIDATE_BUNDLES="+str(len(paths)),
 "BUNDLES_OK="+str(len(bundle_rows)-failed),"BUNDLES_FAILED="+str(failed),
 "TOTAL_OBJECTS="+str(sum(x["objects"] for x in bundle_rows)),
 "COMPUTESHADER_OBJECTS="+str(len(compute_rows)),
 "KERNEL_ROWS="+str(len(kernel_all)),
 "TARGET_SHADER_MATCHES="+str(len(hits)),
 "TARGET_KERNEL_NAMES="+(";".join(hit_names) if hit_names else "NONE"),
 "RESOURCE_ROWS="+str(len(resource_all)),"PARSE_ERRORS="+str(len(error_rows)),
 "WORKERS="+str(workers),"ASSET_FILES_WRITTEN=FALSE",
 "PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE",
 "UAB_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=6"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 for r in hits:
  print("MATCH",r["bundle"],"ASSET="+r["asset_name"],"PATHID="+r["path_id"],
   "KERNELS="+r["matched_kernels"])
if __name__=="__main__":main()
'@
$enc=New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($scan,$scanner,$enc)
if((Get-Item $scan).Length -lt 10000){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --meta $meta --root $uab --out $out --workers 6
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$names=@('00.txt','01_bundles.csv','02_compute.csv','03_kernels.csv','04_resources.csv','05_errors.csv')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 6){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$report=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'READ_ONLY=True','GAME_FILES_MODIFIED=FALSE','UAB_FILES_MODIFIED=FALSE','ASSET_FILES_WRITTEN=FALSE')){
 if($report -notmatch [regex]::Escape($v)){throw ('REPORT_VALIDATION_FAILED='+$v)}
}
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $branchSrc $repo $repoDir
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir sparse-checkout set --cone R
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$dest=Join-Path $repoDir ('R\O51_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA51 serialized ComputeShader correlation'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga51-'+$tag
for($i=1;$i -le 3;$i++){
 & $git -C $repoDir -c http.version=HTTP/1.1 -c http.postBuffer=524288000 -c core.compression=0 push origin ('HEAD:refs/heads/'+$publish)
 if($LASTEXITCODE -eq 0){break}
 if($i -eq 3){throw 'PUSH_FAILED_REPORTS_RETAINED'}
}
& $git -C $repoDir fetch --depth=1 origin $publish
if($LASTEXITCODE -ne 0){throw 'REMOTE_FETCH_FAILED_REPORTS_RETAINED'}
$remote=(& $git -C $repoDir rev-parse FETCH_HEAD).Trim()
if($local -ne $remote){throw 'COMMIT_HASH_MISMATCH'}
$verified=0
foreach($f in $files){
 $path='R/O51_'+$tag+'/'+$f.Name
 $lh=(& $git -C $repoDir rev-parse ('HEAD:'+($path -replace '\\','/'))).Trim()
 $rh=(& $git -C $repoDir rev-parse ('FETCH_HEAD:'+($path -replace '\\','/'))).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('REMOTE_BLOB_MISMATCH='+$f.Name)}
 $verified++
}
Write-Host ('SOURCE_OUT='+$out)
Write-Host ('BRANCH='+$publish)
Write-Host ('LOCAL='+$local)
Write-Host ('REMOTE='+$remote)
Write-Host 'HASH_MATCH=True'
Write-Host ('FILES='+$files.Count)
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'UAB_FILES_MODIFIED=FALSE'
Write-Host 'ASSET_FILES_WRITTEN=FALSE'
Write-Host 'READ_ONLY=True'
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O51_'+$tag)
Write-Host 'GA51_COMPLETE=True'
