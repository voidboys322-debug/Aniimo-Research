$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$branchSrc='ga52-261229_192559'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G53_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA53.py'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'GLOBAL_METADATA_MISSING'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$actual=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($actual -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$actual)}
$metaActual=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($metaActual -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$metaActual)}
Write-Host 'ANIIMO GA53 COMPUTESHADER BUFFER FLOW TRACE (READ ONLY)'
Write-Host ('CAPSTONE_CHECK=')
& $py -c "import capstone;print(capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
$scanner = @'
#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,re,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
BASE=0x180000000
EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
BATCH=1000
HELPERS={
 0x18445a120:"Buffer binding helper A",
 0x18445a320:"Buffer binding helper B",
 0x18445a420:"Buffer binding helper C",
 0x18445a520:"Buffer binding helper D",
 0x184418730:"GraphicsBuffer allocator",
 0x184418470:"GraphicsBuffer/resource release",
 0x1844779d0:"GraphicsBuffer result helper",
 0x18000dc00:"Buffer copy/operation helper",
 0x180586a40:"IL2CPP method resolver",
 0x1821bf750:"World vegetation context getter",
 0x1eedb70:"ComputeShader dispatch orchestrator",
 0x1eec3c0:"Density grid orchestrator",
 0x1eeccd0:"Density-scaled grid producer"
}
API_PARTS=(
 "UnityEngine.ComputeShader::FindKernel",
 "UnityEngine.ComputeShader::SetBuffer",
 "UnityEngine.ComputeShader::SetInt",
 "UnityEngine.ComputeShader::SetFloat",
 "UnityEngine.ComputeShader::SetVector",
 "UnityEngine.ComputeShader::SetMatrix",
 "UnityEngine.ComputeShader::SetTexture",
 "UnityEngine.ComputeShader::Dispatch",
 "UnityEngine.GraphicsBuffer::",
 "UnityEngine.ComputeBuffer::",
 "UnityEngine.Graphics::"
)
_G={}
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def csvout(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def parse_pe(path):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 if m[:2]!=b"MZ":raise RuntimeError("BAD_MZ")
 pe=u32(m,0x3c)
 if m[pe:pe+4]!=b"PE\0\0" or u16(m,pe+4)!=0x8664:raise RuntimeError("BAD_PE")
 opt=pe+24
 if u16(m,opt)!=0x20b:raise RuntimeError("NOT_PE32_PLUS")
 base=u64(m,opt+24);n=u16(m,pe+6);osz=u16(m,pe+20);secs=[]
 for i in range(n):
  o=opt+osz+i*40
  secs.append({"name":bytes(m[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "va":u32(m,o+12),"vs":u32(m,o+8),"rs":u32(m,o+16),"raw":u32(m,o+20),"flags":u32(m,o+36)})
 def off(r):
  for s in secs:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
    d=r-s["va"];p=s["raw"]+d
    return p if d<s["rs"] and p<len(m) else None
  return None
 def secname(r):
  for s in secs:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):return s["name"]
  return ""
 return f,m,secs,off,secname,base
def api_string_rows(m,secs):
 rows=[];byrva={}
 for sec in secs:
  if sec["name"] not in (".rdata",".data"):continue
  start=sec["raw"];end=min(len(m),start+sec["rs"])
  block=m[start:end]
  for mt in re.finditer(rb"[\x20-\x7e]{8,}\x00",block):
   raw=mt.group()[:-1]
   if not any(k.encode("ascii") in raw for k in API_PARTS):continue
   s=raw.decode("ascii","replace")[:300]
   rv=sec["va"]+mt.start()
   byrva[rv]=s
   rows.append({"rva":hex(rv),"section":sec["name"],"length":len(raw),"signature":s})
 return rows,byrva
def init_worker(path,helper_keys,api_keys):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,helpers=set(helper_keys),apis=dict(api_keys))
def worker(batch):
 m=_G["mm"];md=_G["md"];helpers=_G["helpers"];apis=_G["apis"]
 api_hits=[];helper_hits=[];function_rows=[];windows=[];ni=0
 for st,en,fo in batch:
  insns=list(md.disasm(m[fo:fo+(en-st)],BASE+st))
  ni+=len(insns)
  ah=[];hh=[]
  for i,ins in enumerate(insns):
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    target=ins.operands[0].imm-BASE
    if target in helpers:
     hh.append((i,ins,target))
   api=None;target_rva=None
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     rv=ins.address+ins.size+op.mem.disp-BASE
     if rv in apis:api=apis[rv];target_rva=rv;break
   if api:
    ah.append((i,ins,api,target_rva))
  if not ah and not hh:continue
  methods=sorted(set(x[2].split("(",1)[0] for x in ah))
  targets=sorted(set(x[2] for x in hh))
  function_rows.append({"function":hex(st),"size":en-st,"api_refs":len(ah),
   "helper_calls":len(hh),"apis":";".join(methods),
   "helpers":";".join(hex(x) for x in targets)})
  for i,ins,api,rv in ah:
   api_hits.append({"function":hex(st),"function_size":en-st,
    "site":hex(ins.address-BASE),"string_rva":hex(rv),"api":api,
    "instruction":ins.mnemonic+" "+ins.op_str})
   lo=max(0,i-12);hi=min(len(insns),i+19)
   chunk=["\nAPI_REF function="+hex(st)+" size="+str(en-st)+
    " site="+hex(ins.address-BASE)+" api="+api]
   chunk.extend("%08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str) for x in insns[lo:hi])
   windows.append("\n".join(chunk))
  for i,ins,target in hh:
   helper_hits.append({"function":hex(st),"function_size":en-st,
    "site":hex(ins.address-BASE),"target":hex(target),"label":HELPERS[target]})
   lo=max(0,i-10);hi=min(len(insns),i+13)
   chunk=["\nHELPER_CALL function="+hex(st)+" size="+str(en-st)+
    " site="+hex(ins.address-BASE)+" target="+hex(target)+" label="+HELPERS[target]]
   chunk.extend("%08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str) for x in insns[lo:hi])
   windows.append("\n".join(chunk))
 return len(batch),ni,api_hits,helper_hits,function_rows,windows
def main():
 ap=argparse.ArgumentParser()
 for x in ("dll","meta","out"):ap.add_argument("--"+x,required=True)
 ap.add_argument("--workers",type=int,default=7)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 if not any(s["name"]==".pdata" for s in secs):raise SystemExit("PDATA_MISSING")
 strings,apis=api_string_rows(m,secs)
 pd=next(s for s in secs if s["name"]==".pdata")
 executable=[s for s in secs if s["flags"]&0x20000000]
 funcs=[]
 for p in range(pd["raw"],min(len(m),pd["raw"]+pd["rs"])-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in executable):continue
  fo=off(st);last=off(en-1)
  if fo is not None and last is not None:funcs.append((st,en,fo))
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 api_hits=[];helper_hits=[];function_rows=[];windows=[];nf=ni=0
 wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,
  initargs=(str(dll),tuple(HELPERS),apis)) as pool:
  for i,(nfun,nins,ah,hh,fr,ww) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nf+=nfun;ni+=nins;api_hits.extend(ah);helper_hits.extend(hh)
   function_rows.extend(fr);windows.extend(ww)
   if i%20==0 or i==len(batches):
    print("PROGRESS",i,"/",len(batches),"INS",ni,"API_REFS",len(api_hits),
     "HELPER_CALLS",len(helper_hits),flush=True)
 csvout(out/"01_api_refs.csv",
  ["function","function_size","site","string_rva","api","instruction"],api_hits)
 csvout(out/"02_helper_calls.csv",
  ["function","function_size","site","target","label"],helper_hits)
 csvout(out/"03_functions.csv",
  ["function","size","api_refs","helper_calls","apis","helpers"],function_rows)
 csvout(out/"04_api_strings.csv",["rva","section","length","signature"],strings)
 windows.sort()
 (out/"05_windows.txt").write_text("\n".join(windows)+"\n",encoding="utf-8")
 notes=[
 "GA53 READ-ONLY STATIC BUFFER FLOW TRACE",
 "Searches all PE exception-directory function ranges for Unity ComputeShader/GraphicsBuffer API name references and direct calls to selected buffer/allocation helpers.",
 "A RIP-relative API string reference locates a method-resolution site; the surrounding instructions are included to expose nearby indirect calls and argument setup.",
 "Direct helper calls establish native call relationships, not the semantic meaning of every buffer.",
 "GA51 identified GenerateQuadTreeLeaf resources InstanceData, BlockInstanceCount, BlockInstanceOffset, GroupInstanceOffset, InstanceBlockID and OutInstanceData.",
 "GA51 identified GenerateBlockAABB resources InstanceData, AABBResult, BlockInstanceOffset and ChunkAABB.",
 "GA52 confirmed the three ComputeShader objects coexist as members of one runtime static class.",
 "The scan does not prove that these buffers contain static grass. That requires tracing their producer/consumer data and rendering call chain.",
 "No process memory access, process writes, game-file writes, or UAB writes are performed."
 ]
 (out/"06_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 summary=[
 "ANIIMO GA53 COMPUTESHADER BUFFER FLOW TRACE (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
 "PDATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nf),
 "INSTRUCTIONS_SCANNED="+str(ni),"API_STRINGS="+str(len(strings)),
 "API_REFERENCES="+str(len(api_hits)),"API_FUNCTIONS="+str(len(set(x["function"] for x in api_hits))),
 "HELPER_CALL_REFERENCES="+str(len(helper_hits)),
 "HELPER_CALLER_FUNCTIONS="+str(len(set(x["function"] for x in helper_hits))),
 "FOCUSED_FUNCTIONS="+str(len(function_rows)),
 "COMPUTESHADER_API_REFS="+str(sum(1 for x in api_hits if "ComputeShader::" in x["api"])),
 "GRAPHICSBUFFER_API_REFS="+str(sum(1 for x in api_hits if "GraphicsBuffer::" in x["api"] or "ComputeBuffer::" in x["api"])),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE",
 "READ_ONLY=True","REPORT_FILES=7"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 for x in api_hits:
  if any(z in x["api"] for z in ("SetBuffer","Dispatch","SetData","InternalSetNativeData")):
   print("API",x["function"],x["site"],x["api"])
 for x in helper_hits:print("HELPER",x["function"],x["site"],x["target"],x["label"])
 m.close();f.close()
if __name__=="__main__":main()
'@
$enc=New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($scan,$scanner,$enc)
if((Get-Item $scan).Length -lt 9000){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --meta $meta --out $out --workers 7
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$names=@('00.txt','01_api_refs.csv','02_helper_calls.csv','03_functions.csv','04_api_strings.csv','05_windows.txt','06_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 7){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$report=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'READ_ONLY=True','GAME_FILES_MODIFIED=FALSE','PROCESS_MEMORY_WRITTEN=FALSE')){
 if($report -notmatch [regex]::Escape($v)){throw ('REPORT_VALIDATION_FAILED='+$v)}
}
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $branchSrc $repo $repoDir
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir sparse-checkout set --cone R
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$dest=Join-Path $repoDir ('R\O53_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA53 compute buffer flow trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga53-'+$tag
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
 $path='R/O53_'+$tag+'/'+$f.Name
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
Write-Host 'PROCESS_MEMORY_WRITTEN=FALSE'
Write-Host 'PROCESS_MEMORY_ACCESSED=FALSE'
Write-Host 'READ_ONLY=True'
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O53_'+$tag)
Write-Host 'GA53_COMPLETE=True'
