$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$branchSrc='ga56-density-buffer-callers'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G56C_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA56C.py'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'GLOBAL_METADATA_MISSING'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$actual=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($actual -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$actual)}
$metaActual=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($metaActual -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$metaActual)}
Write-Host 'ANIIMO GA56 DENSITY/BUFFER CALLER TRACE (READ ONLY)'
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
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
# These are RVAs (VA minus PE image base), not absolute VAs.
TARGETS={
 0x445a120:"ComputeShader SetTexture wrapper",
 0x445a320:"ComputeShader Internal_SetGraphicsBuffer wrapper",
 0x445a420:"ComputeShader SetConstantGraphicsBuffer wrapper",
 0x445a520:"ComputeShader Dispatch wrapper",
 0x4418730:"GraphicsBuffer initialization wrapper candidate",
 0x4418470:"GraphicsBuffer DestroyBuffer wrapper",
 0x44779d0:"AsyncGPUReadback GraphicsBuffer wrapper",
 0x56dd20:"Native resource allocator",
 0x586a40:"IL2CPP method resolver",
 0x1eedb70:"ComputeShader dispatch orchestrator",
 0x1eec3c0:"Density grid orchestrator",
 0x1eeccd0:"Density-scaled grid producer"
}
KEYWORDS=("computeshader","computebuffer","graphicsbuffer","setbuffer","bindbuffer",
 "bufferdata","instance data","instancedata","aabb","blockinstance","outinstancedata",
 "chunk","quadtree","vegetation","foliage","grass","cull","dispatch","kernel")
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
def collect_strings(m,secs):
 rows=[];mapping={}
 for sec in secs:
  if sec["name"] not in (".rdata",".data"):continue
  start=sec["raw"];end=min(len(m),start+sec["rs"]);block=m[start:end]
  for mt in re.finditer(rb"[\x20-\x7e]{5,}\x00",block):
   raw=mt.group()[:-1]
   low=raw.lower()
   if not any(k.encode() in low for k in KEYWORDS):continue
   val=raw.decode("ascii","replace")[:320];rv=sec["va"]+mt.start()
   mapping[rv]=val
   rows.append({"rva":hex(rv),"section":sec["name"],"length":len(raw),"text":val})
 return rows,mapping
def init_worker(path,targets):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,targets=set(targets))
def worker(batch):
 m=_G["mm"];md=_G["md"];targets=_G["targets"]
 callers=[];ni=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   ni+=1
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    rv=ins.operands[0].imm-BASE
    if rv in targets:
     callers.append({"caller":st,"site":ins.address-BASE,"target":rv})
 return len(batch),ni,callers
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
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 exe=[s for s in secs if s["flags"]&0x20000000]
 if not pd:raise SystemExit("PDATA_MISSING")
 funcs=[]
 for p in range(pd["raw"],min(len(m),pd["raw"]+pd["rs"])-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in exe):continue
  fo=off(st);last=off(en-1)
  if fo is not None and last is not None:funcs.append((st,en,fo))
 bystart={st:(en,fo) for st,en,fo in funcs}
 strings,stringmap=collect_strings(m,secs)
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 calls=[];nf=ni=0;wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,
  initargs=(str(dll),tuple(TARGETS))) as pool:
  for i,(nfun,nins,rows) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nf+=nfun;ni+=nins;calls.extend(rows)
   if i%20==0 or i==len(batches):
    print("PROGRESS",i,"/",len(batches),"INS",ni,"HELPER_CALLS",len(calls),flush=True)
 callrows=[]
 for x in calls:
  callrows.append({"caller":hex(x["caller"]),"site":hex(x["site"]),
   "target_rva":hex(x["target"]),"target_va":hex(BASE+x["target"]),
   "target_label":TARGETS[x["target"]]})
 csvout(out/"02_helper_callers.csv",["caller","site","target_rva","target_va","target_label"],callrows)
 helperrows=[];datarefs=[];dis=[];missing=[]
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 for target,label in TARGETS.items():
  if target not in bystart:
   missing.append({"target_rva":hex(target),"label":label,"status":"FUNCTION_START_NOT_FOUND"})
   continue
  en,fo=bystart[target];size=en-target
  helperrows.append({"target_rva":hex(target),"target_va":hex(BASE+target),
   "label":label,"size":size,"section":secname(target),"caller_refs":sum(1 for x in calls if x["target"]==target),
   "caller_functions":len(set(x["caller"] for x in calls if x["target"]==target))})
  insns=list(md.disasm(m[fo:fo+size],BASE+target))
  dis.append("\n"+"="*90+"\nFUNCTION_RVA="+hex(target)+" VA="+hex(BASE+target)+
   " LABEL="+label+" SIZE="+str(size)+" INSTRUCTIONS="+str(len(insns)))
  for ins in insns:
   dis.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
   if ins.mnemonic=="call":
    typ="INDIRECT";tgt=""
    if ins.operands and ins.operands[0].type==X86_OP_IMM:
     typ="DIRECT";tgt=hex(ins.operands[0].imm-BASE)
    datarefs.append({"function":hex(target),"site":hex(ins.address-BASE),
     "kind":"CALL_"+typ,"target":tgt,"detail":ins.op_str})
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    rv=ins.address+ins.size+op.mem.disp-BASE
    txt=stringmap.get(rv,"")
    po=off(rv);q=u64(m,po) if po is not None and po+8<=len(m) else 0
    if not txt and BASE<=q<BASE+0x80000000:
     txt=stringmap.get(q-BASE,"")
    if txt or secname(rv) in (".data",".rdata"):
     datarefs.append({"function":hex(target),"site":hex(ins.address-BASE),
      "kind":"RIP_DATA","target":hex(rv),"detail":txt if txt else "QWORD="+hex(q)})
 api_targets={0x445a120,0x445a320,0x445a420,0x445a520}
 focus_callers=sorted(set(x["caller"] for x in calls if x["target"] in api_targets) |
  {0x1eedb70,0x1eec3c0,0x1eeccd0})
 focusrefs=[];focusdis=[];focusindex=[]
 for fn in focus_callers:
  if fn not in bystart:continue
  en,fo=bystart[fn];size=en-fn
  insns=list(md.disasm(m[fo:fo+size],BASE+fn))
  used=sorted(set(hex(x["target"]) for x in calls if x["caller"]==fn and x["target"] in api_targets))
  focusindex.append({"function":hex(fn),"size":size,"instructions":len(insns),"api_wrappers":";".join(used)})
  focusdis.append("\n"+"="*90+"\nFUNCTION_RVA="+hex(fn)+" VA="+hex(BASE+fn)+" SIZE="+str(size)+" INSTRUCTIONS="+str(len(insns))+" API_WRAPPERS="+(",".join(used)))
  for ins in insns:
   focusdis.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
   if ins.mnemonic=="call":
    typ="INDIRECT";tgt=""
    if ins.operands and ins.operands[0].type==X86_OP_IMM:typ="DIRECT";tgt=hex(ins.operands[0].imm-BASE)
    focusrefs.append({"function":hex(fn),"site":hex(ins.address-BASE),"kind":"CALL_"+typ,"target":tgt,"detail":ins.op_str})
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    rv=ins.address+ins.size+op.mem.disp-BASE
    txt=stringmap.get(rv,"")
    po=off(rv);q=u64(m,po) if po is not None and po+8<=len(m) else 0
    if not txt and BASE<=q<BASE+0x80000000:txt=stringmap.get(q-BASE,"")
    if txt or secname(rv) in (".data",".rdata"):
     focusrefs.append({"function":hex(fn),"site":hex(ins.address-BASE),"kind":"RIP_DATA","target":hex(rv),"detail":txt if txt else "QWORD="+hex(q)})
 csvout(out/"08_focus_callers.csv",["function","site","kind","target","detail"],focusrefs)
 csvout(out/"09_focus_index.csv",["function","size","instructions","api_wrappers"],focusindex)
 (out/"10_focus_callers_disasm.txt").write_text("\n".join(focusdis)+"\n",encoding="utf-8")
 csvout(out/"01_helper_functions.csv",
  ["target_rva","target_va","label","size","section","caller_refs","caller_functions"],helperrows)
 csvout(out/"03_helper_datarefs.csv",["function","site","kind","target","detail"],datarefs)
 csvout(out/"04_matching_strings.csv",["rva","section","length","text"],strings)
 (out/"05_helper_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 csvout(out/"06_missing_targets.csv",["target_rva","label","status"],missing)
 notes=[
 "GA56 READ-ONLY DENSITY/BUFFER CALLER TRACE",
 "Uses corrected RVAs and disassembles direct callers of ComputeShader buffer/texture/dispatch wrappers plus density grid orchestrators. Records RIP-relative strings/data and direct calls. Read-only.",
 "Scans all .pdata function ranges for direct callers of the selected helper RVAs.",
 "Disassembles API wrappers and caller functions to map the density producer to concrete ComputeShader buffer bindings and dispatches.",
 "Includes density orchestrators and caller functions using SetTexture, SetGraphicsBuffer, SetConstantGraphicsBuffer and Dispatch.",
 "A helper name is descriptive only; semantics must be inferred from its actual instructions and callers.",
 "Adds full disassembly and RIP-relative string/data references for direct callers of the four ComputeShader wrappers.",
  "Adds a caller index and full caller disassembly; API wrapper identities come from Unity method strings.",
  "No process memory access, process writes, game-file writes, or UAB writes are performed."
 ]
 (out/"07_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 summary=[
 "ANIIMO GA56 DENSITY/BUFFER CALLER TRACE (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
 "PDATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nf),
 "INSTRUCTIONS_SCANNED="+str(ni),"TARGET_HELPERS="+str(len(TARGETS)),
 "HELPER_FUNCTIONS_FOUND="+str(len(helperrows)),
 "HELPER_FUNCTIONS_MISSING="+str(len(missing)),
 "HELPER_CALL_REFERENCES="+str(len(calls)),
 "HELPER_CALLER_FUNCTIONS="+str(len(set(x["caller"] for x in calls))),
 "MATCHING_STRINGS="+str(len(strings)),
 "HELPER_DATA_REFERENCES="+str(len(datarefs)),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE",
 "FOCUS_CALLER_FUNCTIONS="+str(len(focusindex)),"FOCUS_CALLER_DATAREFS="+str(len(focusrefs)),"FOCUS_CALLER_INSTRUCTIONS="+str(sum(x["instructions"] for x in focusindex)),"READ_ONLY=True","REPORT_FILES=11"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 for x in helperrows:print("HELPER",x["target_rva"],x["label"],"SIZE="+str(x["size"]),"CALLERS="+str(x["caller_refs"]))
 m.close();f.close()
if __name__=="__main__":main()
'@
$enc=New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($scan,$scanner,$enc)
$scannerBytes=(Get-Item $scan).Length
Write-Host ('SCANNER_BYTES='+$scannerBytes)
if($scannerBytes -lt 8500){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --meta $meta --out $out --workers 7
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$hfCheck=@(Import-Csv -LiteralPath (Join-Path $out '01_helper_functions.csv'))
if($hfCheck.Count -ne 12){throw ('HELPER_COUNT='+$hfCheck.Count)}
foreach($rv in @('0x445a120','0x445a320','0x445a420','0x445a520','0x4418730','0x4418470','0x44779d0')){
 if(!($hfCheck | Where-Object {$_.target_rva -eq $rv})){throw ('CRITICAL_TARGET_NOT_FOUND='+$rv)}
}
$drCheck=@(Import-Csv -LiteralPath (Join-Path $out '03_helper_datarefs.csv'))
$apiChecks=@(
 [pscustomobject]@{Rva='0x445a120';Need='SetTexture(System.Int32'},
 [pscustomobject]@{Rva='0x445a320';Need='Internal_SetGraphicsBuffer(System.Int32'},
 [pscustomobject]@{Rva='0x445a420';Need='SetConstantGraphicsBuffer(System.Int32'},
 [pscustomobject]@{Rva='0x445a520';Need='Dispatch(System.Int32'}
)
foreach($c in $apiChecks){if(!($drCheck | Where-Object {$_.function -eq $c.Rva -and $_.detail -like ('*'+$c.Need+'*')})){throw ('API_WRAPPER_UNVERIFIED='+$c.Rva)}}
Write-Host 'CRITICAL_TARGETS_VERIFIED=True'
Write-Host 'UNITY_API_WRAPPERS_VERIFIED=True'
$names=@('00.txt','01_helper_functions.csv','02_helper_callers.csv','03_helper_datarefs.csv','04_matching_strings.csv','05_helper_disasm.txt','06_missing_targets.csv','07_notes.txt','08_focus_callers.csv','09_focus_index.csv','10_focus_callers_disasm.txt')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 11){throw ('REPORT_COUNT='+$files.Count)}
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
$dest=Join-Path $repoDir ('R\O56C_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA56 density buffer caller trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga56c-'+$tag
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
 $path='R/O56C_'+$tag+'/'+$f.Name
 $lh=(& $git -C $repoDir rev-parse ('HEAD:'+($path -replace '\\','/'))).Trim()
 $rh=(& $git -C $repoDir rev-parse ('FETCH_HEAD:'+($path -replace '\\','/'))).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('REMOTE_BLOB_MISMATCH='+$f.Name)}
 $verified++
}
$reportUrl='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O56C_'+$tag
$clipParts=New-Object 'System.Collections.Generic.List[string]'
$clipParts.Add('ANIIMO GA56C - RECORTE PARA ANALISE')
$clipParts.Add('BRANCH='+$publish)
$clipParts.Add('COMMIT='+$local)
$clipParts.Add('HASH_MATCH=True')
$clipParts.Add('READBACK='+$verified)
$clipParts.Add('REPORT='+$reportUrl)
$clipParts.Add('')
$clipParts.Add('===== 00 SUMMARY =====')
$clipParts.Add((Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw).Trim())
$clipParts.Add('')
$clipParts.Add('===== 01 HELPER FUNCTIONS =====')
$hf=@(Import-Csv -LiteralPath (Join-Path $out '01_helper_functions.csv'))
if($hf.Count){$clipParts.Add((($hf | Format-Table target_rva,label,size,caller_refs,caller_functions -AutoSize | Out-String -Width 220).Trim()))}
$clipParts.Add('')
$wanted=@('0x445a320','0x445a120','0x445a420','0x445a520','0x4418730','0x4418470','0x44779d0','0x56dd20','0x1eedb70','0x1eec3c0','0x1eeccd0')
$clipParts.Add('===== 02 HELPER CALLERS (FIXED FILTER) =====')
$apiTargets=@('0x445a120','0x445a320','0x445a420','0x445a520')
$hc=@(Import-Csv -LiteralPath (Join-Path $out '02_helper_callers.csv') | Where-Object {
  $apiTargets -contains $_.target_rva
} | Select-Object -First 100)
if($hc.Count){$clipParts.Add((($hc | Format-Table caller,site,target_rva,target_label -AutoSize | Out-String -Width 220).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 06 MISSING TARGETS =====')
$missingText=Get-Content -LiteralPath (Join-Path $out '06_missing_targets.csv') -Raw
$clipParts.Add($missingText.Trim())
$clipParts.Add('')
$clipParts.Add('===== 03 HELPER DATA REFERENCES (FOCUSED) =====')
$dr=@(Import-Csv -LiteralPath (Join-Path $out '03_helper_datarefs.csv') | Where-Object {
  ($wanted -contains $_.function) -and
  ($_.kind -like 'CALL*' -or $_.detail -match '(?i)buffer|compute|instance|aabb|chunk|vegetation|grass|cull|quadtree|kernel')
} | Select-Object -First 65)
if($dr.Count){$clipParts.Add((($dr | ConvertTo-Csv -NoTypeInformation | Out-String -Width 260).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 09 FOCUS CALLER INDEX =====')
$fi=@(Import-Csv -LiteralPath (Join-Path $out '09_focus_index.csv'))
if($fi.Count){$clipParts.Add((($fi | Format-Table function,size,instructions,api_wrappers -AutoSize | Out-String -Width 220).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 08 CALLER REFERENCES =====')
$fr=@(Import-Csv -LiteralPath (Join-Path $out '08_focus_callers.csv') | Where-Object {
  $_.kind -like 'CALL*' -or $_.detail -match '(?i)ComputeShader|GraphicsBuffer|Vegetation|Foliage|Grass|AABB|Instance|Cull|Chunk'
} | Select-Object -First 150)
if($fr.Count){$clipParts.Add((($fr | ConvertTo-Csv -NoTypeInformation | Out-String -Width 260).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 10 FOCUS CALLER DISASSEMBLY =====')
$fd=Get-Content -LiteralPath (Join-Path $out '10_focus_callers_disasm.txt') -Raw
$fb=[regex]::Split($fd,'(?m)(?=^={20,}\s*$)')
$priority=@('0x1ecaf7a','0x1ecb745','0x1ecbc91','0x1ecbf65','0x1d7f3f7','0x1d7f757','0x1c523f0','0x1eeccd0','0x1eedb70','0x1eec3c0')
$fdParts=New-Object 'System.Collections.Generic.List[string]'
foreach($rv in $priority){foreach($block in $fb){if($block -match ('FUNCTION_RVA='+[regex]::Escape($rv)+'(?:\s|$)')){$body=$block.Trim();if($body.Length -gt 2200){$body=$body.Substring(0,2200)+'[TRUNCATED; FULL BLOCK IN GITHUB]'};$fdParts.Add($body);break}}}
if($fdParts.Count){$clipParts.Add(($fdParts -join [Environment]::NewLine))}
$clipParts.Add('')
$clipParts.Add('===== 04 MATCHING STRINGS (FOCUSED) =====')
$sr=@(Import-Csv -LiteralPath (Join-Path $out '04_matching_strings.csv') | Where-Object {
  $_.text -match '(?i)buffer|instance|aabb|chunk|vegetation|grass|foliage|cull|quadtree|leaf|block|group|compute'
} | Select-Object -First 55)
if($sr.Count){$clipParts.Add((($sr | ConvertTo-Csv -NoTypeInformation | Out-String -Width 260).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 05 HELPER DISASSEMBLY (PRIORITY FUNCTIONS) =====')
$disText=Get-Content -LiteralPath (Join-Path $out '05_helper_disasm.txt') -Raw
$blocks=[regex]::Split($disText,'(?m)(?=^={20,}\s*$)')
foreach($rv in $wanted){
  foreach($block in $blocks){
    if($block -match ('FUNCTION_RVA='+[regex]::Escape($rv)+'(?:\s|$)')){
      $limit=1000
      if($rv -eq '0x445a320'){$limit=5200}
      elseif($rv -eq '0x4418730'){$limit=2600}
      elseif($rv -eq '0x4418470'){$limit=1900}
      elseif($rv -eq '0x1eedb70'){$limit=4500}
      elseif($rv -eq '0x1eec3c0' -or $rv -eq '0x1eeccd0'){$limit=2600}
      $body=$block.Trim()
      if($body.Length -gt $limit){$body=$body.Substring(0,$limit)+[Environment]::NewLine+'[FUNCTION BLOCK TRUNCATED IN CLIPBOARD; FULL DISASSEMBLY IS IN THE GITHUB REPORT]'}
      $clipParts.Add($body)
      break
    }
  }
}
$clipText=$clipParts -join [Environment]::NewLine
$maxClip=30000
if($clipText.Length -gt $maxClip){
  $clipText=$clipText.Substring(0,$maxClip)+[Environment]::NewLine+'[CLIPBOARD OUTPUT CAPPED AT 30000 CHARACTERS; COMPLETE REPORTS ARE IN GITHUB]'
}
$clipFile=Join-Path $work 'GA56C_CLIPBOARD.txt'
[System.IO.File]::WriteAllText($clipFile,$clipText,(New-Object System.Text.UTF8Encoding($false)))
$clipOK=$false
try {
  Set-Clipboard -Value $clipText -ErrorAction Stop
  $check=Get-Clipboard -Raw -ErrorAction Stop
  if($null -ne $check -and $check.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$clipOK=$true}
} catch {}
if(!$clipOK){
  try {
    $clipText | & "$env:SystemRoot\System32\clip.exe"
    $check=Get-Clipboard -Raw -ErrorAction Stop
    if($null -ne $check -and $check.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$clipOK=$true}
  } catch {}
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
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O56C_'+$tag)
Write-Host ('CLIPBOARD_CHARS='+$clipText.Length)
Write-Host ('CLIPBOARD_READY='+$clipOK.ToString().ToUpperInvariant())
Write-Host ('CLIPBOARD_FILE='+$clipFile)
if(!$clipOK){Write-Warning 'Clipboard copy failed; clipboard text was saved in CLIPBOARD_FILE.'}
Write-Host 'GA56C_COMPLETE=True'
