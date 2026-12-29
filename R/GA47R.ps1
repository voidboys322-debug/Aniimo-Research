$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$branchSrc='ga46-261229_181038'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G47_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA47.py'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'GLOBAL_METADATA_MISSING'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$actual=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($actual -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$actual)}
$metaActual=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($metaActual -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$metaActual)}
$gp=@(Get-Process -Name Aniimo -ErrorAction SilentlyContinue)
if($gp.Count -ne 1){throw ('ANIIMO_RUNNING_PROCESS_REQUIRED COUNT='+$gp.Count)}
$pidGame=[int]$gp[0].Id
Write-Host ('LIVE_PID='+$pidGame)
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
$scanner = @'
#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from collections import defaultdict
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP
BASE=0x180000000
EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
BATCH=1000
MAIN={0x1eeccd0:"Density-scaled grid builder",0x1ed9fc6:"Grass-cull-scaled grid builder"}
CALLEES={
 0x181f126f0:"Grid input resolver",0x1821bf750:"World vegetation context getter",
 0x184459ce0:"Grid resource helper",0x18445a120:"Grid data operation A",
 0x18445a320:"Grid data operation B",0x18445a520:"Grid data operation C",
 0x1844779d0:"Grid result finalizer",0x180775ef0:"Coordinate helper",
 0x1801990d0:"Resource helper",0x184418730:"Grid storage helper",
 0x1805dcb20:"Math helper A",0x1805db890:"Math helper B"
}
TARGETS={**MAIN,**CALLEES,0x25e50d0:"Register vegetation density",
 0x25e52d0:"Write vegetation density",0x25e5382:"Log vegetation density",
 0x25e2fd0:"Register grass cull distance",0x25e30c7:"Read grass cull distance",
 0x2201400:"Config singleton getter"}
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
 return f,m,secs,off,base
def open_reader(pid):
 import ctypes
 from ctypes import wintypes
 if os.name!="nt":return None,"NOT_WINDOWS",0
 k=ctypes.WinDLL("kernel32",use_last_error=True);ps=ctypes.WinDLL("psapi",use_last_error=True)
 k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];k.OpenProcess.restype=wintypes.HANDLE
 k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
 k.ReadProcessMemory.restype=wintypes.BOOL;k.CloseHandle.argtypes=[wintypes.HANDLE]
 ps.EnumProcessModulesEx.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.HMODULE),wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.DWORD]
 ps.EnumProcessModulesEx.restype=wintypes.BOOL
 ps.GetModuleBaseNameW.argtypes=[wintypes.HANDLE,wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD]
 ps.GetModuleBaseNameW.restype=wintypes.DWORD
 h=k.OpenProcess(0x0410,False,pid)
 if not h:return None,"OPEN_PROCESS_FAILED",0
 mods=(wintypes.HMODULE*2048)();needed=wintypes.DWORD()
 if not ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03):
  k.CloseHandle(h);return None,"ENUM_MODULES_FAILED",0
 base=0;count=min(2048,needed.value//ctypes.sizeof(wintypes.HMODULE))
 for mod in mods[:count]:
  name=ctypes.create_unicode_buffer(260)
  if ps.GetModuleBaseNameW(h,mod,name,260) and name.value.lower()=="gameassembly.dll":
   base=ctypes.cast(mod,ctypes.c_void_p).value if not isinstance(mod,int) else mod;break
 if not base:k.CloseHandle(h);return None,"GAMEASSEMBLY_NOT_FOUND",0
 def read(addr,n):
  buf=ctypes.create_string_buffer(n);got=ctypes.c_size_t()
  ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),buf,n,ctypes.byref(got))
  return buf.raw[:got.value] if ok and got.value==n else None
 def close():k.CloseHandle(h)
 return (read,close),"READ_ONLY_OPEN",base
def init_worker(path,targets,slots):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,targets=set(targets),slots=set(slots))
def worker(batch):
 m=_G["mm"];md=_G["md"];targets=_G["targets"];slots=_G["slots"]
 calls=[];refs=[];ni=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   ni+=1
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in targets:calls.append({"function":st,"site":ins.address-BASE,"target":t,"mnemonic":ins.mnemonic})
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     slot=ins.address+ins.size+op.mem.disp-BASE
     if slot in slots:refs.append({"function":st,"site":ins.address-BASE,"slot":slot,"op":ins.op_str})
 return len(batch),ni,calls,refs
def textat(m,o):
 if o is None:return ""
 b=m[o:o+96].split(b"\0",1)[0]
 if len(b)>=4 and all(32<=x<127 for x in b):return b.decode("ascii","replace")
 return ""
def main():
 ap=argparse.ArgumentParser()
 for x in ("dll","meta","out"):ap.add_argument("--"+x,required=True)
 ap.add_argument("--pid",type=int,required=True);ap.add_argument("--workers",type=int,default=7)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 reader,status,live_base=open_reader(a.pid)
 if not reader:raise SystemExit("LIVE_PROCESS_OPEN_FAILED="+status)
 if reader[0](live_base,2)!=b"MZ":raise SystemExit("LIVE_GAMEASSEMBLY_HEADER_MISMATCH")
 # Locate static slots that hold exact target method addresses.
 va_to_name={BASE+r:n for r,n in TARGETS.items()};slots=[]
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  start=(sec["raw"]+7)//8*8;end=min(len(m),sec["raw"]+sec["rs"])
  for p in range(start,end-7,8):
   v=u64(m,p)
   if v in va_to_name:
    slots.append({"section":sec["name"],"slot":sec["va"]+(p-sec["raw"]),
      "target":v-BASE,"label":va_to_name[v]})
 slotmap={x["slot"]:x for x in slots}
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 ex=[s for s in secs if s["flags"]&0x20000000]
 if not pd:raise SystemExit("PDATA_MISSING")
 funcs=[]
 for p in range(pd["raw"],pd["raw"]+pd["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in ex):continue
  fo=off(st);last=off(en-1)
  if fo is not None and last is not None:funcs.append((st,en,fo))
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 calls=[];refs=[];nf=ni=0;wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,initargs=(str(dll),tuple(TARGETS),tuple(slotmap))) as pool:
  for i,(nfun,nins,cc,rr) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nf+=nfun;ni+=nins;calls.extend(cc);refs.extend(rr)
   if i%20==0 or i==len(batches):print("PROGRESS",i,"/",len(batches),"INS",ni,"CALLS",len(calls),"PTR_XREFS",len(refs),flush=True)
 fmap={st:(en,fo) for st,en,fo in funcs}
 bytarget=defaultdict(list)
 for x in calls:bytarget[x["target"]].append(x)
 maincall=[x for x in calls if x["target"] in MAIN]
 callrows=[]
 for x in calls:
  callrows.append({"function":hex(x["function"]),"site":hex(x["site"]),"target":hex(x["target"]),
   "label":TARGETS[x["target"]],"mnemonic":x["mnemonic"]})
 ptrrows=[{"function":hex(x["function"]),"site":hex(x["site"]),"slot":hex(x["slot"]),
  "target":hex(slotmap[x["slot"]]["target"]),"label":slotmap[x["slot"]]["label"],"op":x["op"]} for x in refs]
 # Add immediate callees from the two density consumers.
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 callee_rows=[];const_rows=[]
 for st in MAIN:
  en,fo=fmap[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t>=0:callee_rows.append({"caller":hex(st),"site":hex(ins.address-BASE),"callee":hex(t),"description":TARGETS.get(t,"unclassified")})
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     rv=ins.address+ins.size+op.mem.disp-BASE;po=off(rv)
     if po is None:continue
     q=u64(m,po) if po+8<=len(m) else 0
     fl=struct.unpack_from("<f",m,po)[0] if po+4<=len(m) else 0.0
     desc=""; 
     if BASE<=q<BASE+0x80000000:
      stxt=textat(m,off(q-BASE))
      desc="PTR="+hex(q-BASE)+((" STR="+stxt) if stxt else "")
     elif textat(m,po):desc="STR="+textat(m,po)
     elif abs(fl)<1e10:desc="FLOAT="+repr(fl)
     const_rows.append({"function":hex(st),"site":hex(ins.address-BASE),"target_rva":hex(rv),
      "op":ins.op_str,"decoded":desc or ("QWORD="+hex(q))})
 focusset={*MAIN.keys()}
 for x in maincall:focusset.add(x["function"])
 # Add pointer-slot owners to the focus only when slot targets one of the density/grid methods.
 for x in refs:
  if slotmap[x["slot"]]["target"] in MAIN:focusset.add(x["function"])
 focus=[]
 for st in sorted(focusset):
  if st not in fmap:continue
  en,fo=fmap[st];il=list(md.disasm(m[fo:fo+en-st],BASE+st))
  focus.extend(["\n"+"="*80+"\nFUNCTION="+hex(st)+" SIZE="+str(en-st)])
  if len(il)>1600:il=il[:1600];focus.append("BODY_TRUNCATED=TRUE")
  for ins in il:focus.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 csvout(out/"01_target_callers.csv",["function","site","target","label","mnemonic"],callrows)
 csvout(out/"02_target_pointer_xrefs.csv",["function","site","slot","target","label","op"],ptrrows)
 csvout(out/"03_density_consumer_callees.csv",["caller","site","callee","description"],callee_rows)
 csvout(out/"04_density_consumer_constants.csv",["function","site","target_rva","op","decoded"],const_rows)
 (out/"05_focus.txt").write_text("\n".join(focus)+"\n",encoding="utf-8")
 (out/"06_interpretation.txt").write_text(
 "This read-only scan maps direct callers and static pointer references to the two functions that consume density/cull config values, then records the direct callees and RIP-relative constants of those functions.\n"
 "A caller or static pointer reference is not proof that it executes in a particular scene. The density consumer uses +0x190 in a scale/grid calculation; the identity of the generated grid must be determined from its callers and data flow.\n"
 "No process memory writes or game-file modifications were performed.\n",encoding="utf-8")
 summary=[
 "ANIIMO GA47 DENSITY GRID BUILDER CALLER / DATA MAP (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nf),
 "INSTRUCTIONS_SCANNED="+str(ni),"DIRECT_CALL_REFS="+str(len(calls)),
 "DENSITY_BUILDER_CALLERS="+str(sum(1 for x in maincall if x["target"]==0x1eeccd0)),
 "GRASS_CULL_BUILDER_CALLERS="+str(sum(1 for x in maincall if x["target"]==0x1ed9fc6)),
 "STATIC_METHOD_POINTER_SLOTS="+str(len(slots)),"POINTER_SLOT_XREFS="+str(len(refs)),
 "FOCUS_FUNCTIONS="+str(len(focusset)),"PID="+str(a.pid),"LIVE_STATUS="+status,
 "LIVE_GAMEASSEMBLY_BASE=0x%X"%live_base,"PROCESS_MEMORY_ACCESSED=True",
 "PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=7"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 for x in maincall:print("MAIN_CALLER",hex(x["function"]),hex(x["site"]),hex(x["target"]))
 reader[1]();m.close();f.close()
if __name__=="__main__":main()

'@
$enc = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($scan,$scanner,$enc)
if((Get-Item $scan).Length -lt 10000){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --meta $meta --out $out --pid $pidGame --workers 7
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$names=@('00.txt','01_target_callers.csv','02_target_pointer_xrefs.csv','03_density_consumer_callees.csv','04_density_consumer_constants.csv','05_focus.txt','06_interpretation.txt')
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
$dest=Join-Path $repoDir ('R\O47_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA47 density grid caller data map'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga47-'+$tag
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
 $path='R/O47_'+$tag+'/'+$f.Name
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
Write-Host 'PROCESS_MEMORY_WRITTEN=FALSE'
Write-Host 'READ_ONLY=True'
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O47_'+$tag)
Write-Host 'GA47_COMPLETE=True'
