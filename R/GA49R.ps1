$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$branchSrc='ga48-261229_183044'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G49_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA49.py'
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
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
$scanner = @'
#!/usr/bin/env python3
import argparse,csv,ctypes,hashlib,os,struct
from pathlib import Path
from ctypes import wintypes
EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
BASE_RVA_SLOTS=[
 (0x1eedd07,0x70120b0,"K01"),
 (0x1eedd64,0x70120c0,"K02"),
 (0x1eed dc1,0x7012090,"K03"),
 (0x1eede1e,0x70120a0,"K04"),
 (0x1eede7b,0x7012070,"K05"),
 (0x1eedf5f,0x7012080,"K06"),
 (0x1eedfbc,0x7012050,"K07"),
 (0x1eee0f5,0x7012060,"K08")
]
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def main():
 ap=argparse.ArgumentParser()
 for x in ("dll","meta","out"):ap.add_argument("--"+x,required=True)
 ap.add_argument("--pid",type=int,required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 if os.name!="nt":raise SystemExit("WINDOWS_REQUIRED")
 k=ctypes.WinDLL("kernel32",use_last_error=True);ps=ctypes.WinDLL("psapi",use_last_error=True)
 k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];k.OpenProcess.restype=wintypes.HANDLE
 k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
 k.ReadProcessMemory.restype=wintypes.BOOL;k.CloseHandle.argtypes=[wintypes.HANDLE]
 ps.EnumProcessModulesEx.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.HMODULE),wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.DWORD]
 ps.EnumProcessModulesEx.restype=wintypes.BOOL
 ps.GetModuleBaseNameW.argtypes=[wintypes.HANDLE,wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD]
 ps.GetModuleBaseNameW.restype=wintypes.DWORD
 h=k.OpenProcess(0x0410,False,a.pid)
 if not h:raise SystemExit("OPEN_PROCESS_FAILED="+str(ctypes.get_last_error()))
 mods=(wintypes.HMODULE*2048)();needed=wintypes.DWORD()
 if not ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03):
  k.CloseHandle(h);raise SystemExit("ENUM_MODULES_FAILED")
 base=0;count=min(2048,needed.value//ctypes.sizeof(wintypes.HMODULE))
 for mod in mods[:count]:
  name=ctypes.create_unicode_buffer(260)
  if ps.GetModuleBaseNameW(h,mod,name,260) and name.value.lower()=="gameassembly.dll":
   base=ctypes.cast(mod,ctypes.c_void_p).value if not isinstance(mod,int) else mod;break
 if not base:k.CloseHandle(h);raise SystemExit("GAMEASSEMBLY_NOT_FOUND")
 def read(addr,n):
  buf=ctypes.create_string_buffer(n);got=ctypes.c_size_t()
  ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),buf,n,ctypes.byref(got))
  if not ok or got.value!=n:return None
  return buf.raw[:got.value]
 if read(base,2)!=b"MZ":k.CloseHandle(h);raise SystemExit("LIVE_MODULE_HEADER_MISMATCH")
 rows=[];rawlines=[]
 for site,slot,label in BASE_RVA_SLOTS:
  slotva=base+slot;raw=read(slotva,8)
  if raw is None:
   rows.append({"kernel":label,"findkernel_site":hex(site),"slot_rva":hex(slot),"slot_va":hex(slotva),"object_ptr":"","length":"","text":"","status":"SLOT_READ_FAILED","raw_hex":""})
   continue
  ptr=struct.unpack("<Q",raw)[0]
  status="NULL_POINTER";length="";value="";hexdata=""
  if ptr:
   if ptr<0x10000 or ptr>0x00007fffffffffff:
    status="POINTER_OUT_OF_USER_RANGE"
   else:
    obj=read(ptr,0x100)
    if obj is None:
     status="OBJECT_READ_FAILED"
    else:
     hexdata=obj[:64].hex()
     candidates=[]
     for lo,co in ((0x10,0x14),(0x18,0x1c),(0x08,0x0c)):
      if len(obj)>=co:
       n=struct.unpack_from("<i",obj,lo)[0]
       if 0<=n<=96 and co+n*2<=len(obj):
        b=obj[co:co+n*2]
        try:
         txt=b.decode("utf-16le")
         printable=sum(1 for c in txt if c.isprintable())
         score=printable/max(1,len(txt))
         candidates.append((score,n,txt,lo,co))
        except Exception:pass
     candidates.sort(reverse=True)
     if candidates and candidates[0][0]>=0.85:
      score,n,txt,lo,co=candidates[0];length=n;value=txt
      status="IL2CPP_STRING_CANDIDATE" if lo==0x10 and co==0x14 else "ALT_LAYOUT_STRING_CANDIDATE"
     else:
      status="OBJECT_LAYOUT_UNCONFIRMED"
  rows.append({"kernel":label,"findkernel_site":hex(site),"slot_rva":hex(slot),"slot_va":hex(slotva),
   "object_ptr":hex(ptr) if ptr else "0","length":length,"text":value,"status":status,"raw_hex":hexdata})
  rawlines.append("KERNEL="+label+" FINDKERNEL_SITE="+hex(site)+" SLOT_RVA="+hex(slot)+
   " SLOT_VA="+hex(slotva)+" PTR="+(hex(ptr) if ptr else "0")+" STATUS="+status+
   " LENGTH="+str(length)+" TEXT="+repr(value)+" RAW="+hexdata)
 k.CloseHandle(h)
 csvout(out/"01_kernel_slots.csv",["kernel","findkernel_site","slot_rva","slot_va","object_ptr","length","text","status","raw_hex"],rows)
 (out/"02_objects.txt").write_text("\n".join(rawlines)+"\n",encoding="utf-8")
 valid=sum(1 for x in rows if x["status"] in ("IL2CPP_STRING_CANDIDATE","ALT_LAYOUT_STRING_CANDIDATE"))
 distinct=len(set(x["text"] for x in rows if x["text"]))
 summary=[
 "ANIIMO GA49 LIVE COMPUTE KERNEL NAME PROBE (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
 "LIVE_PID="+str(a.pid),"LIVE_GAMEASSEMBLY_BASE=0x%X"%base,
 "TARGET_SLOTS="+str(len(rows)),"VALID_STRING_CANDIDATES="+str(valid),
 "DISTINCT_NONEMPTY_NAMES="+str(distinct),
 "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=3"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 for row in rows:print("KERNEL_SLOT",row["kernel"],row["slot_rva"],row["object_ptr"],row["status"],repr(row["text"]))
if __name__=="__main__":main()
'@
$scanner=$scanner.Replace('0x1eed dc1','0x1eeddc1')
$enc=New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($scan,$scanner,$enc)
if((Get-Item $scan).Length -lt 5000){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --meta $meta --out $out --pid $pidGame
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$names=@('00.txt','01_kernel_slots.csv','02_objects.txt')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 3){throw ('REPORT_COUNT='+$files.Count)}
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
$dest=Join-Path $repoDir ('R\O49_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA49 live compute kernel name probe'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga49-'+$tag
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
 $path='R/O49_'+$tag+'/'+$f.Name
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
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O49_'+$tag)
Write-Host 'GA49_COMPLETE=True'
