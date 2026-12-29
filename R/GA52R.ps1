$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$branchSrc='ga51-261229_191429'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G52_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA52.py'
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
STATIC_CLASS_RVA=0x7012190
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def validptr(p):return 0x10000<=p<=0x00007fffffffffff
def read_ascii(b):
 if not b:return ""
 z=b.split(b"\0",1)[0]
 if len(z)<5 or any(x<32 or x>126 for x in z):return ""
 try:return z.decode("ascii")
 except:return ""
def read_utf16(b):
 if not b or len(b)<10:return ""
 for i in range(0,len(b)-1,2):
  if b[i:i+2]==b"\0\0":b=b[:i];break
 if len(b)%2:b=b[:-1]
 try:
  s=b.decode("utf-16le")
  if len(s)>=5 and sum(c.isprintable() for c in s)/len(s)>=.9:return s[:240]
 except:pass
 return ""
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
 try:
  mods=(wintypes.HMODULE*2048)();needed=wintypes.DWORD()
  if not ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03):
   raise SystemExit("ENUM_MODULES_FAILED")
  base=0;count=min(2048,needed.value//ctypes.sizeof(wintypes.HMODULE))
  for mod in mods[:count]:
   name=ctypes.create_unicode_buffer(260)
   if ps.GetModuleBaseNameW(h,mod,name,260) and name.value.lower()=="gameassembly.dll":
    base=ctypes.cast(mod,ctypes.c_void_p).value if not isinstance(mod,int) else mod;break
  if not base:raise SystemExit("GAMEASSEMBLY_NOT_FOUND")
  def read(addr,n):
   if not validptr(addr) or n<1 or n>0x10000:return None
   buf=ctypes.create_string_buffer(n);got=ctypes.c_size_t()
   ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),buf,n,ctypes.byref(got))
   return buf.raw[:got.value] if ok and got.value==n else None
  def qword(addr):
   b=read(addr,8)
   return struct.unpack("<Q",b)[0] if b else 0
  def string_rows(kind,static_off,obj,native):
   rows=[]
   if not validptr(native):return rows
   block=read(native,0x500)
   if not block:return rows
   # Search aligned pointer fields inside the native object for referenced names.
   for off in range(0,min(len(block)-7,0x400),8):
    ptr=struct.unpack_from("<Q",block,off)[0]
    if not validptr(ptr):continue
    raw=read(ptr,256)
    if not raw:continue
    s=read_ascii(raw);enc="ASCII"
    if not s:s=read_utf16(raw);enc="UTF16"
    if s:
     rows.append({"static_offset":hex(static_off),"object_ptr":hex(obj),
       "native_field10":hex(native),"native_offset":hex(off),
       "candidate_ptr":hex(ptr),"encoding":enc,"text":s})
   return rows
  if read(base,2)!=b"MZ":raise SystemExit("LIVE_MODULE_HEADER_MISMATCH")
  slot=base+STATIC_CLASS_RVA
  klass=qword(slot)
  static_fields=qword(klass+0x20) if validptr(klass) else 0
  if not validptr(static_fields):raise SystemExit("STATIC_FIELDS_POINTER_INVALID")
  object_rows=[];string_all=[];static_rows=[]
  for off in range(0x10,0x180,8):
   ptr=qword(static_fields+off)
   if not validptr(ptr):
    static_rows.append({"offset":hex(off),"value":hex(ptr),"classification":"NON_POINTER_OR_NULL"})
    continue
   obclass=qword(ptr)
   monitor=qword(ptr+8)
   native=qword(ptr+0x10)
   readable=bool(read(ptr,0x20))
   isobj=validptr(obclass) and readable
   label="OBJECT_CANDIDATE" if isobj else "POINTER_CANDIDATE"
   static_rows.append({"offset":hex(off),"value":hex(ptr),"classification":label})
   if not isobj:continue
   row={"static_offset":hex(off),"object_ptr":hex(ptr),"class_ptr":hex(obclass),
    "monitor":hex(monitor),"native_field10":hex(native),
    "native_readable":bool(validptr(native) and read(native,0x40))}
   object_rows.append(row)
   string_all.extend(string_rows("STATIC",off,ptr,native))
 finally:
  k.CloseHandle(h)
 unique={}
 for r in string_all:
  key=(r["static_offset"],r["native_offset"],r["candidate_ptr"],r["text"])
  unique[key]=r
 string_all=list(unique.values())
 csvout(out/"01_objects.csv",["static_offset","object_ptr","class_ptr","monitor","native_field10","native_readable"],object_rows)
 csvout(out/"02_strings.csv",["static_offset","object_ptr","native_field10","native_offset","candidate_ptr","encoding","text"],string_all)
 csvout(out/"03_static_map.csv",["offset","value","classification"],static_rows)
 names=sorted({r["text"] for r in string_all})
 report=[
 "ANIIMO GA52 LIVE STATIC COMPUTESHADER MEMBERS PROBE (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
 "LIVE_PID="+str(a.pid),"LIVE_GAMEASSEMBLY_BASE=0x%X"%base,
 "STATIC_CLASS_RVA=0x%X"%STATIC_CLASS_RVA,
 "STATIC_CLASS_POINTER="+hex(klass),"STATIC_FIELDS_POINTER="+hex(static_fields),
 "STATIC_FIELDS_SCANNED="+str(len(static_rows)),
 "OBJECT_CANDIDATES="+str(len(object_rows)),
 "NATIVE_STRING_CANDIDATES="+str(len(string_all)),
 "DISTINCT_STRINGS="+str(len(names)),
 "NAMES="+(";".join(names) if names else "NONE"),
 "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=4"]
 (out/"00.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
 print("\n".join(report))
 for x in object_rows:print("OBJECT",x["static_offset"],x["object_ptr"],"native="+x["native_field10"])
 for x in string_all:print("STRING",x["static_offset"],x["native_offset"],repr(x["text"]))
if __name__=="__main__":main()
'@
$enc=New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($scan,$scanner,$enc)
if((Get-Item $scan).Length -lt 7000){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --meta $meta --out $out --pid $pidGame
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$names=@('00.txt','01_objects.csv','02_strings.csv','03_static_map.csv')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 4){throw ('REPORT_COUNT='+$files.Count)}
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
$dest=Join-Path $repoDir ('R\O52_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA52 static ComputeShader member probe'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga52-'+$tag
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
 $path='R/O52_'+$tag+'/'+$f.Name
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
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O52_'+$tag)
Write-Host 'GA52_COMPLETE=True'
