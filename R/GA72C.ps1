$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$branchSrc='ga72-codegen-token-map'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G72_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA72C.py'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'GLOBAL_METADATA_MISSING'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$actual=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($actual -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$actual)}
$metaActual=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($metaActual -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$metaActual)}
Write-Host 'ANIIMO GA72 XRENDER.RUNTIME CODEGEN TOKEN MAP (READ ONLY)'
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
$scanner = @'
#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,re,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
MODULE_NAME="FunPlus.WorldX.XRender.Runtime.dll"
FAMILY={0x25e31d0:"slot8_float_0",0x25e3490:"slot8_float_1",0x25e3d80:"slot8_float_2_offset_1ac",0x25e4fc0:"slot8_float_3",0x25e52d0:"density_writer"}
LEGACY_RUN_START=0x6f59598
LOADER_RVAS=[0x519080,0x55cbe0]
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def parse_pe(path):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 if m[:2]!=b"MZ":raise RuntimeError("BAD_MZ")
 pe=u32(m,0x3c)
 if m[pe:pe+4]!=b"PE\0\0" or u16(m,pe+4)!=0x8664:raise RuntimeError("BAD_PE_X64")
 opt=pe+24
 if u16(m,opt)!=0x20b:raise RuntimeError("NOT_PE32_PLUS")
 base=u64(m,opt+24);n=u16(m,pe+6);osz=u16(m,pe+20);secs=[]
 for i in range(n):
  o=opt+osz+i*40
  secs.append({"name":bytes(m[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "va":u32(m,o+12),"vs":u32(m,o+8),"rs":u32(m,o+16),"raw":u32(m,o+20),"flags":u32(m,o+36)})
 def off(rv):
  for s in secs:
   if s["va"]<=rv<s["va"]+max(s["vs"],s["rs"]):
    d=rv-s["va"]
    if d<s["rs"] and s["raw"]+d<len(m):return s["raw"]+d
  return None
 def secname(rv):
  for s in secs:
   if s["va"]<=rv<s["va"]+max(s["vs"],s["rs"]):return s["name"]
  return ""
 return f,m,secs,off,secname,base
def cstring(m,off,rv,limit=256):
 if rv is None:return ""
 p=off(rv)
 if p is None:return ""
 raw=bytes(m[p:min(len(m),p+limit)]).split(b"\0",1)[0]
 if len(raw)<3:return ""
 good=sum(1 for x in raw if 32<=x<=126)
 if good/len(raw)<0.85:return ""
 return raw.decode("ascii","replace")
def find_functions(m,secs,off):
 pd=next((x for x in secs if x["name"]==".pdata"),None)
 if not pd:raise RuntimeError("PDATA_MISSING")
 out={}
 for p in range(pd["raw"],min(len(m),pd["raw"]+pd["rs"])-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(s["flags"]&0x20000000 and s["va"]<=st and en<=s["va"]+max(s["vs"],s["rs"]) for s in secs):continue
  fo=off(st);last=off(en-1)
  if fo is not None and last is not None:out[st]=(en,fo)
 return out
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 # Resolve the exact module-name string and its static module descriptor.
 name_bytes=MODULE_NAME.encode("ascii")+b"\0";name_hits=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  block=m[s["raw"]:min(len(m),s["raw"]+s["rs"])]
  p=0
  while True:
   j=block.find(name_bytes,p)
   if j<0:break
   name_hits.append(s["va"]+j);p=j+1
 if len(name_hits)!=1:raise SystemExit("MODULE_NAME_STRING_COUNT="+str(len(name_hits)))
 name_rva=name_hits[0];name_va=BASE+name_rva
 module_refs=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  first=((s["raw"]+7)//8)*8;last=min(len(m),s["raw"]+s["rs"])-8
  for pos in range(first,last+1,8):
   if u64(m,pos)==name_va:
    module_refs.append({"source_section":s["name"],"descriptor_rva":hex(s["va"]+(pos-s["raw"])),"file_offset":hex(pos)})
 if len(module_refs)<1:raise SystemExit("MODULE_DESCRIPTOR_REF_MISSING")
 # Validate every reference using the v29+ 64-bit Il2CppCodeGenModule field layout.
 desc_rows=[];valid=[]
 fields=[
  (0x00,"moduleName"),(0x08,"methodPointerCount"),(0x10,"methodPointers"),
  (0x18,"adjustorThunkCount"),(0x20,"adjustorThunks"),(0x28,"invokerIndices"),
  (0x30,"reversePInvokeWrapperCount"),(0x38,"reversePInvokeWrapperIndices"),
  (0x40,"rgctxRangesCount"),(0x48,"rgctxRanges"),(0x50,"rgctxsCount"),
  (0x58,"rgctxs"),(0x60,"debuggerMetadata"),(0x68,"moduleInitializer"),
  (0x70,"staticConstructorTypeIndices"),(0x78,"metadataRegistration"),(0x80,"codeRegistration")]
 for ref in module_refs:
  dr=int(ref["descriptor_rva"],16);dp=off(dr)
  if dp is None or dp+0x88>len(m):continue
  q={d:u64(m,dp+d) for d,n in fields}
  ptr=q[0x10];count=q[0x08];adjptr=q[0x20];adjcount=q[0x18]
  pr=ptr-BASE if BASE<=ptr<BASE+0x80000000 else None
  ar=adjptr-BASE if BASE<=adjptr<BASE+0x80000000 else None
  array_off=off(pr) if pr is not None else None
  end=(pr+count*8) if pr is not None and count<1000000 else None
  array_ok=bool(array_off is not None and end is not None and end<=0xFFFFFFFF and off(end-8) is not None)
  # Confirm executable targets at both ends and the observed adjustor-thunk table adjacency.
  sample_ok=0;sample_n=0
  if array_ok:
   for i in list(range(min(24,count)))+list(range(max(0,count-24),count)):
    v=u64(m,array_off+i*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else None
    if rv is not None and secname(rv) in ("il2cpp",".text"):sample_ok+=1
    sample_n+=1
  adj_gap=(ar-end) if ar is not None and end is not None else None
  name_ok=(q[0]==name_va)
  layout_ok=name_ok and count>0 and count<1000000 and array_ok and sample_n>0 and sample_ok>=sample_n*0.80
  row={"source_section":ref["source_section"],"descriptor_rva":hex(dr),
   "module_name":cstring(m,off,name_rva),"module_name_rva":hex(name_rva),
   "method_pointer_count":count,"method_pointers_va":hex(ptr),
   "method_pointers_rva":hex(pr) if pr is not None else "",
   "method_pointers_end_rva":hex(end) if end is not None else "",
   "adjustor_thunk_count":adjcount,"adjustor_thunks_va":hex(adjptr),
   "adjustor_thunks_rva":hex(ar) if ar is not None else "",
   "adjustor_gap_bytes":adj_gap if adj_gap is not None else "",
   "method_array_sample_exec":str(sample_ok)+"/"+str(sample_n),
   "module_descriptor_valid":str(layout_ok).lower()}
  desc_rows.append(row)
  if layout_ok:valid.append((dr,dp,q,pr,end,ar))
 if len(valid)!=1:raise SystemExit("VALID_CODEGEN_MODULE_COUNT="+str(len(valid)))
 dr,dp,q,table_rva,table_end,adj_rva=valid[0]
 count=q[0x08];array_off=off(table_rva)
 funcs=find_functions(m,secs,off)
 # The five methods must occur in the full module methodPointers table.
 method_rows=[];method_ids={}
 for target,label in FAMILY.items():
  hits=[]
  for i in range(count):
   v=u64(m,array_off+i*8)
   if v==BASE+target:hits.append(i)
  for i in hits:
   token=0x06000000|(i+1)
   legacy=(table_rva+i*8-LEGACY_RUN_START)//8 if table_rva+i*8>=LEGACY_RUN_START else ""
   method_ids[target]=i
   method_rows.append({
    "family":label,"function_rva":hex(target),"function_va":hex(BASE+target),
    "method_pointer_index":i,"method_pointer_index_hex":hex(i),
    "method_token":hex(token),"token_rid":i+1,
    "pointer_slot_rva":hex(table_rva+i*8),
    "legacy_190_block_index":legacy,
    "function_size":funcs[target][0]-target if target in funcs else 0,
    "pdata_function":str(target in funcs).lower()})
  if not hits:
   method_rows.append({"family":label,"function_rva":hex(target),"function_va":hex(BASE+target),
    "method_pointer_index":"NOT_FOUND","method_pointer_index_hex":"",
    "method_token":"","token_rid":"","pointer_slot_rva":"",
    "legacy_190_block_index":"","function_size":0,"pdata_function":"false"})
 if len(method_ids)!=len(FAMILY):raise SystemExit("FAMILY_METHOD_POINTER_MATCHES="+str(len(method_ids)))
 # Neighbor pointers around each family method, with exact full-module indices and token values.
 neighbor_rows=[]
 for target,label in FAMILY.items():
  i=method_ids[target]
  for j in range(max(0,i-2),min(count,i+3)):
   v=u64(m,array_off+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else None
   neighbor_rows.append({"family":label,"center_function_rva":hex(target),
    "method_pointer_index":j,"method_token":hex(0x06000000|(j+1)),
    "target_va":hex(v),"target_rva":hex(rv) if rv is not None else "",
    "target_section":secname(rv) if rv is not None else "",
    "function_size":funcs[rv][0]-rv if rv in funcs else 0})
 # Find static references to module descriptor, method array, and adjustor array.
 ref_targets={dr:"codegen_module_descriptor",table_rva:"method_pointers_array"}
 if adj_rva is not None:ref_targets[adj_rva]="adjustor_thunks_array"
 static_refs=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  first=((s["raw"]+7)//8)*8;last=min(len(m),s["raw"]+s["rs"])-8
  for pos in range(first,last+1,8):
   v=u64(m,pos);rv=v-BASE if BASE<=v<BASE+0x80000000 else None
   if rv in ref_targets:
    static_refs.append({"source_section":s["name"],"source_rva":hex(s["va"]+(pos-s["raw"])),
      "target_rva":hex(rv),"target_label":ref_targets[rv]})
 # Raw metadata token search; ciphertext/protection may prevent direct matches.
 meta_bytes=meta.read_bytes()
 token_rows=[]
 for row in method_rows:
  token=row.get("method_token","")
  if not token:continue
  value=int(token,16);pat=struct.pack("<I",value);hits=[];p=0
  while True:
   j=meta_bytes.find(pat,p)
   if j<0:break
   hits.append(j);p=j+1
   if len(hits)>=100:break
  for j in hits[:20]:
   token_rows.append({"method_token":token,"family":row["family"],
    "metadata_file_offset":hex(j),"context_hex":meta_bytes[max(0,j-12):min(len(meta_bytes),j+20)].hex()})
  if not hits:token_rows.append({"method_token":token,"family":row["family"],
    "metadata_file_offset":"NO_RAW_HIT","context_hex":""})
 module_name_raw=MODULE_NAME.encode("ascii")
 metadata_module_name_hits=meta_bytes.count(module_name_raw)
 # Disassemble five target methods and known metadata loader/caller functions.
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dis=[];call_rows=[]
 for fn,label in [(x,y) for x,y in FAMILY.items()]+[(x,"metadata_loader" if x==LOADER_RVAS[0] else "metadata_loader_caller") for x in LOADER_RVAS]:
  if fn not in funcs:
   dis.append("\n"+"="*80+"\nFUNCTION_RVA="+hex(fn)+" LABEL="+label+" PDATA_NOT_FOUND")
   continue
  en,fo=funcs[fn];insns=list(md.disasm(m[fo:fo+(en-fn)],BASE+fn))
  dis.append("\n"+"="*80+"\nFUNCTION_RVA="+hex(fn)+" LABEL="+label+" SIZE="+str(en-fn)+" INSTRUCTIONS="+str(len(insns)))
  for ins in insns:
   dis.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
   if ins.mnemonic=="call":
    dest=""
    if ins.operands and ins.operands[0].type==2:dest=hex(ins.operands[0].imm-BASE)
    call_rows.append({"caller":hex(fn),"site":hex(ins.address-BASE),"target_rva":dest,"operand":ins.op_str})
 # Write compact, independently auditable outputs.
 csvout(out/"01_module_descriptor.csv",["source_section","descriptor_rva","module_name","module_name_rva","method_pointer_count","method_pointers_va","method_pointers_rva","method_pointers_end_rva","adjustor_thunk_count","adjustor_thunks_va","adjustor_thunks_rva","adjustor_gap_bytes","method_array_sample_exec","module_descriptor_valid"],desc_rows)
 csvout(out/"02_method_pointer_family.csv",["family","function_rva","function_va","method_pointer_index","method_pointer_index_hex","method_token","token_rid","pointer_slot_rva","legacy_190_block_index","function_size","pdata_function"],method_rows)
 csvout(out/"03_method_pointer_neighbors.csv",["family","center_function_rva","method_pointer_index","method_token","target_va","target_rva","target_section","function_size"],neighbor_rows)
 csvout(out/"04_metadata_token_hits.csv",["method_token","family","metadata_file_offset","context_hex"],token_rows)
 csvout(out/"05_static_module_references.csv",["source_section","source_rva","target_rva","target_label"],static_refs)
 (out/"06_family_and_loader_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 (out/"07_metadata_header.txt").write_text(
  "METADATA_SIZE="+str(len(meta_bytes))+"\nMETADATA_SHA256="+ms+"\nFIRST_64_BYTES="+meta_bytes[:64].hex()+
  "\nMODULE_NAME_RAW_HITS="+str(metadata_module_name_hits)+"\n",encoding="utf-8")
 notes=[
  "GA72 READ-ONLY XRENDER.RUNTIME CODEGEN METHOD-TOKEN MAP",
  "The module descriptor is found by its exact moduleName string pointer, not by assuming it is adjacent to the 190-pointer excerpt.",
  "The accepted layout is the 64-bit Il2CppCodeGenModule layout: moduleName@0, methodPointerCount@8, methodPointers@0x10, adjustorThunkCount@0x18, adjustorThunks@0x20.",
  "The five GA70 slot-8 float-return functions are mapped against the entire XRender.Runtime methodPointers array.",
  "method token is computed as 0x06000000 | (methodPointerIndex + 1), consistent with IL2CPP method-token indexing; raw metadata token hits are tested separately.",
  "A raw metadata token miss does not disprove the mapping because this title's global-metadata.dat has a nonstandard/protected header.",
  "The native metadata loader and its caller are disassembled read-only to guide a later metadata decoding investigation.",
  "No process memory is accessed or written. GameAssembly, global-metadata.dat, and UAB files are read-only."
 ]
 (out/"08_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 summary=[
  "ANIIMO GA72 XRENDER.RUNTIME CODEGEN TOKEN MAP (READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "MODULE_NAME="+MODULE_NAME,"MODULE_NAME_RVA="+hex(name_rva),
  "CODEGEN_DESCRIPTOR_RVA="+hex(dr),
  "METHOD_POINTER_COUNT="+str(count)+" (0x%X"%count+")",
  "METHOD_POINTERS_RVA=0x%X"%table_rva,
  "METHOD_POINTERS_END_RVA=0x%X"%table_end,
  "ADJUSTOR_THUNK_COUNT="+str(q[0x18])+" (0x%X"%q[0x18]+")",
  "ADJUSTOR_THUNKS_RVA=0x%X"%adj_rva,
  "METHOD_POINTER_ARRAY_TO_ADJUSTOR_GAP="+str(adj_rva-table_end),
  "FAMILY_METHODS_FOUND="+str(len(method_ids))+"/"+str(len(FAMILY)),
  "DENSITY_WRITER_FULL_INDEX="+str(method_ids[0x25e52d0])+" (0x%X"%method_ids[0x25e52d0]+")",
  "DENSITY_WRITER_METHOD_TOKEN=0x%08X"%(0x06000000|(method_ids[0x25e52d0]+1)),
  "DENSITY_WRITER_LEGACY_LOCAL_INDEX="+str(next(x["legacy_190_block_index"] for x in method_rows if x["family"]=="density_writer")),
  "RAW_METADATA_TOKEN_HIT_ROWS="+str(sum(1 for x in token_rows if x["metadata_file_offset"]!="NO_RAW_HIT")),
  "RAW_METADATA_MODULE_NAME_HITS="+str(metadata_module_name_hits),
  "MODULE_STATIC_REFERENCE_ROWS="+str(len(static_refs)),
  "LOADER_FUNCTIONS_DISASSEMBLED="+str(sum(1 for x in LOADER_RVAS if x in funcs)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE",
  "READ_ONLY=True","REPORT_FILES=9"
 ]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 m.close();f.close()
if __name__=="__main__":main()

'@
$enc=New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($scan,$scanner,$enc)
Write-Host ('SCANNER_BYTES='+(Get-Item $scan).Length)
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --meta $meta --out $out
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$names=@('00.txt','01_module_descriptor.csv','02_method_pointer_family.csv','03_method_pointer_neighbors.csv','04_metadata_token_hits.csv','05_static_module_references.csv','06_family_and_loader_disasm.txt','07_metadata_header.txt','08_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 9){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$report=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'FAMILY_METHODS_FOUND=5/5','READ_ONLY=True','GAME_FILES_MODIFIED=FALSE')){
 if($report -notmatch [regex]::Escape($v)){throw ('REPORT_VALIDATION_FAILED='+$v)}
}
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $branchSrc $repo $repoDir
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir sparse-checkout set --no-cone /R/GA72C.ps1
if($LASTEXITCODE -ne 0){throw 'SPARSE_FAILED'}
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$dest=Join-Path $repoDir ('R\O72C_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add --sparse -f -- ('R/O72C_'+$tag)
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA72 XRender codegen token map'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga72c-'+$tag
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
 $path='R/O72C_'+$tag+'/'+$f.Name
 $lh=(& $git -C $repoDir rev-parse ('HEAD:'+($path -replace '\\','/'))).Trim()
 $rh=(& $git -C $repoDir rev-parse ('FETCH_HEAD:'+($path -replace '\\','/'))).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('REMOTE_BLOB_MISMATCH='+$f.Name)}
 $verified++
}
$reportUrl='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O72C_'+$tag
$clipParts=New-Object 'System.Collections.Generic.List[string]'
$clipParts.Add('ANIIMO GA72C - RECORTE PARA ANALISE')
$clipParts.Add('BRANCH='+$publish)
$clipParts.Add('COMMIT='+$local)
$clipParts.Add('HASH_MATCH=True')
$clipParts.Add('READBACK='+$verified)
$clipParts.Add('REPORT='+$reportUrl)
$clipParts.Add('')
$clipParts.Add('===== 00 SUMMARY =====')
$clipParts.Add((Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw).Trim())
$clipParts.Add('')
$clipParts.Add('===== 02 METHOD POINTER FAMILY =====')
$mf=@(Import-Csv -LiteralPath (Join-Path $out '02_method_pointer_family.csv'))
if($mf.Count){$clipParts.Add((($mf | Format-Table family,function_rva,method_pointer_index,method_token,legacy_190_block_index,function_size -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 01 CODEGEN MODULE =====')
$md=@(Import-Csv -LiteralPath (Join-Path $out '01_module_descriptor.csv'))
if($md.Count){$clipParts.Add((($md | Format-Table descriptor_rva,module_name,method_pointer_count,method_pointers_rva,method_pointers_end_rva,adjustor_thunk_count,adjustor_thunks_rva,adjustor_gap_bytes,module_descriptor_valid -AutoSize | Out-String -Width 260).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 04 RAW METADATA TOKEN HITS =====')
$th=@(Import-Csv -LiteralPath (Join-Path $out '04_metadata_token_hits.csv'))
if($th.Count){$clipParts.Add((($th | Format-Table method_token,family,metadata_file_offset,context_hex -AutoSize | Out-String -Width 220).Trim()))}
$clipText=$clipParts -join [Environment]::NewLine
if($clipText.Length -gt 20000){$clipText=$clipText.Substring(0,20000)+[Environment]::NewLine+'[CLIPBOARD CAPPED; FULL REPORTS IN GITHUB]'}
$clipFile=Join-Path $work 'GA72C_CLIPBOARD.txt'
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
Write-Host ('REPORT='+$reportUrl)
Write-Host ('CLIPBOARD_CHARS='+$clipText.Length)
Write-Host ('CLIPBOARD_READY='+$clipOK.ToString().ToUpperInvariant())
Write-Host ('CLIPBOARD_FILE='+$clipFile)
if(!$clipOK){Write-Warning 'Clipboard copy failed; clipboard text was saved in CLIPBOARD_FILE.'}
Write-Host 'GA72C_COMPLETE=True'
