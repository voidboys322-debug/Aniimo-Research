$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$branchSrc='ga71-codegen-module-index'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G71C_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA71C.py'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'GLOBAL_METADATA_MISSING'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$actual=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($actual -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$actual)}
$metaActual=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($metaActual -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$metaActual)}
Write-Host 'ANIIMO GA71 CODEGEN MODULE INDEX TRACE (READ ONLY)'
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
$scanner = @'
#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,re,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_AC_READ,CS_AC_WRITE
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP
BASE=0x180000000
EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
BATCH=1000
TARGET_STRINGS={
 0x59998c0:"QualitySettings.get_softVegetation",
 0x5999900:"QualitySettings.set_softVegetation",
 0x59ab290:"VegetationMultiDraw.Init",
 0x59ab2b8:"VegetationMultiDraw.DisposeImpl",
 0x59ab2f0:"VegetationMultiDraw.SetMeshIndexList",
 0x59ab340:"VegetationMultiDraw.SetSubMeshIndexList",
 0x59ac070:"VegetationMultiDraw.SetMaterialIndexList",
 0x59ac0d0:"VegetationMultiDraw.SetBoundsList",
 0x59ba610:"CommandBuffer2.Internal_CaptureMultiDrawIndirectVegetation",
 0x59bae60:"BatchRendererGroup.AddDrawCommandBatch1_Injected",
 0x59d4e30:"MaskedOcclusionCullingCpp.ScheduleVegetationCullingJob16Bit_Injected",
 0x59d5790:"Terrain.get_drawTreesAndFoliage",
 0x59d5868:"Terrain.set_drawTreesAndFoliage",
 0x59d68e0:"TerrainData.get_wavingGrassStrength",
 0x59d77c8:"TerrainData.get_wavingGrassAmount",
 0x59d7800:"TerrainData.set_wavingGrassStrength",
 0x59d7840:"TerrainData.get_wavingGrassSpeed",
 0x59d7870:"TerrainData.set_wavingGrassAmount",
 0x59d8860:"TerrainData.set_wavingGrassTint_Injected",
 0x59d88b0:"TerrainData.get_wavingGrassTint_Injected",
 0x5999318:"QualitySettings.get_terrainDetailDensityScale",
 0x599a090:"QualitySettings.set_terrainDetailDensityScale",
 0x59d52f8:"Terrain.get_detailObjectDistance",
 0x59d5368:"Terrain.get_detailObjectDensity",
 0x59d5398:"Terrain.set_detailObjectDistance",
 0x59d5408:"Terrain.set_detailObjectDensity",
 0x59d56a0:"Terrain.set_drawInstanced",
 0x59d56d8:"Terrain.get_drawInstanced",
 0x59d71f0:"TerrainData.RemoveDetailPrototype",
 0x59d72f0:"TerrainData.set_detailPrototypes",
 0x59d7340:"TerrainData.get_detailPrototypes",
 0x59d7370:"TerrainData.GetDetailLayer",
 0x59d7448:"TerrainData.ComputeDetailCoverage",
 0x59d7490:"TerrainData.ComputeDetailInstanceTransforms",
 0x59d7550:"TerrainData.Internal_SetDetailLayer",
 0x59d75e0:"TerrainData.Internal_SetDetailScatterMode",
 0x59d7640:"TerrainData.Internal_SetDetailResolution",
 0x59d7698:"TerrainData.get_detailResolution",
 0x59d76c8:"TerrainData.get_detailPatchCount",
 0x59d76f8:"TerrainData.get_detailScatterMode",
 0x59d7730:"TerrainData.get_detailResolutionPerPatch",
 0x59d7798:"TerrainData.ResetDirtyDetails",
 0x59d78b0:"TerrainData.get_detailWidth",
 0x59d7920:"TerrainData.get_maxDetailScatterPerRes",
 0x59d7958:"TerrainData.get_detailHeight",
 0x65b7940:"IL2CPP Il2CppClass layout format",
 0x65fa060:"IL2CPP delegate marshal warning"
}
FOCUS={
 0x1eec3c0:"Density grid orchestrator",
 0x1eeccd0:"Density-scaled grid producer",
 0x1eedb70:"ComputeShader dispatch orchestrator",
 0x1ecaf7a:"ComputeShader buffer/vector/int/dispatch caller A",
 0x1ecb745:"ComputeShader buffer/vector/int/dispatch caller B",
 0x1ecbc91:"ComputeShader buffer/int/dispatch caller C",
 0x1ecbf65:"ComputeShader buffer/int/dispatch caller D",
 0x1d7f3f7:"ComputeShader buffer/int/dispatch caller E",
 0x1d7f757:"ComputeShader buffer/int/dispatch caller F",
 0x1c523f0:"ComputeShader kernel/dispatch caller G",
 0x1edac00:"VegetationMultiDraw data builder",
 0x1ed7180:"Indirect vegetation draw command capture",
 0x1ed3660:"Vegetation occlusion culling wrapper A",
 0x1ed39f6:"Vegetation occlusion culling wrapper B",
 0x1ed3e2f:"Vegetation occlusion culling wrapper C",
 0x1ee1cd9:"VegetationMultiDraw caller A",
 0x1efb73d:"VegetationMultiDraw caller B",
 0x1ea0168:"BatchRendererGroup caller A",
 0x1ea4860:"BatchRendererGroup caller B",
 0x2201400:"XRenderVegetationDensity getter",
 0x25e52d0:"XRenderVegetationDensity setter",
 0x4f24a0:"IL2CPP layout formatter helper",
 0x4fdf60:"IL2CPP layout report initializer"
}
CODE_TARGETS={
 0x2201400:"XRenderVegetationDensity getter",
 0x25e52d0:"Density field writer candidate",
 0x25e51c7:"Density field reader A",
 0x25e5382:"Density field reader B",
 0x25e30c7:"Scale field reader A",
 0x25e3282:"Scale field reader B",
 0x1ed9fc6:"Vegetation scale consumer",
 0x17d8590:"Density object mode enum writer"
}
DATA_POINTER_TARGETS={
 0x6ed1720:"mode_enum_writer_slot",
 0x6f46ef0:"density_getter_slot",
 0x6f59af0:"density_writer_slot"
}
DATA_POINTER_RADIUS=0x10000
FIELD_OFFSETS={0x190:"density",0x1ac:"offset_1ac",0x1f0:"scale_1",0x1f4:"scale_2",0x1f8:"scale_3",
 0x1e8:"flag_1",0x1e9:"flag_2",0x1c4:"mode_enum",0x168:"vector_x",0x16c:"vector_y",
 0x170:"vector_z",0x21c:"position_x",0x220:"position_y",0x224:"position_z",
 0x12c:"index",0x138:"count"}
NONVOLATILE={"rbx","rbp","rsi","rdi","r12","r13","r14","r15"}
def track_getter_fields(insns,fn):
 rows=[];aliases=set();active=False
 for ins in insns:
  target=None
  if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
   target=ins.operands[0].imm-BASE
  if target==0x2201400:
   aliases={"rax"};active=True;continue
  if not active:continue
  for op in ins.operands:
   if op.type!=X86_OP_MEM:continue
   base=ins.reg_name(op.mem.base);disp=op.mem.disp
   if base not in aliases or disp not in FIELD_OFFSETS:continue
   access=op.access
   mode=("R" if access&CS_AC_READ else "")+("W" if access&CS_AC_WRITE else "")
   if not mode:mode="?"
   rows.append({"function":hex(fn),"site":hex(ins.address-BASE),
    "instruction":ins.mnemonic+" "+ins.op_str,"base":base,"offset":hex(disp),
    "field":FIELD_OFFSETS[disp],"access":mode})
  if ins.mnemonic=="call":
   aliases.intersection_update(NONVOLATILE);continue
  copy_dst=None
  if ins.mnemonic.startswith("mov") and len(ins.operands)>=2:
   d,sx=ins.operands[0],ins.operands[1]
   if d.type==1 and sx.type==1 and ins.reg_name(sx.reg) in aliases:copy_dst=ins.reg_name(d.reg)
  for op in ins.operands:
   if op.type==1 and op.access&CS_AC_WRITE:aliases.discard(ins.reg_name(op.reg))
  if copy_dst:aliases.add(copy_dst)
 return rows
KEYWORDS=("vegetation","grass","foliage","terrain","tree","multidraw","softvegetation",
 "cull","aabb","compute","quadtree","chunk","leaf","instance","buffer","drawcommand")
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
   raw=mt.group()[:-1];low=raw.lower()
   if not any(k.encode() in low for k in KEYWORDS):continue
   val=raw.decode("ascii","replace")[:320];rv=sec["va"]+mt.start()
   mapping[rv]=val
   rows.append({"rva":hex(rv),"section":sec["name"],"length":len(raw),"text":val})
 return rows,mapping


def scan_metadata_keywords(path):
 data=Path(path).read_bytes()
 keys=("vegetation","density","foliage","grass","xrender","invoke","delegate","func","worldx","method","interface","terrain")
 rows=[];seen=set()
 for enc,pat in (("ascii",rb"[\x20-\x7e]{4,}\x00"),("utf16le",rb"(?:[\x20-\x7e]\x00){4,}\x00\x00")):
  for mt in re.finditer(pat,data):
   raw=mt.group()[:-1] if enc=="ascii" else mt.group()[:-2]
   try: val=raw.decode("ascii" if enc=="ascii" else "utf-16le")
   except UnicodeDecodeError:continue
   if not any(k in val.lower() for k in keys):continue
   key=(mt.start(),enc)
   if key in seen:continue
   seen.add(key)
   rows.append({"file_offset":hex(mt.start()),"encoding":enc,"length":len(val),"text":val[:500]})
 return data,sorted(rows,key=lambda x:int(x["file_offset"],16))
def build_il2cpp_layout_rows():
 raw=[
  ("sizeof(Il2CppClass)",0x80,"format arg 1"),
  ("main.klass",0x00,"format arg 2"),("main.gc_desc",0x08,"format arg 3"),
  ("main.sidecar",0x50,"format arg 4"),("main.flags",0x58,"format arg 5"),
  ("main.cctor_finished",0x5c,"format arg 6"),("main.method_count",0x66,"format arg 7"),
  ("main.instance_size",0x68,"format arg 8"),("main.element_size",0x6c,"format arg 9"),
  ("main.rgctx_class_cache",0x70,"format arg 10"),("main.cctor_started",0x74,"format arg 11"),
  ("main.init_exc",0x78,"format arg 12"),("main.interface_offsets_count",0x7c,"format arg 13"),
  ("main.vtable_count",0x7e,"format arg 14"),("main.vtable",0x80,"format arg 15"),
  ("sidecar.this_arg",0x00,"format arg 16"),("sidecar.methods",0x10,"format arg 17"),
  ("sidecar.name",0x30,"format arg 18"),("sidecar.fields",0x48,"format arg 19"),
  ("sidecar.cctor_thread",0x78,"format arg 20"),("sidecar.image",0x80,"format arg 21"),
  ("sidecar.actualSize",0x88,"format arg 22"),("sidecar.token",0x9c,"format arg 23"),
  ("sidecar.parent",0xb0,"format arg 24"),("sidecar.object_init_ctor",0xb8,"format arg 25"),
  ("sizeof(VirtualInvokeData)",0x10,"format arg 26"),("sizeof(MethodInfo)",0x58,"format arg 27"),
  ("sizeof(Il2CppClass_Sidecar)",0xc0,"format arg 28"),
  ("density writer methodPtr offset",0x100,"GA67: [klass+0x100]"),
  ("density writer MethodInfo offset",0x108,"GA67: [klass+0x108]")]
 rows=[{"item":name,"value":hex(val),"source":source} for name,val,source in raw]
 rows.append({"item":"density writer vtable slot index","value":str((0x100-0x80)//0x10),
  "source":"(methodPtr_offset - vtable_offset) / sizeof(VirtualInvokeData)"})
 return rows

def collect_runtime_strings(m,secs):
 rows=[]
 keys=(b"il2cppclass",b"method_count",b"vtable_count",b"methodpointers",
       b"sidecar",b"codegenmodule",b"interface_offsets_count")
 for sec in secs:
  if sec["name"] not in (".rdata",".data"):continue
  start=sec["raw"];end=min(len(m),start+sec["rs"]);block=m[start:end]
  for mt in re.finditer(rb"[\x20-\x7e]{8,}\x00",block):
   raw=mt.group()[:-1];low=raw.lower()
   if not any(k in low for k in keys) and not low.endswith(b".dll"):continue
   rows.append({"rva":hex(sec["va"]+mt.start()),"section":sec["name"],
    "length":len(raw),"text":raw.decode("ascii","replace")})
 return rows
XRENDER_ASSEMBLIES={
 "FunPlus.WorldX.XRender.LowLevel.dll":"XRender.LowLevel",
 "FunPlus.WorldX.XRender.Runtime.dll":"XRender.Runtime",
 "Funplus.WorldX.XRender.XCollections.dll":"XRender.XCollections"
}
def scan_xrender_assembly_refs(m,secs,runtime_rows,secname,bystart,run_start,run_end):
 wanted={}
 for x in runtime_rows:
  if x["text"] in XRENDER_ASSEMBLIES:
   wanted[BASE+int(x["rva"],16)]=(XRENDER_ASSEMBLIES[x["text"]],int(x["rva"],16))
 refs=[];contexts=[]
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  first=((sec["raw"]+7)//8)*8;last=min(len(m),sec["raw"]+sec["rs"])-8
  for pos in range(first,last+1,8):
   q=u64(m,pos)
   if q not in wanted:continue
   name,srva=wanted[q];source_rva=sec["va"]+(pos-sec["raw"])
   refs.append({"assembly":name,"string_rva":hex(srva),"source_section":sec["name"],
    "source_rva":hex(source_rva),"file_offset":hex(pos),"pointer_value":hex(q)})
   for delta in range(-0x40,0x48,8):
    pp=pos+delta
    if pp<sec["raw"] or pp>last:continue
    v=u64(m,pp);tr=v-BASE if BASE<=v<BASE+0x80000000 else None
    ts=secname(tr) if tr is not None else ""
    contexts.append({"assembly":name,"reference_source_rva":hex(source_rva),
     "delta":hex(delta),"context_rva":hex(sec["va"]+(pp-sec["raw"])),
     "qword":hex(v),"target_rva":hex(tr) if tr is not None else "",
     "target_section":ts,"function_start":str(tr in bystart if tr is not None else False).lower(),
     "points_into_density_code_run":str(tr is not None and run_start<=tr<=run_end).lower(),
     "points_to_xrender_string":str(v in wanted).lower()})
 return refs,contexts

def scan_density_codeptr(m,secs,off,secname,bystart,slot=0x6f59af0,radius=0x1000):
 so=off(slot)
 if so is None:raise RuntimeError("DENSITY_CODEPTR_SLOT_UNMAPPED")
 ds=next((x for x in secs if x["name"]==".data" and x["raw"]<=so<x["raw"]+x["rs"]),None)
 if ds is None:raise RuntimeError("DENSITY_CODEPTR_NOT_IN_DATA")
 exec_secs=[x for x in secs if x["flags"]&0x20000000]
 def file_rva(pos):
  for x in secs:
   if x["raw"]<=pos<x["raw"]+x["rs"]:return x["va"]+(pos-x["raw"]),x["name"]
  return None,""
 def isexec(pos):
  q=u64(m,pos)
  if not (BASE<=q<BASE+0x80000000):return False
  tr=q-BASE
  return any(x["va"]<=tr<x["va"]+max(x["vs"],x["rs"]) for x in exec_secs)
 def classify(pos,delta):
  q=u64(m,pos);tr=q-BASE if BASE<=q<BASE+0x80000000 else None
  ts=secname(tr) if tr is not None else ""
  executable=isexec(pos);isfn=(tr in bystart) if tr is not None else False
  kind="EXEC_FUNCTION" if executable and isfn else ("EXEC_NON_ENTRY" if executable else ("NULL" if q==0 else "OTHER"))
  rv,source_sec=file_rva(pos)
  return {"delta_from_writer_slot":hex(delta),"data_rva":hex(rv) if rv is not None else "",
   "file_offset":hex(pos),"qword":hex(q),"target_rva":hex(tr) if tr is not None else "",
   "target_section":ts,"executable":str(executable).lower(),"function_start":str(isfn).lower(),
   "function_size":(bystart[tr][0]-tr) if isfn else 0,"value_type":kind}
 low=max(ds["raw"],so-radius);high=min(ds["raw"]+ds["rs"]-8,so+radius)
 window=[classify(pos,pos-so) for pos in range(low,high+1,8)]
 if not isexec(so):raise RuntimeError("DENSITY_WRITER_CELL_NOT_EXECUTABLE")
 left=so;gap=0
 for pos in range(so-8,max(ds["raw"],so-radius)-1,-8):
  if isexec(pos):left=pos;gap=0
  else:
   gap+=1
   if gap>=2:break
 right=so;gap=0
 for pos in range(so+8,min(ds["raw"]+ds["rs"]-8,so+radius)+1,8):
  if isexec(pos):right=pos;gap=0
  else:
   gap+=1
   if gap>=2:break
 start_rva,_=file_rva(left);end_rva,_=file_rva(right)
 if start_rva is None or end_rva is None:raise RuntimeError("DENSITY_CODEPTR_RUN_RVA_FAILED")
 run=[classify(pos,pos-so) for pos in range(left,right+1,8)]
 data_refs=[];qlo=BASE+start_rva;qhi=BASE+end_rva
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  first=((sec["raw"]+7)//8)*8;last=min(len(m),sec["raw"]+sec["rs"])-8
  for pos in range(first,last+1,8):
   if left<=pos<=right:continue
   q=u64(m,pos)
   if qlo<=q<=qhi:
    rv,srcsec=file_rva(pos);ctx={}
    for d,name in ((-16,"prev2"),(-8,"prev1"),(8,"next1"),(16,"next2")):
     pp=pos+d;ctx[name]=hex(u64(m,pp)) if sec["raw"]<=pp<=last else ""
    data_refs.append({"source_section":srcsec,"source_rva":hex(rv) if rv is not None else "",
     "source_file_offset":hex(pos),"target_data_rva":hex(q-BASE),
     "delta_from_run_start":hex((q-BASE)-start_rva),
     "prev2":ctx["prev2"],"prev1":ctx["prev1"],"next1":ctx["next1"],"next2":ctx["next2"]})
 return window,run,data_refs,start_rva,end_rva,left,right


def cstring_at_rva(m,off,rv,limit=192):
 p=off(rv)
 if p is None:return ""
 raw=bytes(m[p:min(len(m),p+limit)]).split(b"\x00",1)[0]
 if len(raw)<3:return ""
 good=sum(1 for b in raw if 32<=b<=126)
 if good/len(raw)<0.82:return ""
 return raw.decode("ascii","replace")
def scan_codegen_registration(m,secs,off,secname,bystart,table_start,table_rows,assembly_context_rows):
 candidates=[];methods=[];refs=[];contexts=[];class_rows=[]
 expected=BASE+table_start
 # Il2CppCodeGenModule layout: moduleName@0, methodPointerCount@8, methodPointers@0x10.
 struct_rva=table_start-0x10
 so=off(struct_rva)
 module_name="";module_name_rva="";count=0;array_ptr=0;confirmed=False
 if so is not None and so+0x18<=len(m):
  name_ptr=u64(m,so);count=u32(m,so+8);array_ptr=u64(m,so+0x10)
  nr=name_ptr-BASE if BASE<=name_ptr<BASE+0x80000000 else None
  module_name=cstring_at_rva(m,off,nr) if nr is not None else ""
  module_name_rva=hex(nr) if nr is not None else ""
  array_match=(array_ptr==expected)
  count_match=(count==len(table_rows))
  name_ok=bool(module_name and module_name.lower().endswith(".dll"))
  confirmed=array_match and count_match and name_ok
  candidates.append({
   "module_struct_rva":hex(struct_rva),"module_name_ptr":hex(name_ptr),
   "module_name_rva":module_name_rva,"module_name":module_name,
   "method_pointer_count":count,"method_pointer_array_ptr":hex(array_ptr),
   "method_pointer_array_rva":hex(array_ptr-BASE) if BASE<=array_ptr<BASE+0x80000000 else "",
   "observed_array_qwords":len(table_rows),"array_pointer_match":str(array_match).lower(),
   "count_match":str(count_match).lower(),"module_name_valid":str(name_ok).lower(),
   "confirmed_codegen_module":str(confirmed).lower(),
   "density_writer_index":next((i for i,x in enumerate(table_rows) if x.get("target_rva")==hex(0x25e52d0)),"")
  })
 else:
  candidates.append({"module_struct_rva":hex(struct_rva),"module_name_ptr":"","module_name_rva":"",
   "module_name":"","method_pointer_count":0,"method_pointer_array_ptr":"",
   "method_pointer_array_rva":"","observed_array_qwords":len(table_rows),
   "array_pointer_match":"false","count_match":"false","module_name_valid":"false",
   "confirmed_codegen_module":"false","density_writer_index":""})
 use_count=count if confirmed and 0<count<=10000 else len(table_rows)
 array_file=off(table_start)
 family={0x25e31d0,0x25e3490,0x25e3d80,0x25e4fc0,0x25e52d0}
 if array_file is not None:
  for i in range(min(use_count,10000)):
   pos=array_file+i*8
   if pos+8>len(m):break
   q=u64(m,pos);tr=q-BASE if BASE<=q<BASE+0x80000000 else None
   ts=secname(tr) if tr is not None else ""
   isfn=tr in bystart if tr is not None else False
   methods.append({
    "pointer_index":i,"array_slot_rva":hex(table_start+i*8),"pointer_va":hex(q),
    "target_rva":hex(tr) if tr is not None else "","target_section":ts,
    "function_start":str(isfn).lower(),
    "function_size":bystart[tr][0]-tr if isfn else 0,
    "is_density_writer":str(tr==0x25e52d0).lower(),
    "is_slot8_float_family":str(tr in family).lower()
   })
 targets={table_start:"method_pointer_array",struct_rva:"codegen_module_struct"}
 xrender_data=[]
 for x in assembly_context_rows:
  if x.get("target_section")==".data" and x.get("target_rva"):
   rv=int(x["target_rva"],16);targets.setdefault(rv,"xrender_assembly_data_"+x["assembly"])
   xrender_data.append((rv,x["assembly"]))
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  st=sec["raw"];en=min(len(m),st+sec["rs"]);first=((st+7)//8)*8
  for pos in range(first,en-7,8):
   q=u64(m,pos);tr=q-BASE if BASE<=q<BASE+0x80000000 else None
   if tr not in targets:continue
   rv=sec["va"]+(pos-st)
   refs.append({"source_section":sec["name"],"source_rva":hex(rv),
    "source_file_offset":hex(pos),"target_rva":hex(tr),"target_label":targets[tr],
    "prev_qword":hex(u64(m,pos-8)) if pos-8>=st else "",
    "next_qword":hex(u64(m,pos+8)) if pos+8<=en-8 else ""})
 context_targets={struct_rva:"codegen_module_struct",table_start:"method_pointer_array"}
 for rv,name in xrender_data:context_targets.setdefault(rv,name)
 for target_rva,label in context_targets.items():
  center=off(target_rva)
  if center is None:continue
  owner=next((z for z in secs if z["raw"]<=center<z["raw"]+z["rs"]),None)
  if owner is None:continue
  for delta in range(-0x40,0x88,8):
   pos=center+delta
   if pos<owner["raw"] or pos+8>min(len(m),owner["raw"]+owner["rs"]):continue
   q=u64(m,pos);tr=q-BASE if BASE<=q<BASE+0x80000000 else None
   ts=secname(tr) if tr is not None else ""
   txt=cstring_at_rva(m,off,tr) if tr is not None and ts==".rdata" else ""
   contexts.append({"owner":label,"owner_rva":hex(target_rva),"delta":hex(delta),
    "context_rva":hex(owner["va"]+(pos-owner["raw"])),"qword":hex(q),
    "target_rva":hex(tr) if tr is not None else "","target_section":ts,
    "target_string":txt})
 # A static class-vtable candidate has methodPtr at class+0x100 and MethodInfo at +0x108.
 # Entries inside the module methodPointers array are not class objects.
 writer_va=BASE+0x25e52d0
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  st=sec["raw"];en=min(len(m),st+sec["rs"]);first=((st+7)//8)*8
  for pos in range(first,en-7,8):
   if u64(m,pos)!=writer_va:continue
   basepos=pos-0x100
   if basepos<st or pos+16>en:continue
   baseq=u64(m,basepos);miq=u64(m,pos+8)
   btr=baseq-BASE if BASE<=baseq<BASE+0x80000000 else None
   mtr=miq-BASE if BASE<=miq<BASE+0x80000000 else None
   bsec=secname(btr) if btr is not None else ""
   misec=secname(mtr) if mtr is not None else ""
   slot_rva=sec["va"]+(pos-st)
   in_method_array=(table_start<=slot_rva<table_start+len(table_rows)*8)
   class_rows.append({"source_section":sec["name"],"method_ptr_slot_rva":hex(slot_rva),
    "candidate_class_rva":hex(sec["va"]+(basepos-st)),"class_first_qword":hex(baseq),
    "class_first_qword_section":bsec,"method_info_qword":hex(miq),
    "method_info_section":misec,"inside_codegen_method_array":str(in_method_array).lower(),
    "static_class_layout_plausible":str((not in_method_array) and misec in (".data",".rdata")).lower()})
 return candidates,methods,refs,contexts,class_rows,confirmed,module_name,count

def init_worker(path,call_targets,string_targets,code_targets=(),data_targets=(),data_range=()):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,call_targets=set(call_targets),string_targets=set(string_targets),code_targets=set(code_targets),data_targets=set(data_targets),data_range=tuple(data_range))
def worker(batch):
 m=_G["mm"];md=_G["md"];ct=_G["call_targets"];stargets=_G["string_targets"];cdtargets=_G["code_targets"]
 calls=[];refs=[];coderefs=[];ptrrefs=[];virtual_rows=[];float_rows=[];module_code_refs=[];ni=0
 for st,en,fo in batch:
  cbregs={};pairs={};idx=0
  insns=list(md.disasm(m[fo:fo+(en-st)],BASE+st))
  for pos,ins in enumerate(insns):
   ni+=1;idx+=1
   for reg,v in list(cbregs.items()):
    if idx-v["idx"]>6:cbregs.pop(reg,None)
   for reg,v in list(pairs.items()):
    if idx-v["argument_idx"]>4:pairs.pop(reg,None)
   if ins.mnemonic=="call" and ins.operands:
    op0=ins.operands[0]
    if op0.type==X86_OP_IMM:
     rv=op0.imm-BASE
     if rv in ct:calls.append({"caller":st,"site":ins.address-BASE,"target":rv})
    elif op0.type==X86_OP_REG:
     reg=ins.reg_name(op0.reg);pair=pairs.get(reg)
     if pair and idx-pair["argument_idx"]<=4:
      row={"caller":st,"site":ins.address-BASE,"call_reg":reg,
       "base":pair["base"],"function_load_site":hex(pair["function_site"]),
       "argument_load_sites":hex(pair["argument_site"]),
       "pair_distance":idx-pair["function_idx"],"instruction":ins.mnemonic+" "+ins.op_str}
      virtual_rows.append(row)
      for dist,nxt in enumerate(insns[pos+1:pos+13],1):
       if nxt.mnemonic=="call":break
       r0=False;w0=False
       for oi,op in enumerate(nxt.operands):
        if op.type==X86_OP_REG and nxt.reg_name(op.reg).lower()=="xmm0":
         if op.access & CS_AC_READ:
          if not (oi==0 and op.access & CS_AC_WRITE and nxt.mnemonic in ("xorps","pxor","vxorps","vpxor")):r0=True
         if op.access & CS_AC_WRITE:w0=True
       if r0:
        float_rows.append({"caller":st,"site":ins.address-BASE,"call_reg":reg,
         "return_use_site":nxt.address-BASE,"return_use_distance":dist,
         "return_use_mnemonic":nxt.mnemonic,"return_use_operand":nxt.op_str,
         "base":pair["base"],"function_load_site":hex(pair["function_site"]),
         "argument_load_sites":hex(pair["argument_site"]),"instruction":ins.mnemonic+" "+ins.op_str})
        break
       if w0:break
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     rv=ins.address+ins.size+op.mem.disp-BASE
     if rv in stargets:refs.append({"caller":st,"site":ins.address-BASE,"target":rv,"mnemonic":ins.mnemonic,"operand":ins.op_str})
     if rv in cdtargets:coderefs.append({"caller":st,"site":ins.address-BASE,"target":rv,"mnemonic":ins.mnemonic,"operand":ins.op_str})
     dr=_G.get("data_range",())
     if len(dr)==2 and dr[0]<=rv<=dr[1]:
      module_code_refs.append({"caller":st,"site":ins.address-BASE,"target_data_rva":rv,"delta_from_run_start":rv-dr[0],"mnemonic":ins.mnemonic,"operand":ins.op_str})
     for slot,label in DATA_POINTER_TARGETS.items():
      if abs(rv-slot)<=DATA_POINTER_RADIUS:
       ptrrefs.append({"caller":st,"site":ins.address-BASE,"slot":slot,"target":rv,
        "delta":rv-slot,"slot_label":label,"mnemonic":ins.mnemonic,"operand":ins.op_str})
   load_kind=None;load_base=None;load_dest=None;matches=[]
   if ins.mnemonic.startswith("mov") and len(ins.operands)>=2:
    dst,srcop=ins.operands[0],ins.operands[1]
    if dst.type==X86_OP_REG and srcop.type==X86_OP_MEM and srcop.mem.base!=0 and srcop.mem.disp in (0x100,0x108):
     load_dest=ins.reg_name(dst.reg);load_base=ins.reg_name(srcop.mem.base);load_kind=srcop.mem.disp
     if load_kind==0x108:
      matches=[(r,v.copy()) for r,v in cbregs.items() if v["base"]==load_base and idx-v["idx"]<=6]
   if load_dest:
    cbregs.pop(load_dest,None);pairs.pop(load_dest,None)
    for r,v in list(cbregs.items()):
     if v["base"]==load_dest:cbregs.pop(r,None)
    if load_kind==0x100:cbregs[load_dest]={"base":load_base,"idx":idx,"site":ins.address-BASE}
    elif load_kind==0x108:
     for method_reg,v in matches:
      pairs[method_reg]={"base":load_base,"function_idx":v["idx"],"function_site":v["site"],
       "argument_idx":idx,"argument_site":ins.address-BASE}
   elif ins.operands and ins.operands[0].type==X86_OP_REG and ins.operands[0].access & CS_AC_WRITE:
    wr=ins.reg_name(ins.operands[0].reg);cbregs.pop(wr,None);pairs.pop(wr,None)
    for r,v in list(cbregs.items()):
     if v["base"]==wr:cbregs.pop(r,None)
   if ins.mnemonic=="call":cbregs.clear();pairs.clear()
 return len(batch),ni,calls,refs,coderefs,ptrrefs,virtual_rows,float_rows,module_code_refs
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
 runtime_string_rows=collect_runtime_strings(m,secs)
 table_window_rows,table_run_rows,table_data_refs,table_run_start,table_run_end,table_run_file_start,table_run_file_end=scan_density_codeptr(m,secs,off,secname,bystart)
 assembly_ref_rows,assembly_context_rows=scan_xrender_assembly_refs(m,secs,runtime_string_rows,secname,bystart,table_run_start,table_run_end)
 table_run_functions=set(int(x['target_rva'],16) for x in table_run_rows if x['function_start']=='true' and x['target_rva'])
 codegen_rows,codegen_methods,codegen_refs,codegen_contexts,class_vtable_rows,codegen_confirmed,codegen_name,codegen_count=scan_codegen_registration(m,secs,off,secname,bystart,table_run_start,table_run_rows,assembly_context_rows)
 meta_bytes,meta_keyword_rows=scan_metadata_keywords(meta)
 layout_rows=build_il2cpp_layout_rows()
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 wk=max(1,min(a.workers,os.cpu_count() or 1))
 first_calls=[];refs=[];code_refs=[];pointer_refs=[];virtual_sites=[];float_sites=[];module_code_refs=[];ni=0;nf=0
 print("PASS1_TARGET_STRING_XREFS_AND_FOCUS_CALLS",flush=True)
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,
  initargs=(str(dll),tuple(set(FOCUS)|set(CODE_TARGETS)),tuple(TARGET_STRINGS),tuple(CODE_TARGETS),tuple(DATA_POINTER_TARGETS),(max(0,table_run_start-0x80),table_run_end))) as pool:
  for i,(nfun,nins,cr,sr,qr,pr,vr,fr,mr) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nf+=nfun;ni+=nins;first_calls.extend(cr);refs.extend(sr);code_refs.extend(qr);pointer_refs.extend(pr);virtual_sites.extend(vr);float_sites.extend(fr);module_code_refs.extend(mr)
   if i%20==0 or i==len(batches):
    print("PASS1_PROGRESS",i,"/",len(batches),"INS",ni,"STRING_XREFS",len(refs),"FOCUS_CALLS",len(first_calls),flush=True)
 api_functions=sorted(set(x["caller"] for x in refs))
 call_targets=set(api_functions)|set(FOCUS)|set(CODE_TARGETS)
 second_calls=[];ni2=0;nf2=0
 print("PASS2_CALLERS_OF_VEGETATION_APIS_AND_FOCUS_FUNCTIONS",flush=True)
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,
  initargs=(str(dll),tuple(call_targets),(),tuple(CODE_TARGETS),tuple(DATA_POINTER_TARGETS),(max(0,table_run_start-0x80),table_run_end))) as pool:
  for i,(nfun,nins,cr,sr,qr,pr,vr,fr,mr) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nf2+=nfun;ni2+=nins;second_calls.extend(cr);code_refs.extend(qr);pointer_refs.extend(pr);virtual_sites.extend(vr);float_sites.extend(fr);module_code_refs.extend(mr)
   if i%20==0 or i==len(batches):
    print("PASS2_PROGRESS",i,"/",len(batches),"INS",ni2,"CALL_REFS",len(second_calls),flush=True)
 api_caller_rows=[]
 for x in second_calls:
  if x["target"] in api_functions:
   api_caller_rows.append({"caller":hex(x["caller"]),"site":hex(x["site"]),
    "target_rva":hex(x["target"]),"api_label":";".join(sorted(set(TARGET_STRINGS[y["target"]] for y in refs if y["caller"]==x["target"])))})
 focus_call_rows=[]
 focus_seen=set()
 for x in first_calls+second_calls:
  key=(x["caller"],x["site"],x["target"])
  if x["target"] in FOCUS and key not in focus_seen:
   focus_seen.add(key)
   focus_call_rows.append({"caller":hex(x["caller"]),"site":hex(x["site"]),
    "target_rva":hex(x["target"]),"target_label":FOCUS[x["target"]]})
 density_unique={}
 for x in first_calls+second_calls:
  if x["target"] in (0x2201400,0x25e52d0):
   density_unique[(x["caller"],x["site"],x["target"])]=x
 density_getter_sites=[x for x in density_unique.values() if x["target"]==0x2201400]
 density_setter_sites=[x for x in density_unique.values() if x["target"]==0x25e52d0]
 density_callers=set(x["caller"] for x in density_getter_sites+density_setter_sites)
 density_counts={}
 for x in density_getter_sites:
  density_counts.setdefault(x["caller"],{"getter":0,"setter":0})["getter"]+=1
 for x in density_setter_sites:
  density_counts.setdefault(x["caller"],{"getter":0,"setter":0})["setter"]+=1
 code_call_map={}
 for x in first_calls+second_calls:
  if x["target"] in CODE_TARGETS:code_call_map[(x["caller"],x["site"],x["target"])]=x
 code_call_rows=[{"caller":hex(x["caller"]),"site":hex(x["site"]),
  "target_rva":hex(x["target"]),"target_label":CODE_TARGETS[x["target"]]} for x in code_call_map.values()]
 code_ref_map={(x["caller"],x["site"],x["target"]):x for x in code_refs}
 code_refs=list(code_ref_map.values())
 module_code_refs=list({(x['caller'],x['site'],x['target_data_rva']):x for x in module_code_refs}.values())
 pointer_ref_map={(x["caller"],x["site"],x["slot"],x["target"]):x for x in pointer_refs}
 pointer_refs=list(pointer_ref_map.values())
 target_rows=[]
 for rv,label in TARGET_STRINGS.items():
  rr=[x for x in refs if x["target"]==rv]
  target_rows.append({"target_rva":hex(rv),"api_label":label,"xref_sites":len(rr),
   "xref_functions":len(set(x["caller"] for x in rr)),
   "wrapper_functions":";".join(sorted(set(hex(x["caller"]) for x in rr)))})
 caller_functions=set(api_functions)|set(x["caller"] for x in second_calls if x["target"] in api_functions)
 focus_functions=set(FOCUS)
 code_ref_callers=set(x['caller'] for x in code_refs);code_call_callers=set(int(x['caller'],16) for x in code_call_rows)
 pointer_ref_callers=set(x['caller'] for x in pointer_refs)
 virtual_sites=list({(x['caller'],x['site']):x for x in virtual_sites}.values())
 float_sites=list({(x['caller'],x['site']):x for x in float_sites}.values())
 virtual_callers=set(x['caller'] for x in virtual_sites)
 float_callers=set(x['caller'] for x in float_sites)
 run_row_by_target={int(x['target_rva'],16):x for x in table_run_rows if x['target_rva']}
 slot8_float_family_rows=[]
 for x in float_sites:
  row=run_row_by_target.get(x['caller'])
  if row is not None and x['call_reg']=='r8' and x['base']=='rdx':
   slot8_float_family_rows.append({'function':hex(x['caller']),'code_pointer_rva':row['data_rva'],
    'pointer_index':(int(row['data_rva'],16)-table_run_start)//8,'target_rva':row['target_rva'],
    'call_site':hex(x['site']),'return_use_site':hex(x['return_use_site']),
    'return_use_mnemonic':x['return_use_mnemonic'],'return_use_operand':x['return_use_operand']})
 pointer_near_callers=set(x['caller'] for x in pointer_refs if abs(x['delta'])<=0x100)
 independent_callers=caller_functions|focus_functions|density_callers|code_ref_callers|code_call_callers|pointer_near_callers|table_run_functions
 virtual_relevant_callers=virtual_callers & independent_callers
 float_relevant_callers=float_callers & independent_callers
 dis_targets=sorted(independent_callers)
 print('DISASM_SET_COUNTS','api='+str(len(caller_functions)),'focus='+str(len(focus_functions)),'density='+str(len(density_callers)),'code_ref='+str(len(code_ref_callers)),'code_call='+str(len(code_call_callers)),'pointer_near='+str(len(pointer_near_callers)),'virtual_all='+str(len(virtual_callers)),'virtual_independent='+str(len(virtual_relevant_callers)),'float_return_all='+str(len(float_callers)),'float_return_independent='+str(len(float_relevant_callers)),'total='+str(len(dis_targets)),flush=True)
 if len(dis_targets)>2400:raise SystemExit("DENSITY_CALLER_DISASSEMBLY_LIMIT_EXCEEDED="+str(len(dis_targets)))
 dis=[];datarefs=[];funcrows=[];density_rows=[];field_access_rows=[]
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 for fn in dis_targets:
  if fn not in bystart:continue
  en,fo=bystart[fn];size=en-fn
  insns=list(md.disasm(m[fo:fo+size],BASE+fn))
  field_access_rows.extend(track_getter_fields(insns,fn))
  labels=sorted(set(TARGET_STRINGS[x["target"]] for x in refs if x["caller"]==fn))
  focus_label=FOCUS.get(fn,"")
  funcrows.append({"function":hex(fn),"size":size,"instructions":len(insns),
   "vegetation_api_labels":";".join(labels),"focus_label":focus_label})
  dc=density_counts.get(fn,{"getter":0,"setter":0})
  texts=[ins.op_str for ins in insns]
  f190=sum(1 for z in texts if "+ 0x190" in z)
  f1f0=sum(1 for z in texts if "+ 0x1f0" in z)
  f1e8=sum(1 for z in texts if "+ 0x1e8" in z)
  f1e9=sum(1 for z in texts if "+ 0x1e9" in z)
  direct_targets=[]
  for ins in insns:
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    direct_targets.append(ins.operands[0].imm-BASE)
  density_rows.append({"caller":hex(fn),"getter_calls":dc["getter"],"setter_calls":dc["setter"],
   "size":size,"instructions":len(insns),"field_190_memrefs":f190,
   "field_1f0_memrefs":f1f0,"field_1e8_memrefs":f1e8,"field_1e9_memrefs":f1e9,
   "calls_density_grid_producer":direct_targets.count(0x1eeccd0),
   "calls_density_grid_orchestrator":direct_targets.count(0x1eec3c0),
   "calls_compute_dispatcher":direct_targets.count(0x1eedb70),
   "calls_vegetation_builder":direct_targets.count(0x1edac00),
   "calls_vegetation_draw_capture":direct_targets.count(0x1ed7180)})
  dis.append("\n"+"="*90+"\nFUNCTION_RVA="+hex(fn)+" VA="+hex(BASE+fn)+
   " SIZE="+str(size)+" INSTRUCTIONS="+str(len(insns))+
   " API_LABELS="+(";".join(labels))+" FOCUS_LABEL="+focus_label)
  for ins in insns:
   dis.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
   if ins.mnemonic=="call":
    typ="INDIRECT";tgt=""
    if ins.operands and ins.operands[0].type==X86_OP_IMM:
     typ="DIRECT";tgt=hex(ins.operands[0].imm-BASE)
    datarefs.append({"function":hex(fn),"site":hex(ins.address-BASE),
     "kind":"CALL_"+typ,"target":tgt,"detail":ins.op_str})
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    rv=ins.address+ins.size+op.mem.disp-BASE
    txt=stringmap.get(rv,"")
    po=off(rv);q=u64(m,po) if po is not None and po+8<=len(m) else 0
    if txt or secname(rv) in (".data",".rdata"):
     datarefs.append({"function":hex(fn),"site":hex(ins.address-BASE),
      "kind":"RIP_DATA","target":hex(rv),"detail":txt if txt else "QWORD="+hex(q)})
 csvout(out/"01_target_strings.csv",["target_rva","api_label","xref_sites","xref_functions","wrapper_functions"],target_rows)
 csvout(out/"02_string_xrefs.csv",["caller","site","target_rva","api_label","mnemonic","operand"],[
  {"caller":hex(x["caller"]),"site":hex(x["site"]),"target_rva":hex(x["target"]),
   "api_label":TARGET_STRINGS[x["target"]],"mnemonic":x["mnemonic"],"operand":x["operand"]} for x in refs])
 csvout(out/"03_api_callers.csv",["caller","site","target_rva","api_label"],api_caller_rows)
 csvout(out/"04_focus_calls.csv",["caller","site","target_rva","target_label"],focus_call_rows)
 (out/"05_function_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 csvout(out/"06_function_refs.csv",["function","site","kind","target","detail"],datarefs)
 csvout(out/"07_function_index.csv",["function","size","instructions","vegetation_api_labels","focus_label"],funcrows)
 csvout(out/"11_density_callers.csv",["caller","getter_calls","setter_calls","size","instructions","field_190_memrefs","field_1f0_memrefs","field_1e8_memrefs","field_1e9_memrefs","calls_density_grid_producer","calls_density_grid_orchestrator","calls_compute_dispatcher","calls_vegetation_builder","calls_vegetation_draw_capture"],[r for r in density_rows if int(r["getter_calls"])+int(r["setter_calls"])>0])
 csvout(out/"08_matching_strings.csv",["rva","section","length","text"],strings)
 csvout(out/"10_code_callers.csv",["caller","site","target_rva","target_label"],code_call_rows)
 csvout(out/"12_code_refs.csv",["caller","site","target_rva","target_label","mnemonic","operand"],[
  {"caller":hex(x["caller"]),"site":hex(x["site"]),"target_rva":hex(x["target"]),
   "target_label":CODE_TARGETS[x["target"]],"mnemonic":x["mnemonic"],"operand":x["operand"]} for x in code_refs])
 qword_targets={BASE+rv:label for rv,label in CODE_TARGETS.items()}
 pointer_rows=[]
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  st=sec["raw"];en=min(len(m),st+sec["rs"]);first=((st+7)//8)*8
  for pos in range(first,en-7,8):
   q=u64(m,pos)
   if q in qword_targets:
    pointer_rows.append({"section":sec["name"],"data_rva":hex(sec["va"]+(pos-st)),
     "file_offset":hex(pos),"pointer_va":hex(q),"target_rva":hex(q-BASE),"target_label":qword_targets[q]})
 csvout(out/"13_code_pointer_tables.csv",["section","data_rva","file_offset","pointer_va","target_rva","target_label"],pointer_rows)
 neighborhood_rows=[]
 for slot,label in DATA_POINTER_TARGETS.items():
  so=off(slot)
  if so is None:continue
  for delta in range(-0x100,0x108,8):
   pos=so+delta
   if pos<0 or pos+8>len(m):continue
   q=u64(m,pos);tr=q-BASE
   target_sec=secname(tr) if BASE<=q<BASE+0x80000000 else ""
   isfn=tr in bystart
   fsize=bystart[tr][0]-tr if isfn else 0
   neighborhood_rows.append({"slot_label":label,"slot_rva":hex(slot),"delta":hex(delta),
    "file_offset":hex(pos),"qword":hex(q),"target_rva":hex(tr) if target_sec else "",
    "target_section":target_sec,"pdata_function_start":str(isfn).lower(),
    "function_size":fsize})
 csvout(out/"16_pointer_neighborhoods.csv",["slot_label","slot_rva","delta","file_offset","qword","target_rva","target_section","pdata_function_start","function_size"],neighborhood_rows)
 csvout(out/"14_getter_field_accesses.csv",["function","site","instruction","base","offset","field","access"],field_access_rows)
 csvout(out/"15_pointer_slot_xrefs.csv",["caller","site","slot_rva","slot_label","target_rva","delta","mnemonic","operand"],[
  {"caller":hex(x["caller"]),"site":hex(x["site"]),"slot_rva":hex(x["slot"]),
   "slot_label":x["slot_label"],"target_rva":hex(x["target"]),"delta":hex(x["delta"]),
   "mnemonic":x["mnemonic"],"operand":x["operand"]} for x in pointer_refs])
 csvout(out/"17_virtual_calls.csv",["caller","site","call_reg","base","function_load_site","argument_load_sites","pair_distance","instruction"],[
  {"caller":hex(x["caller"]),"site":hex(x["site"]),"call_reg":x["call_reg"],"base":x["base"],
   "function_load_site":x["function_load_site"],"argument_load_sites":x["argument_load_sites"],"pair_distance":x["pair_distance"],
   "instruction":x["instruction"]} for x in virtual_sites])
 csvout(out/"18_float_returns.csv",["caller","site","call_reg","return_use_site","return_use_distance","return_use_mnemonic","return_use_operand","base","function_load_site","argument_load_sites","instruction"],[
  {"caller":hex(x["caller"]),"site":hex(x["site"]),"call_reg":x["call_reg"],
   "return_use_site":hex(x["return_use_site"]),"return_use_distance":x["return_use_distance"],
   "return_use_mnemonic":x["return_use_mnemonic"],"return_use_operand":x["return_use_operand"],
   "base":x["base"],"function_load_site":x["function_load_site"],
   "argument_load_sites":x["argument_load_sites"],"instruction":x["instruction"]} for x in float_sites])
 csvout(out/"19_il2cpp_runtime_strings.csv",["rva","section","length","text"],runtime_string_rows)
 csvout(out/"20_density_module_window.csv",["delta_from_writer_slot","data_rva","file_offset","qword","target_rva","target_section","executable","function_start","function_size","value_type"],table_window_rows)
 csvout(out/"21_density_module_run.csv",["delta_from_writer_slot","data_rva","file_offset","qword","target_rva","target_section","executable","function_start","function_size","value_type"],table_run_rows)
 csvout(out/"22_density_module_refs.csv",["source_section","source_rva","source_file_offset","target_data_rva","delta_from_run_start","prev2","prev1","next1","next2"],table_data_refs)
 csvout(out/"23_density_module_code_refs.csv",["caller","site","target_data_rva","delta_from_run_start","mnemonic","operand"],[
  {"caller":hex(x["caller"]),"site":hex(x["site"]),"target_data_rva":hex(x["target_data_rva"]),"delta_from_run_start":hex(x["delta_from_run_start"]),"mnemonic":x["mnemonic"],"operand":x["operand"]} for x in module_code_refs])
 csvout(out/"24_meta_keyword_strings.csv",["file_offset","encoding","length","text"],meta_keyword_rows)
 csvout(out/"25_il2cpp_layout_map.csv",["item","value","source"],layout_rows)
 (out/"26_metadata_header.txt").write_text("METADATA_SIZE="+str(len(meta_bytes))+"\nMETADATA_SHA256="+ms+"\nFIRST_64_BYTES="+meta_bytes[:64].hex()+"\n",encoding="utf-8")
 csvout(out/"27_xrender_slot8_float_family.csv",["function","code_pointer_rva","pointer_index","target_rva","call_site","return_use_site","return_use_mnemonic","return_use_operand"],slot8_float_family_rows)
 csvout(out/"28_xrender_assembly_refs.csv",["assembly","string_rva","source_section","source_rva","file_offset","pointer_value"],assembly_ref_rows)
 csvout(out/"29_xrender_assembly_context.csv",["assembly","reference_source_rva","delta","context_rva","qword","target_rva","target_section","function_start","points_into_density_code_run","points_to_xrender_string"],assembly_context_rows)
 csvout(out/"30_codegen_module_candidates.csv",["module_struct_rva","module_name_ptr","module_name_rva","module_name","method_pointer_count","method_pointer_array_ptr","method_pointer_array_rva","observed_array_qwords","array_pointer_match","count_match","module_name_valid","confirmed_codegen_module","density_writer_index"],codegen_rows)
 csvout(out/"31_codegen_method_pointers.csv",["pointer_index","array_slot_rva","pointer_va","target_rva","target_section","function_start","function_size","is_density_writer","is_slot8_float_family"],codegen_methods)
 csvout(out/"32_codegen_reference_sites.csv",["source_section","source_rva","source_file_offset","target_rva","target_label","prev_qword","next_qword"],codegen_refs)
 csvout(out/"33_codegen_module_context.csv",["owner","owner_rva","delta","context_rva","qword","target_rva","target_section","target_string"],codegen_contexts)
 csvout(out/"34_class_vtable_candidates.csv",["source_section","method_ptr_slot_rva","candidate_class_rva","class_first_qword","class_first_qword_section","method_info_qword","method_info_section","inside_codegen_method_array","static_class_layout_plausible"],class_vtable_rows)
 csvout(out/"35_density_family_code_refs.csv",["caller","site","target_data_rva","delta_from_run_start","mnemonic","operand"],[{"caller":hex(x["caller"]),"site":hex(x["site"]),"target_data_rva":hex(x["target_data_rva"]),"delta_from_run_start":hex(x["delta_from_run_start"]),"mnemonic":x["mnemonic"],"operand":x["operand"]} for x in module_code_refs])
 notes=[
  "GA70 READ-ONLY XRENDER MODULE AND VIRTUAL FLOAT RETURN SCAN",
  "Searches exact RIP-relative references to Unity vegetation, Terrain grass, and softVegetation API method strings.",
  "Pass 1 also tracks direct calls to the GA56 density/ComputeShader focus functions.",
  "Pass 2 finds direct callers of every function that references a target API string, plus the GA56 focus functions.",
  "Disassembles every direct caller of XRenderVegetationDensity getter/setter, all Unity vegetation API wrappers/callers, and the density/ComputeShader focus functions.",
  "GA61 continues direct-call, RIP-relative code-reference, and aligned .data/.rdata QWORD pointer checks for density writer/helper RVAs.",
  "Getter field tracking follows RAX return aliases through MOV copies, records exact reads/writes at selected singleton offsets, and conservatively drops volatile aliases at calls.",
  "GA69 scans executable RIP-relative operands within 64 KiB of the three .data pointer cells, not only exact cell references.",
  "GA69 records generic IL2CPP virtual-dispatch candidates in 17_virtual_calls.csv; the pattern alone is not evidence of a vegetation callback.",
  "18_float_returns.csv records virtual calls whose XMM0 return value is read within the next 12 instructions, stopping before another call or an XMM0 overwrite.",
  "The density writer at RVA 0x25E52D0 is expected to appear because its indirect return is stored to singleton+0x190.",
  "Full disassembly is restricted to independent vegetation/density callers and focus functions; generic virtual-dispatch matches remain in CSV only.",
  "The legacy density caller table counts broad memory operands; use 14_getter_field_accesses.csv for precise getter-return-object accesses.",
  "An API wrapper xref proves a method reference exists; caller chains must be examined before attributing an effect to static grass.",
  "GA69 identifies executable pointers by PE section characteristics, including the custom il2cpp section that GA68 omitted.",
  "19_il2cpp_runtime_strings.csv preserves the layout format and assembly names; 24_meta_keyword_strings.csv scans raw metadata strings read-only.",
  "The corrected executable-pointer run is recorded in 20/21; data and instruction references are in 22/23.",
  "The function pointer cluster is only a candidate method-pointer array until registration or metadata mapping confirms it.",
  "GA70 mapped WorldX XRender assembly-name references and the candidate executable method-pointer run.",
  "GA71 checks the Il2CppCodeGenModule layout: moduleName, methodPointerCount, and methodPointers.",
  "31_codegen_method_pointers.csv indexes the candidate module methods and the five slot-8 float-return wrappers.",
  "32/33 record static data references and bounded contexts around the module descriptor and XRender data objects.",
  "34 only treats an entry as a possible static class vtable when a writer pointer at class+0x100 has a plausible MethodInfo at +0x108; method-array entries are excluded.",
  "A confirmed codegen module index does not by itself identify a class/type name; metadata mapping remains separate.",
  "GA70 isolates vtable-slot-8 calls with float return use inside the density executable-pointer run.",
  "Singleton offset 0x1AC is tracked as an unnamed field; no semantic label is inferred.",
  "25_il2cpp_layout_map.csv records the offsets reported by the internal layout formatter and derives the density writer vtable slot.",
  "No process memory access, process writes, game-file writes, or UAB writes are performed."
 ]
 (out/"09_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 summary=[
  "ANIIMO GA71 CODEGEN MODULE INDEX TRACE (READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
  "PDATA_FUNCTIONS="+str(len(funcs)),
  "PASS1_FUNCTIONS="+str(nf),"PASS1_INSTRUCTIONS="+str(ni),
  "PASS2_FUNCTIONS="+str(nf2),"PASS2_INSTRUCTIONS="+str(ni2),
  "TARGET_API_STRINGS="+str(len(TARGET_STRINGS)),
  "API_STRING_XREF_SITES="+str(len(refs)),
  "API_WRAPPER_FUNCTIONS="+str(len(api_functions)),
  "API_CALLER_REFERENCES="+str(len(api_caller_rows)),
  "API_CALLER_FUNCTIONS="+str(len(set(x["caller"] for x in api_caller_rows))),
  "FOCUS_CALL_REFERENCES="+str(len(focus_call_rows)),
  "DENSITY_GETTER_CALL_SITES="+str(len(density_getter_sites)),
  "DENSITY_GETTER_CALLER_FUNCTIONS="+str(len(set(x["caller"] for x in density_getter_sites))),
  "DENSITY_SETTER_CALL_SITES="+str(len(density_setter_sites)),
  "DENSITY_SETTER_CALLER_FUNCTIONS="+str(len(set(x["caller"] for x in density_setter_sites))),
  "DENSITY_CALLERS_DISASSEMBLED="+str(sum(1 for x in density_rows if int(x["getter_calls"])+int(x["setter_calls"])>0)),
  "FUNCTIONS_DISASSEMBLED="+str(len(funcrows)),
  "FUNCTIONS_DISASM_OMITTED="+str(max(0,len(dis_targets)-len(funcrows))),
  "MATCHING_STRINGS="+str(len(strings)),
  "FUNCTION_DATA_REFERENCES="+str(len(datarefs)),
  "CODE_TARGETS="+str(len(CODE_TARGETS)),
  "CODE_DIRECT_CALL_REFERENCES="+str(len(code_call_rows)),
  "CODE_RIP_REFERENCE_SITES="+str(len(code_refs)),
  "POINTER_SLOT_XREF_SITES="+str(len(pointer_refs)),
  "POINTER_SLOT_CALLER_FUNCTIONS="+str(len(pointer_ref_callers)),
  "IL2CPP_VIRTUAL_DISPATCH_SITES="+str(len(virtual_sites)),
  "IL2CPP_VIRTUAL_DISPATCH_FUNCTIONS="+str(len(virtual_callers)),
  "XMM0_FLOAT_RETURN_SITES="+str(len(float_sites)),
  "XMM0_FLOAT_RETURN_FUNCTIONS="+str(len(float_callers)),
  "DENSITY_WRITER_VIRTUAL_CALLS="+str(sum(1 for x in virtual_sites if x["caller"]==0x25e52d0)),
  "DENSITY_WRITER_FLOAT_RETURN_USES="+str(sum(1 for x in float_sites if x["caller"]==0x25e52d0)),
  "POINTER_NEIGHBORHOOD_ROWS="+str(len(neighborhood_rows)),
  "CODE_POINTER_TABLE_HITS="+str(len(pointer_rows)),
  "GETTER_OBJECT_FIELD_ACCESSES="+str(len(field_access_rows)),
  "GETTER_OBJECT_FIELD_WRITES="+str(sum(1 for x in field_access_rows if "W" in x["access"])),
  "IL2CPP_LAYOUT_FORMAT_XREFS="+str(sum(1 for x in refs if x["target"]==0x65b7940)),
  "IL2CPP_DELEGATE_WARNING_XREFS="+str(sum(1 for x in refs if x["target"]==0x65fa060)),
  "IL2CPP_RUNTIME_STRINGS="+str(len(runtime_string_rows)),
  "XRENDER_ASSEMBLY_REFERENCE_SITES="+str(len(assembly_ref_rows)),
  "XRENDER_ASSEMBLY_CONTEXT_ROWS="+str(len(assembly_context_rows)),
  "SLOT8_FLOAT_FAMILY_IN_RUN="+str(len(slot8_float_family_rows)),
  "SINGLETON_OFFSET_1AC_ACCESSES="+str(sum(1 for x in field_access_rows if x["offset"]=="0x1ac")),
  "SINGLETON_OFFSET_1AC_WRITES="+str(sum(1 for x in field_access_rows if x["offset"]=="0x1ac" and "W" in x["access"])),
  "DENSITY_CODEPTR_RUN_START=0x%X"%table_run_start,
  "DENSITY_CODEPTR_RUN_END=0x%X"%table_run_end,
  "DENSITY_CODEPTR_RUN_QWORDS="+str(len(table_run_rows)),
  "DENSITY_EXEC_POINTERS_IN_WINDOW="+str(sum(1 for x in table_window_rows if x["executable"]=="true")),
  "DENSITY_CODEPTR_FUNCTIONS="+str(len(table_run_functions)),
  "DENSITY_CODEPTR_ARRAY_DATA_REFS="+str(len(table_data_refs)),
  "DENSITY_CODEPTR_ARRAY_CODE_REFS="+str(len(module_code_refs)),
  "DENSITY_VTABLE_OFFSET=0x80","DENSITY_VIRTUAL_METHOD_POINTER_OFFSET=0x100","DENSITY_VIRTUAL_SLOT_INDEX=8",
  "CODEGEN_MODULE_CANDIDATES="+str(len(codegen_rows)),
  "CODEGEN_MODULE_CONFIRMED="+str(codegen_confirmed),
  "CODEGEN_MODULE_NAME="+(codegen_name or "UNRESOLVED"),
  "CODEGEN_METHOD_POINTER_COUNT="+str(codegen_count),
  "DENSITY_WRITER_MODULE_INDEX="+str(next((x["pointer_index"] for x in codegen_methods if x["is_density_writer"]=="true"),"UNRESOLVED")),
  "CODEGEN_DATA_REFERENCE_ROWS="+str(len(codegen_refs)),
  "CODEGEN_CONTEXT_ROWS="+str(len(codegen_contexts)),
  "STATIC_CLASS_VTABLE_CANDIDATES="+str(len(class_vtable_rows)),
  "STATIC_CLASS_VTABLE_PLAUSIBLE="+str(sum(1 for x in class_vtable_rows if x["static_class_layout_plausible"]=="true")),
  "IL2CPP_METADATA_SIZE="+str(len(meta_bytes)),"METADATA_KEYWORD_STRINGS="+str(len(meta_keyword_rows)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE",
  "READ_ONLY=True","REPORT_FILES=36"
 ]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 for x in target_rows:
  print("API_XREF",x["target_rva"],x["api_label"],"SITES="+str(x["xref_sites"]),
   "FUNCTIONS="+str(x["xref_functions"]))
 for x in code_call_rows:print("CODE_CALL",x["caller"],x["site"],x["target_rva"],x["target_label"])
 for x in pointer_rows:print("CODE_POINTER",x["section"],x["data_rva"],x["target_rva"],x["target_label"])

 for x in float_sites:
  if x["caller"]==0x25e52d0:print("DENSITY_WRITER_FLOAT_RETURN",hex(x["site"]),hex(x["return_use_site"]),x["return_use_mnemonic"],x["return_use_operand"])
 for x in pointer_refs:print("POINTER_SLOT_XREF",hex(x["caller"]),hex(x["site"]),hex(x["slot"]),hex(x["target"]),x["slot_label"],x["mnemonic"],x["operand"])
 for x in virtual_sites:
  if x["caller"]==0x25e52d0:print("DENSITY_WRITER_VIRTUAL_DISPATCH",hex(x["site"]),x["call_reg"],x["base"])
 m.close();f.close()
if __name__=="__main__":main()
'@
$enc=New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($scan,$scanner,$enc)
$scannerBytes=(Get-Item $scan).Length
Write-Host ('SCANNER_BYTES='+$scannerBytes)
if($scannerBytes -lt 10000){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --meta $meta --out $out --workers 7
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$names=@('00.txt','01_target_strings.csv','02_string_xrefs.csv','03_api_callers.csv','04_focus_calls.csv','05_function_disasm.txt','06_function_refs.csv','07_function_index.csv','08_matching_strings.csv','09_notes.txt','11_density_callers.csv','10_code_callers.csv','12_code_refs.csv','13_code_pointer_tables.csv','14_getter_field_accesses.csv','15_pointer_slot_xrefs.csv','16_pointer_neighborhoods.csv','17_virtual_calls.csv','18_float_returns.csv','19_il2cpp_runtime_strings.csv','20_density_module_window.csv','21_density_module_run.csv','22_density_module_refs.csv','23_density_module_code_refs.csv','24_meta_keyword_strings.csv','25_il2cpp_layout_map.csv','26_metadata_header.txt','27_xrender_slot8_float_family.csv','28_xrender_assembly_refs.csv','29_xrender_assembly_context.csv','30_codegen_module_candidates.csv','31_codegen_method_pointers.csv','32_codegen_reference_sites.csv','33_codegen_module_context.csv','34_class_vtable_candidates.csv','35_density_family_code_refs.csv')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 36){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$report=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'READ_ONLY=True','GAME_FILES_MODIFIED=FALSE','PROCESS_MEMORY_WRITTEN=FALSE')){
 if($report -notmatch [regex]::Escape($v)){throw ('REPORT_VALIDATION_FAILED='+$v)}
}
$targets=@(Import-Csv -LiteralPath (Join-Path $out '01_target_strings.csv'))
if($targets.Count -ne 47){throw ('TARGET_STRING_COUNT='+$targets.Count)}
$xrefs=@(Import-Csv -LiteralPath (Join-Path $out '02_string_xrefs.csv'))
Write-Host ('API_STRING_XREF_SITES='+$xrefs.Count)
Write-Host ('API_WRAPPER_FUNCTIONS='+@($xrefs | Select-Object -ExpandProperty caller -Unique).Count)
Write-Host 'TARGET_STRING_COUNT_VERIFIED=47'
Write-Host 'READ_ONLY_SCAN_VALIDATED=True'
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $branchSrc $repo $repoDir
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir sparse-checkout set --no-cone /R/GA71C.ps1
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$dest=Join-Path $repoDir ('R\O71C_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add --sparse -f -- ('R/O71C_'+$tag)
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA71 IL2CPP codegen module trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga71c-'+$tag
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
 $path='R/O71C_'+$tag+'/'+$f.Name
 $lh=(& $git -C $repoDir rev-parse ('HEAD:'+($path -replace '\\','/'))).Trim()
 $rh=(& $git -C $repoDir rev-parse ('FETCH_HEAD:'+($path -replace '\\','/'))).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('REMOTE_BLOB_MISMATCH='+$f.Name)}
 $verified++
}
$reportUrl='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O71C_'+$tag
$clipParts=New-Object 'System.Collections.Generic.List[string]'
$clipParts.Add('ANIIMO GA71C - RECORTE PARA ANALISE')
$clipParts.Add('BRANCH='+$publish)
$clipParts.Add('COMMIT='+$local)
$clipParts.Add('HASH_MATCH=True')
$clipParts.Add('READBACK='+$verified)
$clipParts.Add('REPORT='+$reportUrl)
$clipParts.Add('')
$clipParts.Add('===== 00 SUMMARY =====')
$clipParts.Add((Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw).Trim())
$clipParts.Add('')
$clipParts.Add('===== 27 XRENDER SLOT8 FLOAT FAMILY =====')
$sf=@(Import-Csv -LiteralPath (Join-Path $out '27_xrender_slot8_float_family.csv'))
if($sf.Count){$clipParts.Add((($sf | Format-Table function,pointer_index,call_site,return_use_site,return_use_operand -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 28 XRENDER ASSEMBLY NAME REFERENCES =====')
$ar=@(Import-Csv -LiteralPath (Join-Path $out '28_xrender_assembly_refs.csv'))
if($ar.Count){$clipParts.Add((($ar | Format-Table assembly,string_rva,source_section,source_rva -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 29 XRENDER ASSEMBLY DATA CONTEXT =====')
$ax=@(Import-Csv -LiteralPath (Join-Path $out '29_xrender_assembly_context.csv') | Where-Object {$_.points_into_density_code_run -eq 'true' -or $_.points_to_xrender_string -eq 'true' -or $_.function_start -eq 'true'} | Select-Object -First 100)
if($ax.Count){$clipParts.Add((($ax | Format-Table assembly,reference_source_rva,delta,context_rva,qword,target_rva,target_section -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 01 VEGETATION API TARGETS =====')
$t=@(Import-Csv -LiteralPath (Join-Path $out '01_target_strings.csv'))
if($t.Count){$clipParts.Add((($t | Format-Table target_rva,api_label,xref_sites,xref_functions -AutoSize | Out-String -Width 220).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 02 API STRING XREFS =====')
$xr=@(Import-Csv -LiteralPath (Join-Path $out '02_string_xrefs.csv') | Select-Object -First 100)
if($xr.Count){$clipParts.Add((($xr | Format-Table caller,site,target_rva,api_label -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 03 DIRECT CALLERS OF VEGETATION API WRAPPERS =====')
$ac=@(Import-Csv -LiteralPath (Join-Path $out '03_api_callers.csv') | Select-Object -First 90)
if($ac.Count){$clipParts.Add((($ac | Format-Table caller,site,target_rva,api_label -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 04 DENSITY / COMPUTE FOCUS CALLS =====')
$fc=@(Import-Csv -LiteralPath (Join-Path $out '04_focus_calls.csv') | Select-Object -First 100)
if($fc.Count){$clipParts.Add((($fc | Format-Table caller,site,target_rva,target_label -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 11 DENSITY CALLER INDEX (TOP 100) =====')
$dc=@(Import-Csv -LiteralPath (Join-Path $out '11_density_callers.csv') | Sort-Object {[int]$_.getter_calls} -Descending | Select-Object -First 100)
if($dc.Count){$clipParts.Add((($dc | Format-Table caller,getter_calls,setter_calls,field_190_memrefs,field_1f0_memrefs,calls_density_grid_producer,calls_compute_dispatcher,calls_vegetation_builder -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 07 FUNCTION INDEX =====')
$fi=@(Import-Csv -LiteralPath (Join-Path $out '07_function_index.csv'))
if($fi.Count){$clipParts.Add((($fi | Format-Table function,size,instructions,vegetation_api_labels,focus_label -AutoSize | Out-String -Width 260).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 05 PRIORITY DISASSEMBLY =====')
$fa=@(Import-Csv -LiteralPath (Join-Path $out '14_getter_field_accesses.csv') | Where-Object {$_.offset -in @('0x190','0x1ac','0x1f0','0x1f4','0x1f8','0x1e8','0x1e9','0x1c4')})
if($fa.Count){$clipParts.Add((($fa | Select-Object -First 110 | Format-Table function,site,offset,field,access,instruction -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 10 CODE CALLERS =====')
$cc=@(Import-Csv -LiteralPath (Join-Path $out '10_code_callers.csv'))
if($cc.Count){$clipParts.Add((($cc | Format-Table caller,site,target_rva,target_label -AutoSize | Out-String -Width 220).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 15 POINTER SLOT NEIGHBORHOOD XREFS =====')
$px=@(Import-Csv -LiteralPath (Join-Path $out '15_pointer_slot_xrefs.csv') | Select-Object -First 60)
if($px.Count){$clipParts.Add((($px | Format-Table caller,site,slot_rva,slot_label,target_rva,delta,mnemonic,operand -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 20 DENSITY MODULE POINTER WINDOW SUMMARY =====')
$run=@(Import-Csv -LiteralPath (Join-Path $out '21_density_module_run.csv'));$dr=@(Import-Csv -LiteralPath (Join-Path $out '22_density_module_refs.csv'));$cr=@(Import-Csv -LiteralPath (Join-Path $out '23_density_module_code_refs.csv'));$clipParts.Add('Run QWORDS='+$run.Count+' DATA_REFS='+$dr.Count+' CODE_REFS='+$cr.Count)
$clipParts.Add('===== 16 POINTER NEIGHBORHOODS =====')
$pn=@(Import-Csv -LiteralPath (Join-Path $out '16_pointer_neighborhoods.csv') | Where-Object {$_.pdata_function_start -eq 'true'} | Select-Object -First 80)
if($pn.Count){$clipParts.Add((($pn | Format-Table slot_label,delta,qword,target_rva,function_size -AutoSize | Out-String -Width 220).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 17 IL2CPP VIRTUAL DISPATCHES =====')
$cb=@(Import-Csv -LiteralPath (Join-Path $out '17_virtual_calls.csv') | Select-Object -First 80)
if($cb.Count){$clipParts.Add((($cb | Format-Table caller,site,call_reg,base,function_load_site,argument_load_sites,pair_distance,instruction -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 18 VIRTUAL CALLS WITH XMM0 FLOAT RETURN USE =====')
$fr=@(Import-Csv -LiteralPath (Join-Path $out '18_float_returns.csv') | Select-Object -First 100)
if($fr.Count){$clipParts.Add((($fr | Format-Table caller,site,call_reg,return_use_site,return_use_distance,return_use_mnemonic,return_use_operand -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('')
$clipParts.Add('===== 19 IL2CPP RUNTIME STRINGS =====')
$rt=@(Import-Csv -LiteralPath (Join-Path $out '19_il2cpp_runtime_strings.csv') | Where-Object {$_.text -match 'Il2CppClass|vtable|method_count|sidecar|CodeGenModule|\.dll'} | Select-Object -First 60)
if($rt.Count){$clipParts.Add((($rt | Format-Table rva,length,text -Wrap -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 22 DENSITY CODE POINTER ARRAY DATA REFERENCES =====')
$mr=@(Import-Csv -LiteralPath (Join-Path $out '22_density_module_refs.csv') | Select-Object -First 60)
if($mr.Count){$clipParts.Add((($mr | Format-Table source_section,source_rva,target_data_rva,delta_from_run_start,prev1,next1 -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 23 DENSITY CODE POINTER ARRAY CODE REFERENCES =====')
$mc=@(Import-Csv -LiteralPath (Join-Path $out '23_density_module_code_refs.csv') | Select-Object -First 80)
if($mc.Count){$clipParts.Add((($mc | Format-Table caller,site,target_data_rva,delta_from_run_start,mnemonic,operand -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 24 GLOBAL METADATA KEYWORD STRINGS =====')
$ms=@(Import-Csv -LiteralPath (Join-Path $out '24_meta_keyword_strings.csv') | Select-Object -First 150)
if($ms.Count){$clipParts.Add((($ms | Format-Table file_offset,encoding,text -Wrap -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 26 METADATA HEADER =====')
$clipParts.Add((Get-Content -LiteralPath (Join-Path $out '26_metadata_header.txt') -Raw).Trim())
$clipParts.Add('===== 25 IL2CPP LAYOUT MAP =====')
$lm=@(Import-Csv -LiteralPath (Join-Path $out '25_il2cpp_layout_map.csv'))
if($lm.Count){$clipParts.Add((($lm | Format-Table item,value,source -AutoSize | Out-String -Width 220).Trim()))}
$clipParts.Add('===== 13 CODE POINTER TABLES =====')
$pt=@(Import-Csv -LiteralPath (Join-Path $out '13_code_pointer_tables.csv'))
if($pt.Count){$clipParts.Add((($pt | Format-Table section,data_rva,target_rva,target_label -AutoSize | Out-String -Width 220).Trim()))}
$dis=Get-Content -LiteralPath (Join-Path $out '05_function_disasm.txt') -Raw
$blocks=[regex]::Split($dis,'(?m)(?=^={20,}\s*$)')
$clipParts.Add('')
$clipParts.Add('===== POINTER SLOT CALLER DISASSEMBLY =====')
$pxFns=@($px | Select-Object -ExpandProperty caller -Unique | Select-Object -First 8)
foreach($fn in $pxFns){
 foreach($block in $blocks){
  if($block -match ('FUNCTION_RVA='+[regex]::Escape($fn)+'(?:\s|$)')){
   $body=$block.Trim()
   if($body.Length -gt 1500){$body=$body.Substring(0,1500)+'[TRUNCATED; FULL FUNCTION IN GITHUB]'}
   $clipParts.Add($body)
  }
 }
}
$priority=@('0x25e52d0','0x25e51c7','0x25e5382','0x25e30c7','0x25e3282','0x17d8590','0x1ed9fc6','0x1eeccd0','0x1edac00','0x1ecaf7a')
foreach($block in $blocks){
 foreach($rv in $priority){
  if($block -match ('FUNCTION_RVA='+[regex]::Escape($rv)+'(?:\s|$)')){
   $body=$block.Trim()
   if($body.Length -gt 1700){$body=$body.Substring(0,1700)+'[TRUNCATED; FULL FUNCTION IN GITHUB]'}
   $clipParts.Add($body)
  }
 }
}

$clipParts.Add('')
$clipParts.Add('===== 30 CODEGEN MODULE CANDIDATE =====')
$gm=@(Import-Csv -LiteralPath (Join-Path $out '30_codegen_module_candidates.csv'))
if($gm.Count){$clipParts.Add((($gm | Format-Table module_struct_rva,module_name,method_pointer_count,method_pointer_array_rva,array_pointer_match,count_match,confirmed_codegen_module,density_writer_index -AutoSize | Out-String -Width 260).Trim()))}
$clipParts.Add('===== 31 METHOD POINTERS: DENSITY FAMILY =====')
$mp=@(Import-Csv -LiteralPath (Join-Path $out '31_codegen_method_pointers.csv') | Where-Object {$_.is_density_writer -eq 'true' -or $_.is_slot8_float_family -eq 'true'})
if($mp.Count){$clipParts.Add((($mp | Format-Table pointer_index,array_slot_rva,target_rva,function_size,is_density_writer,is_slot8_float_family -AutoSize | Out-String -Width 220).Trim()))}
$clipParts.Add('===== 32 CODEGEN DATA REFERENCES =====')
$gr=@(Import-Csv -LiteralPath (Join-Path $out '32_codegen_reference_sites.csv') | Select-Object -First 80)
if($gr.Count){$clipParts.Add((($gr | Format-Table source_section,source_rva,target_rva,target_label,prev_qword,next_qword -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 33 MODULE / XRENDER DATA CONTEXT =====')
$gc=@(Import-Csv -LiteralPath (Join-Path $out '33_codegen_module_context.csv') | Where-Object {$_.owner -eq 'codegen_module_struct' -or $_.owner -eq 'xrender_assembly_data_XRender.Runtime'})
if($gc.Count){$clipParts.Add((($gc | Format-Table owner,delta,context_rva,qword,target_rva,target_section,target_string -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 34 STATIC CLASS VTABLE CANDIDATES =====')
$cv=@(Import-Csv -LiteralPath (Join-Path $out '34_class_vtable_candidates.csv'))
if($cv.Count){$clipParts.Add((($cv | Format-Table method_ptr_slot_rva,candidate_class_rva,method_info_qword,method_info_section,inside_codegen_method_array,static_class_layout_plausible -AutoSize | Out-String -Width 240).Trim()))}
$clipParts.Add('===== 35 CODE REFERENCES TO THE DENSITY POINTER RUN =====')
$drf=@(Import-Csv -LiteralPath (Join-Path $out '35_density_family_code_refs.csv') | Select-Object -First 70)
if($drf.Count){$clipParts.Add((($drf | Format-Table caller,site,target_data_rva,delta_from_run_start,mnemonic,operand -AutoSize | Out-String -Width 240).Trim()))}

$clipText=$clipParts -join [Environment]::NewLine
$maxClip=30000
if($clipText.Length -gt $maxClip){
 $clipText=$clipText.Substring(0,$maxClip)+[Environment]::NewLine+'[CLIPBOARD CAPPED AT 30000 CHARS; FULL REPORTS IN GITHUB]'
}
$clipFile=Join-Path $work 'GA71C_CLIPBOARD.txt'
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
Write-Host 'GA71C_COMPLETE=True'
