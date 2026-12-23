import os,sys,struct,mmap,time,hashlib,json,csv,re,collections,concurrent.futures,bisect
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP,CS_AC_READ,CS_AC_WRITE
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP

_MM=_BASE=_TARGETS=None
def init_worker(dll,base,targets):
 global _MM,_BASE,_TARGETS,_MD
 f=open(dll,"rb")
 _MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 _BASE=base
 _TARGETS=targets
 _MD=Cs(CS_ARCH_X86,CS_MODE_64)
 _MD.detail=True

def scan_chunk(chunk):
 hits=[]
 decoded=errors=indirect=0
 for a,b,off in chunk:
  if off is None:continue
  try:
   for ins in _MD.disasm(_MM[off:off+b-a],_BASE+a):
    decoded+=1
    if ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP):
     if ins.operands and ins.operands[0].type!=X86_OP_IMM:indirect+=1
    for oi,op in enumerate(ins.operands):
     dest=None;kind=None
     if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
      dest=ins.address+ins.size+op.mem.disp-_BASE
      if ins.mnemonic=="lea":kind="RIP_ADDRESS"
      else:
       rd=bool(op.access & CS_AC_READ);wr=bool(op.access & CS_AC_WRITE)
       kind="RIP_READ_WRITE" if rd and wr else "RIP_WRITE" if wr else "RIP_READ" if rd else "RIP_MEMORY"
     elif op.type==X86_OP_IMM and (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)):
      dest=op.imm-_BASE
      kind="DIRECT_CALL" if ins.group(CS_GRP_CALL) else "DIRECT_JUMP"
     if dest in _TARGETS:
      hits.append((dest,a,b,ins.address-_BASE,ins.mnemonic,ins.op_str,kind,oi))
  except Exception:errors+=1
 return decoded,errors,indirect,hits

TOKENS=[
 b"VegetationCull",b"_DensityScale",b"_FadeCurve",b"terrainDetailDensityScale",
 b"detailObjectDensity",b"GenerateCount",b"SegmentGrassInstanceDataGenerator",
 b"Initialize_Grass",b"Update_Grass",b"FoliageVoxelParticles",b"ComputeShader",
 b"SetFloat",b"Grass",b"Vegetation",b"Foliage",b"CullDistance",b"LodInfos",
 b"QualitySettings",b"TerrainDetail"
]
RELEVANT=re.compile(r"VEGETATION|GRASS|FOLIAGE|DENSITY|DENSITYSCALE|DETAILOBJECT|COMPUTE_SHADER|TERRAIN_DETAIL|GENERATECOUNT|CULL",re.I)
ASSET_RE=re.compile(r"_DensityScale|_FadeCurve|VegetationCull|GenerateCount|terrainDetailDensityScale|detailObjectDensity|SetFloat|Grass|Foliage|CullDistance|LodInfos|Initialize_Grass|Update_Grass",re.I)

def sha256(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for block in iter(lambda:f.read(4*1024*1024),b""):h.update(block)
 return h.hexdigest()

def main():
 if len(sys.argv)!=5:
  raise SystemExit("usage: aniimo_v20_integrated.py GameAssembly.dll global-metadata.dat repo_root output_dir")
 dll,metadata,repo,out=sys.argv[1:]
 os.makedirs(out,exist_ok=True)
 v15=os.path.join(repo,"ResearchReports","ANIIMO_BATCH_INVESTIGATION_V15_20261222","01_PARALLEL_CALLGRAPH_DATA_XREF_V15.txt")
 v17=os.path.join(repo,"ResearchReports","ANIIMO_BATCH_INVESTIGATION_V17_20261222","01_TWO_LAYER_VEGETATION_XREF_V17.txt")
 v18=os.path.join(repo,"ResearchReports","ANIIMO_BATCH_INVESTIGATION_V18_20261222","01_STATIC_DATA_CLASS_TRACE_V18.txt")
 v11=os.path.join(repo,"ResearchReports","ANIIMO_BATCH_INVESTIGATION_V11_20261222","03_VEGETATION_SHADER_EVIDENCE_V11.txt")
 v13=os.path.join(repo,"ResearchReports","ANIIMO_BATCH_INVESTIGATION_V13_20261222","01_TARGETED_OWNER_DISASSEMBLY_V13.txt")
 dump=os.path.join(repo,"ResearchReports","ANIIMO_VEGETATION_TARGET_DUMP_20261222_160722")
 decomp=os.path.join(repo,"ResearchReports","ANIIMO_VEGETATIONCULL_DECOMPILATION_20261222_174433")
 for p in (dll,metadata,repo,v15,v17,v18,v11,v13,dump,decomp):
  if not os.path.exists(p):raise SystemExit("REQUIRED_INPUT_MISSING="+p)
 dll_size=os.path.getsize(dll);meta_size=os.path.getsize(metadata)
 if dll_size<0x1000000 or meta_size<1024:raise SystemExit("INPUT_SIZE_INVALID")
 print("V20_PHASE=INPUT_VALIDATION",flush=True)
 dsha=sha256(dll);msha=sha256(metadata)

 f=open(dll,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def u16(o):return struct.unpack_from("<H",mm,o)[0]
 def u32(o):return struct.unpack_from("<I",mm,o)[0]
 def u64(o):return struct.unpack_from("<Q",mm,o)[0]
 if mm[:2]!=b"MZ":raise SystemExit("INVALID_MZ")
 pe=u32(0x3c);op=pe+24;ns=u16(pe+6);osz=u16(pe+20)
 if mm[pe:pe+4]!=b"PE\0\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE32_PLUS")
 base=u64(op+24);sections=[]
 for i in range(ns):
  o=op+osz+i*40
  sections.append((mm[o:o+8].split(b"\0")[0].decode("ascii","replace"),u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
 def sec(r):
  for x in sections:
   n,va,vs,rs,rp,ch=x
   if va<=r<va+max(vs,rs):return x
  return None
 def rf(r):
  x=sec(r)
  if x and r-x[1]<x[3]:return x[4]+r-x[1]
  return None
 def file_to_rva(pos):
  for n,va,vs,rs,rp,ch in sections:
   if rp<=pos<rp+rs:return va+pos-rp
  return None
 pdata=next((x for x in sections if x[0]==".pdata"),None)
 if not pdata:raise SystemExit("NO_PDATA")
 exr=u32(op+112+24);exs=u32(op+112+28);ex=rf(exr)
 if ex is None:raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
 funcs=[]
 for i in range(exs//12):
  a=u32(ex+i*12);b=u32(ex+i*12+4)
  if b>a and b-a<=0x20000:funcs.append((a,b,rf(a)))
 funcs.sort();starts=[x[0] for x in funcs]
 def owner_of(r):
  j=bisect.bisect_right(starts,r)-1
  if j>=0 and funcs[j][0]<=r<funcs[j][1]:return funcs[j]
  return None
 def disasm(r):
  x=owner_of(r)
  if not x:return []
  a,b,off=x
  if off is None:return []
  md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
  return list(md.disasm(mm[off:off+b-a],base+a))

 # 1) Import previous work and build a broad, labeled target inventory.
 print("V20_PHASE=PRIOR_REPORT_CORRELATION",flush=True)
 v15_text=open(v15,encoding="utf-8",errors="replace").read()
 v17_text=open(v17,encoding="utf-8",errors="replace").read()
 v18_text=open(v18,encoding="utf-8",errors="replace").read()
 v11_text=open(v11,encoding="utf-8",errors="replace").read()
 v13_text=open(v13,encoding="utf-8",errors="replace").read()
 labels=collections.defaultdict(set);method_slots=set();data_cells=set();pointer_rows=[]
 def add(r,label):
  if isinstance(r,int) and 0<=r<len(mm):labels[r].add(label)
 relevant=("VEGETATION_CULLING","TERRAIN_DETAIL_DENSITY","TERRAIN_DETAIL_OBJECT_DENSITY","COMPUTE_SHADER","GRASS","FOLIAGE","DENSITY")
 ptr_re=re.compile(r"(VA64|RVA32) SECTION=(\S+) DATA_RVA=0x([0-9A-F]+) FILE=0x([0-9A-F]+) TARGET=0x([0-9A-F]+) LABEL=(.*)")
 slot_re=re.compile(r"RVA=0x([0-9A-F]+) LABELS=(.*)")
 for ln in v15_text.splitlines():
  m=ptr_re.match(ln)
  if m:
   typ,section,dr,fo,tr,lab=m.groups()
   if section!=".pdata" and any(k in lab for k in relevant):
    d=int(dr,16);t=int(tr,16);add(d,"DATA_CELL:"+lab+" ["+typ+" "+section+"]");add(t,"POINTER_TARGET:"+lab+" ["+typ+" "+section+"]")
    data_cells.add(d);pointer_rows.append((d,t,typ,section,lab))
   continue
  m=slot_re.match(ln)
  if m and any(k in m.group(2) for k in relevant):
   r=int(m.group(1),16);lab=m.group(2);add(r,"V15:"+lab)
   if "METHOD_SLOT" in lab:method_slots.add(r)
  elif "RVA=0x" in ln and "LABELS=" in ln:
   m=slot_re.search(ln)
   if m and any(k in m.group(2) for k in relevant):
    r=int(m.group(1),16);add(r,"V15:"+m.group(2))
 # Previous two-layer targets and owner function starts.
 for m in re.finditer(r"^TARGET_RVA=0x([0-9A-F]+) LABELS=(.*)$",v17_text,re.M):
  add(int(m.group(1),16),"V17_TARGET:"+m.group(2))
 v17_owners=[]
 for m in re.finditer(r"^OWNER=0x([0-9A-F]+) END=0x([0-9A-F]+) XREFS=(\d+)",v17_text,re.M):
  a=int(m.group(1),16);n=int(m.group(3))
  if n>=2:v17_owners.append((a,n));add(a,"V17_OWNER_XREFS_%d"%n)
 # V13 exact native wrapper entry points and earlier V15 pointer-derived targets.
 for m in re.finditer(r"OWNER_RVA=0x([0-9A-F]+)",v13_text):
  add(int(m.group(1),16),"V13_TARGET_OWNER")
 explicit={
  0x1ECA6C0:"VEGETATION_CULLING_1",0x1ECAA56:"VEGETATION_CULLING_2",0x1ECAE8F:"VEGETATION_CULLING_3",
  0x45075C0:"VEGETATION_CULLING_4",0x4507960:"VEGETATION_CULLING_5",
  0x43F8760:"TERRAIN_DETAIL_DENSITY_GETTER",0x43F87B0:"TERRAIN_DETAIL_DENSITY_SETTER",
  0x4509140:"TERRAIN_DETAIL_OBJECT_DENSITY",0x4451050:"COMPUTE_SHADER_SET_FLOAT",
  0x44500A0:"COMPUTE_SHADER_SETTER_1",0x4450260:"COMPUTE_SHADER_SETTER_3",
  0x44514B0:"COMPUTE_SHADER_SETTER_4",0x1F41520:"COMPUTE_SHADER_SETTER_5",
  0x1F41724:"COMPUTE_SHADER_SETTER_6"}
 for r,l in explicit.items():add(r,"EXPLICIT_WRAPPER:"+l)
 # Collect relevant V15 strings (not just the three manually selected in V17).
 for ln in v15_text.splitlines():
  m=slot_re.match(ln)
  if m and "STRING:" in m.group(2) and any(k.lower() in m.group(2).lower() for k in ("vegetation","grass","density","terrain","cull","foliage","compute")):
   add(int(m.group(1),16),"V15_STRING:"+m.group(2))
 # Also collect Unity API string RVAs from the V11 evidence.
 for ln in v11_text.splitlines():
  m=re.search(r"\.rdata RVA=0x([0-9A-F]+).*UnityEngine\..*(?:QualitySettings|Terrain|ComputeShader|Vegetation|Culling)",ln)
  if m:add(int(m.group(1),16),"V11_API_STRING:"+ln.strip()[-160:])

 # Search exact strings in GameAssembly and global metadata; DLL offsets become xref targets.
 print("V20_PHASE=STRING_AND_METADATA_INDEX",flush=True)
 string_hits=[];meta_hits=[]
 for token in TOKENS:
  pos=0;count=0
  while True:
   pos=mm.find(token,pos)
   if pos<0 or count>=40:break
   r=file_to_rva(pos)
   if r is not None:
    add(r,"DLL_STRING:"+token.decode("ascii","replace"));string_hits.append((token.decode("ascii","replace"),pos,r))
   else:string_hits.append((token.decode("ascii","replace"),pos,None))
   pos+=1;count+=1
 with open(metadata,"rb") as mf:md=mf.read()
 for token in TOKENS:
  pos=0;count=0
  while True:
   pos=md.find(token,pos)
   if pos<0 or count>=40:break
   meta_hits.append((token.decode("ascii","replace"),pos));pos+=1;count+=1

 # Derive static property-ID/data cells from the known SetFloat caller before the one full scan.
 setfloat_caller=owner_of(0x1C49BE0);setfloat_cells=set();caller_data_cells=set();caller_instructions=[]
 if setfloat_caller:
  a,b,off=setfloat_caller;mdis=Cs(CS_ARCH_X86,CS_MODE_64);mdis.detail=True
  caller_instructions=list(mdis.disasm(mm[off:off+b-a],base+a))
  for idx,ins in enumerate(caller_instructions):
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-base
     if sec(cell) and sec(cell)[0] in (".data",".rdata"):
      caller_data_cells.add(cell);add(cell,"SETFLOAT_CALLER_CONTEXT_CELL_0x%X"%ins.address);data_cells.add(cell)
   # The five property-ID inputs are the qword loaded into RDX immediately before a direct SetFloat wrapper call.
   if (ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM
       and ins.operands[0].imm-base==0x4451050 and idx>0):
    prev=caller_instructions[idx-1]
    if prev.mnemonic=="mov" and prev.op_str.startswith("rdx, qword ptr [rip"):
     for op in prev.operands:
      if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
       cell=prev.address+prev.size+op.mem.disp-base
       if sec(cell) and sec(cell)[0] in (".data",".rdata"):
        setfloat_cells.add(cell);add(cell,"SETFLOAT_PROPERTY_ID_CELL_0x%X"%prev.address);data_cells.add(cell)
 # Decode nearby method-slot qwords to find further native methods and data-structure pointers.
 slot_value_rows=[];slot_value_targets=set()
 for r in sorted(method_slots):
  off=rf(r);sx=sec(r)
  if off is None or sx is None:continue
  lo=max(sx[4],off-0x10);hi=min(sx[4]+sx[3],off+0x80)
  p=((lo+7)//8)*8
  while p+8<=hi:
   val=u64(p);target=val-base if base<=val<base+len(mm) else None
   if target is not None:
    tx=sec(target)
    if tx and tx[0] in (".text","il2cpp"):
     slot_value_targets.add(target);add(target,"METHOD_SLOT_NEARBY_CODE_POINTER_FROM_0x%X"%r)
     slot_value_rows.append((r,p-off,val,target,tx[0]))
    elif tx and tx[0] in (".data",".rdata"):
     add(target,"METHOD_SLOT_NEARBY_DATA_POINTER_FROM_0x%X"%r)
   p+=8

 targets=set(labels)
 print("V20_TARGETS_READY=%d METHOD_SLOT_CELLS=%d SETFLOAT_CELLS=%d V17_OWNERS=%d"%(len(targets),len(method_slots),len(setfloat_cells),len(v17_owners)),flush=True)

 # 2) One complete disassembly/xref pass for all combined targets.
 print("V20_PHASE=FULL_FUNCTION_XREF_SCAN",flush=True)
 chunks=[funcs[i:i+2600] for i in range(0,len(funcs),2600)]
 workers=max(1,min(8,(os.cpu_count() or 2)-1))
 start=time.time();decoded=errors=indirect=done=0;hits=[]
 with concurrent.futures.ProcessPoolExecutor(max_workers=workers,initializer=init_worker,initargs=(dll,base,targets)) as pool:
  for d,e,ind,h in pool.map(scan_chunk,chunks,chunksize=1):
   decoded+=d;errors+=e;indirect+=ind;hits.extend(h);done+=1
   if done%15==0:print("V20_PROGRESS=%d/%d INSTRUCTIONS=%d HITS=%d ELAPSED=%.1f"%(done,len(chunks),decoded,len(hits),time.time()-start),flush=True)
 elapsed=time.time()-start
 byowner=collections.defaultdict(list);bytarget=collections.Counter()
 for h in hits:byowner[h[1]].append(h);bytarget[(h[6],h[0])]+=1

 # 3) Runtime cross-reference report: tables, caller cells, write-sites, call chains.
 print("V20_PHASE=RUNTIME_REPORTS",flush=True)
 outl=["ANIIMO V20 INTEGRATED NATIVE / SHADER CORRELATION","DLL_SIZE=%d"%dll_size,"DLL_SHA256="+dsha,"IMAGE_BASE=0x%X"%base,
       "FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,"INDIRECT_CALLS_OR_JUMPS=%d"%indirect,
       "WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),"ELAPSED_SECONDS=%.1f"%elapsed,
       "V15_POINTER_ROWS=%d"%len(pointer_rows),"V15_METHOD_SLOT_CELLS=%d"%len(method_slots),
       "METHOD_SLOT_CODE_POINTERS=%d"%len(slot_value_targets),"SETFLOAT_PROPERTY_ID_CELLS=%d"%len(setfloat_cells),"SETFLOAT_CALLER_CONTEXT_CELLS=%d"%len(caller_data_cells),"SETFLOAT_CALLER_CONTEXT_CELLS=%d"%len(caller_data_cells),"SETFLOAT_CALLER_CONTEXT_CELLS=%d"%len(caller_data_cells),
       "V17_OWNER_SEEDS=%d"%len(v17_owners),"TARGETS=%d"%len(targets),"TOTAL_XREFS=%d"%len(hits),
       "UNIQUE_OWNERS=%d"%len(byowner),"DIRECT_CALLS=%d"%sum(n for (k,r),n in bytarget.items() if k=="DIRECT_CALL"),
       "RIP_ADDRESSES=%d"%sum(n for (k,r),n in bytarget.items() if k=="RIP_ADDRESS"),
       "RIP_READS=%d"%sum(n for (k,r),n in bytarget.items() if k=="RIP_READ"),
       "RIP_WRITES=%d"%sum(n for (k,r),n in bytarget.items() if k=="RIP_WRITE"),
       "RIP_READ_WRITES=%d"%sum(n for (k,r),n in bytarget.items() if k=="RIP_READ_WRITE"),"","[TARGET MAP]"]
 for r in sorted(labels):outl.append("TARGET_RVA=0x%X LABELS=%s"%(r," | ".join(sorted(labels[r]))))
 outl+=["","[METHOD SLOT POINTER CANDIDATES]"]
 for row in slot_value_rows:outl.append("SLOT=0x%X OFFSET=+0x%X VA=0x%X TARGET=0x%X SECTION=%s"%(row))
 # Focused memory window helper.
 def dump_window(r,kind,before=0x20,after=0x60):
  off=rf(r);sx=sec(r);lines=[]
  if off is None or sx is None:return lines
  lo=max(sx[4],off-before);hi=min(sx[4]+sx[3],off+after)
  lines.append("\n%s RVA=0x%X FILE=0x%X SECTION=%s"%(kind,r,off,sx[0]))
  p=lo
  while p<hi:
   chunk=mm[p:min(p+16,hi)];rr=sx[1]+p-sx[4]
   lines.append("  +0x%X FILE=0x%X %s"%(rr,p," ".join("%02X"%z for z in chunk)));p+=16
  p=max(sx[4],(off//8)*8)
  while p+8<=hi:
   val=u64(p);rr=sx[1]+p-sx[4]
   if val>=base and val-base<len(mm):
    tr=val-base;ts=sec(tr);lines.append("  QWORD RVA=0x%X VA=0x%X -> TARGET=0x%X SECTION=%s"%(rr,val,tr,ts[0] if ts else "?"))
   elif val:lines.append("  QWORD RVA=0x%X VALUE=0x%X U32=%d F32=%.7g"%(rr,val,val&0xffffffff,struct.unpack("<f",struct.pack("<I",val&0xffffffff))[0]))
   p+=8
  return lines
 outl+=["","[METHOD SLOT RAW TABLE WINDOWS]"]
 for r in sorted(method_slots):
  outl+=dump_window(r,"METHOD_SLOT_DATA",before=0x10,after=0x60)
 outl+=["","[SETFLOAT CALLER CONTEXT DATA CELLS]"]
 for r in sorted(caller_data_cells)[:100]:
  if r not in setfloat_cells:outl+=dump_window(r,"CALLER_CONTEXT_DATA",before=0x10,after=0x30)
 outl+=["","[SETFLOAT PROPERTY-ID CELLS: RAW VALUES AND XREFS]"]
 for r in sorted(setfloat_cells):
  outl+=dump_window(r,"SETFLOAT_CELL")
  rel=[h for h in hits if h[0]==r]
  outl.append("  XREF_COUNT=%d"%len(rel))
  for h in rel[:80]:outl.append("  %s OWNER=0x%X SITE=0x%X %s %s"%(h[6],h[1],h[3],h[4],h[5]))
 # Summaries by target.
 outl+=["","[XREF COUNTS BY TARGET]"]
 for (kind,r),n in sorted(bytarget.items(),key=lambda z:(-z[1],z[0])):
  outl.append("%s TARGET=0x%X COUNT=%d LABELS=%s"%(kind,r,n," | ".join(sorted(labels[r]))))
 # All references, capped at 180k lines for robust repository size.
 outl+=["","[ALL XREF MATCHES]"]
 match_cap=180000
 for h in sorted(hits,key=lambda z:(z[1],z[3]))[:match_cap]:
  t,a,b,site,mn,opx,kind,oi=h
  outl.append("%s TARGET=0x%X OWNER=0x%X-0x%X SITE=0x%X OPERAND=%d %s %s LABELS=%s"%(kind,t,a,b,site,oi,mn,opx," | ".join(sorted(labels[t]))))
 if len(hits)>match_cap:outl.append("MATCHES_OMITTED=%d"%(len(hits)-match_cap))
 # Select owner disassemblies: SetFloat caller, all property-cell writers, target owners, and the most connected 70.
 keyowners=set()
 if setfloat_caller:keyowners.add(setfloat_caller[0])
 for h in hits:
  if h[0] in setfloat_cells and h[6] in ("RIP_WRITE","RIP_READ_WRITE"):keyowners.add(h[1])
  if h[0]==0x4451050 and h[6]=="DIRECT_CALL":keyowners.add(h[1])
 for r in explicit:
  x=owner_of(r)
  if x:keyowners.add(x[0])
 topowners=[x for x,_ in sorted(byowner.items(),key=lambda z:(-len(z[1]),z[0]))[:70]]
 keyowners.update(topowners)
 outl+=["","[KEY OWNER DISASSEMBLY: SETFLOAT / PROPERTY WRITES / WRAPPERS / TOP XREF OWNERS]"]
 fmap={a:(b,off) for a,b,off in funcs}
 for owner in sorted(keyowners):
  if owner not in fmap:continue
  b,off=fmap[owner];ownhits=byowner.get(owner,[])
  outl.append("\nOWNER=0x%X END=0x%X XREFS=%d"%(owner,b,len(ownhits)))
  if off is not None:
   mdx=Cs(CS_ARCH_X86,CS_MODE_64)
   for ins in mdx.disasm(mm[off:off+b-owner],base+owner):
    outl.append("  %08X %-9s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
 runtime_path=os.path.join(out,"01_INTEGRATED_NATIVE_XREF_V20.txt")
 with open(runtime_path,"w",encoding="utf-8") as z:z.write("\n".join(outl)+"\n")

 # 4) Parse shader reflection, property lists, HLSL/ASM, asset index and relevant binaries.
 print("V20_PHASE=SHADER_ASSET_CORRELATION",flush=True)
 asset_lines=["ANIIMO V20 SHADER ASSET / REFLECTION CORRELATION","SHADER_DUMP_ROOT="+dump,"DECOMP_ROOT="+decomp]
 asset_files=0;reflection_count=0;density_assets=[];asset_hits=0;binary_hits=0
 relevant_roots=[dump,decomp]
 for root in relevant_roots:
  for cur,dirs,files in os.walk(root):
   dirs[:]=[d for d in dirs if d.lower() not in (".git","__pycache__")]
   for name in files:
    path=os.path.join(cur,name);rel=os.path.relpath(path,repo).replace("\\","/")
    ext=os.path.splitext(name)[1].lower()
    size=os.path.getsize(path)
    if ext in (".json",".csv",".txt",".hlsl",".asm",".log",".md",".py"):
     if size>12*1024*1024:continue
     try:
      txt=open(path,encoding="utf-8-sig",errors="replace").read()
     except Exception:continue
     asset_files+=1
     # Kernel reflection: extract all compute kernel names and constant-buffer parameter names/offsets.
     if name.lower()=="kernel_reflection.json":
      try:
       obj=json.loads(txt);reflection_count+=1
       for ki,k in enumerate(obj.get("kernels",[])):
        asset_lines.append("KERNEL file=%s index=%d name=%s code_size=%s threads=%s"%(rel,ki,k.get("name"),k.get("code_size"),k.get("threadGroupSize")))
       for ci,cb in enumerate(obj.get("constant_buffers",[])):
        cpath=cb.get("path","");cname=cb.get("name","?");bs=cb.get("byteSize","?")
        for param in cb.get("params",[]):
         pname=param.get("name","")
         if ASSET_RE.search(pname) or cname in ("$Globals","_VegetationCullCB"):
          asset_lines.append("CB_PARAM file=%s variant_path=%s buffer=%s bytes=%s name=%s offset=%s type=%s array=%s"%(rel,cpath,cname,bs,pname,param.get("offset"),param.get("type"),param.get("arraySize")))
      except Exception as e:asset_lines.append("JSON_PARSE_ERROR file=%s error=%s"%(rel,str(e)[:150]))
     if name.lower()=="shader_properties.json":
      try:
       obj=json.loads(txt)
       for prop in obj if isinstance(obj,list) else []:
        pname=str(prop.get("name",""));desc=str(prop.get("description",""))
        if ASSET_RE.search(pname+" "+desc):
         asset_lines.append("SHADER_PROPERTY file=%s name=%s description=%s"%(rel,pname,desc[:220]))
      except Exception:pass
     # Generic textual matches: preserve relevant line/context only.
     found=0
     for li,line in enumerate(txt.splitlines(),1):
      if ASSET_RE.search(line):
       asset_hits+=1;found+=1
       if found<=55:asset_lines.append("TEXT_MATCH file=%s line=%d %s"%(rel,li,line.strip()[:260]))
       if found>=100:break
     if found:density_assets.append((rel,found))
    elif ext in (".bin",".dxbc",".uab") and size<=20*1024*1024:
     try:raw=open(path,"rb").read()
     except Exception:continue
     names=[]
     for token in (b"_DensityScale",b"_FadeCurve",b"VegetationCull",b"GenerateCount",b"Grass",b"FoliageVoxelParticles"):
      if token in raw:names.append(token.decode("ascii","replace"))
     if names:
      binary_hits+=1;asset_lines.append("BINARY_TOKEN_HIT file=%s size=%d tokens=%s"%(rel,size,",".join(names)))
 # Explicit interpretation boundaries based on verified reflection.
 asset_lines+=["","[KNOWN REFLECTION FACTS]",
 "VegetationCull: $Globals has _FadeCurve offset 0 and _DensityScale offset 32; cbuffer size 48 bytes.",
 "VegetationCull: _VegetationCullCB includes _LodInfos offset 0, _CullDistance offset 16, _LodCount offset 20.",
 "SegmentGrassInstanceDataGenerator: $Globals includes GenerateCount offset 92; this is a separate instance-generation parameter, not automatically the same as VegetationCull density.",
 "The native caller-to-property-ID mapping remains unproven until the five SetFloat data cells are resolved to the corresponding property names."]
 asset_lines+=["","[MATCHED ASSET FILES]"]
 for rel,n in sorted(density_assets,key=lambda z:(-z[1],z[0])):asset_lines.append("ASSET_MATCHES=%d FILE=%s"%(n,rel))
 asset_path=os.path.join(out,"02_SHADER_ASSET_REFLECTION_V20.txt")
 with open(asset_path,"w",encoding="utf-8") as z:z.write("\n".join(asset_lines)+"\n")

 # 5) Metadata strings, game resource filenames and input identity.
 print("V20_PHASE=LOCAL_RESOURCE_MAP",flush=True)
 res=["ANIIMO V20 LOCAL RESOURCE / METADATA STRING MAP","DLL_SIZE=%d"%dll_size,"DLL_SHA256="+dsha,
      "METADATA_SIZE=%d"%meta_size,"METADATA_SHA256="+msha,
      "METADATA_MAGIC_DWORD_0=0x%08X"%struct.unpack_from("<I",md,0)[0],
      "METADATA_DWORD_4=%d"%struct.unpack_from("<I",md,4)[0],"","[PE SECTIONS]"]
 for n,va,vs,rs,rp,ch in sections:res.append("%s RVA=0x%X VIRTUAL=0x%X RAW=0x%X FILE=0x%X FLAGS=0x%X"%(n,va,vs,rs,rp,ch))
 res+=["","[GAMEASSEMBLY STRING OCCURRENCES]"]
 for token,pos,r in string_hits:res.append("STRING=%s FILE=0x%X RVA=%s"%(token,pos,"0x%X"%r if r is not None else "UNMAPPED"))
 res+=["","[GLOBAL-METADATA STRING OCCURRENCES]"]
 for token,pos in meta_hits:res.append("STRING=%s FILE_OFFSET=0x%X"%(token,pos))
 res+=["","[RELEVANT GAME FILE NAMES]"]
 game_root=os.path.dirname(dll)
 if os.path.isdir(game_root):
  matched=[];walk_count=0
  for cur,dirs,files in os.walk(game_root):
   dirs[:]=[d for d in dirs if d.lower() not in ("crashreportclient","steamworks","plugins")]
   for name in files:
    walk_count+=1
    if re.search(r"grass|vegetation|foliage|terrain|shader|quality|setting|world",name,re.I):
     full=os.path.join(cur,name)
     try:size=os.path.getsize(full)
     except OSError:size=-1
     matched.append((os.path.relpath(full,game_root),size))
  res.append("FILES_ENUMERATED=%d MATCHING_NAMES=%d"%(walk_count,len(matched)))
  for n,size in sorted(matched)[:1200]:res.append("FILE size=%d path=%s"%(size,n))
 res+=["","[REPOSITORY SHADER ASSET INDEX]"]
 index=os.path.join(dump,"01_INDEX.csv")
 if os.path.exists(index):
  with open(index,encoding="utf-8-sig",errors="replace",newline="") as cf:
   for row in csv.reader(cf):
    line=" | ".join(row)
    if ASSET_RE.search(line):res.append(line[:500])
 # Optional runtime log: read-only, and never required for the investigation to proceed.
 log_path=os.path.join(os.path.expanduser("~"),"AppData","LocalLow","Aniimo","Aniimo","Player.log")
 if os.path.isfile(log_path):
  res+=["","[PLAYER.LOG RELEVANT LINES]","PLAYER_LOG_SIZE=%d"%os.path.getsize(log_path)]
  log_count=0
  with open(log_path,encoding="utf-8",errors="replace") as lf:
   for li,line in enumerate(lf,1):
    if re.search(r"grass|vegetation|foliage|shader|compute|qualitysettings|terrainDetail|detailObject|cull|bundle|asset",line,re.I):
     log_count+=1
     if log_count<=500:res.append("PLAYER_LOG_LINE=%d %s"%(li,line.rstrip()[:500]))
  res.append("PLAYER_LOG_MATCHES=%d"%log_count)
 else:
  res+=["","[PLAYER.LOG RELEVANT LINES]","PLAYER_LOG_NOT_FOUND=True"]
 resource_path=os.path.join(out,"03_METADATA_AND_RESOURCE_MAP_V20.txt")
 with open(resource_path,"w",encoding="utf-8") as z:z.write("\n".join(res)+"\n")

 # 6) Summary / quality gates / output-size guard.
 files=[runtime_path,asset_path,resource_path]
 for path in files:
  if os.path.getsize(path)>80_000_000:raise SystemExit("REPORT_EXCEEDS_80MB="+path)
 out_bytes=sum(os.path.getsize(p) for p in files)
 summary=[
 "ANIIMO V20 INTEGRATED INVESTIGATION",
 "DLL_SIZE=%d"%dll_size,"DLL_SHA256="+dsha,"METADATA_SIZE=%d"%meta_size,"METADATA_SHA256="+msha,
 "FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,
 "WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),"FULL_SCAN_SECONDS=%.1f"%elapsed,
 "V15_POINTER_ROWS=%d"%len(pointer_rows),"METHOD_SLOT_CELLS=%d"%len(method_slots),
 "METHOD_SLOT_CODE_POINTERS=%d"%len(slot_value_targets),"SETFLOAT_PROPERTY_ID_CELLS=%d"%len(setfloat_cells),
 "V17_OWNER_SEEDS=%d"%len(v17_owners),"TARGETS=%d"%len(targets),"TOTAL_XREFS=%d"%len(hits),
 "UNIQUE_OWNERS=%d"%len(byowner),"STRING_OCCURRENCES_DLL=%d"%len(string_hits),
 "STRING_OCCURRENCES_METADATA=%d"%len(meta_hits),"ASSET_TEXT_FILES=%d"%asset_files,
 "REFLECTION_FILES=%d"%reflection_count,"ASSET_TEXT_HITS=%d"%asset_hits,"ASSET_BINARY_HITS=%d"%binary_hits,
 "REPORT_BYTES_TOTAL=%d"%out_bytes,"READ_ONLY=True","FULL_FUNCTION_RESCAN_ONCE=True",
 "STAGES=PRIOR_REPORTS+STRING_INDEX+METHOD_SLOT_POINTERS+SETFLOAT_CELL_TRACE+FULL_XREF+SHADER_REFLECTION+ASSET_TEXT+METADATA_STRINGS+GAME_RESOURCE_FILENAMES",
 "",
 "INTERPRETATION: _DensityScale is confirmed in VegetationCull $Globals at byte offset 32.",
 "INTERPRETATION: caller 0x1C49BE0 statically invokes ComputeShader.SetFloat five times; V20 traces each associated RIP data cell.",
 "UNRESOLVED: exact mapping of those five property-ID cells to _DensityScale or other shader parameter names.",
 "SEPARATE CANDIDATES: Unity Terrain detail density, VegetationCull shader density, and SegmentGrassInstanceDataGenerator.GenerateCount must remain distinct."
 ]
 with open(os.path.join(out,"SUMMARY.txt"),"w",encoding="utf-8") as z:z.write("\n".join(summary)+"\n")
 print("\n".join(summary));print("OUTPUT_DIR="+out)
if __name__=="__main__":
 import multiprocessing
 multiprocessing.freeze_support()
 main()
