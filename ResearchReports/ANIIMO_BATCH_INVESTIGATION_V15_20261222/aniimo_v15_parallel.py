import os,sys,struct,mmap,time,collections,concurrent.futures,multiprocessing
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP

_DLL=_OUT=_BASE=_TARGETS=_WRAPPERS=None
_MM=_MD=None

WRAPPERS={
"TERRAIN_DETAIL_DENSITY_GETTER":0x43F8760,
"TERRAIN_DETAIL_DENSITY_SETTER":0x43F87B0,
"TERRAIN_DETAIL_OBJECT_DENSITY":0x4509140,
"VEGETATION_CULLING_1":0x1ECA6C0,"VEGETATION_CULLING_2":0x1ECAA56,
"VEGETATION_CULLING_3":0x1ECAE8F,"VEGETATION_CULLING_4":0x45075C0,"VEGETATION_CULLING_5":0x4507960,
"COMPUTE_SHADER_1":0x44500A0,"COMPUTE_SHADER_2":0x4451050,"COMPUTE_SHADER_3":0x4450260,
"COMPUTE_SHADER_4":0x44514B0,"COMPUTE_SHADER_5":0x1F41520,"COMPUTE_SHADER_6":0x1F41724,
"ZSTD_1":0x1F9A3A0,"ZSTD_2":0x27BDCB3,"ZSTD_3":0x27BDD53,"ZSTD_4":0x27BDDF0,"ZSTD_5":0x43E5BE0,
"PROPERTYBLOCK_1":0x1799060,"PROPERTYBLOCK_2":0x18F0160,"PROPERTYBLOCK_3":0x18F07B0,
"PROPERTYBLOCK_4":0x2336110,"PROPERTYBLOCK_5":0x23414F1,"PROPERTYBLOCK_6":0x1D04E90,"PROPERTYBLOCK_7":0x1D10930}
STRINGS=["_DensityScale","VegetationCull","SegmentGrassInstanceDataGenerator","GenerateCount",
"terrainDetailDensityScale","detailObjectDensity","detailObjectDistance","Vegetation","vegetation",
"Grass","grass","Density","density","Cull","cull"]

def init_worker(dll,base,targets,wrappers):
 global _MM,_MD,_BASE,_TARGETS,_WRAPPERS
 f=open(dll,"rb");_MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 _BASE=base;_TARGETS=targets;_WRAPPERS=wrappers
 _MD=Cs(CS_ARCH_X86,CS_MODE_64);_MD.detail=True

def scan_chunk(chunk):
 hits=[];decoded=0;errors=0
 for a,b,off in chunk:
  if off is None:continue
  try:
   for ins in _MD.disasm(_MM[off:off+(b-a)],_BASE+a):
    decoded+=1;site=ins.address-_BASE
    if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
     dest=ins.operands[0].imm-_BASE
     if dest in _WRAPPERS:hits.append(("DIRECT_CALL",dest,a,b,site,ins.mnemonic,ins.op_str))
    for op in ins.operands:
     if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
      dest=ins.address+ins.size+op.mem.disp-_BASE
      if dest in _TARGETS:hits.append(("RIP_REF",dest,a,b,site,ins.mnemonic,ins.op_str))
  except Exception:errors+=1
 return decoded,errors,hits

def main():
 if len(sys.argv)!=3:raise SystemExit("usage: script.py GameAssembly.dll output_dir")
 dll,out=sys.argv[1:3];os.makedirs(out,exist_ok=True)
 f=open(dll,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def u16(o):return struct.unpack_from("<H",mm,o)[0]
 def u32(o):return struct.unpack_from("<I",mm,o)[0]
 def u64(o):return struct.unpack_from("<Q",mm,o)[0]
 pe=u32(0x3c);ns=u16(pe+6);osz=u16(pe+20);op=pe+24
 if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\0\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE")
 base=u64(op+24);dd=op+112;exr=u32(dd+24);exs=u32(dd+28)
 secs=[]
 for i in range(ns):
  o=op+osz+i*40;n=mm[o:o+8].split(b"\0")[0].decode("ascii","replace")
  secs.append((n,u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
 def rf(r):
  for n,va,vs,rs,rp,ch in secs:
   if va<=r<va+max(vs,rs) and r-va<rs:return rp+r-va
  return None
 ex=rf(exr)
 if ex is None:raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
 funcs=[]
 for i in range(exs//12):
  a=u32(ex+i*12);b=u32(ex+i*12+4)
  if b>a and b-a<=0x20000:funcs.append((a,b,rf(a)))
 bystart={a:(b,o) for a,b,o in funcs}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 targets=collections.defaultdict(set)
 for name,a in WRAPPERS.items():
  targets[a].add("WRAPPER:"+name)
  if a not in bystart:continue
  b,off=bystart[a]
  if off is None:continue
  for ins in md.disasm(mm[off:off+(b-a)],base+a):
   for opx in ins.operands:
    if opx.type==X86_OP_MEM and opx.mem.base==X86_REG_RIP:
     r=ins.address+ins.size+opx.mem.disp-base
     kind="METHOD_SLOT" if ins.mnemonic=="mov" and "qword ptr" in ins.op_str else "WRAPPER_DATA_REF"
     targets[r].add(kind+":"+name)
 # Locate relevant method/property strings and retain exact RVA + encoding.
 string_hits=[]
 for term in STRINGS:
  for enc in (term.encode("ascii"),term.encode("utf-16le")):
   pos=0
   while True:
    pos=mm.find(enc,pos)
    if pos<0:break
    r=None
    for sn,va,vs,rs,rp,ch in secs:
     if rp<=pos<rp+rs:r=va+(pos-rp);break
    if r is not None:
     targets[r].add("STRING:"+term);string_hits.append((term,r,pos,"UTF16" if len(enc)>len(term) else "ASCII"))
    pos+=1
 # Full function-table scan split into independent chunks.
 chunks=[funcs[i:i+3500] for i in range(0,len(funcs),3500)]
 workers=max(1,min(8,(os.cpu_count() or 2)-1))
 start=time.time();allhits=[];decoded=errors=done=0
 # Data-section pointer scan runs concurrently with the CPU-bound process pool.
 def data_scan():
  found=[]
  pats=[]
  for r,names in targets.items():
   if any(x.startswith("WRAPPER:") or x.startswith("METHOD_SLOT:") for x in names):
    pats.append((r,"|".join(sorted(names)),struct.pack("<Q",base+r)))
    if 0<=r<=0xffffffff:pats.append((r,"|".join(sorted(names)),struct.pack("<I",r)))
  for sn,va,vs,rs,rp,ch in secs:
   if ch&0x20000000:continue
   end=rp+rs
   for r,label,pat in pats:
    pos=rp
    while True:
     pos=mm.find(pat,pos,end)
     if pos<0:break
     found.append((sn,va+(pos-rp),pos,r,label,"VA64" if len(pat)==8 else "RVA32"))
     pos+=1
  return found
 with concurrent.futures.ThreadPoolExecutor(max_workers=1) as tp:
  data_future=tp.submit(data_scan)
  with concurrent.futures.ProcessPoolExecutor(max_workers=workers,initializer=init_worker,
       initargs=(dll,base,dict((r,"|".join(sorted(n))) for r,n in targets.items()),set(WRAPPERS.values()))) as pool:
   for result in pool.map(scan_chunk,chunks,chunksize=1):
    d,e,h=result;decoded+=d;errors+=e;allhits.extend(h);done+=1
    if done%10==0:print("PARALLEL_PROGRESS=%d/%d CHUNKS=%d/%d INSTRUCTIONS=%d ELAPSED=%.1f WORKERS=%d"%(done*3500,min(done*3500,len(funcs)),done,len(chunks),decoded,time.time()-start,workers),flush=True)
  pointers=data_future.result()
 # Group and rank candidate owners; include their outgoing direct calls for next-step graph.
 ownerhits=collections.defaultdict(list)
 for h in allhits:ownerhits[h[2]].append(h)
 owner_rank=sorted(ownerhits,key=lambda x:(-len(ownerhits[x]),x))[:300]
 report=["ANIIMO V15 PARALLEL CALLGRAPH + DATA XREF","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,
 "FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,
 "WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),"ELAPSED_SECONDS=%.1f"%(time.time()-start),
 "TARGET_DATA_RVAS=%d"%len(targets),"TOTAL_MATCHES=%d"%len(allhits),"UNIQUE_OWNER_FUNCTIONS=%d"%len(ownerhits),
 "","[WRAPPER-DERIVED DATA REFERENCES]"]
 for r,n in sorted(targets.items()):
  report.append("RVA=0x%X LABELS=%s"%(r,"|".join(sorted(n))))
 report+=["","[CALL AND RIP-REFERENCE MATCHES]"]
 for h in sorted(allhits,key=lambda x:(x[1],x[2],x[4])):
  kind,t,owner,b,site,mn,opstr=h
  report.append("%s TARGET=0x%X OWNER=0x%X-0x%X SITE=0x%X %s %s"%(kind,t,owner,b,site,mn,opstr))
 report+=["","[TOP MATCHING OWNER DISASSEMBLY + OUTGOING CALLS]"]
 for owner in owner_rank:
  b,off=bystart[owner];report+=["","\nOWNER=0x%X END=0x%X HITS=%d"%(owner,b,len(ownerhits[owner]))]
  if off is None:continue
  calls=[]
  for ins in md.disasm(mm[off:off+(b-owner)],base+owner):
   site=ins.address-base
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    calls.append(ins.operands[0].imm-base)
   report.append("  %08X %-9s %s"%(site,ins.mnemonic,ins.op_str))
  report.append("  OUTGOING_DIRECT_CALLS="+",".join("0x%X"%x for x in calls))
 report+=["","[NON-EXECUTABLE DATA POINTERS TO WRAPPERS/METHOD SLOTS]"]
 for sn,rva,fo,target,label,typ in pointers[:20000]:
  report.append("%s SECTION=%s DATA_RVA=0x%X FILE=0x%X TARGET=0x%X LABEL=%s"%(typ,sn,rva,fo,target,label))
 report+=["","[RELEVANT STRING OCCURRENCES]"]
 for term,r,fo,enc in sorted(set(string_hits),key=lambda x:(x[0],x[1])):
  report.append("%s RVA=0x%X FILE=0x%X ENCODING=%s"%(term,r,fo,enc))
 path=os.path.join(out,"01_PARALLEL_CALLGRAPH_DATA_XREF_V15.txt")
 with open(path,"w",encoding="utf-8") as z:z.write("\n".join(report)+"\n")
 s=["ANIIMO V15 PARALLEL CALLGRAPH + DATA XREF","FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,
 "DECODE_ERRORS=%d"%errors,"WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),
 "ELAPSED_SECONDS=%.1f"%(time.time()-start),"TARGET_DATA_RVAS=%d"%len(targets),
 "TOTAL_MATCHES=%d"%len(allhits),"UNIQUE_OWNER_FUNCTIONS=%d"%len(ownerhits),
 "DATA_POINTER_HITS=%d"%len(pointers),"STRING_OCCURRENCES=%d"%len(set(string_hits)),
 "TOP_OWNER_DISASSEMBLIES=%d"%len(owner_rank),"REPORT_BYTES=%d"%os.path.getsize(path),
 "READ_ONLY=True","PARALLEL_CPU_SCAN=True","CONCURRENT_DATA_SCAN=True"]
 for name,a in WRAPPERS.items():s.append("DIRECT_CALLS_%s=%d"%(name,sum(1 for h in allhits if h[0]=="DIRECT_CALL" and h[1]==a)))
 with open(os.path.join(out,"SUMMARY.txt"),"w",encoding="utf-8") as z:z.write("\n".join(s)+"\n")
 print("\n".join(s));print("OUTPUT_DIR="+out)

if __name__=="__main__":
 multiprocessing.freeze_support();main()
