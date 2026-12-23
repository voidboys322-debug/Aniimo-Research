import os,sys,struct,mmap,time,collections,concurrent.futures,multiprocessing,re
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_REG_RIP
_DLL=_REPORT=_OUT=_BASE=_TARGETS=None
_MM=_MD=None
def init_worker(dll,base,targets):
 global _MM,_MD,_BASE,_TARGETS
 f=open(dll,"rb");_MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 _BASE=base;_TARGETS=targets;_MD=Cs(CS_ARCH_X86,CS_MODE_64);_MD.detail=True
def scan_chunk(chunk):
 hits=[];decoded=errors=0
 for a,b,off in chunk:
  if off is None:continue
  try:
   for ins in _MD.disasm(_MM[off:off+b-a],_BASE+a):
    decoded+=1
    for op in ins.operands:
     if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
      dest=ins.address+ins.size+op.mem.disp-_BASE
      if dest in _TARGETS:
       indirect=ins.mnemonic in ("call","jmp")
       hits.append((dest,a,b,ins.address-_BASE,ins.mnemonic,ins.op_str,indirect))
  except Exception:errors+=1
 return decoded,errors,hits
def main():
 if len(sys.argv)!=4:raise SystemExit("usage: v16.py GameAssembly.dll V15_report.txt output_dir")
 dll,src,out=sys.argv[1:];os.makedirs(out,exist_ok=True)
 if not os.path.isfile(src):raise SystemExit("V15_REPORT_NOT_FOUND")
 f=open(dll,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def u16(o):return struct.unpack_from("<H",mm,o)[0]
 def u32(o):return struct.unpack_from("<I",mm,o)[0]
 def u64(o):return struct.unpack_from("<Q",mm,o)[0]
 pe=u32(0x3c);ns=u16(pe+6);osz=u16(pe+20);op=pe+24
 if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\0\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE")
 base=u64(op+24);dd=op+112;exr=u32(dd+24);exs=u32(dd+28)
 secs=[]
 for i in range(ns):
  o=op+osz+i*40;secs.append((mm[o:o+8].split(b"\0")[0].decode("ascii","replace"),u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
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
 # V15 data pointer records, excluding .pdata because it is exception metadata, not runtime dispatch.
 src_text=open(src,encoding="utf-8",errors="replace").read()
 ptrs={}
 for line in src_text.splitlines():
  m=re.match(r"(VA64|RVA32) SECTION=(\S+) DATA_RVA=0x([0-9A-F]+) FILE=0x([0-9A-F]+) TARGET=0x([0-9A-F]+) LABEL=(.*)",line)
  if not m:continue
  typ,sec,dr,fo,tr,label=m.groups()
  if sec==".pdata":continue
  if "VEGETATION_CULLING" not in label and "COMPUTE_SHADER" not in label and "TERRAIN_DETAIL" not in label:continue
  ptrs.setdefault(int(dr,16),[]).append((typ,sec,int(tr,16),label))
 # Also target exact VegetationCull class-name data and nearby density strings found in V15.
 string_targets={0x59CBA29:"VegetationCull",0x5990309:"terrainDetailDensityScale",0x59CC4E9:"detailObjectDensity"}
 targets=set(ptrs)|set(string_targets)
 chunks=[funcs[i:i+3000] for i in range(0,len(funcs),3000)]
 workers=max(1,min(8,(os.cpu_count() or 2)-1));start=time.time()
 decoded=errors=done=0;hits=[]
 with concurrent.futures.ProcessPoolExecutor(max_workers=workers,initializer=init_worker,initargs=(dll,base,targets)) as pool:
  for d,e,h in pool.map(scan_chunk,chunks,chunksize=1):
   decoded+=d;errors+=e;hits.extend(h);done+=1
   if done%15==0:print("V16_PROGRESS=%d/%d INSTRUCTIONS=%d ELAPSED=%.1f"%(done,len(chunks),decoded,time.time()-start),flush=True)
 byowner=collections.defaultdict(list)
 for h in hits:byowner[h[1]].append(h)
 # Read all top-ranked matching owners, prioritize indirect call/jmp sites.
 ranked=sorted(byowner,key=lambda a:(-sum(x[6] for x in byowner[a]),-len(byowner[a]),a))[:500]
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 lines=["ANIIMO V16 VEGETATION POINTER CONSUMER TRACE","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,
 "FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,
 "WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),"ELAPSED_SECONDS=%.1f"%(time.time()-start),
 "POINTER_SLOTS=%d"%len(ptrs),"STRING_TARGETS=%d"%len(string_targets),"TOTAL_XREFS=%d"%len(hits),
 "UNIQUE_OWNERS=%d"%len(byowner),"INDIRECT_CALL_OR_JMP_XREFS=%d"%sum(x[6] for x in hits),
 "","[POINTER SLOT MAP]"]
 for r,items in sorted(ptrs.items()):
  lines.append("SLOT_RVA=0x%X "%r+" ; ".join("%s %s TARGET=0x%X %s"%x for x in items))
 for r,n in string_targets.items():lines.append("STRING_RVA=0x%X NAME=%s"%(r,n))
 lines+=["","[ALL XREFS TO VEGETATION/TERRAIN POINTER SLOTS AND KEY STRINGS]"]
 for t,a,b,site,mn,opx,ind in sorted(hits,key=lambda x:(x[1],x[3])):
  lines.append("%s TARGET=0x%X OWNER=0x%X-0x%X SITE=0x%X %s %s"%(("INDIRECT" if ind else "DATA_REF"),t,a,b,site,mn,opx))
 lines+=["","[MATCHING OWNER DISASSEMBLY; INDIRECT CALLERS FIRST]"]
 for owner in ranked:
  b,off=next((b,o) for a,b,o in funcs if a==owner)
  lines+=["","\nOWNER=0x%X END=0x%X XREFS=%d INDIRECT=%d"%(owner,b,len(byowner[owner]),sum(x[6] for x in byowner[owner]))]
  if off is None:continue
  for ins in md.disasm(mm[off:off+b-owner],base+owner):
   lines.append("  %08X %-9s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
 p=os.path.join(out,"01_VEGETATION_POINTER_CONSUMERS_V16.txt")
 with open(p,"w",encoding="utf-8") as z:z.write("\n".join(lines)+"\n")
 s=["ANIIMO V16 VEGETATION POINTER CONSUMER TRACE","FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,
 "DECODE_ERRORS=%d"%errors,"WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),
 "ELAPSED_SECONDS=%.1f"%(time.time()-start),"POINTER_SLOTS=%d"%len(ptrs),
 "STRING_TARGETS=%d"%len(string_targets),"TOTAL_XREFS=%d"%len(hits),
 "UNIQUE_OWNERS=%d"%len(byowner),"INDIRECT_CALL_OR_JMP_XREFS=%d"%sum(x[6] for x in hits),
 "OWNERS_DISASSEMBLED=%d"%len(ranked),"REPORT_BYTES=%d"%os.path.getsize(p),
 "READ_ONLY=True"]
 for r,items in sorted(ptrs.items()):
  if any("VEGETATION_CULLING" in x[3] for x in items):s.append("VEGETATION_SLOT_RVA=0x%X"%r)
 with open(os.path.join(out,"SUMMARY.txt"),"w",encoding="utf-8") as z:z.write("\n".join(s)+"\n")
 print("\n".join(s));print("OUTPUT_DIR="+out)
if __name__=="__main__":multiprocessing.freeze_support();main()
