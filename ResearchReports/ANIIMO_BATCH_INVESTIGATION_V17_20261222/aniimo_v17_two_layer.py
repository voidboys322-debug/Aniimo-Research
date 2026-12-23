import os,sys,struct,mmap,time,collections,concurrent.futures,re
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP
_MM=_BASE=_TARGETS=None
def init_worker(dll,base,targets):
 global _MM,_BASE,_TARGETS,_MD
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
     dest=None;kind=None
     if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
      dest=ins.address+ins.size+op.mem.disp-_BASE;kind="RIP"
     elif op.type==X86_OP_IMM and (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)):
      dest=op.imm-_BASE;kind="DIRECT"
     if dest in _TARGETS:
      hits.append((dest,a,b,ins.address-_BASE,ins.mnemonic,ins.op_str,kind))
  except Exception:errors+=1
 return decoded,errors,hits
def main():
 if len(sys.argv)!=4:raise SystemExit("usage: v17.py GameAssembly.dll V15_report.txt output_dir")
 dll,src,out=sys.argv[1:];os.makedirs(out,exist_ok=True)
 f=open(dll,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def u16(o):return struct.unpack_from("<H",mm,o)[0]
 def u32(o):return struct.unpack_from("<I",mm,o)[0]
 def u64(o):return struct.unpack_from("<Q",mm,o)[0]
 pe=u32(0x3c);ns=u16(pe+6);osz=u16(pe+20);op=pe+24
 if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\\0\\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE")
 base=u64(op+24);dd=op+112;exr=u32(dd+24);exs=u32(dd+28);secs=[]
 for i in range(ns):
  o=op+osz+i*40;secs.append((mm[o:o+8].split(b"\\0")[0].decode("ascii","replace"),u32(o+12),u32(o+8),u32(o+16),u32(o+20)))
 def rf(r):
  for n,va,vs,rs,rp in secs:
   if va<=r<va+max(vs,rs) and r-va<rs:return rp+r-va
  return None
 ex=rf(exr)
 if ex is None:raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
 funcs=[]
 for i in range(exs//12):
  a=u32(ex+i*12);b=u32(ex+i*12+4)
  if b>a and b-a<=0x20000:funcs.append((a,b,rf(a)))
 labels=collections.defaultdict(set);src_text=open(src,encoding="utf-8",errors="replace").read()
 ptr_re=re.compile(r"(VA64|RVA32) SECTION=(\\S+) DATA_RVA=0x([0-9A-F]+) FILE=0x([0-9A-F]+) TARGET=0x([0-9A-F]+) LABEL=(.*)")
 for line in src_text.splitlines():
  m=ptr_re.match(line)
  if not m:continue
  typ,sec,dr,fo,tr,label=m.groups()
  if sec==".pdata":continue
  if not any(k in label for k in ("VEGETATION_CULLING","COMPUTE_SHADER","TERRAIN_DETAIL")):continue
  d=int(dr,16);t=int(tr,16)
  labels[d].add("DATA_CELL:"+label+" ["+typ+" "+sec+"]")
  labels[t].add("POINTER_TARGET:"+label+" ["+typ+" "+sec+"]")
 # Exact strings and their actual code targets.
 strings={0x59CBA29:"VegetationCull",0x5990309:"terrainDetailDensityScale",0x59CC4E9:"detailObjectDensity"}
 for r,n in strings.items():labels[r].add("STRING:"+n)
 targets=set(labels)
 chunks=[funcs[i:i+3000] for i in range(0,len(funcs),3000)]
 workers=max(1,min(8,(os.cpu_count() or 2)-1));start=time.time();decoded=errors=done=0;hits=[]
 global _MD
 with concurrent.futures.ProcessPoolExecutor(max_workers=workers,initializer=init_worker,initargs=(dll,base,targets)) as pool:
  for d,e,h in pool.map(scan_chunk,chunks,chunksize=1):
   decoded+=d;errors+=e;hits.extend(h);done+=1
   if done%15==0:print("V17_PROGRESS=%d/%d INSTRUCTIONS=%d ELAPSED=%.1f"%(done,len(chunks),decoded,time.time()-start),flush=True)
 byowner=collections.defaultdict(list)
 for h in hits:byowner[h[1]].append(h)
 ranked=sorted(byowner,key=lambda a:(-len(byowner[a]),a))[:200]
 md=Cs(CS_ARCH_X86,CS_MODE_64);lines=["ANIIMO V17 TWO-LAYER VEGETATION XREF TRACE","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,"FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,"WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),"ELAPSED_SECONDS=%.1f"%(time.time()-start),"TARGETS=%d"%len(targets),"TOTAL_XREFS=%d"%len(hits),"UNIQUE_OWNERS=%d"%len(byowner),"DIRECT_CALL_XREFS=%d"%sum(x[6]=="DIRECT" for x in hits),"RIP_XREFS=%d"%sum(x[6]=="RIP" for x in hits),"","[TARGET ADDRESS MAP]"]
 for r in sorted(labels):lines.append("TARGET_RVA=0x%X LABELS=%s"%(r," | ".join(sorted(labels[r]))))
 lines+=["","[ALL MATCHES]"]
 for t,a,b,site,mn,opx,kind in sorted(hits,key=lambda x:(x[1],x[3])):
  lines.append("%s TARGET=0x%X OWNER=0x%X-0x%X SITE=0x%X %s %s LABELS=%s"%(kind,t,a,b,site,mn,opx," | ".join(sorted(labels[t]))))
 lines+=["","[OWNER DISASSEMBLY]"]
 fmap={a:(b,o) for a,b,o in funcs}
 for owner in ranked:
  b,off=fmap[owner];lines+=["","OWNER=0x%X END=0x%X XREFS=%d"%(owner,b,len(byowner[owner]))]
  if off is not None:
   for ins in md.disasm(mm[off:off+b-owner],base+owner):lines.append("  %08X %-9s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
 report=os.path.join(out,"01_TWO_LAYER_VEGETATION_XREF_V17.txt")
 with open(report,"w",encoding="utf-8") as z:z.write("\n".join(lines)+"\n")
 summary=["ANIIMO V17 TWO-LAYER VEGETATION XREF TRACE","FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,"WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),"ELAPSED_SECONDS=%.1f"%(time.time()-start),"TARGETS=%d"%len(targets),"TOTAL_XREFS=%d"%len(hits),"UNIQUE_OWNERS=%d"%len(byowner),"DIRECT_CALL_XREFS=%d"%sum(x[6]=="DIRECT" for x in hits),"RIP_XREFS=%d"%sum(x[6]=="RIP" for x in hits),"REPORT_BYTES=%d"%os.path.getsize(report),"READ_ONLY=True"]
 with open(os.path.join(out,"SUMMARY.txt"),"w",encoding="utf-8") as z:z.write("\n".join(summary)+"\n")
 print("\n".join(summary));print("OUTPUT_DIR="+out)
if __name__=="__main__":
 import multiprocessing
 multiprocessing.freeze_support();main()
