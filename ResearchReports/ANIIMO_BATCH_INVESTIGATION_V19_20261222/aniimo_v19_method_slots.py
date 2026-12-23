import os,sys,struct,mmap,time,collections,concurrent.futures,re,bisect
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
     if dest in _TARGETS:hits.append((dest,a,b,ins.address-_BASE,ins.mnemonic,ins.op_str,kind))
  except Exception:errors+=1
 return decoded,errors,hits
def main():
 if len(sys.argv)!=4:raise SystemExit("usage: v19.py GameAssembly.dll V15_report.txt output_dir")
 dll,src,out=sys.argv[1:];os.makedirs(out,exist_ok=True)
 f=open(dll,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def u16(o):return struct.unpack_from("<H",mm,o)[0]
 def u32(o):return struct.unpack_from("<I",mm,o)[0]
 def u64(o):return struct.unpack_from("<Q",mm,o)[0]
 pe=u32(0x3c);ns=u16(pe+6);osz=u16(pe+20);op=pe+24
 if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\0\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE")
 base=u64(op+24);secs=[]
 for i in range(ns):
  o=op+osz+i*40
  secs.append((mm[o:o+8].split(b"\0")[0].decode("ascii","replace"),u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
 def sec(r):
  for x in secs:
   n,va,vs,rs,rp,ch=x
   if va<=r<va+max(vs,rs):return x
  return None
 def rf(r):
  x=sec(r)
  if x and r-x[1]<x[3]:return x[4]+r-x[1]
  return None
 src_text=open(src,encoding="utf-8",errors="replace").read()
 labels=collections.defaultdict(set);slot_rows=[];pointer_rows=[]
 relevant=("VEGETATION_CULLING","TERRAIN_DETAIL_DENSITY","TERRAIN_DETAIL_OBJECT_DENSITY","COMPUTE_SHADER")
 ptr_re=re.compile(r"(VA64|RVA32) SECTION=(\S+) DATA_RVA=0x([0-9A-F]+) FILE=0x([0-9A-F]+) TARGET=0x([0-9A-F]+) LABEL=(.*)")
 slot_re=re.compile(r"RVA=0x([0-9A-F]+) LABELS=(.*)")
 for ln in src_text.splitlines():
  m=ptr_re.search(ln)
  if m:
   typ,section,dr,fo,tr,lab=m.groups()
   if section!=".pdata" and any(k in lab for k in relevant):
    d=int(dr,16);t=int(tr,16);labels[d].add("DATA_CELL:"+lab+" ["+typ+" "+section+"]");labels[t].add("POINTER_TARGET:"+lab+" ["+typ+" "+section+"]");pointer_rows.append((d,t,typ,section,lab))
   continue
  m=slot_re.match(ln)
  if m and any(k in m.group(2) for k in relevant):
   r=int(m.group(1),16);lab=m.group(2);labels[r].add("METHOD_SLOT_CELL:"+lab);slot_rows.append((r,lab))
 # Explicit wrappers and key runtime targets confirmed by prior disassembly.
 explicit={
  0x1ECA6C0:"WRAPPER:VEGETATION_CULLING_1",
  0x1ECAA56:"WRAPPER:VEGETATION_CULLING_2",
  0x1ECAE8F:"WRAPPER:VEGETATION_CULLING_3",
  0x43F8760:"WRAPPER:TERRAIN_DETAIL_DENSITY_GETTER",
  0x43F87B0:"WRAPPER:TERRAIN_DETAIL_DENSITY_SETTER",
  0x45075C0:"WRAPPER:VEGETATION_CULLING_4",
  0x4507960:"WRAPPER:VEGETATION_CULLING_5",
  0x4509140:"WRAPPER:TERRAIN_DETAIL_OBJECT_DENSITY",
  0x4451050:"WRAPPER:COMPUTE_SHADER_SET_FLOAT",
  0x4450260:"WRAPPER:COMPUTE_SHADER_3",
  0x44500A0:"WRAPPER:COMPUTE_SHADER_1",
  0x44514B0:"WRAPPER:COMPUTE_SHADER_4",
  0x1F41520:"WRAPPER:COMPUTE_SHADER_5",
  0x1F41724:"WRAPPER:COMPUTE_SHADER_6"}
 for r,l in explicit.items():labels[r].add(l)
 # Function table.
 pdata=next((x for x in secs if x[0]==".pdata"),None)
 if not pdata:raise SystemExit("NO_PDATA")
 exr=u32(op+112+24);exs=u32(op+112+28);ex=rf(exr)
 if ex is None:raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
 funcs=[]
 for i in range(exs//12):
  a=u32(ex+i*12);b=u32(ex+i*12+4)
  if b>a and b-a<=0x20000:funcs.append((a,b,rf(a)))
 funcs.sort();starts=[x[0] for x in funcs]
 def owner_of(r):
  i=bisect.bisect_right(starts,r)-1
  if i>=0 and funcs[i][0]<=r<funcs[i][1]:return funcs[i]
  return None
 # Find caller 1C49BE0 and collect every RIP-relative cell it reads/writes.
 caller=owner_of(0x1C49BE0)
 if caller:
  a,b,off=caller;md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
  for ins in md.disasm(mm[off:off+b-a],base+a):
   for operand in ins.operands:
    if operand.type==X86_OP_MEM and operand.mem.base==X86_REG_RIP:
     r=ins.address+ins.size+operand.mem.disp-base
     if sec(r) and sec(r)[0] in (".data",".rdata"):
      labels[r].add("COMPUTE_SHADER_CALLER_DATA:OWNER_1C49BE0")
 # Read method-slot cells as pointer candidates; never assume a non-pointer value is a method.
 slot_value_rows=[];code_ptrs=set()
 for r,lab in sorted(set(slot_rows)):
  off=rf(r);x=sec(r)
  if off is None:continue
  for delta in range(0,0x40,8):
   if off+delta+8>len(mm):break
   val=u64(off+delta)
   if val>=base and val-base<len(mm):
    tr=val-base;tx=sec(tr)
    if tx and tx[0] in (".text","il2cpp"):
     labels[tr].add("METHOD_SLOT_VALUE_FROM_0x%X"%r);code_ptrs.add(tr)
     slot_value_rows.append((r,delta,val,tr,tx[0],lab))
 # Add code pointers from recognized wrapper pointer records too (already have exact targets).
 for d,t,typ,section,lab in pointer_rows:
  tx=sec(t)
  if tx and tx[0] in (".text","il2cpp"):code_ptrs.add(t)
 targets=set(labels)
 # Add method slot code pointer values discovered above.
 chunks=[funcs[i:i+2500] for i in range(0,len(funcs),2500)]
 workers=max(1,min(8,(os.cpu_count() or 2)-1));start=time.time();decoded=errors=done=0;hits=[]
 with concurrent.futures.ProcessPoolExecutor(max_workers=workers,initializer=init_worker,initargs=(dll,base,targets)) as pool:
  for d,e,h in pool.map(scan_chunk,chunks,chunksize=1):
   decoded+=d;errors+=e;hits.extend(h);done+=1
   if done%20==0:print("V19_PROGRESS=%d/%d INSTRUCTIONS=%d ELAPSED=%.1f"%(done,len(chunks),decoded,time.time()-start),flush=True)
 byowner=collections.defaultdict(list)
 for h in hits:byowner[h[1]].append(h)
 ranked=sorted(byowner,key=lambda a:(-len(byowner[a]),a))[:160]
 def dump_window(r,kind):
  off=rf(r);x=sec(r)
  if off is None or not x:return []
  st=max(x[4],off-0x18);en=min(x[4]+x[3],off+0x48);outl=[]
  outl.append("\n%s RVA=0x%X FILE=0x%X SECTION=%s"%(kind,r,off,x[0]))
  for p in range(st,en,16):
   rr=x[1]+p-x[4];outl.append("  +0x%X %s"%(rr," ".join("%02X"%z for z in mm[p:min(p+16,en)])))
  for p in range(max(x[4],off//8*8),min(x[4]+x[3],off+0x48)-7,8):
   v=u64(p);rr=x[1]+p-x[4]
   if v>=base and v-base<len(mm):
    tr=v-base;tx=sec(tr);outl.append("  QWORD RVA=0x%X VA=0x%X TARGET=0x%X SECTION=%s"%(rr,v,tr,tx[0] if tx else "?"))
   elif v:outl.append("  QWORD RVA=0x%X VALUE=0x%X"%(rr,v))
  return outl
 outl=["ANIIMO V19 METHOD-SLOT / PROPERTY-ID XREF TRACE","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,"FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,"WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),"ELAPSED_SECONDS=%.1f"%(time.time()-start),"METHOD_SLOT_CELLS=%d"%len(set(slot_rows)),"POINTER_DATA_CELLS=%d"%len(pointer_rows),"SLOT_CODE_POINTERS=%d"%len(code_ptrs),"TARGETS=%d"%len(targets),"TOTAL_XREFS=%d"%len(hits),"UNIQUE_OWNERS=%d"%len(byowner),"DIRECT_XREFS=%d"%sum(h[6]=="DIRECT" for h in hits),"RIP_XREFS=%d"%sum(h[6]=="RIP" for h in hits),"","[METHOD SLOT CELLS AND STORED CODE POINTERS]"]
 for r,lab in sorted(set(slot_rows)):
  outl.append("SLOT_RVA=0x%X LABEL=%s"%(r,lab))
  outl+=dump_window(r,"METHOD_SLOT")
 outl+=["","[V15 POINTER MAP: RELEVANT DATA CELLS]"]
 for d,t,typ,section,lab in pointer_rows:
  outl.append("DATA_RVA=0x%X TARGET_RVA=0x%X TYPE=%s SECTION=%s LABEL=%s"%(d,t,typ,section,lab))
 outl+=["","[COMPUTE SHADER CALLER: RIP DATA CELLS]"]
 if caller:
  a,b,off=caller;outl.append("CALLER=0x%X END=0x%X"%(a,b))
  md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;seen=set()
  for ins in md.disasm(mm[off:off+b-a],base+a):
   for operand in ins.operands:
    if operand.type==X86_OP_MEM and operand.mem.base==X86_REG_RIP:
     r=ins.address+ins.size+operand.mem.disp-base
     if r not in seen and sec(r) and sec(r)[0] in (".data",".rdata"):
      seen.add(r);outl+=dump_window(r,"CALLER_DATA")
   outl.append("  %08X %-9s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
 outl+=["","[MATCH COUNTS BY TARGET]"]
 cnt=collections.Counter((h[6],h[0]) for h in hits)
 for (kind,r),n in sorted(cnt.items(),key=lambda z:(-z[1],z[0])):
  outl.append("%s TARGET=0x%X COUNT=%d LABELS=%s"%(kind,r,n," | ".join(sorted(labels[r]))))
 outl+=["","[ALL MATCHES]"]
 for t,a,b,site,mn,opx,kind in sorted(hits,key=lambda z:(z[1],z[3])):
  outl.append("%s TARGET=0x%X OWNER=0x%X-0x%X SITE=0x%X %s %s LABELS=%s"%(kind,t,a,b,site,mn,opx," | ".join(sorted(labels[t]))))
 outl+=["","[TOP OWNER DISASSEMBLY]"]
 fmap={a:(b,off) for a,b,off in funcs}
 for owner in ranked:
  b,off=fmap[owner];outl.append("\nOWNER=0x%X END=0x%X XREFS=%d"%(owner,b,len(byowner[owner])))
  if off is not None:
   for ins in md.disasm(mm[off:off+b-owner],base+owner):outl.append("  %08X %-9s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
 # Explicitly preserve target wrappers, even when no static xref was found.
 outl+=["","[KEY WRAPPER DISASSEMBLY]"]
 for r in sorted(explicit):
  fentry=owner_of(r)
  if not fentry:continue
  a,b,off=fentry;outl.append("\nFUNCTION=0x%X END=0x%X TARGET=0x%X"%(a,b,r))
  if off is not None:
   for ins in md.disasm(mm[off:off+b-a],base+a):outl.append("  %08X %-9s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
 report=os.path.join(out,"01_METHOD_SLOT_PROPERTY_TRACE_V19.txt")
 with open(report,"w",encoding="utf-8") as z:z.write("\n".join(outl)+"\n")
 summary=["ANIIMO V19 METHOD-SLOT / PROPERTY-ID XREF TRACE","FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,"METHOD_SLOT_CELLS=%d"%len(set(slot_rows)),"POINTER_DATA_CELLS=%d"%len(pointer_rows),"SLOT_CODE_POINTERS=%d"%len(code_ptrs),"TARGETS=%d"%len(targets),"TOTAL_XREFS=%d"%len(hits),"UNIQUE_OWNERS=%d"%len(byowner),"DIRECT_XREFS=%d"%sum(h[6]=="DIRECT" for h in hits),"RIP_XREFS=%d"%sum(h[6]=="RIP" for h in hits),"REPORT_BYTES=%d"%os.path.getsize(report),"READ_ONLY=True"]
 with open(os.path.join(out,"SUMMARY.txt"),"w",encoding="utf-8") as z:z.write("\n".join(summary)+"\n")
 print("\n".join(summary));print("OUTPUT_DIR="+out)
if __name__=="__main__":
 import multiprocessing
 multiprocessing.freeze_support();main()
