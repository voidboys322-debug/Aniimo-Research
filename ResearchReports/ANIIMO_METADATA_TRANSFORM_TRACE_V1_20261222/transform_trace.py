import os,mmap,struct,bisect,gc
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP

DLL=os.environ["ANIIMO_GAMEASSEMBLY"]
OUT=os.environ["ANIIMO_OUTPUT"]
os.makedirs(OUT,exist_ok=True)
BASE=0x180000000
TARGETS={0x58E9D0:"HEADER_HELPER_A",0x56BE70:"HEADER_HELPER_B",0x56BC30:"HEADER_HELPER_C",0x56BA50:"HEADER_HELPER_D",0x56C330:"HEADER_HELPER_E"}
REPORT=os.path.join(OUT,"TRANSFORM_TRACE_REPORT.txt")
SUMMARY=os.path.join(OUT,"SUMMARY.txt")
PROGRESS=os.path.join(OUT,"PROGRESS.txt")
def progress(s):
    with open(PROGRESS,"w",encoding="utf-8") as f:f.write(s+"\n")
    print(s,flush=True)

with open(DLL,"rb") as fh:
 d=mmap.mmap(fh.fileno(),0,access=mmap.ACCESS_READ)
 u16=lambda o:struct.unpack_from("<H",d,o)[0]
 u32=lambda o:struct.unpack_from("<I",d,o)[0]
 pe=u32(0x3c)
 if d[pe:pe+4]!=b"PE\0\0":raise RuntimeError("Invalid PE")
 nsec,optsz=u16(pe+6),u16(pe+20);opt=pe+24
 if u16(opt)!=0x20b:raise RuntimeError("Expected PE32+")
 image_size=u32(opt+56);st=opt+optsz;sections=[]
 for i in range(nsec):
  o=st+i*40;name=d[o:o+8].split(b"\0",1)[0].decode("ascii","replace")
  vs,va,rs,rp=struct.unpack_from("<IIII",d,o+8);sections.append((name,va,vs,rs,rp))
 def rvaoff(r):
  for name,va,vs,rs,rp in sections:
   if va<=r<va+max(vs,rs):
    x=rp+r-va
    return x if 0<=x<len(d) else None
  return r if 0<=r<len(d) else None
 exc_rva,exc_size=struct.unpack_from("<II",d,opt+112+24)
 eo=rvaoff(exc_rva)
 if eo is None:raise RuntimeError(".pdata missing")
 funcs=[]
 for i in range(exc_size//12):
  o=eo+i*12
  if o+12>len(d):break
  b,e,uw=struct.unpack_from("<III",d,o)
  if b and e>b and e<=image_size:funcs.append((b,e,uw))
 funcs.sort();starts=[x[0] for x in funcs]
 def owner(r):
  i=bisect.bisect_right(starts,r)-1
  if i>=0 and funcs[i][0]<=r<funcs[i][1]:return funcs[i]
  return None
 # Identify code section(s), scan raw E8 rel32 direct calls without decoding all instructions.
 code_ranges=[(va,rp,rs) for name,va,vs,rs,rp in sections if name.lower()==".text" and rs]
 if not code_ranges:raise RuntimeError(".text missing")
 callers={a:[] for a in TARGETS}
 total=0
 for va,rp,rs in code_ranges:
  raw=d[rp:rp+rs]
  pos=0
  while True:
   pos=raw.find(b"\xE8",pos)
   if pos<0 or pos+5>len(raw):break
   rel=struct.unpack_from("<i",raw,pos+1)[0]
   site=va+pos
   dest=site+5+rel
   if dest in callers:
    fn=owner(site)
    callers[dest].append((fn[0] if fn else None,fn[1] if fn else None,site))
   pos+=1
 total=sum(len(v) for v in callers.values())
 selected={}
 for addr,label in TARGETS.items():
  fn=owner(addr)
  if fn:selected[fn[0]]={"end":fn[1],"labels":[label],"target":addr}
 for addr,items in callers.items():
  for b,e,site in items:
   if b is not None:
    selected.setdefault(b,{"end":e,"labels":[],"target":None})
    if "CALLER_OF_"+TARGETS[addr] not in selected[b]["labels"]:
     selected[b]["labels"].append("CALLER_OF_"+TARGETS[addr])
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 report=[];summary=[]
 def emit(x=""):report.append(str(x))
 progress("START targets=%d unique_functions=%d direct_callers=%d"%(len(TARGETS),len(selected),total))
 for idx,(begin,meta) in enumerate(sorted(selected.items()),1):
  end=meta["end"];fo=rvaoff(begin)
  if fo is None:continue
  ins=list(md.disasm(d[fo:fo+min(end-begin,0x50000)],BASE+begin))
  emit("\n"+"="*100)
  emit("FUNCTION "+",".join(meta["labels"])+" RVA=0x%X RANGE=0x%X-0x%X INSTRUCTIONS=%d"%(begin,begin,end,len(ins)))
  if meta["target"] is not None:
   emit("TARGET_RVA=0x%X OFFSET_FROM_FUNCTION=0x%X"%(meta["target"],meta["target"]-begin))
   for x in ins:emit("0x%X %-10s %s"%(x.address-BASE,x.mnemonic,x.op_str))
  else:
   sites=[]
   for addr,items in callers.items():
    for b,e,site in items:
     if b==begin:sites.append((addr,site))
   for addr,site in sites:
    emit("CALLER_SITE target=%s RVA=0x%X"%(TARGETS[addr],site))
    ix=next((j for j,x in enumerate(ins) if x.address-BASE==site),None)
    if ix is not None:
     for x in ins[max(0,ix-18):min(len(ins),ix+13)]:
      emit("%s 0x%X %-10s %s"%(">>>" if x.address-BASE==site else "   ",x.address-BASE,x.mnemonic,x.op_str))
  summary.append("%s RVA=0x%X END=0x%X INSTRUCTIONS=%d"%(("|".join(meta["labels"])),begin,end,len(ins)))
  del ins;gc.collect()
  progress("PROGRESS %d/%d RVA=0x%X"%(idx,len(selected),begin))
 # Compact caller index including targets whose caller wasn't decoded.
 emit("\nDIRECT_CALLER_INDEX")
 for addr,items in callers.items():
  emit("%s TARGET=0x%X COUNT=%d"%(TARGETS[addr],addr,len(items)))
  for b,e,site in items:emit("CALLER=0x%X SITE=0x%X"%(b or 0,site))
 with open(REPORT,"w",encoding="utf-8") as f:f.write("\n".join(report))
 lines=["ANIIMO METADATA TRANSFORM TRACE","DLL_SIZE="+str(len(d)),"PDB_FUNCTION_RECORDS="+str(len(funcs)),"TARGETS="+str(len(TARGETS)),"UNIQUE_FUNCTIONS="+str(len(selected)),"DIRECT_CALLERS="+str(total),""]+summary
 with open(SUMMARY,"w",encoding="utf-8") as f:f.write("\n".join(lines))
 progress("COMPLETE report_bytes=%d summary_bytes=%d"%(os.path.getsize(REPORT),os.path.getsize(SUMMARY)))
 print("\n".join(lines));d.close()
