import os,mmap,struct,bisect,gc
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_MEM,X86_REG_RIP
DLL=os.environ["ANIIMO_GAMEASSEMBLY"]; OUT=os.environ["ANIIMO_OUTPUT"]
os.makedirs(OUT,exist_ok=True); BASE=0x180000000
TARGETS={0x58E9D0:"HEADER_A_ENTRY",0x56BE70:"BUFFER_GUARD",0x56BC30:"BUFFER_GROW",0x56BA50:"HASH_LOOKUP",0x56C330:"ENTRY_COMPARE",0x57CAD0:"KEY_COMPARE_A",0x58E0F0:"KEY_COMPARE_B",0x58E160:"HASH_INPUT",0x510960:"ALLOC_OR_MEMORY_HELPER_A",0x5109E0:"ALLOC_OR_MEMORY_HELPER_B",0x56C0A0:"BUFFER_INIT",0x56BF70:"BUFFER_FINALIZE",0x56C160:"BUFFER_ALT_INIT",0x5BD760:"FREE_OR_CLEANUP",0x5B63D0:"FATAL_OR_ASSERT"}
REPORT=os.path.join(OUT,"TRANSFORM_FOLLOWUP_REPORT.txt"); SUMMARY=os.path.join(OUT,"SUMMARY.txt"); PROGRESS=os.path.join(OUT,"PROGRESS.txt")
def prog(s):
 open(PROGRESS,"w",encoding="utf-8").write(s+"\n");print(s,flush=True)
with open(DLL,"rb") as fh:
 d=mmap.mmap(fh.fileno(),0,access=mmap.ACCESS_READ)
 u16=lambda o:struct.unpack_from("<H",d,o)[0];u32=lambda o:struct.unpack_from("<I",d,o)[0]
 pe=u32(0x3c); nsec,optsz=u16(pe+6),u16(pe+20); opt=pe+24
 if d[pe:pe+4]!=b"PE\0\0" or u16(opt)!=0x20b:raise RuntimeError("Invalid PE32+")
 image_size=u32(opt+56);st=opt+optsz;secs=[]
 for i in range(nsec):
  o=st+i*40;name=d[o:o+8].split(b"\0",1)[0].decode("ascii","replace");vs,va,rs,rp=struct.unpack_from("<IIII",d,o+8);secs.append((name,va,vs,rs,rp))
 def off(r):
  for n,va,vs,rs,rp in secs:
   if va<=r<va+max(vs,rs):
    q=rp+r-va
    return q if 0<=q<len(d) else None
  return r if 0<=r<len(d) else None
 exc,sz=struct.unpack_from("<II",d,opt+112+24);eo=off(exc)
 if eo is None:raise RuntimeError(".pdata unavailable")
 funcs=[]
 for i in range(sz//12):
  b,e,uw=struct.unpack_from("<III",d,eo+i*12)
  if b and e>b and e<=image_size:funcs.append((b,e,uw))
 funcs.sort();starts=[x[0] for x in funcs]
 def owner(r):
  i=bisect.bisect_right(starts,r)-1
  return funcs[i] if i>=0 and funcs[i][0]<=r<funcs[i][1] else None
 calls={a:[] for a in TARGETS}
 for n,va,vs,rs,rp in secs:
  if n.lower()!=".text" or not rs:continue
  raw=d[rp:rp+rs];p=0
  while True:
   p=raw.find(b"\xE8",p)
   if p<0 or p+5>len(raw):break
   site=va+p;dest=site+5+struct.unpack_from("<i",raw,p+1)[0]
   if dest in calls:
    f=owner(site);calls[dest].append((f[0] if f else 0,site))
   p+=1
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;selected={}
 for a,label in TARGETS.items():
  f=owner(a)
  if f:selected[f[0]]={"end":f[1],"labels":[label],"target":a}
 for a,items in calls.items():
  for b,site in items:
   if b:
    selected.setdefault(b,{"end":owner(b)[1],"labels":[],"target":None})
    selected[b]["labels"].append("CALLER_OF_"+TARGETS[a])
 selected[0x58E9D0]={"end":0x58EA90,"labels":["HEADER_A_EXTENDED_WINDOW"],"target":0x58E9D0}
 lines=[];summary=[]
 def emit(x=""):lines.append(str(x))
 prog("START targets=%d selected_functions=%d direct_calls=%d"%(len(TARGETS),len(selected),sum(map(len,calls.values()))))
 for ix,(b,m) in enumerate(sorted(selected.items()),1):
  e=m["end"];fo=off(b)
  if fo is None:continue
  ins=list(md.disasm(d[fo:fo+min(e-b,0x8000)],BASE+b))
  emit("\n"+"="*96);emit("FUNCTION "+",".join(m["labels"])+" RVA=0x%X END=0x%X DECODED=%d"%(b,e,len(ins)))
  if m["target"] is not None:
   emit("TARGET=0x%X"%m["target"])
   for x in ins:emit("0x%X %-9s %s"%(x.address-BASE,x.mnemonic,x.op_str))
  else:
   sites=[]
   for a,items in calls.items():
    for ob,site in items:
     if ob==b:sites.append((a,site))
   for a,site in sites:
    emit("CALLSITE %s 0x%X"%(TARGETS[a],site));j=next((j for j,x in enumerate(ins) if x.address-BASE==site),None)
    if j is not None:
     for x in ins[max(0,j-12):min(len(ins),j+10)]:emit("%s 0x%X %-9s %s"%(">>" if x.address-BASE==site else "  ",x.address-BASE,x.mnemonic,x.op_str))
  refs=[]
  for x in ins:
   for op in x.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:refs.append((x.address-BASE,x.address-BASE+x.size+op.mem.disp))
  if refs:emit("RIP_REFERENCES "+", ".join("0x%X->0x%X"%z for z in refs[:100]))
  summary.append("0x%X|%s|%d"%(b,",".join(m["labels"]),len(ins)))
  del ins;gc.collect();prog("PROGRESS %d/%d RVA=0x%X"%(ix,len(selected),b))
 emit("\nDIRECT_CALLER_INDEX")
 for a,items in calls.items():
  emit("%s TARGET=0x%X COUNT=%d"%(TARGETS[a],a,len(items)))
  for b,site in items:emit("CALLER=0x%X SITE=0x%X"%(b,site))
 open(REPORT,"w",encoding="utf-8").write("\n".join(lines))
 out=["ANIIMO METADATA TRANSFORM FOLLOW-UP","DLL_SIZE="+str(len(d)),"FUNCTION_RECORDS="+str(len(funcs)),"TARGETS="+str(len(TARGETS)),"SELECTED_FUNCTIONS="+str(len(selected)),"DIRECT_CALLS="+str(sum(map(len,calls.values()))),""]+summary
 open(SUMMARY,"w",encoding="utf-8").write("\n".join(out))
 prog("COMPLETE report_bytes=%d summary_bytes=%d"%(os.path.getsize(REPORT),os.path.getsize(SUMMARY)));print("\n".join(out));d.close()
