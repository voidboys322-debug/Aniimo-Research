import os,mmap,struct,bisect,gc
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_MEM,X86_REG_RIP
DLL=os.environ["ANIIMO_GAMEASSEMBLY"];OUT=os.environ["ANIIMO_OUTPUT"];BASE=0x180000000
os.makedirs(OUT,exist_ok=True)
TARGETS={0x58E960:"HEADER_TYPE_HANDLER_A",0x58E9A0:"HEADER_TYPE_HANDLER_B",0x58E9D0:"HEADER_DISPATCH",0x55CBE0:"METADATA_HEADER_INITIALIZER",0x55CD17:"HEADER_DISPATCH_CALLSITE"}
GLOBALS={0x73C5170:"GLOBAL_META_A",0x73C5180:"GLOBAL_META_B",0x73C5188:"GLOBAL_META_C",0x73C52C8:"GLOBAL_META_D",0x73C52D8:"GLOBAL_META_E",0x7385058:"GLOBAL_HEADER_PTR"}
def save(n,s):open(os.path.join(OUT,n),"w",encoding="utf-8").write(s)
with open(DLL,"rb") as fh:
 d=mmap.mmap(fh.fileno(),0,access=mmap.ACCESS_READ);u16=lambda o:struct.unpack_from("<H",d,o)[0];u32=lambda o:struct.unpack_from("<I",d,o)[0]
 pe=u32(0x3c);nsec,optsz=u16(pe+6),u16(pe+20);opt=pe+24
 if d[pe:pe+4]!=b"PE\0\0" or u16(opt)!=0x20b:raise RuntimeError("Not PE32+")
 image_size=u32(opt+56);st=opt+optsz;secs=[]
 for i in range(nsec):
  o=st+i*40;name=d[o:o+8].split(b"\0",1)[0].decode("ascii","replace");vs,va,rs,rp=struct.unpack_from("<IIII",d,o+8);secs.append((name,va,vs,rs,rp))
 def off(r):
  for n,va,vs,rs,rp in secs:
   if va<=r<va+max(vs,rs):
    q=rp+r-va
    return q if 0<=q<len(d) else None
  return r if 0<=r<len(d) else None
 exc,sz=struct.unpack_from("<II",d,opt+112+24);eo=off(exc);funcs=[]
 for i in range(sz//12):
  b,e,uw=struct.unpack_from("<III",d,eo+i*12)
  if b and e>b and e<=image_size:funcs.append((b,e))
 funcs.sort();starts=[x[0] for x in funcs]
 def owner(r):
  i=bisect.bisect_right(starts,r)-1
  return funcs[i] if i>=0 and funcs[i][0]<=r<funcs[i][1] else None
 calls={a:[] for a in TARGETS if a!=0x55CD17};gx={a:[] for a in GLOBALS}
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
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 selected={}
 for a,l in TARGETS.items():
  f=owner(a)
  if f:selected[f[0]]={"end":f[1],"labels":[l],"force":True}
 # Find all RIP-relative references to global pointers from all executable code, retaining owner functions.
 for n,va,vs,rs,rp in secs:
  if n.lower()!=".text" or not rs:continue
  for ins in md.disasm(d[rp:rp+rs],BASE+va):
   f=owner(ins.address-BASE)
   if not f:continue
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     dest=(ins.address-BASE)+ins.size+op.mem.disp
     if dest in gx:gx[dest].append((f[0],ins.address-BASE,ins.mnemonic,ins.op_str))
  gc.collect()
 # include limited set of xref owner functions; sorted and deduplicated
 for g,refs in gx.items():
  for b,site,mn,op in refs:
   if b not in selected:selected[b]={"end":owner(b)[1],"labels":[],"force":False}
   selected[b]["labels"].append("XREF_"+GLOBALS[g])
 # Keep only functions with >=2 refs or directly called handlers; cap at 100 to avoid huge output.
 ranked=[]
 for b,m in selected.items():
  refs=sum(1 for g,rs in gx.items() for x in rs if x[0]==b)
  if m["force"] or refs>=2:ranked.append((b,m,refs))
 ranked=ranked[:100]
 lines=[];summary=[]
 def emit(x=""):lines.append(str(x))
 emit("ANIIMO METADATA HEADER DISPATCH TRACE");emit("DLL_SIZE=%d FUNCTION_RECORDS=%d"%(len(d),len(funcs)))
 emit("GLOBAL_XREF_COUNTS")
 for g,rs in gx.items():emit("%s RVA=0x%X COUNT=%d"%(GLOBALS[g],g,len(rs)))
 emit("DIRECT_CALL_COUNTS")
 for a,rs in calls.items():emit("%s TARGET=0x%X COUNT=%d"%(TARGETS[a],a,len(rs)))
 for ix,(b,m,refs) in enumerate(ranked,1):
  fo=off(b);e=m["end"]
  if fo is None:continue
  ins=list(md.disasm(d[fo:fo+min(e-b,0x6000)],BASE+b))
  emit("\n"+"="*88);emit("FUNCTION RVA=0x%X END=0x%X LABELS=%s GLOBAL_REFS=%d DECODED=%d"%(b,e,",".join(sorted(set(m["labels"]))),refs,len(ins)))
  for x in ins:emit("0x%X %-9s %s"%(x.address-BASE,x.mnemonic,x.op_str))
  summary.append("0x%X|%s|refs=%d|ins=%d"%(b,",".join(sorted(set(m["labels"]))),refs,len(ins)))
  del ins;gc.collect();print("PROGRESS %d/%d RVA=0x%X"%(ix,len(ranked),b),flush=True)
 emit("\nCALLER_SITES")
 for a,rs in calls.items():
  for b,site in rs:emit("%s caller=0x%X site=0x%X"%(TARGETS[a],b,site))
 for g,rs in gx.items():
  for b,site,mn,op in rs:emit("%s owner=0x%X site=0x%X %s %s"%(GLOBALS[g],b,site,mn,op))
 save("HEADER_DISPATCH_REPORT.txt","\n".join(lines))
 save("SUMMARY.txt","\n".join(["ANIIMO METADATA HEADER DISPATCH TRACE","FUNCTIONS_REPORTED="+str(len(summary))]+summary))
 print("COMPLETE FUNCTIONS_REPORTED=%d REPORT_BYTES=%d"%(len(summary),os.path.getsize(os.path.join(OUT,"HEADER_DISPATCH_REPORT.txt"))))
 d.close()
