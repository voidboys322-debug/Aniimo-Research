import os,mmap,struct,bisect
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_MEM,X86_REG_RIP,X86_OP_IMM
DLL=os.environ["ANIIMO_GAMEASSEMBLY"]; OUT=os.environ["ANIIMO_OUTPUT"]; BASE=0x180000000
os.makedirs(OUT,exist_ok=True)
def put(n,s):
 with open(os.path.join(OUT,n),"w",encoding="utf-8") as f:f.write(s)
def hx(x): return "0x%X"%x
with open(DLL,"rb") as fh:
 d=mmap.mmap(fh.fileno(),0,access=mmap.ACCESS_READ)
 def u16(o):return struct.unpack_from("<H",d,o)[0]
 def u32(o):return struct.unpack_from("<I",d,o)[0]
 pe=u32(0x3c); nsec=u16(pe+6); optsz=u16(pe+20); opt=pe+24
 if d[pe:pe+4]!=b"PE\0\0" or u16(opt)!=0x20b:raise RuntimeError("Expected PE32+")
 image_size=u32(opt+56); sec_off=opt+optsz; secs=[]
 for i in range(nsec):
  o=sec_off+i*40; name=d[o:o+8].split(b"\0",1)[0].decode("ascii","replace")
  vs,va,rs,rp=struct.unpack_from("<IIII",d,o+8); secs.append((name,va,vs,rs,rp))
 def rva_file(r):
  for name,va,vs,rs,rp in secs:
   span=max(vs,rs)
   if va<=r<va+span:
    delta=r-va
    if delta<rs and rp+delta<len(d):return rp+delta
    return None
  return None
 exc,exsz=struct.unpack_from("<II",d,opt+112+24); exoff=rva_file(exc)
 if exoff is None:raise RuntimeError("Cannot map exception directory")
 funcs=[]
 for i in range(exsz//12):
  b,e,uw=struct.unpack_from("<III",d,exoff+i*12)
  if b and e>b and e<=image_size:funcs.append((b,e))
 funcs.sort(); starts=[x[0] for x in funcs]
 def owner(r):
  i=bisect.bisect_right(starts,r)-1
  return funcs[i] if i>=0 and funcs[i][0]<=r<funcs[i][1] else None
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 def decode_func(f):
  b,e=f; fo=rva_file(b)
  if fo is None:return [],"UNMAPPED"
  maxlen=e-b
  # Restrict to raw-backed bytes; function record must be fully mapped for a complete decode.
  sec=next((s for s in secs if s[1]<=b<s[1]+max(s[2],s[3])),None)
  if sec is None:return [],"NO_SECTION"
  avail=min(maxlen,sec[3]-(b-sec[1]),len(d)-fo)
  if avail<=0:return [],"NO_RAW_BYTES"
  arr=list(md.disasm(d[fo:fo+avail],BASE+b))
  return arr,("OK" if arr else "NO_INSTRUCTIONS")+";RAW=%d;DECODED=%d"%(avail,len(arr))
 def render(arr):
  return ["%s  %-9s %s"%(hx(x.address-BASE),x.mnemonic,x.op_str) for x in arr]
 # Select the complete .pdata functions around the dispatcher and initializer owner.
 selected={}
 for f in funcs:
  if 0x58E900<=f[0]<0x58EC50 or f[0]<=0x58EA30<f[1]:
   selected[f[0]]=f
 init=owner(0x55CBE0)
 if init:selected[init[0]]=init
 report=["ANIIMO METADATA HEADER DISPATCH V3","DLL_SIZE=%d IMAGE_SIZE=%s PDATA_RECORDS=%d"%(len(d),hx(image_size),len(funcs)),
         "\n[PE SECTIONS]"]
 for s in secs:report.append("%s RVA=%s VS=%s RAW=%s PTR=%s"%(s[0],hx(s[1]),hx(s[2]),hx(s[3]),hx(s[4])))
 report.append("\n[SELECTED FUNCTION DISASSEMBLY]")
 calls=[]; refs=[]; stats=[]
 for b,f in sorted(selected.items()):
  arr,status=decode_func(f);stats.append((b,status,len(arr)))
  report.append("\nFUNCTION %s-%s SIZE=%s STATUS=%s"%(hx(f[0]),hx(f[1]),hx(f[1]-f[0]),status))
  report.extend(render(arr))
  for x in arr:
   rva=x.address-BASE
   for op in x.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     refs.append((b,rva,rva+x.size+op.mem.disp,x.mnemonic,x.op_str))
   if x.mnemonic=="call" and x.operands and x.operands[0].type==X86_OP_IMM:
    dst=x.operands[0].imm-BASE; calls.append((b,rva,dst))
 report.append("\n[INITIALIZER DIRECT CALL TARGETS]")
 init_b=init[0] if init else None
 callees=sorted(set(dst for src,site,dst in calls if src==init_b))
 for dst in callees:
  f=owner(dst)
  if f and f[0] not in selected:selected[f[0]]=f
  report.append("CALL=%s OWNER=%s"%(hx(dst),("%s-%s"%(hx(f[0]),hx(f[1]))) if f else "NONE"))
 # Decode additional initializer callees, one level only, avoiding unbounded traversal.
 report.append("\n[CALLEE FUNCTION BODIES]")
 for dst in callees:
  f=owner(dst)
  if not f:continue
  arr,status=decode_func(f)
  report.append("\nCALLEE %s-%s STATUS=%s"%(hx(f[0]),hx(f[1]),status))
  report.extend(render(arr[:220]))
 report.append("\n[INITIALIZER RIP-RELATIVE REFERENCES]")
 for src,site,dst,mn,op in refs:
  if src==init_b:report.append("SITE=%s TARGET_RVA=%s %s %s"%(hx(site),hx(dst),mn,op))
 report.append("\n[DIRECT CALL SITES IN SELECTED FUNCTIONS]")
 for src,site,dst in calls:report.append("OWNER=%s SITE=%s TARGET=%s"%(hx(src),hx(site),hx(dst)))
 report.append("\n[DECODE SUMMARY]")
 for b,status,n in stats:report.append("FUNCTION=%s STATUS=%s INSTRUCTIONS=%d"%(hx(b),status,n))
 put("HEADER_DISPATCH_V3_REPORT.txt","\n".join(report))
 summary=["ANIIMO METADATA HEADER DISPATCH V3","SELECTED_FUNCTIONS=%d"%len(stats),
          "DISASSEMBLED_FUNCTIONS=%d"%sum(1 for x in stats if x[2]),
          "INITIALIZER_FOUND=%s"%bool(init),
          "INITIALIZER_CALLS=%d"%sum(1 for x in calls if x[0]==init_b),
          "INITIALIZER_RIP_REFS=%d"%sum(1 for x in refs if x[0]==init_b),
          "UNIQUE_INITIALIZER_CALLEES=%d"%len(callees),
          "REPORT_BYTES=%d"%os.path.getsize(os.path.join(OUT,"HEADER_DISPATCH_V3_REPORT.txt"))]
 put("SUMMARY.txt","\n".join(summary));print("\n".join(summary));d.close()
