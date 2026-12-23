import sys,struct,mmap,os
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
DLL=sys.argv[1];OUT=sys.argv[2];os.makedirs(OUT,exist_ok=True)
f=open(DLL,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
def u16(o):return struct.unpack_from("<H",mm,o)[0]
def u32(o):return struct.unpack_from("<I",mm,o)[0]
def i32(o):return struct.unpack_from("<i",mm,o)[0]
def u64(o):return struct.unpack_from("<Q",mm,o)[0]
pe=u32(0x3c);nsec=u16(pe+6);optsz=u16(pe+20);opt=pe+24
if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\0\0" or u16(opt)!=0x20b:raise SystemExit("INVALID_PE")
base=u64(opt+24);dirs=opt+112;exr=u32(dirs+24);exs=u32(dirs+28)
secs=[]
for i in range(nsec):
 o=opt+optsz+i*40;name=mm[o:o+8].split(b"\0")[0].decode("ascii","replace")
 secs.append((name,u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
def rf(r):
 for n,va,vs,rs,rp,ch in secs:
  if va<=r<va+max(vs,rs):
   d=r-va
   if d<rs:return rp+d
 return None
def owner(r):
 x=rf(exr)
 if x is None:return None
 lo=0;hi=exs//12
 while lo<hi:
  m=(lo+hi)//2;a=u32(x+m*12);b=u32(x+m*12+4)
  if r<a:hi=m
  elif r>=b:lo=m+1
  else:return(a,b)
 return None
def dis(a,b,limit=1800):
 off=rf(a)
 if off is None:return [],"NO_FILE_MAP"
 cap=b-a
 for n,va,vs,rs,rp,ch in secs:
  if va<=a<va+max(vs,rs):cap=min(cap,rs-(a-va));break
 ins=list(md.disasm(mm[off:off+max(0,cap)],base+a)) if cap>0 else []
 out=[]
 for z in ins[:limit]:
  out.append("0x%X  %-9s %s"%(z.address-base,z.mnemonic,z.op_str))
 return out,"DECODED=%d SHOWN=%d"%(len(ins),min(len(ins),limit))
targets=[0x58E9D0,0x58FC80,0x58E8B0,0x58EA90,0x58E160,0x58E910]
callers={}
for n,va,vs,rs,rp,ch in secs:
 if not(ch&0x20000000) or not rs:continue
 data=mm[rp:rp+rs];pos=0
 while True:
  k=data.find(b"\xE8",pos)
  if k<0:break
  if k+5<=len(data):
   src=va+k;dest=(src+5+i32(rp+k+1))&0xffffffff
   if dest in targets:callers.setdefault(dest,[]).append(src)
  pos=k+1
funcs={}
for t,ss in callers.items():
 for s in ss:
  q=owner(s)
  if q:funcs[q[0]]=q
# Include key caller owners from the earlier initializer and parser.
for r in [0x55CBE0,0x55CD17,0x55D69A,0x55A12F,0x55A3DE,0x56B2F0,0x51B823,0x565F54,0x566103]:
 q=owner(r)
 if q:funcs[q[0]]=q
lines=["ANIIMO METADATA HEADER DISPATCH V5","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,"FUNCTIONS=%d"%len(funcs),"","[CALL XREFS AND CALLER OWNERS]"]
for t in targets:
 lines.append("TARGET 0x%X XREFS=%d"%(t,len(callers.get(t,[]))))
 for s in callers.get(t,[]):
  q=owner(s);lines.append(" CALL_RVA=0x%X OWNER=%s"%(s,("0x%X-0x%X"%q) if q else "NONE"))
lines+=["","[CALLER FUNCTION DISASSEMBLY]"]
for a,(b0,b1) in sorted(funcs.items()):
 out,status=dis(a,b1)
 lines+=["","===== FUNCTION 0x%X-0x%X SIZE=0x%X %s ====="%(a,b1,b1-a,status)]+out
 # annotate direct calls and RIP-relative global addresses, without guessing object types
 calls=[];rip=[]
 off=rf(a)
 if off is not None:
  cap=b1-a
  for n,va,vs,rs,rp,ch in secs:
   if va<=a<va+max(vs,rs):cap=min(cap,rs-(a-va));break
  for z in md.disasm(mm[off:off+max(0,cap)],base+a):
   if z.mnemonic=="call" and z.op_str.startswith("0x"):
    try:calls.append(int(z.op_str,16)-base)
    except:pass
   for op in z.operands:
    if op.type==3 and op.mem.base==41:
     rip.append((z.address-base,z.address+z.size+op.mem.disp-base))
 lines.append("DIRECT_CALL_RVAS="+",".join("0x%X"%x for x in calls[:200]))
 lines.append("RIP_REL_REFERENCES="+",".join("0x%X->0x%X"%x for x in rip[:250]))
# Decode table destinations correctly: the LEA establishes RSi/R14 at image base.
lines+=["","[CORRECTED DISPATCH TABLE INTERPRETATION]"]
for r,count in [(0x58EA58,3),(0x58EC18,7)]:
 off=rf(r);lines.append("TABLE_RVA=0x%X FILE=%s BASE=IMAGE_BASE+RVA"%(r,"0x%X"%off if off is not None else "NONE"))
 if off is not None:
  for j in range(count):
   v=i32(off+j*4);lines.append(" ENTRY[%d] OFFSET=%+d TARGET_RVA=0x%X"%(j,v,(v&0xffffffff)))
report="\n".join(lines)+"\n";path=os.path.join(OUT,"HEADER_DISPATCH_V5_REPORT.txt")
open(path,"w",encoding="utf-8").write(report)
summary=["ANIIMO METADATA HEADER DISPATCH V5","FUNCTIONS=%d"%len(funcs),"TARGETS=%d"%len(targets),"REPORT_BYTES=%d"%os.path.getsize(path),"REPORT_LINES=%d"%len(lines)]
open(os.path.join(OUT,"SUMMARY.txt"),"w",encoding="utf-8").write("\n".join(summary)+"\n")
print("\n".join(summary));print("REPORT="+path)
