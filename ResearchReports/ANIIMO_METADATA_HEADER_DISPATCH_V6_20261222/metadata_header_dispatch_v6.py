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
def dis(a,b,limit=2400):
 off=rf(a)
 if off is None:return [],[]
 cap=b-a
 for n,va,vs,rs,rp,ch in secs:
  if va<=a<va+max(vs,rs):cap=min(cap,rs-(a-va));break
 ins=list(md.disasm(mm[off:off+max(0,cap)],base+a)) if cap>0 else []
 out=[];calls=[];rip=[]
 for z in ins[:limit]:
  r=z.address-base;out.append("0x%X  %-9s %s"%(r,z.mnemonic,z.op_str))
  if z.mnemonic=="call" and z.operands and z.operands[0].type==2:
   dst=z.operands[0].imm-base;calls.append((r,dst))
  for op in z.operands:
   if op.type==3 and op.mem.base==41:
    rip.append((r,z.address+z.size+op.mem.disp-base))
 return out,(calls,rip,len(ins))
targets=[0x58E9D0,0x58FC80,0x58E8B0,0x58EA90,0x58E160,0x58E910,0x58FB30,0x58F5D0,0x58EF B0]
targets=[x for x in targets if x!=0x58EF B0] if False else targets
targets[-1]=0x58EFB0
helpers=[0x58FB30,0x58F5D0,0x4F7C80,0x566A30,0x58E730,0x58E550,0x58E4D0,0x58F300]
# Candidate E8 locations are used only to find possible caller owners; exact calls are verified by Capstone below.
candidates={}
for n,va,vs,rs,rp,ch in secs:
 if not(ch&0x20000000) or not rs:continue
 data=mm[rp:rp+rs];pos=0
 while True:
  k=data.find(b"\xE8",pos)
  if k<0:break
  if k+5<=len(data):
   src=va+k;dst=(src+5+i32(rp+k+1))&0xffffffff
   if dst in targets:candidates.setdefault(dst,[]).append(src)
  pos=k+1
funcs={}
for t in targets+helpers:
 q=owner(t)
 if q:funcs[q[0]]=q
for ss in candidates.values():
 for s in ss:
  q=owner(s)
  if q:funcs[q[0]]=q
for r in [0x55CBE0,0x55CD17,0x55D69A,0x55A12F,0x55A3DE,0x56B2F0,0x51B823,0x565F54,0x566103]:
 q=owner(r)
 if q:funcs[q[0]]=q
lines=["ANIIMO METADATA HEADER DISPATCH V6","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,"EXCEPTION_FUNCTIONS=%d"%(exs//12),"FUNCTIONS=%d"%len(funcs),"","[TARGET FUNCTION OWNERS]"]
for t in targets+helpers:
 q=owner(t);lines.append("TARGET_RVA=0x%X OWNER=%s"%(t,("0x%X-0x%X"%q) if q else "NONE"))
lines+=["","[BYTE-CANDIDATE CALL SITES; VERIFIED CALLS ARE IN FUNCTION DISASSEMBLY]"]
for t,ss in candidates.items():
 lines.append("TARGET=0x%X CANDIDATES=%d"%(t,len(ss)))
 for s in ss:lines.append(" CANDIDATE_RVA=0x%X OWNER=%s"%(s,("0x%X-0x%X"%owner(s)) if owner(s) else "NONE"))
lines+=["","[FUNCTION DISASSEMBLY, EXACT DIRECT CALLS, RIP REFERENCES]"]
for a,(b0,b1) in sorted(funcs.items()):
 out,meta=dis(a,b1);calls,rip,total=meta
 lines+=["","===== FUNCTION 0x%X-0x%X SIZE=0x%X DECODED=%d SHOWN=%d ====="%(a,b1,b1-a,total,len(out))]+out
 lines.append("EXACT_DIRECT_CALLS="+",".join("0x%X->0x%X"%x for x in calls[:300]))
 lines.append("RIP_REFERENCES="+",".join("0x%X->0x%X"%x for x in rip[:300]))
lines+=["","[DISPATCH TABLES: IMAGE-BASE RELATIVE ENTRIES]"]
for r,count in [(0x58EA58,3),(0x58EC18,7),(0x58E2E8,16)]:
 off=rf(r);lines.append("TABLE_RVA=0x%X FILE=%s"%(r,"0x%X"%off if off is not None else "NONE"))
 if off is not None:
  for j in range(count):
   v=i32(off+j*4);lines.append(" ENTRY[%d] RAW=%+d TARGET_RVA=0x%X"%(j,v,v&0xffffffff))
report="\n".join(lines)+"\n";path=os.path.join(OUT,"HEADER_DISPATCH_V6_REPORT.txt")
open(path,"w",encoding="utf-8").write(report)
summary=["ANIIMO METADATA HEADER DISPATCH V6","FUNCTIONS=%d"%len(funcs),"TARGETS=%d"%len(targets),"HELPERS=%d"%len(helpers),"REPORT_BYTES=%d"%os.path.getsize(path),"REPORT_LINES=%d"%len(lines)]
open(os.path.join(OUT,"SUMMARY.txt"),"w",encoding="utf-8").write("\n".join(summary)+"\n")
print("\n".join(summary));print("REPORT="+path)
