import sys,struct,mmap,os
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
DLL=sys.argv[1];OUT=sys.argv[2];os.makedirs(OUT,exist_ok=True)
f=open(DLL,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
def u16(o):return struct.unpack_from("<H",mm,o)[0]
def u32(o):return struct.unpack_from("<I",mm,o)[0]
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
def executable(r):
 for n,va,vs,rs,rp,ch in secs:
  if va<=r<va+max(vs,rs):return bool(ch&0x20000000)
 return False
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
 if off is None:return [],[],[],0
 cap=b-a
 for n,va,vs,rs,rp,ch in secs:
  if va<=a<va+max(vs,rs):cap=min(cap,rs-(a-va));break
 ins=list(md.disasm(mm[off:off+max(0,cap)],base+a)) if cap>0 else []
 out=[];calls=[];rip=[]
 for z in ins[:limit]:
  r=z.address-base;out.append("0x%X  %-9s %s"%(r,z.mnemonic,z.op_str))
  if z.mnemonic=="call" and z.operands and z.operands[0].type==2:
   calls.append((r,z.operands[0].imm-base))
  for op in z.operands:
   if op.type==3 and op.mem.base==41:rip.append((r,z.address+z.size+op.mem.disp-base))
 return out,calls,rip,len(ins)
seeds=[0x55CBE0,0x519080,0x554940,0x554BE0,0x582DD0,0x59D360,0x59D860,
0x58FC80,0x58E9D0,0x58E730,0x58E5D0,0x58E8B0,0x58EA9D,0x58F5D0,0x58FB30,
0x58EFB0,0x566A30,0x557450,0x565C40,0x55E160,0x56D500,0x59FD50,0x5C0EE0]
seed_owners={}
for t in seeds:
 q=owner(t)
 if q:seed_owners[q[0]]=q
# One-hop expansion: only exact direct CALL targets decoded in seed owners.
edges=[];expanded={}
for a,(b0,b1) in sorted(seed_owners.items()):
 out,calls,rip,total=dis(a,b1)
 for src,dst in calls:
  edges.append((src,dst,a))
  if executable(dst):
   q=owner(dst)
   if q:expanded[q[0]]=q
funcs=dict(seed_owners)
for a,q in expanded.items():
 if len(funcs)>=128:break
 funcs[a]=q
lines=["ANIIMO METADATA RESOLVER HELPERS V9","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,
"EXCEPTION_FUNCTIONS=%d"%(exs//12),"SEEDS=%d"%len(seeds),
"SEED_FUNCTION_OWNERS=%d"%len(seed_owners),"ONE_HOP_CALL_OWNERS=%d"%len(expanded),
"UNIQUE_FUNCTION_OWNERS=%d"%len(funcs),"CALL_EDGES_FROM_SEEDS=%d"%len(edges),"OWNER_CAP=128","","[SEED TARGET OWNERS]"]
for t in seeds:
 q=owner(t);lines.append("RVA=0x%X OWNER=%s"%(t,("0x%X-0x%X"%q) if q else "NONE"))
lines+=["","[DIRECT CALL EDGES FROM SEED FUNCTIONS]"]
for src,dst,caller in edges:
 q=owner(dst)
 lines.append("CALLER=0x%X SITE=0x%X TARGET=0x%X TARGET_OWNER=%s"%(caller,src,dst,("0x%X-0x%X"%q) if q else "NONE"))
lines+=["","[DISASSEMBLY OF SEED AND ONE-HOP CALL OWNERS]"]
for a,(b0,b1) in sorted(funcs.items()):
 out,calls,rip,total=dis(a,b1)
 lines+=["","===== FUNCTION 0x%X-0x%X SIZE=0x%X DECODED=%d SHOWN=%d ROLE=%s ====="%(a,b1,b1-a,total,len(out),"SEED" if a in seed_owners else "ONE_HOP")]
 lines+=out
 lines.append("EXACT_DIRECT_CALLS="+",".join("0x%X->0x%X"%x for x in calls[:300]))
 lines.append("RIP_REFERENCES="+",".join("0x%X->0x%X"%x for x in rip[:300]))
path=os.path.join(OUT,"RESOLVER_HELPERS_V9_REPORT.txt")
open(path,"w",encoding="utf-8").write("\n".join(lines)+"\n")
summary=["ANIIMO METADATA RESOLVER HELPERS V9","SEEDS=%d"%len(seeds),
"SEED_FUNCTION_OWNERS=%d"%len(seed_owners),"ONE_HOP_CALL_OWNERS=%d"%len(expanded),
"UNIQUE_FUNCTION_OWNERS=%d"%len(funcs),"CALL_EDGES_FROM_SEEDS=%d"%len(edges),
"REPORT_BYTES=%d"%os.path.getsize(path),"REPORT_LINES=%d"%len(lines)]
open(os.path.join(OUT,"SUMMARY.txt"),"w",encoding="utf-8").write("\n".join(summary)+"\n")
print("\n".join(summary));print("REPORT="+path)
