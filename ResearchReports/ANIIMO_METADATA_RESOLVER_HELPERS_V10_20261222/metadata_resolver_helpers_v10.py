import sys,struct,mmap,os
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
DLL,OUT=sys.argv[1],sys.argv[2];os.makedirs(OUT,exist_ok=True)
f=open(DLL,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
def u16(o):return struct.unpack_from("<H",mm,o)[0]
def u32(o):return struct.unpack_from("<I",mm,o)[0]
def u64(o):return struct.unpack_from("<Q",mm,o)[0]
pe=u32(0x3c);ns=u16(pe+6);osz=u16(pe+20);op=pe+24
if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\0\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE")
base=u64(op+24);exr=u32(op+136);exs=u32(op+140)
secs=[]
for i in range(ns):
 o=op+osz+i*40;secs.append((u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
def rf(r):
 for va,vs,rs,rp,ch in secs:
  if va<=r<va+max(vs,rs) and r-va<rs:return rp+r-va
 return None
def executable(r):
 return any(va<=r<va+max(vs,rs) and ch&0x20000000 for va,vs,rs,rp,ch in secs)
def owner(r):
 x=rf(exr)
 if x is None:return None
 lo=0;hi=exs//12
 while lo<hi:
  m=(lo+hi)//2;a=u32(x+m*12);b=u32(x+m*12+4)
  if r<a:hi=m
  elif r>=b:lo=m+1
  else:return a,b
 return None
def dis(a,b):
 off=rf(a)
 if off is None:return [],[],[],0
 cap=b-a
 for va,vs,rs,rp,ch in secs:
  if va<=a<va+max(vs,rs):cap=min(cap,rs-(a-va));break
 ins=list(md.disasm(mm[off:off+max(0,cap)],base+a)) if cap>0 else []
 out=[];calls=[];rip=[]
 for z in ins[:2400]:
  r=z.address-base;out.append("0x%X  %-9s %s"%(r,z.mnemonic,z.op_str))
  if z.mnemonic=="call" and z.operands and z.operands[0].type==2:calls.append((r,z.operands[0].imm-base))
  for q in z.operands:
   if q.type==3 and q.mem.base==41:rip.append((r,z.address+z.size+q.mem.disp-base))
 return out,calls,rip,len(ins)
seeds=[0x56BE70,0x56BC30,0x56BA50,0x56C330,0x5618D0,0x5616C0,0x55F930,
0x5625D0,0x5622A0,0x562030,0x5609F0,0x560D00,0x58FC80,0x58EA9D,0x58E730,0x58E5D0,
0x58E8B0,0x58FB30,0x58F5D0,0x59FD50,0x5C0EE0]
seedowners={}
for t in seeds:
 q=owner(t)
 if q:seedowners[q[0]]=q
edges=[];child={}
for a,(lo,hi) in sorted(seedowners.items()):
 _,calls,_,_=dis(a,hi)
 for site,dst in calls:
  q=owner(dst) if executable(dst) else None
  edges.append((a,site,dst,q))
  if q:child[q[0]]=q
funcs=dict(seedowners)
for a,q in sorted(child.items()):
 if len(funcs)>=160:break
 funcs[a]=q
lines=["ANIIMO METADATA RESOLVER HELPERS V10","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,
"EXCEPTION_FUNCTIONS=%d"%(exs//12),"SEEDS=%d"%len(seeds),
"SEED_FUNCTION_OWNERS=%d"%len(seedowners),"SECOND_LEVEL_CALL_OWNERS=%d"%len(child),
"UNIQUE_FUNCTION_OWNERS=%d"%len(funcs),"SEED_CALL_EDGES=%d"%len(edges),"OWNER_CAP=160","","[SEED TARGET OWNERS]"]
for t in seeds:
 q=owner(t);lines.append("RVA=0x%X OWNER=%s"%(t,("0x%X-0x%X"%q) if q else "NONE"))
lines+=["","[CALL EDGES FROM SELECTED PARSER/STREAM/REFERENCE HELPERS]"]
for a,site,dst,q in edges:
 lines.append("CALLER=0x%X SITE=0x%X TARGET=0x%X OWNER=%s"%(a,site,dst,("0x%X-0x%X"%q) if q else "NONE"))
lines+=["","[DISASSEMBLY]"]
for a,(lo,hi) in sorted(funcs.items()):
 out,calls,rip,total=dis(a,hi)
 lines+=["","===== FUNCTION 0x%X-0x%X SIZE=0x%X DECODED=%d SHOWN=%d ROLE=%s ====="%(a,hi,hi-a,total,len(out),"SEED" if a in seedowners else "SECOND_LEVEL")]
 lines+=out
 lines.append("EXACT_DIRECT_CALLS="+",".join("0x%X->0x%X"%x for x in calls[:400]))
 lines.append("RIP_REFERENCES="+",".join("0x%X->0x%X"%x for x in rip[:400]))
report=os.path.join(OUT,"RESOLVER_HELPERS_V10_REPORT.txt")
open(report,"w",encoding="utf-8").write("\n".join(lines)+"\n")
summary=["ANIIMO METADATA RESOLVER HELPERS V10","SEEDS=%d"%len(seeds),
"SEED_FUNCTION_OWNERS=%d"%len(seedowners),"SECOND_LEVEL_CALL_OWNERS=%d"%len(child),
"UNIQUE_FUNCTION_OWNERS=%d"%len(funcs),"SEED_CALL_EDGES=%d"%len(edges),
"REPORT_BYTES=%d"%os.path.getsize(report),"REPORT_LINES=%d"%len(lines)]
open(os.path.join(OUT,"SUMMARY.txt"),"w",encoding="utf-8").write("\n".join(summary)+"\n")
print("\n".join(summary));print("REPORT="+report)
