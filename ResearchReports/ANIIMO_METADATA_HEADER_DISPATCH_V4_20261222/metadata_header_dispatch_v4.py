import sys, struct, mmap, os
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
DLL=sys.argv[1]; OUT=sys.argv[2]; os.makedirs(OUT,exist_ok=True)
md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
f=open(DLL,"rb"); mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
def u16(o): return struct.unpack_from("<H",mm,o)[0]
def u32(o): return struct.unpack_from("<I",mm,o)[0]
def i32(o): return struct.unpack_from("<i",mm,o)[0]
def u64(o): return struct.unpack_from("<Q",mm,o)[0]
if mm[:2]!=b"MZ": raise SystemExit("NOT_PE")
pe=u32(0x3c)
if mm[pe:pe+4]!=b"PE\0\0": raise SystemExit("BAD_PE")
nsec=u16(pe+6); optsz=u16(pe+20); opt=pe+24
if u16(opt)!=0x20b: raise SystemExit("NOT_PE32_PLUS")
image_base=u64(opt+24); size_image=u32(opt+56); dirs=opt+112
exc_rva=u32(dirs+24); exc_size=u32(dirs+28)
secs=[]
for i in range(nsec):
 o=opt+optsz+i*40; name=mm[o:o+8].split(b"\0")[0].decode("ascii","replace")
 secs.append((name,u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
def rva_file(r):
 for n,va,vs,rs,rp,ch in secs:
  if va<=r<va+max(vs,rs):
   d=r-va
   if d<rs:return rp+d
 return None
def owner(r):
 x=rva_file(exc_rva)
 if x is None:return None
 lo=0;hi=exc_size//12
 while lo<hi:
  mid=(lo+hi)//2;a=u32(x+mid*12);b=u32(x+mid*12+4)
  if r<a:hi=mid
  elif r>=b:lo=mid+1
  else:return(a,b)
 return None
def decode(a,b,limit=600):
 off=rva_file(a)
 if off is None:return["NO_FILE_MAPPING"]
 cap=b-a
 for n,va,vs,rs,rp,ch in secs:
  if va<=a<va+max(vs,rs):cap=min(cap,rs-(a-va));break
 if cap<=0:return["NO_RAW_BYTES"]
 out=[]
 for ins in md.disasm(mm[off:off+cap],image_base+a):
  out.append("0x%X  %-10s %s"%(ins.address-image_base,ins.mnemonic,ins.op_str))
  if len(out)>=limit:break
 return out
def dump(r):
 q=owner(r)
 if not q:return["RVA 0x%X NO_PDATA_OWNER"%r]+decode(r,r+0x90,100)
 return["OWNER 0x%X-0x%X SIZE=0x%X"%(q[0],q[1],q[1]-q[0])]+decode(q[0],q[1])
targets=[0x58E8B0,0x58E910,0x58E960,0x58E9A0,0x58E9D0,0x58E9E5,0x58EA30,0x58EA90,0x58EA9D,0x58FB30,0x58F5D0,0x58FC80,0x58E160]
lines=["ANIIMO METADATA HEADER DISPATCH V4","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X IMAGE_SIZE=0x%X"%(image_base,size_image),"EXCEPTION_RVA=0x%X EXCEPTION_SIZE=0x%X"%(exc_rva,exc_size),"","[SECTIONS]"]
for s in secs:lines.append("%s RVA=0x%X VS=0x%X RAW=0x%X PTR=0x%X CH=0x%X"%s)
lines+=["","[TARGET OWNERS AND DISASSEMBLY]"]
for t in targets:lines+=["","===== TARGET 0x%X ====="%t]+dump(t)
lines+=["","[DIRECT CALL BYTE-PATTERN CANDIDATES]"]
targetset=set(targets); xrefs={t:[] for t in targets}
for n,va,vs,rs,rp,ch in secs:
 if not(ch&0x20000000) or not rs:continue
 data=mm[rp:rp+rs];pos=0
 while True:
  k=data.find(b"\\xE8",pos)
  if k<0:break
  if k+5<=len(data):
   src=va+k;dest=(src+5+i32(rp+k+1))&0xffffffff
   if dest in targetset:xrefs[dest].append((src,n))
  pos=k+1
for t in targets:
 found=xrefs[t]
 lines.append("TARGET 0x%X BYTE_CANDIDATES=%d"%(t,len(found)))
 for src,n in found[:300]:lines.append("  %s CALL_RVA=0x%X CALL_VA=0x%X"%(n,src,image_base+src))
lines+=["","[DISPATCH TABLE RAW]"]
for r in [0x58EA58,0x58EA64,0x58EC18]:
 off=rva_file(r);lines.append("RVA=0x%X FILE=%s"%(r,"0x%X"%off if off is not None else "NONE"))
 if off is not None:
  raw=mm[off:off+0x60];lines.append("HEX="+raw.hex(" "))
  if r in(0x58EA58,0x58EC18):
   for j in range(0,min(len(raw),0x40),4):
    v=struct.unpack_from("<i",raw,j)[0]
    lines.append(" DWORD[%d]=0x%08X SIGNED=%d TARGET=0x%X"%(j//4,v&0xffffffff,v,(r+j+v)&0xffffffff))
report="\n".join(lines)+"\n"; path=os.path.join(OUT,"HEADER_DISPATCH_V4_REPORT.txt")
open(path,"w",encoding="utf-8").write(report)
summary=["ANIIMO METADATA HEADER DISPATCH V4","DLL_SIZE=%d"%len(mm),"TARGETS=%d"%len(targets),"EXCEPTION_RVA=0x%X"%exc_rva,"REPORT_BYTES=%d"%os.path.getsize(path),"REPORT_LINES=%d"%len(lines)]
open(os.path.join(OUT,"SUMMARY.txt"),"w",encoding="utf-8").write("\n".join(summary)+"\n")
print("\n".join(summary));print("REPORT="+path)
