import os,sys,struct,mmap,collections
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
DLL,OUT=sys.argv[1:3];os.makedirs(OUT,exist_ok=True)
f=open(DLL,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
def u16(o):return struct.unpack_from("<H",mm,o)[0]
def u32(o):return struct.unpack_from("<I",mm,o)[0]
def u64(o):return struct.unpack_from("<Q",mm,o)[0]
pe=u32(0x3c);ns=u16(pe+6);osz=u16(pe+20);op=pe+24
if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\0\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE")
base=u64(op+24);dd=op+112;exr=u32(dd+24);exs=u32(dd+28)
secs=[]
for i in range(ns):
 o=op+osz+i*40;secs.append((u32(o+12),u32(o+8),u32(o+16),u32(o+20)))
def rf(r):
 for va,vs,rs,rp in secs:
  if va<=r<va+max(vs,rs) and r-va<rs:return rp+r-va
 return None
ex=rf(exr)
if ex is None:raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
funcs={}
for i in range(exs//12):
 a=u32(ex+i*12);b=u32(ex+i*12+4)
 if b>a and b-a<=0x20000:funcs[a]=(b,rf(a))
# Targeted owners from V12 xrefs: terrain density, detail density, vegetation culling,
# ComputeShader.SetFloat/SetFloatArray, Zstd method registration, and PropertyBlock.SetFloat.
targets={
"TERRAIN_DETAIL_DENSITY_GETTERS": [0x43F8760,0x43F87B0],
"TERRAIN_DETAIL_OBJECT_DENSITY": [0x4509140],
"VEGETATION_CULLING_API": [0x1ECA6C0,0x1ECAA56,0x1ECAE8F,0x45075C0,0x4507960],
"COMPUTE_SHADER_SETTERS": [0x44500A0,0x4451050,0x4450260,0x44514B0,0x1F41520,0x1F41724],
"ZSTD_DECOMPRESS_REFERENCES": [0x1F9A3A0,0x27BDCB3,0x27BDD53,0x27BDDF0,0x43E5BE0],
"PROPERTYBLOCK_SET_FLOAT": [0x1799060,0x18F0160,0x18F07B0,0x2336110,0x23414F1,0x1D04E90,0x1D10930],
}
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
out=["ANIIMO V13 TARGETED OWNER DISASSEMBLY","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,"FUNCTION_TABLE_ENTRIES=%d"%(exs//12)]
for group,addrs in targets.items():
 out+=["","\n## "+group]
 for a in addrs:
  if a not in funcs:
   out.append("OWNER_RVA=0x%X NOT_FOUND_IN_EXCEPTION_TABLE"%a);continue
  b,off=funcs[a]
  if off is None:
   out.append("OWNER_RVA=0x%X UNMAPPED"%a);continue
  out.append("\nOWNER_RVA=0x%X END_RVA=0x%X SIZE=%d"%(a,b,b-a))
  code=mm[off:off+(b-a)]
  for ins in md.disasm(code,base+a):
   r=ins.address-base
   out.append("  %08X  %-9s %s"%(r,ins.mnemonic,ins.op_str))
p=os.path.join(OUT,"01_TARGETED_OWNER_DISASSEMBLY_V13.txt")
open(p,"w",encoding="utf-8").write("\n".join(out)+"\n")
summary=["ANIIMO V13 TARGETED OWNER DISASSEMBLY","DLL_SIZE=%d"%len(mm),"TARGET_GROUPS=%d"%len(targets),"REQUESTED_FUNCTIONS=%d"%sum(map(len,targets.values())),"FOUND_FUNCTIONS=%d"%sum(1 for a in sum(targets.values(),[]) if a in funcs and funcs[a][1] is not None),"REPORT_BYTES=%d"%os.path.getsize(p),"READ_ONLY=True"]
open(os.path.join(OUT,"SUMMARY.txt"),"w",encoding="utf-8").write("\n".join(summary)+"\n")
print("\n".join(summary));print("OUTPUT_DIR="+OUT)
