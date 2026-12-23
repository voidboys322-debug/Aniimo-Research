import os,sys,struct,mmap,time,hashlib,collections
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
DLL,OUT=sys.argv[1:3];os.makedirs(OUT,exist_ok=True)
f=open(DLL,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
def u16(o):return struct.unpack_from("<H",mm,o)[0]
def u32(o):return struct.unpack_from("<I",mm,o)[0]
def u64(o):return struct.unpack_from("<Q",mm,o)[0]
pe=u32(0x3c);ns=u16(pe+6);osz=u16(pe+20);op=pe+24
if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\0\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE")
base=u64(op+24);dd=op+112;exr=u32(dd+24);exs=u32(dd+28);exoff=None
secs=[]
for i in range(ns):
 o=op+osz+i*40;n=mm[o:o+8].split(b"\0")[0].decode("ascii","replace")
 secs.append((n,u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
def rf(r):
 for n,va,vs,rs,rp,ch in secs:
  if va<=r<va+max(vs,rs) and r-va<rs:return rp+r-va
 return None
x=rf(exr)
if x is None:raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
count=exs//12
targets={
"ZSTD_DECOMPRESS":0x598CAE0,
"COMPUTE_SHADER_SETFLOAT":0x59A7E60,
"COMPUTE_SHADER_SETFLOAT_ARRAY":0x59A7EE0,
"MATERIAL_SETFLOAT":0x5997428,
"PROPERTYBLOCK_SETFLOAT":0x59931A0,
"TERRAIN_DETAIL_DENSITY":0x5990330,
"TERRAIN_DETAIL_DENSITY_GET":0x59902E8,
"TERRAIN_DETAIL_OBJECT_DENSITY":0x59CC4D0,
"VEGETATION_CULLING_API":0x59CB9F0,
"BCryptGenRandom_STRING":0x5974E80,
"ANIMATOR_SETFLOAT":0x597B730
}
helper_targets={0x5E3500:"MEMCPY_LIKE",0x5E3BA0:"MEMSET_LIKE",0x565C40:"TYPED_READER",0x58E8B0:"TAG_RESOLVER",0x58EA9D:"LAZY_RESOLVER",0x58FC80:"RECORD_NORMALIZER",0x58F5D0:"FIELD_RESOLVER",0x58FB30:"REFERENCE_CACHE",0x59D360:"FILE_MAPPING_HELPER",0x59D860:"MAP_VIEW_HELPER",0x55CBE0:"METADATA_PARSER"}
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
xref=collections.defaultdict(list);calls=collections.defaultdict(list);funcs={};bad=0;ins_total=0;started=time.time()
for i in range(count):
 a=u32(x+i*12);b=u32(x+i*12+4)
 if b<=a or b-a>0x20000:continue
 off=rf(a)
 if off is None:continue
 cap=min(b-a,0x20000)
 for n,va,vs,rs,rp,ch in secs:
  if va<=a<va+max(vs,rs):cap=min(cap,rs-(a-va));break
 if cap<=0:continue
 try:
  for z in md.disasm(mm[off:off+cap],base+a):
   ins_total+=1;r=z.address-base
   for opx in z.operands:
    if opx.type==X86_OP_MEM and opx.mem.base==X86_REG_RIP:
     dest=z.address+z.size+opx.mem.disp-base
     for name,t in targets.items():
      if dest==t:
       xref[name].append((a,b,r,z.mnemonic,z.op_str))
   if z.mnemonic=="call" and z.operands and z.operands[0].type==X86_OP_IMM:
    dest=z.operands[0].imm-base
    if dest in helper_targets:
     calls[dest].append((a,b,r))
 except Exception:bad+=1
 if i and i%50000==0:print("SCAN_PROGRESS=%d/%d INSTRUCTIONS=%d ELAPSED=%.1f"%(i,count,ins_total,time.time()-started),flush=True)
def fmt_owner(a,b):return "0x%X-0x%X"%(a,b)
L=["ANIIMO V12 FULL XREF SCAN","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,
"FUNCTION_TABLE_ENTRIES=%d"%count,"DECODED_INSTRUCTIONS=%d"%ins_total,"DECODE_ERRORS=%d"%bad,
"ELAPSED_SECONDS=%.1f"%(time.time()-started),"","[METHOD STRING RIP-RELATIVE XREFS]"]
for name,t in targets.items():
 hits=xref[name];L+=["","## %s STRING_RVA=0x%X COUNT=%d"%(name,t,len(hits))]
 for a,b,r,mn,opstr in hits[:2000]:L.append("OWNER=%s SITE=0x%X INS=%s %s"%(fmt_owner(a,b),r,mn,opstr))
L+=["","[DIRECT CALLERS OF KEY FUNCTIONS]"]
for t,name in helper_targets.items():
 hits=calls[t];L+=["","## %s TARGET=0x%X CALLS=%d"%(name,t,len(hits))]
 for a,b,r in hits[:3000]:L.append("OWNER=%s SITE=0x%X"%(fmt_owner(a,b),r))
# compact owner list for follow-up
owners=set()
for arr in xref.values():
 for a,b,*_ in arr:owners.add((a,b))
for arr in calls.values():
 for a,b,*_ in arr:owners.add((a,b))
L+=["","[UNIQUE INTERESTING OWNERS]"]
for a,b in sorted(owners):L.append(fmt_owner(a,b))
p=os.path.join(OUT,"01_FULL_FUNCTION_XREF_V12.txt");open(p,"w",encoding="utf-8").write("\n".join(L)+"\n")
summary=["ANIIMO V12 FULL XREF SCAN","FUNCTIONS=%d"%count,"INSTRUCTIONS=%d"%ins_total,"DECODE_ERRORS=%d"%bad,"ELAPSED_SECONDS=%.1f"%(time.time()-started),"UNIQUE_INTERESTING_OWNERS=%d"%len(owners),"REPORT_BYTES=%d"%os.path.getsize(p)]
for name in targets:summary.append("XREF_%s=%d"%(name,len(xref[name])))
for t,name in helper_targets.items():summary.append("CALLERS_%s=%d"%(name,len(calls[t])))
open(os.path.join(OUT,"SUMMARY.txt"),"w",encoding="utf-8").write("\n".join(summary)+"\n")
print("\n".join(summary));print("OUTPUT_DIR="+OUT)
