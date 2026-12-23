import os,sys,struct,mmap,time,collections
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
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
 o=op+osz+i*40;n=mm[o:o+8].split(b"\0")[0].decode("ascii","replace")
 secs.append((n,u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
def rf(r):
 for n,va,vs,rs,rp,ch in secs:
  if va<=r<va+max(vs,rs) and r-va<rs:return rp+r-va
 return None
ex=rf(exr)
if ex is None:raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
targets={
"TERRAIN_DETAIL_DENSITY_GETTER":0x43F8760,"TERRAIN_DETAIL_DENSITY_SETTER":0x43F87B0,
"TERRAIN_DETAIL_OBJECT_DENSITY":0x4509140,
"VEGETATION_CULLING_1":0x1ECA6C0,"VEGETATION_CULLING_2":0x1ECAA56,
"VEGETATION_CULLING_3":0x1ECAE8F,"VEGETATION_CULLING_4":0x45075C0,"VEGETATION_CULLING_5":0x4507960,
"COMPUTE_SHADER_1":0x44500A0,"COMPUTE_SHADER_2":0x4451050,"COMPUTE_SHADER_3":0x4450260,
"COMPUTE_SHADER_4":0x44514B0,"COMPUTE_SHADER_5":0x1F41520,"COMPUTE_SHADER_6":0x1F41724,
"ZSTD_1":0x1F9A3A0,"ZSTD_2":0x27BDCB3,"ZSTD_3":0x27BDD53,"ZSTD_4":0x27BDDF0,"ZSTD_5":0x43E5BE0,
"PROPERTYBLOCK_1":0x1799060,"PROPERTYBLOCK_2":0x18F0160,"PROPERTYBLOCK_3":0x18F07B0,
"PROPERTYBLOCK_4":0x2336110,"PROPERTYBLOCK_5":0x23414F1,"PROPERTYBLOCK_6":0x1D04E90,"PROPERTYBLOCK_7":0x1D10930}
count=exs//12;funcs={}
for i in range(count):
 a=u32(ex+i*12);b=u32(ex+i*12+4)
 if b>a and b-a<=0x20000:funcs[a]=(b,rf(a))
byaddr={v:k for k,v in targets.items()}
calls=collections.defaultdict(list);riprefs=collections.defaultdict(list);decoded=0;bad=0;started=time.time()
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
for i,(a,(b,off)) in enumerate(funcs.items()):
 if off is None:continue
 cap=b-a
 try:
  for ins in md.disasm(mm[off:off+cap],base+a):
   decoded+=1;r=ins.address-base
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-base
    if dest in byaddr:calls[dest].append((a,r))
   for opx in ins.operands:
    if opx.type==X86_OP_MEM and opx.mem.base==X86_REG_RIP:
     dest=ins.address+ins.size+opx.mem.disp-base
     if dest in byaddr:riprefs[dest].append((a,r,ins.mnemonic,ins.op_str))
 except Exception:bad+=1
 if i and i%50000==0:print("SCAN_PROGRESS=%d/%d INSTRUCTIONS=%d ELAPSED=%.1f"%(i,len(funcs),decoded,time.time()-started),flush=True)
L=["ANIIMO V14 CALLER AND POINTER XREF","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,"FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%bad,"ELAPSED_SECONDS=%.1f"%(time.time()-started),"","[DIRECT CALLS TO V13 TARGET WRAPPERS]"]
for name,t in targets.items():
 hs=calls[t];L+=["","## %s RVA=0x%X CALLS=%d"%(name,t,len(hs))]
 for owner,site in hs[:1000]:L.append("CALLER=0x%X SITE=0x%X"%(owner,site))
L+=["","[RIP-RELATIVE REFERENCES TO V13 TARGET WRAPPERS]"]
for name,t in targets.items():
 hs=riprefs[t];L+=["","## %s RVA=0x%X REFS=%d"%(name,t,len(hs))]
 for owner,site,mn,opstr in hs[:1000]:L.append("OWNER=0x%X SITE=0x%X %s %s"%(owner,site,mn,opstr))
# Search non-executable sections for 64-bit VA and 32-bit RVA pointer candidates.
L+=["","[DATA SECTION POINTER CANDIDATES — HEURISTIC, NOT PROOF OF USE]"]
ptrcounts={}
for name,t in targets.items():
 patterns=[("VA64",struct.pack("<Q",base+t)),("RVA32",struct.pack("<I",t))]
 for typ,pat in patterns:
  hits=[]
  for sn,va,vs,rs,rp,ch in secs:
   if ch&0x20000000:continue
   end=rp+rs
   pos=rp
   while True:
    pos=mm.find(pat,pos,end)
    if pos<0:break
    hits.append((sn,va+(pos-rp),pos));pos+=1
  ptrcounts[(name,typ)]=len(hits)
  L.append("%s %s COUNT=%d"%(name,typ,len(hits)))
  for sn,rva,off in hits[:80]:L.append("  SECTION=%s RVA=0x%X FILE=0x%X"%(sn,rva,off))
p=os.path.join(OUT,"01_CALLER_AND_POINTER_XREF_V14.txt")
open(p,"w",encoding="utf-8").write("\n".join(L)+"\n")
S=["ANIIMO V14 CALLER AND POINTER XREF","FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%bad,"ELAPSED_SECONDS=%.1f"%(time.time()-started),"REPORT_BYTES=%d"%os.path.getsize(p)]
for name,t in targets.items():S.append("DIRECT_CALLS_%s=%d"%(name,len(calls[t])));S.append("RIP_REFS_%s=%d"%(name,len(riprefs[t])))
S.append("DATA_POINTER_HITS=%d"%sum(ptrcounts.values()))
open(os.path.join(OUT,"SUMMARY.txt"),"w",encoding="utf-8").write("\n".join(S)+"\n")
print("\n".join(S));print("OUTPUT_DIR="+OUT)
