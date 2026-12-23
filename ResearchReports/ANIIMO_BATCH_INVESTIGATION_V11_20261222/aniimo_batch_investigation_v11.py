import os,sys,struct,mmap,re,collections,hashlib
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
DLL,OUT,REPO=sys.argv[1:4]
os.makedirs(OUT,exist_ok=True)
f=open(DLL,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
def u16(o):return struct.unpack_from("<H",mm,o)[0]
def u32(o):return struct.unpack_from("<I",mm,o)[0]
def u64(o):return struct.unpack_from("<Q",mm,o)[0]
def cstr(o,limit=512):
 e=mm.find(b"\0",o,min(len(mm),o+limit))
 if e<0:return ""
 return mm[o:e].decode("ascii","replace")
pe=u32(0x3c);ns=u16(pe+6);osz=u16(pe+20);op=pe+24
if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\0\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE")
base=u64(op+24);dirs=op+112;exr=u32(dirs+24);exs=u32(dirs+28)
secs=[]
for i in range(ns):
 o=op+osz+i*40
 name=mm[o:o+8].split(b"\0")[0].decode("ascii","replace")
 secs.append((name,u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
def rf(r):
 for n,va,vs,rs,rp,ch in secs:
  if va<=r<va+max(vs,rs) and r-va<rs:return rp+r-va
 return None
def executable(r):
 return any(va<=r<va+max(vs,rs) and ch&0x20000000 for n,va,vs,rs,rp,ch in secs)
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
def dis(a,b,maxins=1800):
 off=rf(a)
 if off is None:return [],[],[],0
 cap=b-a
 for n,va,vs,rs,rp,ch in secs:
  if va<=a<va+max(vs,rs):cap=min(cap,rs-(a-va));break
 ins=list(md.disasm(mm[off:off+max(0,cap)],base+a)) if cap>0 else []
 out=[];calls=[];rip=[]
 for z in ins[:maxins]:
  r=z.address-base;out.append("0x%X  %-9s %s"%(r,z.mnemonic,z.op_str))
  if z.mnemonic=="call" and z.operands and z.operands[0].type==2:calls.append((r,z.operands[0].imm-base))
  for q in z.operands:
   if q.type==3 and q.mem.base==41:rip.append((r,z.address+z.size+q.mem.disp-base))
 return out,calls,rip,len(ins)
def write(name,lines):
 p=os.path.join(OUT,name);data="\n".join(lines)+"\n"
 open(p,"w",encoding="utf-8").write(data)
 return p,len(data.encode("utf-8")),len(lines)
# A: targeted metadata resolver graph, two call-graph layers
seeds=[0x55CBE0,0x519080,0x554940,0x554BE0,0x582DD0,0x59D360,0x59D860,
0x58FC80,0x58E9D0,0x58E730,0x58E5D0,0x58E8B0,0x58EA9D,0x58F5D0,0x58FB30,
0x58EFB0,0x566A30,0x557450,0x565C40,0x55E160,0x56D500,0x59FD50,0x5C0EE0,
0x5E3500,0x5E3BA0,0x56BE70,0x56BC30,0x56BA50,0x56C330,0x5618D0,0x5616C0,
0x55F930,0x5625D0,0x5622A0,0x562030,0x5609F0,0x560D00,0x567520,0x57B740]
seedowners={}
for t in seeds:
 q=owner(t)
 if q:seedowners[q[0]]=q
def collect_edges(funcs):
 edges=[];children={}
 for a,(lo,hi) in sorted(funcs.items()):
  _,calls,_,_=dis(a,hi)
  for site,dst in calls:
   q=owner(dst) if executable(dst) else None
   edges.append((a,site,dst,q))
   if q:children[q[0]]=q
 return edges,children
edges1,level1=collect_edges(seedowners)
funcs=dict(seedowners)
for a,q in sorted(level1.items()):
 if len(funcs)>=220:break
 funcs[a]=q
edges2,level2=collect_edges(level1)
for a,q in sorted(level2.items()):
 if len(funcs)>=220:break
 funcs[a]=q
L=["ANIIMO BATCH METADATA CALLGRAPH V11","DLL_SIZE=%d"%len(mm),"IMAGE_BASE=0x%X"%base,
"EXCEPTION_FUNCTIONS=%d"%(exs//12),"SEED_TARGETS=%d"%len(seeds),
"SEED_OWNERS=%d"%len(seedowners),"LEVEL1_OWNERS=%d"%len(level1),
"LEVEL2_OWNERS=%d"%len(level2),"UNIQUE_OWNERS=%d"%len(funcs),
"LEVEL1_EDGES=%d"%len(edges1),"LEVEL2_EDGES=%d"%len(edges2),"OWNER_CAP=220","","[SEED TARGETS]"]
for t in seeds:
 q=owner(t);L.append("RVA=0x%X OWNER=%s"%(t,("0x%X-0x%X"%q) if q else "NONE"))
for label,edges in [("LEVEL1",edges1),("LEVEL2",edges2)]:
 L+=["","["+label+" CALL EDGES]"]
 for a,site,dst,q in edges:
  L.append("CALLER=0x%X SITE=0x%X TARGET=0x%X OWNER=%s"%(a,site,dst,("0x%X-0x%X"%q) if q else "NONE"))
L+=["","[FUNCTION DISASSEMBLY]"]
for a,(lo,hi) in sorted(funcs.items()):
 out,calls,rip,total=dis(a,hi)
 role="SEED" if a in seedowners else ("LEVEL1" if a in level1 else "LEVEL2")
 L+=["","===== FUNCTION 0x%X-0x%X SIZE=0x%X DECODED=%d SHOWN=%d ROLE=%s ====="%(a,hi,hi-a,total,len(out),role)]
 L+=out
 L.append("EXACT_DIRECT_CALLS="+",".join("0x%X->0x%X"%x for x in calls[:500]))
 L.append("RIP_REFERENCES="+",".join("0x%X->0x%X"%x for x in rip[:500]))
p1,b1,n1=write("01_METADATA_CALLGRAPH_V11.txt",L)
# B: PE imports and focused string inventory
impdir=u32(dirs+8);imps=[];imp_rva=impdir
if imp_rva:
 io=rf(imp_rva)
 if io is not None:
  for ix in range(4096):
   o=io+ix*20
   oft=u32(o);name_rva=u32(o+12);ft=u32(o+16)
   if not (oft or name_rva or ft):break
   no=rf(name_rva) if name_rva else None
   module=cstr(no) if no is not None else "?"
   thunk_rva=oft or ft;to=rf(thunk_rva) if thunk_rva else None
   if to is not None:
    for j in range(8192):
     val=u64(to+j*8)
     if not val:break
     if val>>63:fn="ORDINAL_%d"%(val&0xffff)
     else:
      hn=rf(val&0x7fffffff)
      fn=cstr(hn+2) if hn is not None else "?"
     imps.append((module,fn))
keywords=["metadata","vegetation","density","grass","compute","terrain","foliage","cull","crypt","decrypt","compress","inflate","zstd","lz4","aes","bcrypt","shader","setfloat","setcompute","virtualalloc","mapview","filemapping"]
strings=[]
for n,va,vs,rs,rp,ch in secs:
 if not rs:continue
 data=mm[rp:rp+rs]
 for m in re.finditer(rb"[ -~]{5,160}",data):
  val=m.group().decode("ascii","replace")
  low=val.lower()
  if any(k in low for k in keywords):strings.append((n,va+m.start(),val))
# unique cap output
I=["ANIIMO BATCH PE IMPORT AND STRING INVENTORY V11","DLL_SIZE=%d"%len(mm),"IMPORT_DESCRIPTOR_RVA=0x%X"%imp_rva,
"IMPORT_COUNT=%d"%len(imps),"FOCUSED_STRING_COUNT=%d"%len(strings),"","[SECTIONS]"]
for n,va,vs,rs,rp,ch in secs:I.append("%s RVA=0x%X VIRTUAL=0x%X RAW=0x%X OFFSET=0x%X FLAGS=0x%X"%(n,va,vs,rs,rp,ch))
I+=["","[IMPORTS: CRYPTO / COMPRESSION / FILE / MEMORY / GRAPHICS]"]
for mod,fn in imps:
 if any(k in (mod+" "+fn).lower() for k in ["crypt","bcrypt","aes","decrypt","compress","inflate","lz","zstd","virtualalloc","virtualprotect","mapview","filemapping","readfile","createfile","compute","d3d","shader"]):
  I.append("%s!%s"%(mod,fn))
I+=["","[FOCUSED ASCII STRINGS]"]
for n,off,val in strings[:12000]:I.append("%s RVA=0x%X VA=0x%X %s"%(n,off,base+off,val))
p2,b2,n2=write("02_PE_IMPORTS_AND_STRINGS_V11.txt",I)
# C: shader artifact cross-check against known extracted HLSL and repository report
S=["ANIIMO BATCH VEGETATION SHADER EVIDENCE V11","DLL_SIZE=%d"%len(mm),"","[KNOWN GAMEASSEMBLY STRINGS]"]
for n,off,val in strings:
 if any(k in val.lower() for k in ["density","vegetation","grass","foliage","compute","terrain","cull","setfloat"]):
  S.append("%s RVA=0x%X VA=0x%X %s"%(n,off,base+off,val))
hlsl_dirs=[r"C:\Users\milto\Desktop\ANIIMO_VEGETATIONCULL_DXBC_20261222_174348"]
hlsl_hits=[]
for hd in hlsl_dirs:
 if os.path.isdir(hd):
  for root,ds,fs in os.walk(hd):
   for fn in fs:
    if fn.lower().endswith((".hlsl",".txt",".asm")):
     fp=os.path.join(root,fn)
     try:
      with open(fp,"r",encoding="utf-8",errors="replace") as z:ls=z.readlines()
      for ix,line in enumerate(ls):
       if any(k in line.lower() for k in ["densityscale","fadecurve","cb0[2]"]):
        hlsl_hits.append((fp,ix+1,ls[max(0,ix-3):min(len(ls),ix+4)]))
     except:pass
S+=["","[EXTRACTED HLSL CONTEXT]"]
if not hlsl_hits:S.append("NO_LOCAL_HLSL_FILES_FOUND_AT_KNOWN_PATH")
for fp,ln,ctx in hlsl_hits[:500]:
 S.append("FILE=%s LINE=%d"%(fp,ln));S.extend("  "+x.rstrip() for x in ctx)
shader_report=os.path.join(REPO,"ResearchReports","ANIIMO_VEGETATION_SHADER_RESEARCH_20261222_160110.txt")
if os.path.isfile(shader_report):
 with open(shader_report,"r",encoding="utf-8",errors="replace") as z:sl=z.readlines()
 S+=["","[REPOSITORY SHADER REPORT MATCHES]"]
 matches=[(i+1,x.rstrip()) for i,x in enumerate(sl) if any(k in x.lower() for k in ["vegetationcull","segmentgrassinstancedatagenerator","densityscale","generatecount","grassparticlespervoxel","foliagevoxel_grass"])]
 for ln,x in matches[:1000]:S.append("LINE=%d %s"%(ln,x))
else:S.append("REPOSITORY_SHADER_REPORT_NOT_FOUND")
S+=["","[INTERPRETATION BOUNDARIES]",
"Confirmed prior shader reflection: VegetationCull $Globals contains _DensityScale at byte offset 32; HLSL uses cb0[2].x to scale the fade-curve probability threshold.",
"Still unproven: which runtime code writes that constant buffer value. A string or shader reflection hit alone does not identify the setter.",
"SegmentGrassInstanceDataGenerator GenerateCount is a distinct candidate and must not be conflated with general terrain grass density.",
"Unity QualitySettings terrainDetailDensityScale is a separate built-in API candidate; do not equate it with the VegetationCull _DensityScale."]
p3,b3,n3=write("03_VEGETATION_SHADER_EVIDENCE_V11.txt",S)
# D: correlate reports into prioritized next targets
C=["ANIIMO BATCH CROSS-CORRELATION V11","DLL_SHA256="+hashlib.sha256(mm[:]).hexdigest(),"IMAGE_BASE=0x%X"%base,
"METADATA_SEED_OWNERS=%d"%len(seedowners),"METADATA_GRAPH_OWNERS=%d"%len(funcs),
"PE_IMPORTS=%d"%len(imps),"FOCUSED_STRINGS=%d"%len(strings),
"LOCAL_HLSL_DENSITY_HITS=%d"%len(hlsl_hits),"","","[PRIORITIZED INVESTIGATION TARGETS]",
"1. Trace 0x55CBE0 -> 0x565C40 and its helpers: this is the parser/value-decoding path reached from the metadata initializer.",
"2. Trace 0x58EA9D -> 0x58FB30 / 0x58F5D0: lazy reference cache and typed-reference resolution.",
"3. Trace 0x59D360 / 0x59D860 with 0x554940: file mapping and mapped-view lifecycle; distinguish mapping from post-map transformation.",
"4. Trace 0x5E3500 / 0x5E3BA0 callers: memory copy/fill helpers; determine whether operations are plain copies, field conversion or a transform.",
"5. Vegetation: identify runtime writes to VegetationCull _DensityScale; shader report proves consumption but not setter.",
"6. Check imports for crypto/compression evidence; absence of imported APIs is not proof against custom/static implementations.",
"","[AUTOMATED CROSS-REPORT SIGNALS]"]
for key in ["CryptDecrypt","BCryptDecrypt","CryptAcquireContext","CryptGenRandom","RtlDecompress","LZ4","ZSTD","MapViewOfFile","CreateFileMappingW","VirtualAlloc","ReadFile","SetComputeFloatParam","SetComputeFloatParams","SetFloat"]:
 found=[x for x in imps if key.lower() in (x[0]+"!"+x[1]).lower()]
 C.append("%s IMPORT_MATCHES=%d %s"%(key,len(found),";".join(m+"!"+fn for m,fn in found[:12])))
C+=["","[NEXT-STEP DECISION RULES]",
"Do not label metadata as encrypted unless a reversible transform, key schedule, crypto primitive, or runtime plaintext transition is demonstrated.",
"Do not edit GameAssembly.dll, global-metadata.dat, bundles, or original game assets. All modules are read-only.",
"Use the callgraph report to select a narrow next function set; do not launch another unbounded byte-pattern scan."]
p4,b4,n4=write("04_CROSS_CORRELATION_AND_NEXT_TARGETS_V11.txt",C)
summary=["ANIIMO BATCH INVESTIGATION V11","DLL_SIZE=%d"%len(mm),
"FUNCTION_TABLE_ENTRIES=%d"%(exs//12),"METADATA_SEED_OWNERS=%d"%len(seedowners),
"METADATA_GRAPH_OWNERS=%d"%len(funcs),"LEVEL1_EDGES=%d"%len(edges1),
"LEVEL2_EDGES=%d"%len(edges2),"PE_IMPORTS=%d"%len(imps),
"FOCUSED_STRINGS=%d"%len(strings),"LOCAL_HLSL_DENSITY_HITS=%d"%len(hlsl_hits),
"REPORT_01_BYTES=%d"%b1,"REPORT_02_BYTES=%d"%b2,"REPORT_03_BYTES=%d"%b3,"REPORT_04_BYTES=%d"%b4]
write("SUMMARY.txt",summary)
print("\n".join(summary))
print("OUTPUT_DIR="+OUT)
