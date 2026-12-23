import os,sys,re,struct,hashlib,zlib,collections,json,math
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86 import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP

BASE_EXPECTED=0x180000000
DLL_SHA_EXPECTED="74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242"
META_SHA_EXPECTED="213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff"
CALLER_RVA=0x1C49BE0
WRAPPER_RVA=0x4451050
# Call order in caller 0x1C49BE0: D70, D91, DB2, DD3, DF4.
EXPECTED_CELLS=[0x6FCB2A8,0x6FCB2B8,0x6FCB2C8,0x6FCB2D8,0x6FCB228]
EXPECTED_QWORDS=[0xA001882FA00126BD,0xA0018831A0012B77,0xA0018833A0012615,0xA0018815A0010539,0xA001883FA0012FE7]
RELEVANT=re.compile(r"grass|foliage|density|cull|lod|vegetation|weather|variation|fade|terrain|detail",re.I)
NAME_RX=re.compile(r'"name"\s*:\s*"([^"]+)"|(?:^|[\s,;])(_[A-Za-z][A-Za-z0-9_]{1,126})',re.M)
TEXT_EXT={".json",".txt",".csv",".hlsl",".shader",".compute",".cginc",".md",".xml",".yaml",".yml",".asset",".uss",".html",".log"}

def sha256(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(4*1024*1024),b""): h.update(b)
 return h.hexdigest()

def fnv1a(data):
 h=2166136261
 for b in data: h=((h^b)*16777619)&0xffffffff
 return h

def djb2xor(data):
 h=5381
 for b in data: h=((h*33)^b)&0xffffffff
 return h

def sdbm(data):
 h=0
 for b in data: h=(b+(h<<6)+(h<<16)-h)&0xffffffff
 return h

def jenkins(data):
 h=0
 for b in data:
  h=(h+b)&0xffffffff; h=(h+(h<<10))&0xffffffff; h^=h>>6
 h=(h+(h<<3))&0xffffffff; h^=h>>11; h=(h+(h<<15))&0xffffffff
 return h

def murmur3(data,seed=0):
 h=seed; n=len(data)//4
 for i in range(n):
  k=int.from_bytes(data[i*4:i*4+4],"little")
  k=(k*0xcc9e2d51)&0xffffffff; k=((k<<15)|(k>>17))&0xffffffff; k=(k*0x1b873593)&0xffffffff
  h^=k; h=((h<<13)|(h>>19))&0xffffffff; h=(h*5+0xe6546b64)&0xffffffff
 tail=data[n*4:]; k=0
 for i,b in enumerate(tail): k|=b<<(8*i)
 if tail:
  k=(k*0xcc9e2d51)&0xffffffff; k=((k<<15)|(k>>17))&0xffffffff; k=(k*0x1b873593)&0xffffffff; h^=k
 h^=len(data); h^=h>>16; h=(h*0x85ebca6b)&0xffffffff; h^=h>>13; h=(h*0xc2b2ae35)&0xffffffff; h^=h>>16
 return h

HASHES={"CRC32":lambda b:zlib.crc32(b)&0xffffffff,"FNV1A":fnv1a,"DJB2_XOR":djb2xor,"SDBM":sdbm,"JENKINS":jenkins,"MURMUR3":murmur3}

def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]

def main():
 if len(sys.argv)!=6:
  raise SystemExit("usage: aniimo_v22_corrected_trace.py GameAssembly.dll global-metadata.dat repo_root output_dir Player.log_or_empty")
 dll,metadata,repo,out,playerlog=map(os.path.abspath,sys.argv[1:])
 os.makedirs(out,exist_ok=True)
 repo=Path(repo); out=Path(out)
 v20=repo/"ResearchReports/ANIIMO_BATCH_INVESTIGATION_V20_20261222"
 native_path=v20/"01_INTEGRATED_NATIVE_XREF_V20.txt"
 reflect_path=v20/"02_SHADER_ASSET_REFLECTION_V20.txt"
 summary_path=v20/"SUMMARY.txt"
 for p in (Path(dll),Path(metadata),native_path,reflect_path,summary_path):
  if not p.exists(): raise SystemExit("REQUIRED_INPUT_MISSING="+str(p))
 print("V22_PHASE=VALIDATE_INPUTS",flush=True)
 dsha=sha256(dll); msha=sha256(metadata)
 if dsha!=DLL_SHA_EXPECTED: raise SystemExit("DLL_SHA256_MISMATCH="+dsha)
 if msha!=META_SHA_EXPECTED: raise SystemExit("METADATA_SHA256_MISMATCH="+msha)
 data=Path(dll).read_bytes(); md=Path(metadata).read_bytes()
 native=native_path.read_text(encoding="utf-8",errors="replace")
 reflection=reflect_path.read_text(encoding="utf-8",errors="replace")
 if "SETFLOAT_CELL RVA=0x6FCB228 FILE=0x6FC8C28" not in native:
  raise SystemExit("V20_RVA_FILE_MAPPING_EVIDENCE_MISSING")
 if "OWNER=0x1C49BE0" not in native: raise SystemExit("V20_CALLER_EVIDENCE_MISSING")

 if data[:2]!=b"MZ": raise SystemExit("INVALID_PE_MZ")
 pe=u32(data,0x3c); op=pe+24
 if data[pe:pe+4]!=b"PE\0\0" or u16(data,op)!=0x20b: raise SystemExit("INVALID_PE32_PLUS")
 image_base=u64(data,op+24)
 if image_base!=BASE_EXPECTED: raise SystemExit("IMAGE_BASE_MISMATCH=0x%X"%image_base)
 num_sections=u16(data,pe+6); opt_size=u16(data,pe+20)
 sections=[]
 for i in range(num_sections):
  x=op+opt_size+i*40
  name=data[x:x+8].split(b"\0")[0].decode("ascii","replace")
  sections.append((name,u32(data,x+12),u32(data,x+8),u32(data,x+16),u32(data,x+20),u32(data,x+36)))
 def section_rva(rva):
  for s in sections:
   n,va,vs,rs,rp,ch=s
   if va<=rva<va+max(vs,rs): return s
  return None
 def rva_to_file(rva):
  if rva<u32(data,op+60): return rva
  s=section_rva(rva)
  if not s: return None
  n,va,vs,rs,rp,ch=s; delta=rva-va
  if delta>=rs: return None
  pos=rp+delta
  return pos if 0<=pos<len(data) else None
 def file_to_rva(pos):
  for n,va,vs,rs,rp,ch in sections:
   if rp<=pos<rp+rs: return va+(pos-rp)
  return None
 def section_name(rva):
  s=section_rva(rva)
  return s[0] if s else "UNMAPPED"

 # Locate runtime function boundaries via PE exception directory (.pdata).
 exc_rva=u32(data,op+112+24); exc_size=u32(data,op+112+28)
 exc_off=rva_to_file(exc_rva)
 if exc_off is None or not exc_size: raise SystemExit("P_DATA_EXCEPTION_DIRECTORY_UNMAPPED")
 runtime=[]
 for off in range(exc_off, min(exc_off+exc_size,len(data))-11,12):
  begin=u32(data,off); end=u32(data,off+4); unwind=u32(data,off+8)
  if begin<end and end-begin<=0x20000: runtime.append((begin,end,unwind))
 runtime.sort()
 def owner(rva):
  lo=0; hi=len(runtime)
  while lo<hi:
   mid=(lo+hi)//2
   if runtime[mid][0]<=rva: lo=mid+1
   else: hi=mid
  if lo:
   x=runtime[lo-1]
   if x[0]<=rva<x[1]: return x
  return None
 def disasm_function(rva):
  fn=owner(rva)
  if not fn: raise SystemExit("FUNCTION_NOT_IN_PDATA=0x%X"%rva)
  begin,end,unwind=fn; pos=rva_to_file(begin)
  if pos is None: raise SystemExit("FUNCTION_RVA_UNMAPPED=0x%X"%begin)
  mdx=Cs(CS_ARCH_X86,CS_MODE_64); mdx.detail=True
  ins=list(mdx.disasm(data[pos:pos+end-begin],image_base+begin))
  return fn,ins
 caller_fn,caller_ins=disasm_function(CALLER_RVA)
 wrapper_fn,wrapper_ins=disasm_function(WRAPPER_RVA)

 def ins_rva(ins): return ins.address-image_base
 def mem_rva(ins,operand):
  if operand.type==X86_OP_MEM and operand.mem.base==X86_REG_RIP:
   return ins.address+ins.size+operand.mem.disp-image_base
  return None
 def dst_name(ins):
  if not ins.operands or ins.operands[0].type!=X86_OP_REG: return ""
  return ins.reg_name(ins.operands[0].reg).lower()
 def find_def(before,regnames):
  for j in range(before-1,max(-1,before-48),-1):
   ins=caller_ins[j]; d=dst_name(ins)
   if d in regnames: return j,ins
  return None,None
 calls=[]
 for i,ins in enumerate(caller_ins):
  if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM:
   target=ins.operands[0].imm
   if (target-image_base)&0xffffffffffffffff==WRAPPER_RVA:
    calls.append((i,ins))
 if len(calls)!=5:
  raise SystemExit("SETFLOAT_CALL_COUNT_MISMATCH=%d"%len(calls))
 # Collect exact caller arguments and data cells.
 call_records=[]
 for ordinal,(idx,call) in enumerate(calls,1):
  j,rdx_def=find_def(idx,{"rdx","edx"})
  k,xmm_def=find_def(idx,{"xmm2"})
  rdx_rva=mem_rva(rdx_def,rdx_def.operands[1]) if rdx_def and len(rdx_def.operands)>1 else None
  rdx_file=rva_to_file(rdx_rva) if rdx_rva is not None else None
  qword=u64(data,rdx_file) if rdx_file is not None and rdx_file+8<=len(data) else None
  low_word=(qword&0xffffffff) if qword is not None else None
  aux=(qword>>32) if qword is not None else None
  xmm_src="UNKNOWN"; xmm_rva=None; xmm_file=None; xmm_bytes=b""
  if xmm_def and len(xmm_def.operands)>1:
   src=xmm_def.operands[1]
   if src.type==X86_OP_MEM:
    xmm_rva=mem_rva(xmm_def,src); xmm_file=rva_to_file(xmm_rva) if xmm_rva is not None else None
    if xmm_file is not None:
     xmm_bytes=data[xmm_file:xmm_file+16]
     if len(xmm_bytes)>=4:
      xmm_src="MEM_RVA=0x%X FILE=0x%X FLOAT32=%g DWORD=0x%08X"%(xmm_rva,xmm_file,struct.unpack_from("<f",data,xmm_file)[0],u32(data,xmm_file))
    else: xmm_src="MEMORY="+xmm_def.op_str
   elif src.type==X86_OP_REG: xmm_src="REGISTER="+xmm_def.reg_name(src.reg)
   elif src.type==X86_OP_IMM: xmm_src="IMMEDIATE=0x%X"%src.imm
   else: xmm_src=xmm_def.op_str
  call_records.append({"ordinal":ordinal,"site":ins_rva(call),"rdx_def":rdx_def,"rdx_site":ins_rva(rdx_def) if rdx_def else None,
    "cell_rva":rdx_rva,"cell_file":rdx_file,"qword":qword,"low32":low_word,"aux":aux,
    "xmm_def":xmm_def,"xmm_site":ins_rva(xmm_def) if xmm_def else None,"xmm_src":xmm_src,"xmm_rva":xmm_rva,"xmm_file":xmm_file,"xmm_bytes":xmm_bytes})
 if [x["cell_rva"] for x in call_records]!=EXPECTED_CELLS:
  raise SystemExit("CALLER_CELL_ORDER_MISMATCH="+",".join("0x%X"%(x["cell_rva"] or 0) for x in call_records))
 if [x["qword"] for x in call_records]!=EXPECTED_QWORDS:
  raise SystemExit("CALLER_QWORD_VALUE_MISMATCH="+",".join("0x%016X"%(x["qword"] or 0) for x in call_records))
 if any(x["low32"] is None or (x["low32"]>>16)!=0xA001 or x["aux"] is None or (x["aux"]>>16)!=0xA001 for x in call_records):
  raise SystemExit("ENCODED_INPUT_TAG_VALIDATION_FAILED")

 # Extract shader property names from every readable research text/resource report.
 print("V22_PHASE=PROPERTY_NAME_AND_HASH_CORRELATION",flush=True)
 names=collections.defaultdict(set); scanned_files=0; skipped_large=0
 report_root=repo/"ResearchReports"
 for root,dirs,files in os.walk(report_root):
  dirs[:]=[d for d in dirs if d not in {".git","__pycache__"}]
  for fn in files:
   p=Path(root)/fn
   if p.suffix.lower() not in TEXT_EXT: continue
   try:
    size=p.stat().st_size
    if size>20_000_000: skipped_large+=1; continue
    txt=p.read_text(encoding="utf-8",errors="ignore")
   except Exception: continue
   scanned_files+=1
   for m in NAME_RX.finditer(txt):
    nm=m.group(1) or m.group(2)
    if not nm or len(nm)>128: continue
    if nm.startswith("_") or RELEVANT.search(nm):
     names[nm].add(str(p.relative_to(repo)))
 for nm in ["_DensityScale","_FadeCurve","_LodInfos","_CullDistance","_LodCount","_EvWeather_FoliageHeightOffset","_VariationIntensity01"]:
  names[nm].add("V22_BUILTIN_CANDIDATE")
 input_words=sorted(set(w for x in call_records for w in (x["low32"],x["aux"])))
 hash_matches=[]; full_matches=[]
 for nm,sources in sorted(names.items()):
  for encoding in ("utf-8","utf-16le"):
   raw=nm.encode(encoding)
   for alg,fn in HASHES.items():
    h=fn(raw)
    for target in input_words:
     if h==target: full_matches.append((target,alg,encoding,nm,h,sorted(sources)[:3]))
     if (h&0xffff)==(target&0xffff):
      hash_matches.append((target,alg,encoding,nm,h,sorted(sources)[:3]))
 # Deduplicate display rows.
 hash_matches=list(dict.fromkeys(hash_matches)); full_matches=list(dict.fromkeys(full_matches))

 # Scan all occurrences of the true five IDs and their companion DWORDs.
 print("V22_PHASE=TOKEN_OCCURRENCE_SCAN",flush=True)
 dll_occ=collections.defaultdict(list); meta_occ=collections.defaultdict(list)
 needles=set()
 for x in call_records:
  needles.add(x["low32"]); needles.add(x["aux"])
 for val in sorted(needles):
  needle=struct.pack("<I",val)
  start=0
  while True:
   at=data.find(needle,start)
   if at<0: break
   rv=file_to_rva(at); dll_occ[val].append((at,rv,section_name(rv) if rv is not None else "UNMAPPED"))
   start=at+1
   if len(dll_occ[val])>=300: break
  start=0
  while True:
   at=md.find(needle,start)
   if at<0: break
   meta_occ[val].append(at); start=at+1
   if len(meta_occ[val])>=300: break

 # Collect local shader reflection evidence and relevant runtime log strings.
 refl_lines=[x for x in reflection.splitlines() if re.search(r"VegetationCull|SegmentGrass|_DensityScale|_FadeCurve|GenerateCount|terrainDetailDensityScale|detailObjectDensity|CB_PARAM.*(Grass|Foliage|Density|Cull)",x,re.I)]
 v20_cell_lines=[]
 native_lines=native.splitlines()
 for i,line in enumerate(native_lines):
  if "SETFLOAT_CELL RVA=" in line:
   v20_cell_lines.extend(native_lines[i:min(i+15,len(native_lines))])
 player_hits=[]
 if playerlog and os.path.isfile(playerlog):
  try:
   with open(playerlog,"r",encoding="utf-8",errors="replace") as f:
    for ln,line in enumerate(f,1):
     if RELEVANT.search(line) or "ComputeShader" in line:
      player_hits.append((ln,line.rstrip()[:500]))
      if len(player_hits)>=300: break
  except Exception: pass

 def cstring_at_rva(rva):
  pos=rva_to_file(rva)
  if pos is None: return "<UNMAPPED>"
  raw=data[pos:min(pos+1024,len(data))].split(b"\0",1)[0]
  return raw.decode("utf-8",errors="replace")
 wrapper_leas=[]
 for ins in wrapper_ins:
  if ins.mnemonic=="lea" and dst_name(ins)=="rcx" and len(ins.operands)>1:
   rr=mem_rva(ins,ins.operands[1])
   if rr is not None: wrapper_leas.append((ins_rva(ins),rr,cstring_at_rva(rr)))
 # Compose report.
 report=out/"01_CORRECTED_RVA_CALLSITE_PROPERTY_TRACE_V22.txt"
 with report.open("w",encoding="utf-8") as f:
  w=lambda s="":f.write(s+"\n")
  w("ANIIMO V22 CORRECTED RVA / SETFLOAT ARGUMENT / PROPERTY TRACE (READ ONLY)")
  w("DLL_SIZE=%d"%len(data)); w("DLL_SHA256="+dsha); w("METADATA_SIZE=%d"%len(md)); w("METADATA_SHA256="+msha)
  w("IMAGE_BASE=0x%X"%image_base); w("CALLER_RVA=0x%X OWNER_END=0x%X"%(caller_fn[0],caller_fn[1]))
  w("WRAPPER_RVA=0x%X OWNER_END=0x%X"%(wrapper_fn[0],wrapper_fn[1]))
  w("CALLS_TO_SETFLOAT=%d"%len(call_records)); w("EXPECTED_CELLS_MATCH=True"); w("EXPECTED_QWORDS_MATCH=True")
  w("CANDIDATE_NAMES=%d"%len(names)); w("TEXT_FILES_SCANNED=%d"%scanned_files); w("LARGE_FILES_SKIPPED=%d"%skipped_large)
  w("\n[PE RVA TO FILE MAPPING]")
  for x in call_records:
   w("RVA=0x%X FILE=0x%X SECTION=%s"%(x["cell_rva"],x["cell_file"],section_name(x["cell_rva"])))
  w("\n[CALLER DISASSEMBLY: FIVE SETFLOAT INVOCATIONS]")
  for x,(idx,call) in zip(call_records,calls):
   w("\nCALL_%d SITE_RVA=0x%X TARGET=0x%X"%(x["ordinal"],x["site"],WRAPPER_RVA))
   w("PROPERTY_CELL_RVA=0x%X FILE=0x%X"%(x["cell_rva"],x["cell_file"]))
   w("RDX_INPUT_QWORD=0x%016X LOW_DWORD=0x%08X HIGH_DWORD=0x%08X"%(x["qword"],x["low32"],x["aux"]))
   w("RDX_DEF_RVA=0x%X %s"%(x["rdx_site"],x["rdx_def"].mnemonic+" "+x["rdx_def"].op_str))
   w("XMM2_DEF_RVA=%s SOURCE=%s"%(("0x%X"%x["xmm_site"]) if x["xmm_site"] is not None else "UNKNOWN",x["xmm_src"]))
   for j in range(max(0,idx-12),min(len(caller_ins),idx+3)):
    ins=caller_ins[j]; w("  %08X  %-8s %s"%(ins_rva(ins),ins.mnemonic,ins.op_str))
  w("\n[WRAPPER RESOLVER METHOD-NAME STRINGS]")
  for site,target,name in wrapper_leas: w("LEA_SITE_RVA=0x%X TARGET_RVA=0x%X STRING=%s"%(site,target,name))
  w("\n[WRAPPER IMPLEMENTATION: ARGUMENT FORWARDING]")
  for ins in wrapper_ins:
   w("  %08X  %-8s %s"%(ins_rva(ins),ins.mnemonic,ins.op_str))
  w("INTERPRETATION: wrapper saves the full RDX QWORD and passes it in RCX to the first dynamically resolved helper.")
  w("INTERPRETATION: the first helper's EAX return is copied into EBX; EBX is then passed in EDX to UnityEngine.ComputeShader.SetFloat.")
  w("INTERPRETATION: neither original DWORD can yet be called the final property nameID; the first helper method name and transformation must be identified.")
  w("INTERPRETATION: XMM2 is preserved as the float argument for SetFloat.")
  w("\n[ENCODED RDX INPUT QWORDS AND THEIR DWORDS]")
  for x in call_records:
   w("CALL_%d CELL_RVA=0x%X QWORD=0x%016X LOW_DWORD=0x%08X HIGH_DWORD=0x%08X"%(x["ordinal"],x["cell_rva"],x["qword"],x["low32"],x["aux"]))
  w("\n[V20 CROSS-CHECK: ORIGINAL CELLS]")
  for line in v20_cell_lines: w(line)
  w("\n[HASH CANDIDATES AGAINST ENCODED INPUT DWORDS - NOT PROVEN PROPERTY IDs]")
  w("FULL_32BIT_HASH_MATCHES_TO_INPUT_WORDS=%d"%len(full_matches))
  for t,a,e,n,h,src in full_matches:
   w("FULL_MATCH INPUT_WORD=0x%08X ALGORITHM=%s ENCODING=%s NAME=%s HASH=0x%08X SOURCES=%s"%(t,a,e,n,h,";".join(src)))
  w("LOW16_HASH_CANDIDATES_TO_INPUT_WORDS=%d"%len(hash_matches))
  for t,a,e,n,h,src in hash_matches:
   w("LOW16_CANDIDATE INPUT_WORD=0x%08X ALGORITHM=%s ENCODING=%s NAME=%s HASH=0x%08X SOURCES=%s"%(t,a,e,n,h,";".join(src)))
  w("\n[ENCODED INPUT DWORD OCCURRENCES - NOT FINAL PROPERTY IDs]")
  for val in sorted(needles):
   w("VALUE=0x%08X DLL_OCCURRENCES=%d METADATA_OCCURRENCES=%d"%(val,len(dll_occ[val]),len(meta_occ[val])))
   for at,rv,sec in dll_occ[val][:50]:
    w("  DLL_FILE=0x%X RVA=%s SECTION=%s"%(at,("0x%X"%rv) if rv is not None else "UNMAPPED",sec))
   for at in meta_occ[val][:30]: w("  METADATA_FILE=0x%X"%at)
  w("\n[VEGETATION / GRASS SHADER REFLECTION]")
  for line in refl_lines: w(line)
  w("\n[OPTIONAL PLAYER LOG MATCHES]")
  w("PLAYER_LOG_PRESENT=%s"%bool(playerlog and os.path.isfile(playerlog)))
  for ln,line in player_hits: w("PLAYER_LOG_LINE=%d %s"%(ln,line))
  w("\n[SEPARATE SYSTEMS - DO NOT CONFLATE]")
  w("VegetationCull: shader constant-buffer parameter _DensityScale, $Globals byte offset 32, confirmed by V20 reflection report.")
  w("Terrain detail density: Unity Terrain detail density APIs, separate from VegetationCull.")
  w("SegmentGrassInstanceDataGenerator: separate compute shader instance-generation path; GenerateCount is not equivalent to VegetationCull._DensityScale.")
  w("\n[INTERPRETATION LIMITS]")
  w("The five caller-to-wrapper links and full-QWORD helper inputs are statically confirmed.")
  w("Hash matches against either original DWORD are only candidates; final SetFloat nameID is the first helper's EAX return.")
  w("A property name is confirmed only when a full ID mapping, call argument, and matching shader reflection/resource context agree.")
  w("No game file was modified. All inputs were opened read-only.")
 summary=out/"SUMMARY.txt"
 with summary.open("w",encoding="utf-8") as f:
  f.write("ANIIMO V22 CORRECTED PROPERTY TRACE\n")
  f.write("DLL_SHA256=%s\nMETADATA_SHA256=%s\n"%(dsha,msha))
  f.write("CALLS_TO_SETFLOAT=%d\nEXPECTED_CELLS_MATCH=True\nEXPECTED_QWORDS_MATCH=True\n"%(len(call_records)))
  f.write("RVA_FILE_MAPPING=CORRECTED\n")
  f.write("ENCODED_INPUT_LOW32="+",".join("0x%08X"%x["low32"] for x in call_records)+"\n")
  f.write("ENCODED_INPUT_HIGH32="+",".join("0x%08X"%x["aux"] for x in call_records)+"\n")
  f.write("CANDIDATE_NAMES=%d\nFULL_32BIT_HASH_MATCHES_TO_INPUT_WORDS=%d\nLOW16_HASH_CANDIDATES_TO_INPUT_WORDS=%d\n"%(len(names),len(full_matches),len(hash_matches)))
  f.write("TEXT_FILES_SCANNED=%d\nDLL_TOKEN_VALUES=%d\nMETADATA_TOKEN_VALUES=%d\n"%(scanned_files,len(dll_occ),len(meta_occ)))
  for x in call_records:
   f.write("CALL_%d SITE_RVA=0x%X CELL_RVA=0x%X QWORD=0x%016X XMM2=%s\n"%(x["ordinal"],x["site"],x["cell_rva"],x["qword"],x["xmm_src"]))
  for site,target,name in wrapper_leas:
   f.write("RESOLVER_STRING SITE_RVA=0x%X TARGET_RVA=0x%X VALUE=%s\n"%(site,target,name))
  for t,a,e,n,h,src in full_matches[:20]:
   f.write("FULL_HASH_INPUT_MATCH WORD=0x%08X ALG=%s ENC=%s NAME=%s HASH=0x%08X\n"%(t,a,e,n,h))
  for t,a,e,n,h,src in hash_matches[:30]:
   f.write("LOW16_HASH_INPUT_CANDIDATE WORD=0x%08X ALG=%s ENC=%s NAME=%s HASH=0x%08X\n"%(t,a,e,n,h))
  f.write("PLAYER_LOG_PRESENT=%s\n"%(bool(playerlog and os.path.isfile(playerlog))))
  f.write("REPORT=%s\nREPORT_BYTES=%d\nREAD_ONLY=True\n"%(report,report.stat().st_size))
 print("ANIIMO V22 CORRECTED PROPERTY TRACE")
 print(summary.read_text(encoding="utf-8"),end="")
if __name__=="__main__": main()
