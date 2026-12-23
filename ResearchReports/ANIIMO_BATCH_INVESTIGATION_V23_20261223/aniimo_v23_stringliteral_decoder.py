import os,sys,re,struct,hashlib,collections,json
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86 import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP

DLL_SHA_EXPECTED="74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242"
META_SHA_EXPECTED="213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff"
BASE_EXPECTED=0x180000000
CALLER_RVA=0x1C49BE0
WRAPPER_RVA=0x4451050
CELLS=[0x6FCB2A8,0x6FCB2B8,0x6FCB2C8,0x6FCB2D8,0x6FCB228]
TOKENS=[0xA00126BD,0xA0012B77,0xA0012615,0xA0010539,0xA0012FE7]
REGION=(0x6FCB208,0x6FCB340)
RELEVANT=re.compile(r"grass|foliage|density|cull|lod|vegetation|weather|variation|fade|terrain|detail",re.I)

def sha256(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(4*1024*1024),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def token_type(v):return (v&0xE0000000)>>29
def decode_index(v,version_mode):
 low=v&0x1FFFFFFF
 return ((low&0x1FFFFFFE)>>1) if version_mode=="V27_PLUS" else low

def main():
 if len(sys.argv)!=6:
  raise SystemExit("usage: aniimo_v23_stringliteral_decoder.py GameAssembly.dll global-metadata.dat repo_root output_dir Player.log_or_empty")
 dll,metadata,repo,out,playerlog=map(os.path.abspath,sys.argv[1:])
 repo=Path(repo);out=Path(out);os.makedirs(out,exist_ok=True)
 print("V23_PHASE=VALIDATE_INPUTS",flush=True)
 for p in (dll,metadata,
           repo/"ResearchReports/ANIIMO_BATCH_INVESTIGATION_V20_20261222/01_INTEGRATED_NATIVE_XREF_V20.txt",
           repo/"ResearchReports/ANIIMO_BATCH_INVESTIGATION_V20_20261222/03_METADATA_AND_RESOURCE_MAP_V20.txt"):
  if not os.path.isfile(p):raise SystemExit("REQUIRED_INPUT_MISSING="+str(p))
 dsha=sha256(dll);msha=sha256(metadata)
 if dsha!=DLL_SHA_EXPECTED:raise SystemExit("DLL_SHA256_MISMATCH="+dsha)
 if msha!=META_SHA_EXPECTED:raise SystemExit("METADATA_SHA256_MISMATCH="+msha)
 data=Path(dll).read_bytes();md=Path(metadata).read_bytes()
 if u32(md,0)!=0xFAB11BAF:raise SystemExit("METADATA_MAGIC_MISMATCH")
 if len(md)!=31762536:raise SystemExit("METADATA_SIZE_MISMATCH")
 native=(repo/"ResearchReports/ANIIMO_BATCH_INVESTIGATION_V20_20261222/01_INTEGRATED_NATIVE_XREF_V20.txt").read_text(encoding="utf-8",errors="replace")
 resource=(repo/"ResearchReports/ANIIMO_BATCH_INVESTIGATION_V20_20261222/03_METADATA_AND_RESOURCE_MAP_V20.txt").read_text(encoding="utf-8",errors="replace")

 # PE parsing: all executable locations in this report are RVAs.
 if data[:2]!=b"MZ":raise SystemExit("INVALID_PE_MZ")
 pe=u32(data,0x3c);op=pe+24
 if data[pe:pe+4]!=b"PE\0\0" or u16(data,op)!=0x20b:raise SystemExit("INVALID_PE32_PLUS")
 base=u64(data,op+24)
 if base!=BASE_EXPECTED:raise SystemExit("IMAGE_BASE_MISMATCH")
 ns=u16(data,pe+6);osz=u16(data,pe+20);sections=[]
 for i in range(ns):
  x=op+osz+i*40
  sections.append((data[x:x+8].split(b"\0")[0].decode("ascii","replace"),
   u32(data,x+12),u32(data,x+8),u32(data,x+16),u32(data,x+20),u32(data,x+36)))
 def sec_rva(r):
  for s in sections:
   n,va,vs,rs,rp,ch=s
   if va<=r<va+max(vs,rs):return s
  return None
 def rva_file(r):
  if r<u32(data,op+60):return r
  s=sec_rva(r)
  if not s:return None
  n,va,vs,rs,rp,ch=s;delta=r-va
  if delta>=rs:return None
  p=rp+delta
  return p if p<len(data) else None
 def file_rva(p):
  for n,va,vs,rs,rp,ch in sections:
   if rp<=p<rp+rs:return va+p-rp
  return None
 def sec_name(r):
  s=sec_rva(r);return s[0] if s else "UNMAPPED"

 # Confirm the five static metadata usage entries, using the corrected PE mapping.
 cell_records=[]
 for r,t in zip(CELLS,TOKENS):
  p=rva_file(r)
  if p is None:raise SystemExit("CELL_RVA_UNMAPPED=0x%X"%r)
  q=u64(data,p)
  if q!=t:raise SystemExit("CELL_VALUE_MISMATCH RVA=0x%X VALUE=0x%016X"%(r,q))
  if token_type(t)!=5:raise SystemExit("NOT_STRING_LITERAL_USAGE_TOKEN=0x%08X"%t)
  cell_records.append((r,p,q))

 # Scan a narrow contiguous .data window for adjacent IL2CPP metadata-usage tokens.
 lo,hi=REGION;start=rva_file(lo);end=rva_file(hi)
 if start is None or end is None or end<=start:raise SystemExit("TOKEN_REGION_UNMAPPED")
 region_tokens=[]
 for r in range(lo,hi-3,4):
  p=rva_file(r)
  if p is None:continue
  v=u32(data,p)
  if token_type(v)==5:
   region_tokens.append((r,p,v))
 region_unique=sorted(set(v for _,_,v in region_tokens))

 # Metadata header: V20 saw DWORD +4 equal to file size, not a conventional
 # Unity metadata version. Do not silently assume a header version.
 header_dwords=[u32(md,o) for o in range(0,min(0x300,len(md)-3),4)]
 raw_version=u32(md,4)
 version_field=raw_version if 16<=raw_version<=40 else None
 modes=["V27_PLUS","PRE_V27"] if version_field is None else (["V27_PLUS"] if version_field>=27 else ["PRE_V27"])

 def decode_literal(table_off,table_size,data_off,data_size,index,mode):
  if table_off<0 or table_size<0 or data_off<0 or data_size<0:return None
  if table_off+table_size>len(md) or data_off+data_size>len(md):return None
  if table_size%8 or data_off<table_off+table_size:return None
  ix=decode_index(index,mode)
  if ix>=table_size//8:return None
  entry=table_off+ix*8
  length=u32(md,entry);di=u32(md,entry+4)
  if length>4096 or di>data_size or length>data_size-di:return None
  raw=md[data_off+di:data_off+di+length]
  try:text=raw.decode("utf-8")
  except UnicodeDecodeError:return None
  if "\x00" in text:return None
  if any((ord(ch)<32 and ch not in "\t\r\n") for ch in text):return None
  printable=sum(ch.isprintable() for ch in text)/max(1,len(text))
  return {"index":ix,"length":length,"data_index":di,"text":text,"printable":printable}

 # First try the canonical Il2CppGlobalMetadataHeader offsets:
 # stringLiteral table = +0x08/+0x0C; literal data = +0x10/+0x14.
 candidates=[]
 for mode in modes:
  std=decode_layout= None
  if len(md)>=24:
   to=u32(md,8);ts=u32(md,12);do=u32(md,16);ds=u32(md,20)
   results=[decode_literal(to,ts,do,ds,t,mode) for t in TOKENS]
   valid=sum(x is not None for x in results)
   if valid:
    score=sum((x["printable"] if x else 0) for x in results)+valid*10
    candidates.append({"table_header":8,"data_header":16,"table_off":to,"table_size":ts,
      "data_off":do,"data_size":ds,"mode":mode,"results":results,"valid":valid,"score":score,"canonical":True})
 # If nonstandard/obfuscated header fields were used, search bounded header
 # offset/count pairs but accept a candidate only if all indexed strings validate.
 print("V23_PHASE=METADATA_STRINGLITERAL_TABLE_DISCOVERY",flush=True)
 max_header=min(0x500,len(md)-8)
 pairs=[]
 for h in range(8,max_header,4):
  off=u32(md,h);size=u32(md,h+4)
  if off>=0x100 and size>=8 and size%8==0 and off+size<=len(md):
   pairs.append((h,off,size))
 # Avoid redundant exhaustive work if canonical layout decodes all five.
 if not any(c["canonical"] and c["valid"]==len(TOKENS) for c in candidates):
  for th,to,ts in pairs:
   # index bounds depend on mode; reject tiny tables early.
   for dh,do,ds in pairs:
    if dh==th or do<to+ts or ds<1 or do+ds>len(md):continue
    for mode in modes:
     res=[decode_literal(to,ts,do,ds,t,mode) for t in TOKENS]
     valid=sum(x is not None for x in res)
     if valid==len(TOKENS):
      score=sum(x["printable"] for x in res)+valid*10
      candidates.append({"table_header":th,"data_header":dh,"table_off":to,"table_size":ts,
       "data_off":do,"data_size":ds,"mode":mode,"results":res,"valid":valid,"score":score,"canonical":False})
 # Deduplicate layouts and rank, prefer canonical, all five, relevant property strings.
 unique={}
 for c in candidates:
  key=(c["table_off"],c["table_size"],c["data_off"],c["data_size"],c["mode"])
  if key not in unique or c["score"]>unique[key]["score"]:unique[key]=c
 candidates=sorted(unique.values(),key=lambda c:(c["valid"],c["canonical"],c["score"]),reverse=True)
 best=candidates[0] if candidates else None

 # Metadata usage registration may hold pointers to the destination cells.
 # Search VA64, RVA64, and RVA32 forms; this can expose a list/table that
 # will be walked by IL2CPP's runtime metadata initializer.
 print("V23_PHASE=METADATA_USAGE_DESTINATION_POINTERS",flush=True)
 pointer_refs=[]
 needles={}
 for r in CELLS:
  va=base+r
  needles[("VA64",r)]=struct.pack("<Q",va)
  needles[("RVA64",r)]=struct.pack("<Q",r)
  needles[("RVA32",r)]=struct.pack("<I",r)
 for (kind,r),needle in needles.items():
  pos=0;hits=[]
  while True:
   at=data.find(needle,pos)
   if at<0:break
   hits.append((at,file_rva(at),sec_name(file_rva(at)) if file_rva(at) is not None else "UNMAPPED"))
   pos=at+1
   if len(hits)>=100:break
  pointer_refs.append((kind,r,hits))

 # Disassemble the known caller and wrapper, including every instruction in
 # the caller. This checks for any per-method initializer immediately before use.
 pdata_rva=u32(data,op+112+24);pdata_size=u32(data,op+112+28);pdata_file=rva_file(pdata_rva)
 if pdata_file is None or not pdata_size:raise SystemExit("P_DATA_UNMAPPED")
 runtime=[]
 for p in range(pdata_file,min(pdata_file+pdata_size,len(data))-11,12):
  a=u32(data,p);b=u32(data,p+4);uw=u32(data,p+8)
  if a<b and b-a<=0x20000:runtime.append((a,b,uw))
 runtime.sort()
 def owner(r):
  lo=0;hi=len(runtime)
  while lo<hi:
   m=(lo+hi)//2
   if runtime[m][0]<=r:lo=m+1
   else:hi=m
  if lo and runtime[lo-1][0]<=r<runtime[lo-1][1]:return runtime[lo-1]
  return None
 def disasm(r):
  fn=owner(r)
  if not fn:raise SystemExit("FUNCTION_NOT_IN_PDATA=0x%X"%r)
  a,b,uw=fn;p=rva_file(a)
  if p is None:raise SystemExit("FUNCTION_UNMAPPED=0x%X"%a)
  mdx=Cs(CS_ARCH_X86,CS_MODE_64);mdx.detail=True
  return fn,list(mdx.disasm(data[p:p+b-a],base+a))
 caller_fn,caller=disasm(CALLER_RVA)
 wrapper_fn,wrapper=disasm(WRAPPER_RVA)
 def ir(ins):return ins.address-base
 def mr(ins,opd):
  if opd.type==X86_OP_MEM and opd.mem.base==X86_REG_RIP:return ins.address+ins.size+opd.mem.disp-base
  return None
 def reg_dst(ins):
  if not ins.operands or ins.operands[0].type!=X86_OP_REG:return ""
  return ins.reg_name(ins.operands[0].reg).lower()
 def cstr(r):
  p=rva_file(r)
  if p is None:return "<UNMAPPED>"
  return data[p:min(p+1024,len(data))].split(b"\0",1)[0].decode("utf-8",errors="replace")
 wrapper_names=[]
 for ins in wrapper:
  if ins.mnemonic=="lea" and reg_dst(ins)=="rcx" and len(ins.operands)>1:
   r=mr(ins,ins.operands[1])
   if r is not None:wrapper_names.append((ir(ins),r,cstr(r)))

 # Caller references to token cells: reads/writes/address calculations and calls.
 caller_refs=[]
 for ins in caller:
  for opd in ins.operands:
   r=mr(ins,opd)
   if r in CELLS:
    access=opd.access
    caller_refs.append((ir(ins),ins.mnemonic,ins.op_str,r,access))
 direct_calls=[]
 for ins in caller:
  if ins.group(CS_GRP_CALL):
   if ins.operands and ins.operands[0].type==X86_OP_IMM:
    direct_calls.append((ir(ins),ins.operands[0].imm-base,ins.op_str))
   else:direct_calls.append((ir(ins),None,ins.op_str))
 caller_disasm=[(ir(i),i.mnemonic,i.op_str) for i in caller]
 wrapper_disasm=[(ir(i),i.mnemonic,i.op_str) for i in wrapper]

 # Optional log identity: capture Unity engine version lines and relevant vegetation lines.
 log_identity=[];log_hits=[]
 if playerlog and os.path.isfile(playerlog):
  try:
   with open(playerlog,"r",encoding="utf-8",errors="replace") as f:
    for n,line in enumerate(f,1):
     if n<=200 and re.search(r"Initialize Engine version|Unity version|Engine version|IL2CPP|il2cpp",line,re.I):
      log_identity.append((n,line.rstrip()[:500]))
     if RELEVANT.search(line) or "ComputeShader" in line:
      if len(log_hits)<200:log_hits.append((n,line.rstrip()[:400]))
  except Exception:pass

 # Full region token decode using winning candidate, if one exists.
 all_region_decodes=[]
 if best:
  for r,p,v in region_tokens:
   x=decode_literal(best["table_off"],best["table_size"],best["data_off"],best["data_size"],v,best["mode"])
   if x:all_region_decodes.append((r,v,x["index"],x["text"]))

 report=out/"01_IL2CPP_STRINGLITERAL_RESOLUTION_V23.txt"
 with report.open("w",encoding="utf-8") as f:
  w=lambda s="":f.write(s+"\n")
  w("ANIIMO V23 IL2CPP STRINGLITERAL RESOLUTION / METADATA USAGE TRACE (READ ONLY)")
  w("DLL_SIZE=%d"%len(data));w("DLL_SHA256="+dsha);w("METADATA_SIZE=%d"%len(md));w("METADATA_SHA256="+msha)
  w("METADATA_MAGIC=0x%08X"%u32(md,0));w("METADATA_DWORD_4=%d"%raw_version)
  w("METADATA_VERSION_FIELD=%s"%("0x%X"%version_field if version_field is not None else "NONSTANDARD_OR_OBFUSCATED"))
  w("IL2CPP_TOKEN_USAGE_TYPE=5 (StringLiteral) for all five input tokens")
  w("TOKEN_REGION_RVA=0x%X-0x%X REGION_TOKENS=%d UNIQUE_TOKENS=%d"%(lo,hi,len(region_tokens),len(region_unique)))
  w("\n[METADATA HEADER DWORDS: FIRST 0x300 BYTES]")
  for i in range(0,len(header_dwords),4):
   vals=" ".join("0x%08X"%v for v in header_dwords[i:i+4])
   w("HEADER+0x%03X %s"%(i*4,vals))
  w("\n[FIVE TOKEN INDEX INTERPRETATIONS]")
  for t in TOKENS:
   w("TOKEN=0x%08X TYPE=%d INDEX_PRE_V27=%d INDEX_V27_PLUS=%d LOW_BIT=%d"%(t,token_type(t),decode_index(t,"PRE_V27"),decode_index(t,"V27_PLUS"),t&1))
  w("\n[STRINGLITERAL HEADER LAYOUT CANDIDATES]")
  w("VALID_LAYOUT_CANDIDATES=%d"%len(candidates))
  for n,c in enumerate(candidates[:20],1):
   w("CANDIDATE_%d CANONICAL=%s TABLE_HEADER=0x%X TABLE_OFF=0x%X TABLE_SIZE=0x%X DATA_HEADER=0x%X DATA_OFF=0x%X DATA_SIZE=0x%X INDEX_MODE=%s VALID=%d SCORE=%.3f"%
    (n,c["canonical"],c["table_header"],c["table_off"],c["table_size"],c["data_header"],c["data_off"],c["data_size"],c["mode"],c["valid"],c["score"]))
   for t,x in zip(TOKENS,c["results"]):
    if x:w("  TOKEN=0x%08X INDEX=%d LENGTH=%d DATA_INDEX=0x%X STRING=%s"%(t,x["index"],x["length"],x["data_index"],json.dumps(x["text"],ensure_ascii=False)))
  if best:
   w("\n[DECODED TOKENS IN THE LOCAL DATA WINDOW]")
   for r,v,idx,text in all_region_decodes:
    w("RVA=0x%X TOKEN=0x%08X STRING_INDEX=%d STRING=%s"%(r,v,idx,json.dumps(text,ensure_ascii=False)))
  else:
   w("\nNO_STRINGLITERAL_TABLE_LAYOUT_VALIDATED=True")
   w("No table/data offset pair in the initial metadata header region decoded all five StringLiteral indices as valid UTF-8 strings.")
  w("\n[REFERENCES TO THE FIVE METADATA USAGE DESTINATION CELLS]")
  for kind,r,hits in pointer_refs:
   w("%s CELL_RVA=0x%X HITS=%d"%(kind,r,len(hits)))
   for p,rv,sec in hits[:40]:w("  FILE=0x%X RVA=%s SECTION=%s"%(p,("0x%X"%rv) if rv is not None else "UNMAPPED",sec))
  w("\n[CALLER REFERENCES TO THE FIVE CELLS]")
  for site,mn,ops,r,access in caller_refs:
   w("SITE_RVA=0x%X %s %s CELL_RVA=0x%X ACCESS=%s"%(site,mn,ops,r,access))
  w("\n[CALLER DIRECT / INDIRECT CALLS]")
  for site,target,opstr in direct_calls:
   w("SITE_RVA=0x%X TARGET_RVA=%s OPERAND=%s"%(site,("0x%X"%target) if target is not None else "INDIRECT",opstr))
  w("\n[CALLER FULL DISASSEMBLY]")
  for a,m,o in caller_disasm:w("%08X %-8s %s"%(a,m,o))
  w("\n[WRAPPER METHOD RESOLVER STRINGS]")
  for site,target,value in wrapper_names:w("SITE_RVA=0x%X TARGET_RVA=0x%X STRING=%s"%(site,target,value))
  w("\n[WRAPPER DISASSEMBLY]")
  for a,m,o in wrapper_disasm:w("%08X %-8s %s"%(a,m,o))
  w("\n[PLAYER.LOG ENGINE / IL2CPP IDENTITY]")
  w("PLAYER_LOG_PRESENT=%s"%bool(playerlog and os.path.isfile(playerlog)))
  for n,line in log_identity:w("PLAYER_LOG_LINE=%d %s"%(n,line))
  w("\n[PLAYER.LOG VEGETATION MATCHES]")
  for n,line in log_hits:w("PLAYER_LOG_LINE=%d %s"%(n,line))
  w("\n[INTERPRETATION]")
  w("All five values have IL2CPP metadata-usage type 5 (StringLiteral), not shader PropertyToID hashes.")
  w("For metadata versions below 27, the literal index is the low 29 bits; for versions 27+, the low bit is a not-yet-initialized marker and the index is the remaining low 28 bits shifted right by one.")
  w("The standard IL2CPP StringLiteral resolution path uses the decoded index to construct/retrieve an Il2CppString and publish it into a metadata-use slot. The pointer scan separately tests whether these five exact .data cells appear as registration destinations.")
  w("The metadata header's version field is nonstandard in this build report; V23 attempts to validate the table/data offsets rather than assume a version.")
  w("No game files were modified. DLL and metadata were opened read-only.")
 summary=out/"SUMMARY.txt"
 with summary.open("w",encoding="utf-8") as f:
  f.write("ANIIMO V23 IL2CPP STRINGLITERAL RESOLUTION\n")
  f.write("DLL_SHA256=%s\nMETADATA_SHA256=%s\n"%(dsha,msha))
  f.write("METADATA_DWORD_4=%d\nMETADATA_VERSION_FIELD=%s\n"%(raw_version,version_field if version_field is not None else "NONSTANDARD"))
  f.write("REGION_TOKENS=%d\nUNIQUE_REGION_TOKENS=%d\n"%(len(region_tokens),len(region_unique)))
  f.write("STRINGLITERAL_LAYOUT_CANDIDATES=%d\n"%(len(candidates)))
  if best:
   f.write("BEST_LAYOUT_CANONICAL=%s\nINDEX_MODE=%s\nTABLE_OFF=0x%X\nTABLE_SIZE=0x%X\nDATA_OFF=0x%X\nDATA_SIZE=0x%X\n"%(best["canonical"],best["mode"],best["table_off"],best["table_size"],best["data_off"],best["data_size"]))
   for t,x in zip(TOKENS,best["results"]):
    if x:
     f.write("TOKEN=0x%08X INDEX=%d STRING=%s\n"%(t,x["index"],json.dumps(x["text"],ensure_ascii=False)))
    else:
     f.write("TOKEN=0x%08X INDEX=%s STRING=UNRESOLVED\n"%(t,decode_index(t,best["mode"])))
  else:f.write("ALL_FIVE_STRINGS_DECODED=False\n")
  f.write("POINTER_REFERENCE_ROWS=%d\nCALLER_CALLS=%d\n"%(sum(len(h) for _,_,h in pointer_refs),len(direct_calls)))
  f.write("REPORT=%s\nREPORT_BYTES=%d\nREAD_ONLY=True\n"%(report,report.stat().st_size))
 print("ANIIMO V23 IL2CPP STRINGLITERAL RESOLUTION")
 print(summary.read_text(encoding="utf-8"),end="")
if __name__=="__main__":main()
