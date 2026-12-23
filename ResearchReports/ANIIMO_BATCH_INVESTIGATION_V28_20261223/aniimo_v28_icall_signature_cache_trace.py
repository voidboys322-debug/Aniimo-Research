#!/usr/bin/env python3
# ANIIMO V28 — Resolve IL2CPP icall signatures, cached function pointers and actual invocation sites.
# Static/read-only analysis; never opens the game process or modifies any input.
import os,sys,re,csv,mmap,struct,hashlib,json,time,collections,concurrent.futures
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86 import X86_OP_MEM,X86_OP_REG,X86_OP_IMM,X86_REG_RIP,X86_REG_RCX,X86_REG_RAX

EXPECTED_DLL="74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242"
IMAGE_BASE_EXPECTED=0x180000000
ICALL_RESOLVER_RVA=0x586220
MAX_DETAIL_OWNERS=260
MAX_OWNER_INSNS=2600
MAX_REPORT_CHARS=46000000
WRAPPERS={
 0x4451050:"ComputeShader.SetFloat(string,float) wrapper",
 0x44500A0:"ComputeShader.SetFloat(int,float) wrapper",
 0x4450260:"ComputeShader.SetFloatArray(int,float[]) wrapper",
 0x44514B0:"ComputeShader.SetFloatArray(string,float[]) wrapper",
 0x4451100:"ComputeShader.SetInt(string,int) wrapper",
 0x4450180:"ComputeShader.SetVector(int,Vector4) wrapper",
 0x44511B0:"ComputeShader.SetVector(string,Vector4) wrapper",
 0x1ECA6C0:"Vegetation culling wrapper 1",
 0x1ECAA56:"Vegetation culling wrapper 2",
 0x1ECAE8F:"Vegetation culling wrapper 3",
 0x45075C0:"Vegetation culling wrapper 4",
 0x4507960:"Vegetation culling wrapper 5",
 0x43F87B0:"QualitySettings.terrainDetailDensityScale setter wrapper",
 0x43F8760:"QualitySettings.terrainDetailDensityScale getter wrapper"
}
INTEREST=re.compile(r"segmentgrass|generatecount|vegetationvisibility|vegetationcull|vegetationnew|vegetationdensity|densityscale|foliage|grass|plantspawn|leaf|culldistance|homegrass|m_enablevegetation|setvegetationshow|setvegetationvisible|instancebuffer|instancecount|densitymap",re.I)
CUSTOM_CACHE_TERMS=(
 "xfilepackmanager: unloadunusedassets","clearcacheresource:","clearcachefiles","clearcachetree",
 "forcereleasecache","clearrescachepolicies","unityassettable.unloadasset",
 "unityassettable.loadassetasync","resload.unloadasset","unloadallres","removeinstancetocache",
 "getinstancefromcachebylua","preloadinstance","removepreloadinstance","setrescachepolicybylua",
 "removerescachepolicybylua","terrainheightcache-fromvt","terrainnormalcache-fromvt",
 "terrainheightcache-fromterrain","terrainnormalcache-fromterrain","xterrain.applyvirtualtexture",
 "settexturebyurlwithdiskcache","urlfilecache","loadfrommemoryasync","loadfromfileasync"
)
_WMM=_WBASE=_WTARGETS=_WMD=None

def init_worker(path,base,targets):
 global _WMM,_WBASE,_WTARGETS,_WMD
 f=open(path,"rb"); _WMM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 _WBASE,_WTARGETS=base,targets
 _WMD=Cs(CS_ARCH_X86,CS_MODE_64); _WMD.detail=True

def sha256(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(4*1024*1024),b""): h.update(b)
 return h.hexdigest()

def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]

def parse_pe(mm):
 if mm[:2]!=b"MZ": raise SystemExit("INVALID_MZ")
 pe=u32(mm,0x3c); op=pe+24; ns=u16(mm,pe+6); osz=u16(mm,pe+20)
 if mm[pe:pe+4]!=b"PE\0\0" or u16(mm,op)!=0x20b: raise SystemExit("INVALID_PE32_PLUS")
 base=u64(mm,op+24)
 if base!=IMAGE_BASE_EXPECTED: raise SystemExit("IMAGE_BASE_CHANGED="+hex(base))
 secs=[]
 for i in range(ns):
  o=op+osz+i*40
  secs.append((mm[o:o+8].split(b"\0")[0].decode("ascii","replace"),u32(mm,o+12),u32(mm,o+8),u32(mm,o+16),u32(mm,o+20)))
 def sec_for(r):
  for s in secs:
   if s[1]<=r<s[1]+max(s[2],s[3]): return s
  return None
 def rva_file(r):
  s=sec_for(r)
  return s[4]+r-s[1] if s and r-s[1]<s[3] else None
 return base,secs,sec_for,rva_file,op

def cstring(mm,off,limit=320):
 if off is None or off<0 or off>=len(mm): return None
 raw=mm[off:min(len(mm),off+limit)].split(b"\0",1)[0]
 if len(raw)<3: return None
 for enc in ("utf-8","ascii"):
  try:
   s=raw.decode(enc)
   return s if all(c.isprintable() or c in "\t" for c in s) else None
  except Exception: pass
 return None

def rip_rva(ins,base):
 for op in ins.operands:
  if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
   return ins.address+ins.size+op.mem.disp-base
 return None

def parse_v26(csvpath,sumpath):
 strings=collections.defaultdict(list); sites=collections.defaultdict(dict); high=set(); joint=set(); joint_data={}
 with open(csvpath,"r",encoding="utf-8-sig",newline="") as f:
  rd=csv.reader(f); next(rd,None)
  for row in rd:
   if len(row)<7: continue
   try: cell=int(row[0],16); owner=int(row[2],16); site=int(row[3],16)
   except Exception: continue
   value=row[1]; strings[owner].append((cell,value,site,row[4],row[5],row[6])); sites[owner][site]=value
   if INTEREST.search(value): high.add(owner)
 with open(sumpath,"r",encoding="utf-8",errors="replace") as f:
  for line in f:
   m=re.match(r"JOINT_OWNER=0x([0-9A-Fa-f]+)\s+STRINGS=(.*?)\s+APIs=(.*)$",line.strip())
   if m:
    owner=int(m.group(1),16); joint.add(owner); joint_data[owner]=(m.group(2),m.group(3))
 return strings,sites,high,joint,joint_data

def parse_custom_targets(path):
 targets={}
 with open(path,"r",encoding="utf-8",errors="replace") as f:
  for line in f:
   m=re.search(r"CELL_RVA=(0x[0-9A-Fa-f]+).*?LIVE_STRING=(.+)$",line)
   if not m: continue
   try: value=json.loads(m.group(2))
   except Exception: continue
   low=value.lower()
   if value=="ClearCache" or any(term in low for term in CUSTOM_CACHE_TERMS):
    targets[int(m.group(1),16)]=value
 return targets

def parse_functions(mm,op,rva_file):
 er=u32(mm,op+112+24); es=u32(mm,op+112+28); eo=rva_file(er)
 if eo is None or not es: raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
 funcs=[]
 for i in range(es//12):
  a=u32(mm,eo+i*12); b=u32(mm,eo+i*12+4)
  if b>a and b-a<=0x20000: funcs.append((a,b,rva_file(a)))
 funcs.sort()
 if len(funcs)<300000: raise SystemExit("FUNCTION_TABLE_INCOMPLETE="+str(len(funcs)))
 return funcs

def scan_resolver_chunk(chunk):
 decoded=errors=0; resolver_rows=[]; wrapper_rows=[]
 for a,b,off in chunk:
  if off is None: continue
  try:
   insns=list(_WMD.disasm(_WMM[off:off+b-a],_WBASE+a)); decoded+=len(insns)
   for i,ins in enumerate(insns):
    if not ins.group(CS_GRP_CALL) or not ins.operands: continue
    op0=ins.operands[0]
    if op0.type==X86_OP_IMM:
     target=op0.imm-_WBASE
     if target in WRAPPERS: wrapper_rows.append((target,a,ins.address-_WBASE))
     if target!=ICALL_RESOLVER_RVA: continue
    else: continue
    sig_rva=None
    for prev in reversed(insns[max(0,i-10):i]):
     if prev.mnemonic=="lea" and len(prev.operands)>=2 and prev.operands[0].type==X86_OP_REG and prev.operands[0].reg==X86_REG_RCX:
      sig_rva=rip_rva(prev,_WBASE)
      if sig_rva is not None: break
    cache_rva=cache_site=None
    for nxt in insns[i+1:min(len(insns),i+15)]:
     if nxt.mnemonic=="mov" and len(nxt.operands)>=2 and nxt.operands[0].type==X86_OP_MEM and nxt.operands[1].type==X86_OP_REG and nxt.operands[1].reg==X86_REG_RAX:
      rr=rip_rva(nxt,_WBASE)
      if rr is not None: cache_rva,cache_site=rr,nxt.address-_WBASE; break
    callsite=callreg=None
    for nxt in insns[i+1:min(len(insns),i+35)]:
     if nxt.group(CS_GRP_CALL) and nxt.operands and nxt.operands[0].type==X86_OP_REG and nxt.operands[0].reg==X86_REG_RAX:
      callsite=nxt.address-_WBASE; callreg="rax"; break
    resolver_rows.append((a,ins.address-_WBASE,sig_rva,cache_rva,cache_site,callsite,callreg))
  except Exception: errors+=1
 return decoded,errors,resolver_rows,wrapper_rows

def scan_cache_chunk(chunk):
 decoded=errors=0; rows=[]
 for a,b,off in chunk:
  if off is None: continue
  try:
   insns=list(_WMD.disasm(_WMM[off:off+b-a],_WBASE+a)); decoded+=len(insns)
   for i,ins in enumerate(insns):
    target=rip_rva(ins,_WBASE)
    if target not in _WTARGETS: continue
    kind="RIP_REFERENCE"
    if ins.operands and ins.operands[0].type==X86_OP_MEM:
     op0=ins.operands[0]; rd,wr=bool(op0.access&1),bool(op0.access&2)
     kind="RIP_READ_WRITE" if rd and wr else "RIP_WRITE" if wr else "RIP_READ" if rd else "RIP_MEMORY"
    callsite=callreg=None
    loaded_reg_id=None
    if ins.mnemonic=="mov" and len(ins.operands)>=2 and ins.operands[0].type==X86_OP_REG and ins.operands[1].type==X86_OP_MEM:
     loaded_reg_id=ins.operands[0].reg
    if loaded_reg_id is not None:
     for nxt in insns[i+1:min(len(insns),i+18)]:
      if nxt.group(CS_GRP_CALL) and nxt.operands and nxt.operands[0].type==X86_OP_REG and nxt.operands[0].reg==loaded_reg_id:
       callsite=nxt.address-_WBASE; callreg=nxt.reg_name(loaded_reg_id); break
      if nxt.operands and nxt.operands[0].type==X86_OP_REG and nxt.operands[0].reg==loaded_reg_id and nxt.mnemonic in ("mov","lea","xor","add","sub","and","or"):
       break
    rows.append((target,a,ins.address-_WBASE,kind,ins.mnemonic,ins.op_str,callsite,callreg))
  except Exception: errors+=1
 return decoded,errors,rows

def main():
 if len(sys.argv)!=8:
  raise SystemExit("usage: script.py GameAssembly.dll V26_csv.csv V26_SUMMARY.txt V20_native_report.txt V27_SUMMARY.txt V25_live_string_map.txt output_dir")
 dll,v26csv,v26summary,v20,v27summary,v25map,out=sys.argv[1:]
 for p in (dll,v26csv,v26summary,v20,v27summary,v25map):
  if not os.path.isfile(p): raise SystemExit("REQUIRED_INPUT_MISSING="+p)
 dh=sha256(dll)
 if dh!=EXPECTED_DLL: raise SystemExit("DLL_SHA256_MISMATCH="+dh)
 os.makedirs(out,exist_ok=True)
 strings,string_sites,high,joint,jdata=parse_v26(v26csv,v26summary)
 custom_targets=parse_custom_targets(v25map)
 f=open(dll,"rb"); mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 base,sections,sec_for,rva_file,op=parse_pe(mm)
 funcs=parse_functions(mm,op,rva_file)
 workers=max(1,min(8,os.cpu_count() or 2))
 chunks=[funcs[i:i+2000] for i in range(0,len(funcs),2000)]
 resolver_rows=[]; wrapper_rows=[]; decoded=errors=done=0; t0=time.time()
 with concurrent.futures.ProcessPoolExecutor(max_workers=workers,initializer=init_worker,initargs=(dll,base,set())) as pool:
  for dd,ee,rr,ww in pool.map(scan_resolver_chunk,chunks,chunksize=1):
   decoded+=dd; errors+=ee; resolver_rows.extend(rr); wrapper_rows.extend(ww); done+=1
   if done%24==0: print("V28_PASS1=%d/%d INSNS=%d RESOLVER_SITES=%d ELAPSED=%.1f"%(done,len(chunks),decoded,len(resolver_rows),time.time()-t0),flush=True)
 pass1_time=time.time()-t0
  known_anchor_sites=sum(1 for row in resolver_rows if row[0]==0x8799C0)
  if known_anchor_sites<2:
   raise SystemExit("ADDRESSING_REGRESSION: expected >=2 resolver calls in known owner 0x8799C0; found "+str(known_anchor_sites))
 sig_cache=collections.defaultdict(set); sig_owners=collections.defaultdict(set); sig_counts=collections.Counter()
 for owner,site,sigr,cache,cache_site,callsite,callreg in resolver_rows:
  sig=cstring(mm,rva_file(sigr)) if sigr is not None else None
  if cache is not None and sig: sig_cache[cache].add(sig)
  if sig: sig_owners[sig].add(owner); sig_counts[sig]+=1
 cache_cells=set(sig_cache)
 scan_targets=set(cache_cells)|set(custom_targets)
 print("V28_RESOLVED_SIGNATURES=%d ICALL_CACHE_CELLS=%d CUSTOM_CACHE_TARGETS=%d SCAN_TARGETS=%d RESOLVER_SITES=%d"%(len(sig_counts),len(cache_cells),len(custom_targets),len(scan_targets),len(resolver_rows)),flush=True)
 all_target_rows=[]; decoded2=errors2=done2=0; t1=time.time()
 if scan_targets:
  with concurrent.futures.ProcessPoolExecutor(max_workers=workers,initializer=init_worker,initargs=(dll,base,scan_targets)) as pool:
   for dd,ee,rr in pool.map(scan_cache_chunk,chunks,chunksize=1):
    decoded2+=dd; errors2+=ee; all_target_rows.extend(rr); done2+=1
    if done2%24==0: print("V28_PASS2=%d/%d INSNS=%d TARGET_REFS=%d ELAPSED=%.1f"%(done2,len(chunks),decoded2,len(all_target_rows),time.time()-t1),flush=True)
 pass2_time=time.time()-t1
 cache_rows=[row for row in all_target_rows if row[0] in cache_cells]
 custom_xref_rows=[row for row in all_target_rows if row[0] in custom_targets]
  known_vt_labels={"TerrainHeightCache-FromTerrain","TerrainNormalCache-FromTerrain","TerrainHeightCache-FromVT","TerrainNormalCache-FromVT"}
  found_vt_labels={custom_targets[row[0]] for row in custom_xref_rows if row[0] in custom_targets and custom_targets[row[0]] in known_vt_labels}
  if found_vt_labels!=known_vt_labels:
   raise SystemExit("ADDRESSING_REGRESSION: expected native references to all 4 known terrain cache labels; found "+repr(sorted(found_vt_labels)))
 uses_by_cell=collections.defaultdict(list); uses_by_owner=collections.defaultdict(list); resolver_by_owner=collections.defaultdict(list)
 for row in cache_rows: uses_by_cell[row[0]].append(row); uses_by_owner[row[1]].append(row)
 for row in resolver_rows: resolver_by_owner[row[0]].append(row)
 res_csv=os.path.join(out,"03_ICALL_SIGNATURE_RESOLUTION_V28.csv")
 with open(res_csv,"w",newline="",encoding="utf-8-sig") as cf:
  w=csv.writer(cf); w.writerow(["owner_rva","resolver_call_rva","signature_rva","signature","cache_cell_rva","cache_store_rva","indirect_call_rva","indirect_call_register"])
  for owner,site,sigr,cache,cs,callsite,callreg in sorted(resolver_rows,key=lambda x:(x[0],x[1])):
   sig=cstring(mm,rva_file(sigr)) if sigr is not None else ""
   w.writerow([hex(owner),hex(site),hex(sigr) if sigr is not None else "",sig,hex(cache) if cache is not None else "",hex(cs) if cs is not None else "",hex(callsite) if callsite is not None else "",callreg or ""])
 cache_csv=os.path.join(out,"04_ICALL_CACHE_CELL_NATIVE_USES_V28.csv")
 with open(cache_csv,"w",newline="",encoding="utf-8-sig") as cf:
  w=csv.writer(cf); w.writerow(["cache_cell_rva","resolved_signatures","owner_rva","site_rva","xref_kind","mnemonic","operands","indirect_call_rva","call_register"])
  for cell,owner,site,kind,mn,ops,callsite,callreg in sorted(cache_rows,key=lambda x:(x[1],x[2],x[0])):
   w.writerow([hex(cell)," | ".join(sorted(sig_cache.get(cell,()))),hex(owner),hex(site),kind,mn,ops,hex(callsite) if callsite is not None else "",callreg or ""])
 wrap_csv=os.path.join(out,"05_DIRECT_WRAPPER_CALLS_V28.csv")
 with open(wrap_csv,"w",newline="",encoding="utf-8-sig") as cf:
  w=csv.writer(cf); w.writerow(["wrapper_rva","wrapper_name","owner_rva","call_site_rva"])
  for target,owner,site in sorted(wrapper_rows,key=lambda x:(x[1],x[2],x[0])):
   w.writerow([hex(target),WRAPPERS[target],hex(owner),hex(site)])
 custom_csv=os.path.join(out,"06_CUSTOM_CACHE_RELOAD_XREFS_V28.csv")
 with open(custom_csv,"w",newline="",encoding="utf-8-sig") as cf:
  w=csv.writer(cf); w.writerow(["target_rva","target_string","owner_rva","site_rva","xref_kind","mnemonic","operands","indirect_call_rva","call_register"])
  for target,owner,site,kind,mn,ops,callsite,callreg in sorted(custom_xref_rows,key=lambda x:(x[0],x[1],x[2])):
   w.writerow([hex(target),custom_targets.get(target,""),hex(owner),hex(site),kind,mn,ops,hex(callsite) if callsite is not None else "",callreg or ""])
 custom_by_owner=collections.defaultdict(list); custom_owner_counts=collections.Counter()
 custom_sites_by_owner=collections.defaultdict(lambda:collections.defaultdict(list))
 for row in custom_xref_rows:
  target,owner,site,kind,mn,ops,callsite,callreg=row
  custom_by_owner[owner].append(row); custom_owner_counts[owner]+=1
  custom_sites_by_owner[owner][site].append((target,custom_targets.get(target,"")))
 custom_detail_path=os.path.join(out,"03_CACHE_RELOAD_OWNER_DISASSEMBLY_V28.txt")
 custom_detail=["ANIIMO V28 CUSTOM RESOURCE CACHE / RELOAD OWNER TRACE (STATIC READ ONLY)","DLL_SHA256="+dh,
  "CUSTOM_TARGET_STRINGS=%d"%len(custom_targets),"CUSTOM_XREF_ROWS=%d"%len(custom_xref_rows),
  "CUSTOM_XREF_OWNERS=%d"%len(custom_by_owner),"READ_ONLY=True",""]
 cchars=sum(len(x)+1 for x in custom_detail); cmd=Cs(CS_ARCH_X86,CS_MODE_64); cmd.detail=True; fmap_custom={x[0]:x for x in funcs}
 custom_ranked=sorted(custom_by_owner,key=lambda o:(-custom_owner_counts[o],o))[:240]
 for owner in custom_ranked:
  fn=fmap_custom.get(owner)
  if not fn: continue
  a,b,off=fn
  owner_lines=["\nOWNER=0x%X END=0x%X SIZE=%d TARGET_XREFS=%d"%(owner,b,b-a,len(custom_by_owner[owner]))]
  seen=set()
  for row in sorted(custom_by_owner[owner],key=lambda x:(x[2],x[0])):
   target,_,site,kind,mn,ops,callsite,callreg=row
   sig=(target,site)
   if sig in seen: continue
   seen.add(sig)
   owner_lines.append("  TARGET_XREF SITE=0x%X TARGET=0x%X KIND=%s STRING=%s"%(site,target,kind,json.dumps(custom_targets.get(target,""),ensure_ascii=False)))
  insns=list(cmd.disasm(mm[off:off+b-a],base+a)) if off is not None else []
  for ins in insns[:1200]:
   rva=ins.address-base; ann=[]
   for target,value in custom_sites_by_owner[owner].get(rva,[]): ann.append("CUSTOM_TARGET=0x%X %s"%(target,json.dumps(value,ensure_ascii=False)))
   if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-base
    if dest==ICALL_RESOLVER_RVA: ann.append("ICALL_RESOLVER")
    if dest in WRAPPERS: ann.append("DIRECT_WRAPPER="+WRAPPERS[dest])
   suffix=" ; "+" ; ".join(ann) if ann else ""
   owner_lines.append("  %08X %-9s %s%s"%(rva,ins.mnemonic,ins.op_str,suffix))
  if len(insns)>1200: owner_lines.append("DISASSEMBLY_TRUNCATED=%d"%(len(insns)-1200))
  n=sum(len(x)+1 for x in owner_lines)
  if cchars+n>22000000: custom_detail.append("CUSTOM_DETAIL_TRUNCATED_AT_LIMIT"); break
  custom_detail.extend(owner_lines); cchars+=n
 with open(custom_detail_path,"w",encoding="utf-8") as df: df.write("\n".join(custom_detail)+"\n")
 target_summary_path=os.path.join(out,"07_CACHE_RELOAD_TARGET_SUMMARY_V28.txt")
 target_counts=collections.Counter(row[0] for row in custom_xref_rows)
 target_owners=collections.defaultdict(set); target_calls=collections.Counter()
 for row in custom_xref_rows:
  target,owner,site,kind,mn,ops,callsite,callreg=row
  target_owners[target].add(owner)
  if callsite is not None: target_calls[target]+=1
 tlines=["ANIIMO V28 CUSTOM CACHE / RESOURCE RELOAD TARGET SUMMARY","DLL_SHA256="+dh,
  "TARGET_STRINGS_FOUND=%d"%len(custom_targets),"TARGETS_WITH_NATIVE_XREFS=%d"%sum(1 for x in custom_targets if target_counts[x]),
  "NATIVE_XREF_ROWS=%d"%len(custom_xref_rows),"UNIQUE_OWNERS=%d"%len(custom_by_owner),
  "READ_ONLY=True","","[TARGET DETAILS]"]
 for target,value in sorted(custom_targets.items(),key=lambda x:(-target_counts[x[0]],x[1])):
  tlines.append("TARGET=0x%X XREF_ROWS=%d OWNERS=%d LOADED_REGISTER_CALL_FOLLOWUPS=%d STRING=%s"%(target,target_counts[target],len(target_owners[target]),target_calls[target],json.dumps(value,ensure_ascii=False)))
 tlines += ["","[TOP NATIVE OWNERS]"]
 for owner in custom_ranked[:160]:
  vals=sorted(set(custom_targets[row[0]] for row in custom_by_owner[owner]))
  tlines.append("OWNER=0x%X XREFS=%d TARGETS=%s"%(owner,custom_owner_counts[owner]," | ".join(vals)))
 tlines += ["","INTERPRETATION=String xrefs identify code that references resource/cache labels; they do not alone prove a safe unload call or disk-file deletion.","NEXT=Use owner disassembly and call relationships to distinguish memory release, cache-policy changes, file-cache deletion, and actual reload paths."]
 with open(target_summary_path,"w",encoding="utf-8") as tf: tf.write("\n".join(tlines)+"\n")
 ranked=sorted(high,key=lambda o:(0 if any(re.search(r"segmentgrass|generatecount|_vegetationvisibility|densityscale|plantspawn|foliagevoxel",s,re.I) for _,s,*_ in strings.get(o,[])) else 1,o))
 candidates=set(joint)
 for owner in ranked:
  if len(candidates)>=MAX_DETAIL_OWNERS: break
  candidates.add(owner)
 detail_path=os.path.join(out,"02_VEGETATION_ICALL_AND_CACHE_USAGE_V28.txt")
 detail=["ANIIMO V28 VEGETATION / GRASS IL2CPP ICALL SIGNATURE AND CACHED POINTER TRACE (READ ONLY)","DLL_SHA256="+dh,
  "FUNCTIONS=%d"%len(funcs),"V26_JOINT_OWNERS=%d"%len(joint),"V26_HIGH_SIGNAL_OWNERS=%d"%len(high),"DETAIL_OWNERS=%d"%len(candidates),
  "RESOLVER_SITES=%d"%len(resolver_rows),"SIGNATURES=%d"%len(sig_counts),"CACHE_CELLS=%d"%len(cache_cells),
  "CACHE_REFERENCE_ROWS=%d"%len(cache_rows),"CUSTOM_TARGET_STRINGS=%d"%len(custom_targets),"CUSTOM_XREF_ROWS=%d"%len(custom_xref_rows),"CUSTOM_XREF_OWNERS=%d"%len(custom_by_owner),"READ_ONLY=True",""]
 chars=sum(len(x)+1 for x in detail); md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True; fmap={x[0]:x for x in funcs}
 for owner in sorted(candidates,key=lambda o:(0 if o in joint else 1,o)):
  fn=fmap.get(owner)
  if not fn: continue
  a,b,off=fn
  lines=["\nOWNER=0x%X END=0x%X SIZE=%d V26_STRINGS=%d RESOLVER_SITES=%d CACHE_USES=%d"%(owner,b,b-a,len(strings.get(owner,[])),len(resolver_by_owner.get(owner,[])),len(uses_by_owner.get(owner,[])))]
  if owner in jdata: lines += ["  V26_JOINT_STRINGS="+jdata[owner][0],"  V26_JOINT_APIS="+jdata[owner][1]]
  for cell,val,site,kind,mn,ops in sorted(strings.get(owner,[]),key=lambda x:(x[2],x[0])):
   lines.append("  V26_STRING SITE=0x%X CELL=0x%X VALUE=%s"%(site,cell,json.dumps(val,ensure_ascii=False)))
  for row in sorted(resolver_by_owner.get(owner,[]),key=lambda x:x[1]):
   own,site,sigr,cache,cs,callsite,callreg=row; sig=cstring(mm,rva_file(sigr)) if sigr is not None else None
   lines.append("  ICALL_RESOLVE SITE=0x%X SIGNATURE_RVA=%s SIGNATURE=%s CACHE_CELL=%s CACHE_STORE=%s INDIRECT_CALL=%s REGISTER=%s"%(
    site,hex(sigr) if sigr is not None else "?",json.dumps(sig,ensure_ascii=False) if sig else "UNRESOLVED",
    hex(cache) if cache is not None else "?",hex(cs) if cs is not None else "?",hex(callsite) if callsite is not None else "?",callreg or "?"))
  for cell,own,site,kind,mn,ops,callsite,callreg in sorted(uses_by_owner.get(owner,[]),key=lambda x:(x[2],x[0])):
   lines.append("  ICALL_CACHE_USE CELL=0x%X SITE=0x%X KIND=%s %s %s SIGNATURES=%s INDIRECT_CALL=%s REG=%s"%(
    cell,site,kind,mn,ops," | ".join(sorted(sig_cache.get(cell,()))),hex(callsite) if callsite is not None else "?",callreg or "?"))
  insns=list(md.disasm(mm[off:off+b-a],base+a)) if off is not None else []
  for ins in insns[:MAX_OWNER_INSNS]:
   rva=ins.address-base; ann=[]
   if rva in string_sites.get(owner,{}): ann.append("V26_STRING="+json.dumps(string_sites[owner][rva],ensure_ascii=False))
   if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-base
    if dest==ICALL_RESOLVER_RVA: ann.append("ICALL_RESOLVER")
    if dest in WRAPPERS: ann.append("DIRECT_WRAPPER="+WRAPPERS[dest])
   if ins.mnemonic=="lea" and len(ins.operands)>=2 and ins.operands[0].type==X86_OP_REG and ins.operands[0].reg==X86_REG_RCX:
    tr=rip_rva(ins,base)
    if tr is not None:
     txt=cstring(mm,rva_file(tr))
     if txt and ("::" in txt or "System." in txt): ann.append("RCX_SIGNATURE_OR_STRING_RVA=0x%X TEXT=%s"%(tr,json.dumps(txt,ensure_ascii=False)))
   suffix=" ; "+" ; ".join(ann) if ann else ""
   lines.append("  %08X %-9s %s%s"%(rva,ins.mnemonic,ins.op_str,suffix))
  if len(insns)>MAX_OWNER_INSNS: lines.append("DISASSEMBLY_TRUNCATED=%d"%(len(insns)-MAX_OWNER_INSNS))
  n=sum(len(x)+1 for x in lines)
  if chars+n>MAX_REPORT_CHARS: detail.append("DETAIL_REPORT_TRUNCATED_AT_LIMIT"); break
  detail.extend(lines); chars+=n
 with open(detail_path,"w",encoding="utf-8") as df: df.write("\n".join(detail)+"\n")
 api_report=os.path.join(out,"01_ICALL_SIGNATURE_AND_CACHE_MAP_V28.txt")
 ap=["ANIIMO V28 IL2CPP ICALL SIGNATURE / CACHED FUNCTION POINTER MAP (READ ONLY)","DLL_SHA256="+dh,
  "FUNCTIONS=%d"%len(funcs),"PASS1_INSTRUCTIONS=%d"%decoded,"PASS1_DECODE_ERRORS=%d"%errors,
  "RESOLVER_SITES=%d"%len(resolver_rows),"UNIQUE_SIGNATURES=%d"%len(sig_counts),"CACHE_CELLS=%d"%len(cache_cells),
  "PASS2_INSTRUCTIONS=%d"%decoded2,"PASS2_DECODE_ERRORS=%d"%errors2,"CACHE_REFERENCE_ROWS=%d"%len(cache_rows),
  "DIRECT_WRAPPER_CALLS=%d"%len(wrapper_rows),"WORKERS=%d"%workers,
  "PASS1_SECONDS=%.1f"%pass1_time,"PASS2_SECONDS=%.1f"%pass2_time,"KNOWN_ANCHOR_RESOLVER_SITES=%d"%known_anchor_sites,"KNOWN_VT_CACHE_LABELS_FOUND=%d"%len(found_vt_labels),"READ_ONLY=True","","[RESOLVED ICALL SIGNATURES]"]
 for sig,count in sorted(sig_counts.items(),key=lambda x:(-x[1],x[0])):
  cells=[c for c,ss in sig_cache.items() if sig in ss]
  ap.append("SIGNATURE=%s RESOLVER_SITES=%d CACHE_CELLS=%s CACHE_USE_ROWS=%d OWNERS=%d"%(
   json.dumps(sig,ensure_ascii=False),count,";".join(hex(c) for c in sorted(cells)),sum(len(uses_by_cell[c]) for c in cells),len(sig_owners[sig])))
 ap += ["","[CACHE CELLS]"]
 for cell,sigs in sorted(sig_cache.items()):
  ap.append("CACHE_CELL=0x%X SIGNATURES=%s USE_ROWS=%d"%(cell," | ".join(sorted(sigs)),len(uses_by_cell[cell])))
 with open(api_report,"w",encoding="utf-8") as af: af.write("\n".join(ap)+"\n")
 summary=os.path.join(out,"SUMMARY.txt")
 with open(summary,"w",encoding="utf-8") as sf:
  sf.write("ANIIMO V28 IL2CPP + CUSTOM RESOURCE CACHE RELOAD TRACE\nDLL_SHA256=%s\nFUNCTIONS=%d\n"%(dh,len(funcs)))
  sf.write("PASS1_INSTRUCTIONS=%d\nPASS1_DECODE_ERRORS=%d\n"%(decoded,errors))
  sf.write("RESOLVER_SITES=%d\nUNIQUE_SIGNATURES=%d\nCACHE_CELLS=%d\n"%(len(resolver_rows),len(sig_counts),len(cache_cells)))
  sf.write("PASS2_INSTRUCTIONS=%d\nPASS2_DECODE_ERRORS=%d\nCACHE_REFERENCE_ROWS=%d\n"%(decoded2,errors2,len(cache_rows)))
  sf.write("CUSTOM_TARGET_STRINGS=%d\nCUSTOM_XREF_ROWS=%d\nCUSTOM_XREF_OWNERS=%d\n"%(len(custom_targets),len(custom_xref_rows),len(custom_by_owner)))
  sf.write("DIRECT_WRAPPER_CALLS=%d\nV26_JOINT_OWNERS=%d\nV26_HIGH_SIGNAL_OWNERS=%d\nDETAIL_OWNERS=%d\n"%(len(wrapper_rows),len(joint),len(high),len(candidates)))
  sf.write("PASS1_SECONDS=%.1f\nPASS2_SECONDS=%.1f\n"%(pass1_time,pass2_time))
  for name,p in (("API_REPORT",api_report),("DETAIL_REPORT",detail_path),("CACHE_RELOAD_DETAIL",custom_detail_path),("CACHE_RELOAD_SUMMARY",target_summary_path),("RESOLVER_CSV",res_csv),("CACHE_CSV",cache_csv),("WRAPPER_CSV",wrap_csv),("CUSTOM_XREF_CSV",custom_csv)):
   sf.write("%s=%s\n%s_BYTES=%d\n"%(name,p,name,os.path.getsize(p)))
  sf.write("READ_ONLY=True\n")
  for sig,count in sorted(sig_counts.items(),key=lambda x:(-x[1],x[0])):
   sf.write("ICALL_SIGNATURE=%s RESOLVER_SITES=%d CACHE_CELLS=%d\n"%(json.dumps(sig,ensure_ascii=False),count,sum(1 for c,ss in sig_cache.items() if sig in ss)))
 with open(summary,"r",encoding="utf-8") as sf: print(sf.read(),end="")

if __name__=="__main__": main()



