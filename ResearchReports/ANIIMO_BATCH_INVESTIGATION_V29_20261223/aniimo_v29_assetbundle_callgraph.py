#!/usr/bin/env python3
# ANIIMO V29 — focused static call graph for AssetBundle unload/reload and vegetation owners.
# Read-only: scans GameAssembly.dll; does not open the game process or modify any input.
import os,sys,csv,mmap,struct,hashlib,time,collections
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86 import X86_OP_MEM,X86_OP_REG,X86_OP_IMM,X86_REG_RIP

EXPECTED_DLL="74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242"
IMAGE_BASE_EXPECTED=0x180000000
API_MATCHES={
 "AssetBundle.Unload":"UnityEngine.AssetBundle::Unload(System.Boolean)",
 "AssetBundle.LoadFromFile":"UnityEngine.AssetBundle::LoadFromFile_Internal",
 "AssetBundle.LoadFromFileAsync":"UnityEngine.AssetBundle::LoadFromFileAsync_Internal",
 "AssetBundle.LoadAsset":"UnityEngine.AssetBundle::LoadAsset_Internal",
 "AssetBundle.LoadAssetAsync":"UnityEngine.AssetBundle::LoadAssetAsync_Internal",
 "AssetBundle.LoadAssetWithSubAssets":"UnityEngine.AssetBundle::LoadAssetWithSubAssets",
 "Resources.UnloadUnusedAssets":"UnityEngine.Resources::UnloadUnusedAssets()",
 "ResourcesAPI.UnloadAsset":"UnityEngine.ResourcesAPIInternal::UnloadAsset",
 "Resources.UnloadAssetImpl":"UnityEngine.Resources::UnloadAssetImplResourceManager"
}
CUSTOM_MATCHES=(
 "ResLoad.UnloadAsset","UnityAssetTable.UnloadAsset","UnityAssetTable.LoadAssetAsync",
 "UnLoadAllRes","ClearCacheFiles","ClearCacheResource:","ClearCacheTree","ForceReleaseCache",
 "ClearResCachePolicies","GetInstanceFromCacheByLua","RemoveInstanceToCache","PreLoadInstance",
 "RemovePreLoadInstance","SetResCachePolicyByLua","RemoveResCachePolicyByLua",
 "LoadFromFileAsync","ABinLoadFromFileAsync","SetTextureByUrlWithDiskCache",
 "TerrainHeightCache-FromTerrain","TerrainNormalCache-FromTerrain",
 "TerrainHeightCache-FromVT","TerrainNormalCache-FromVT","XTerrain.ApplyVirtualTexture",
 "XFilePackManager: UnloadUnusedAssets"
)
VEGETATION_OWNERS={0x1EC5480,0x1ECCD30,0x1EE4BD0,0x1F04E20,0x1F06AB0,0x1F0AB20,0x52994D0}
MAX_OWNER_INSTRUCTIONS=1600
MAX_CONTEXT_ROWS=12000

def sha256(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for block in iter(lambda:f.read(4*1024*1024),b""): h.update(block)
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
 return base,secs,rva_file,op

def parse_functions(mm,op,rva_file):
 er=u32(mm,op+112+24); es=u32(mm,op+112+28); eo=rva_file(er)
 if eo is None or not es: raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
 funcs=[]
 for i in range(es//12):
  a=u32(mm,eo+i*12); b=u32(mm,eo+i*12+4)
  if b>a and b-a<=0x20000:
   off=rva_file(a)
   if off is not None: funcs.append((a,b,off))
 funcs.sort()
 if len(funcs)<300000: raise SystemExit("FUNCTION_TABLE_INCOMPLETE="+str(len(funcs)))
 return funcs

def rip_target(ins,base):
 for operand in ins.operands:
  if operand.type==X86_OP_MEM and operand.mem.base==X86_REG_RIP:
   return ins.address+ins.size+operand.mem.disp-base
 return None

def read_api_targets(path):
 targets=collections.defaultdict(set); rows=[]
 with open(path,"r",encoding="utf-8-sig",newline="") as f:
  rd=csv.DictReader(f)
  for row in rd:
   sig=row.get("signature","")
   for label,needle in API_MATCHES.items():
    if needle in sig:
     try: owner=int(row["owner_rva"],16)
     except Exception: continue
     targets[owner].add(label)
     rows.append((owner,label,sig,row.get("resolver_call_rva",""),row.get("indirect_call_rva",""),row.get("indirect_call_register","")))
 return targets,rows

def read_custom_targets(path):
 owners=collections.defaultdict(set); rows=[]
 with open(path,"r",encoding="utf-8-sig",newline="") as f:
  rd=csv.DictReader(f)
  for row in rd:
   value=row.get("target_string","")
   if not any(term.lower() in value.lower() for term in CUSTOM_MATCHES): continue
   try: owner=int(row["owner_rva"],16)
   except Exception: continue
   owners[owner].add(value)
   rows.append((owner,value,row.get("target_rva",""),row.get("site_rva",""),row.get("xref_kind",""),row.get("indirect_call_rva",""),row.get("call_register","")))
 return owners,rows

def main():
 if len(sys.argv)!=6:
  raise SystemExit("usage: script.py GameAssembly.dll V28_resolver.csv V28_custom_xrefs.csv V26_semantic_xrefs.csv output_dir")
 dll,resolver_csv,custom_csv,v26_csv,out=sys.argv[1:]
 for p in (dll,resolver_csv,custom_csv,v26_csv):
  if not os.path.isfile(p): raise SystemExit("REQUIRED_INPUT_MISSING="+p)
 digest=sha256(dll)
 if digest!=EXPECTED_DLL: raise SystemExit("DLL_SHA256_MISMATCH="+digest)
 os.makedirs(out,exist_ok=True)
 api_owners,api_rows=read_api_targets(resolver_csv)
 custom_owners,custom_rows=read_custom_targets(custom_csv)
 targets=set(api_owners)|set(custom_owners)|VEGETATION_OWNERS
 label_by_owner=collections.defaultdict(set)
 for owner,labels in api_owners.items(): label_by_owner[owner].update(labels)
 for owner,labels in custom_owners.items(): label_by_owner[owner].update("CUSTOM:"+x for x in labels)
 for owner in VEGETATION_OWNERS: label_by_owner[owner].add("VEGETATION_OWNER")
 f=open(dll,"rb"); mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 base,sections,rva_file,op=parse_pe(mm)
 funcs=parse_functions(mm,op,rva_file)
 fmap={a:(b,off) for a,b,off in funcs}
 missing=sorted(t for t in targets if t not in fmap)
 targets-=set(missing)
 md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
 # One full pass: direct call edges and RIP-relative references to target function entry RVAs.
 direct=[]; rip_refs=[]; decoded=errors=0; t0=time.time()
 for idx,(a,b,off) in enumerate(funcs):
  try: insns=list(md.disasm(mm[off:off+b-a],base+a)); decoded+=len(insns)
  except Exception: errors+=1; continue
  for ins in insns:
   site=ins.address-base
   if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-base
    if dest in targets: direct.append((a,site,dest,ins.mnemonic,ins.op_str))
   rr=rip_target(ins,base)
   if rr in targets: rip_refs.append((a,site,rr,ins.mnemonic,ins.op_str))
 elapsed=time.time()-t0
 # Locate absolute function pointers to target RVAs in .rdata/.data only.
 pointer_rows=[]; target_va={base+t:t for t in targets}
 for sec in sections:
  name,va,vsize,rawsize,rawptr=sec
  if name not in (".rdata",".data"): continue
  end=min(rawptr+rawsize,len(mm))
  start=rawptr+((-rawptr)%8)
  for off in range(start,max(start,end-7),8):
   value=u64(mm,off)
   target=target_va.get(value)
   if target is not None:
    pointer_rows.append((name,off,off-rawptr+va,target))
 # API owners with exact resolver method/signature and custom owner context.
 with open(os.path.join(out,"01_TARGET_METHOD_OWNERS_V29.csv"),"w",encoding="utf-8-sig",newline="") as cf:
  w=csv.writer(cf); w.writerow(["owner_rva","labels","signature","resolver_call_rva","indirect_call_rva","indirect_call_register"])
  for owner,label,sig,site,call,reg in sorted(api_rows):
   w.writerow([hex(owner)," | ".join(sorted(label_by_owner[owner])),sig,site,call,reg])
 with open(os.path.join(out,"02_DIRECT_CALL_GRAPH_V29.csv"),"w",encoding="utf-8-sig",newline="") as cf:
  w=csv.writer(cf); w.writerow(["caller_owner_rva","call_site_rva","target_owner_rva","target_labels","mnemonic","operands"])
  for caller,site,target,mn,ops in sorted(direct):
   w.writerow([hex(caller),hex(site),hex(target)," | ".join(sorted(label_by_owner[target])),mn,ops])
 with open(os.path.join(out,"03_RIP_FUNCTION_REFERENCES_V29.csv"),"w",encoding="utf-8-sig",newline="") as cf:
  w=csv.writer(cf); w.writerow(["owner_rva","site_rva","target_owner_rva","target_labels","mnemonic","operands"])
  for caller,site,target,mn,ops in sorted(rip_refs):
   w.writerow([hex(caller),hex(site),hex(target)," | ".join(sorted(label_by_owner[target])),mn,ops])
 with open(os.path.join(out,"04_METHOD_POINTER_SLOTS_V29.csv"),"w",encoding="utf-8-sig",newline="") as cf:
  w=csv.writer(cf); w.writerow(["section","file_offset","slot_rva","target_owner_rva","target_labels"])
  for section,fo,slot,target in sorted(pointer_rows):
   w.writerow([section,hex(fo),hex(slot),hex(target)," | ".join(sorted(label_by_owner[target]))])
 with open(os.path.join(out,"05_CUSTOM_TARGET_XREFS_V29.csv"),"w",encoding="utf-8-sig",newline="") as cf:
  w=csv.writer(cf); w.writerow(["owner_rva","target_string","target_rva","site_rva","xref_kind","indirect_call_rva","call_register"])
  for row in sorted(custom_rows): w.writerow([hex(row[0]),*row[1:]])
 # Generate targeted assembly for every relevant API/custom/vegetation owner and direct caller.
 detail_owners=set(targets)
 caller_context=[]
 for caller,site,target,mn,ops in direct:
  if len(caller_context)<MAX_CONTEXT_ROWS: caller_context.append((caller,site,target,mn,ops))
  detail_owners.add(caller)
 detail_path=os.path.join(out,"06_TARGET_AND_CALLER_DISASSEMBLY_V29.txt")
 out_lines=["ANIIMO V29 TARGET METHOD / DIRECT CALLER DISASSEMBLY (STATIC READ ONLY)","DLL_SHA256="+digest,
  "TARGET_OWNERS=%d"%len(targets),"DIRECT_CALL_EDGES=%d"%len(direct),"RIP_FUNCTION_REFERENCES=%d"%len(rip_refs),
  "METHOD_POINTER_SLOTS=%d"%len(pointer_rows),"FULL_SCAN_INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,
  "READ_ONLY=True",""]
 # Disassemble the target owners in full; callers get +/- 10 instructions around direct call sites.
 for owner in sorted(targets):
  b,off=fmap[owner]
  insns=list(md.disasm(mm[off:off+b-owner],base+owner))
  out_lines += ["\n===== TARGET OWNER 0x%X LABELS=%s SIZE=%d ====="%(owner," | ".join(sorted(label_by_owner[owner])),b-owner)]
  for ins in insns[:MAX_OWNER_INSTRUCTIONS]:
   out_lines.append("%08X %-9s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
  if len(insns)>MAX_OWNER_INSTRUCTIONS: out_lines.append("TRUNCATED=%d"%(len(insns)-MAX_OWNER_INSTRUCTIONS))
 by_caller=collections.defaultdict(list)
 for row in direct: by_caller[row[0]].append(row)
 for caller in sorted(by_caller):
  b,off=fmap[caller]; insns=list(md.disasm(mm[off:off+b-caller],base+caller))
  index={ins.address-base:i for i,ins in enumerate(insns)}
  for _,site,target,mn,ops in by_caller[caller]:
   i=index.get(site)
   if i is None: continue
   out_lines += ["\n===== CALLER 0x%X -> 0x%X LABELS=%s SITE=0x%X ====="%(caller,target," | ".join(sorted(label_by_owner[target])),site)]
   for ins in insns[max(0,i-10):min(len(insns),i+11)]:
    out_lines.append("%08X %-9s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
 with open(detail_path,"w",encoding="utf-8") as df: df.write("\n".join(out_lines)+"\n")
 # V26 semantic references on the target-owner methods help identify their managed responsibility.
 semantic=collections.defaultdict(list)
 with open(v26_csv,"r",encoding="utf-8-sig",newline="") as vf:
  rd=csv.reader(vf); next(rd,None)
  for row in rd:
   if len(row)<7: continue
   try: owner=int(row[2],16)
   except Exception: continue
   if owner in targets: semantic[owner].append((row[1],row[3],row[4],row[5],row[6]))
 summary=os.path.join(out,"SUMMARY.txt")
 counts=collections.Counter(label for labels in api_owners.values() for label in labels)
 direct_by_label=collections.Counter()
 for caller,site,target,mn,ops in direct:
  for label in label_by_owner[target]:
   if not label.startswith("CUSTOM:") and label!="VEGETATION_OWNER": direct_by_label[label]+=1
 with open(summary,"w",encoding="utf-8") as sf:
  sf.write("ANIIMO V29 FOCUSED ASSETBUNDLE UNLOAD/RELOAD CALL GRAPH\n")
  sf.write("DLL_SHA256=%s\nFUNCTIONS=%d\nFULL_SCAN_INSTRUCTIONS=%d\nDECODE_ERRORS=%d\n"%(digest,len(funcs),decoded,errors))
  sf.write("API_TARGET_OWNERS=%d\nCUSTOM_TARGET_OWNERS=%d\nVEGETATION_TARGET_OWNERS=%d\nTOTAL_TARGET_OWNERS=%d\n"%(len(api_owners),len(custom_owners),len(VEGETATION_OWNERS),len(targets)))
  sf.write("DIRECT_CALL_EDGES=%d\nRIP_FUNCTION_REFERENCES=%d\nMETHOD_POINTER_SLOTS=%d\nREAD_ONLY=True\nFULL_SCAN_SECONDS=%.1f\n"%(len(direct),len(rip_refs),len(pointer_rows),elapsed))
  sf.write("MISSING_TARGET_OWNERS="+",".join(hex(x) for x in missing)+"\n")
  sf.write("\n[API TARGETS]\n")
  for label in API_MATCHES:
   owners=sorted(o for o,labels in api_owners.items() if label in labels)
   sf.write("%s OWNERS=%s DIRECT_CALLS=%d\n"%(label,";".join(hex(o) for o in owners),direct_by_label[label]))
  sf.write("\n[DIRECT CALLS BY TARGET]\n")
  by_target=collections.Counter(target for _,_,target,_,_ in direct)
  for target,n in sorted(by_target.items(),key=lambda x:(-x[1],x[0])):
   sf.write("OWNER=0x%X LABELS=%s DIRECT_CALLERS=%d\n"%(target," | ".join(sorted(label_by_owner[target])),n))
  sf.write("\n[SEMANTIC STRINGS ON TARGET OWNERS]\n")
  for owner,rows in sorted(semantic.items()):
   vals=sorted(set(x[0] for x in rows))
   sf.write("OWNER=0x%X STRINGS=%s\n"%(owner," | ".join(vals[:120])))
  sf.write("\n[INTERPRETATION]\n")
  sf.write("Direct calls establish static native call edges; RIP references and method-pointer slots establish references only, not execution.\n")
  sf.write("Unity API resolver rows establish that the managed wrapper resolves an ICall; they do not establish that the wrapper is used for terrain/vegetation.\n")
  sf.write("No function was invoked; no game memory, game file, or persistent cache was modified.\n")
 print(open(summary,"r",encoding="utf-8").read(),end="")
 print("REPORT_DIR="+out)
 print("REPORT_BYTES="+str(sum(os.path.getsize(os.path.join(out,x)) for x in os.listdir(out) if os.path.isfile(os.path.join(out,x)))))

if __name__=="__main__": main()
