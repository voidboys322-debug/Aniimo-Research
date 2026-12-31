#!/usr/bin/env python3
import argparse,csv,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_INS_CALL,X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP
import GA75 as base

BASE=base.BASE
DLL_SHA=base.DLL_SHA
META_SHA=base.META_SHA
RESOLVER=0x586A40
FOCUS={
 0x586A40:"Late-bound method resolver",
 0x17A6460:"FoliageVoxel vector property converter",
 0x17A6860:"FoliageVoxel particle configuration",
 0x17A7AD5:"FoliageVoxel grass and flower particles per voxel",
 0x17A7DA0:"FoliageVoxel count helper",
 0x17A82E0:"FoliageVoxel voxel data builder",
 0x17A8750:"FoliageVoxel voxel sampling and generation",
 0x17A8C10:"FoliageVoxel grow dispatcher",
 0x17A8D70:"FoliageVoxel grow fallback",
 0x17A8E70:"FoliageVoxel growth preparation",
 0x17A9050:"FoliageVoxel zero-count preparation",
 0x17A9120:"FoliageVoxel GrowDensity",
 0x17A93A0:"FoliageVoxel GrowDensity alternate",
 0x1EEC120:"DensityChunkTask storage reference check",
 0x1EEC3C0:"Chunk grid and leaf orchestrator",
 0x1EECCD0:"Chunk density grid producer",
 0x1EED840:"DensityChunkTask instance/count processing",
 0x1EEDB70:"GenerateLeafAABBCompress compute setup",
 0x1EEF880:"DensityMap initializer",
 0x1EF3A40:"Density storage caller",
 0x1EF45A0:"AddDensityStorage",
 0x1EF5FA0:"DensityChunkTask processor",
 0x1F13AC0:"SegmentGrass registration",
 0x1EDAC00:"VegetationMultiDraw builder",
 0x1ECE420:"Vegetation LOD and cull buffer setup",
 0x1ED46D0:"VegetationNew PerCameraCull",
 0x1ED54A0:"VegetationNew Draw",
 0x25E52D0:"XRenderVegetationDensity writer",
 0x2201400:"XRenderVegetationDensity getter"
}
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
  w.writeheader();w.writerows(rows)
def cstr(m,off,rva):
 o=off(rva)
 if o is None:return ""
 raw=bytes(m[o:min(len(m),o+512)])
 end=raw.find(b"\0")
 if end<0:end=len(raw)
 raw=raw[:end]
 if not raw:return ""
 try:s=raw.decode("utf-8")
 except UnicodeDecodeError:s=raw.decode("latin-1","replace")
 if sum(1 for c in s if c.isprintable())<max(1,len(s)*0.85):return ""
 return s.strip()
def module_map(mods,m,selected):
 out={}
 for mod in mods:
  if mod.get("valid")!="true":continue
  arr=mod["_array_off"];cnt=mod["method_count"]
  for j in range(cnt):
   v=struct.unpack_from("<Q",m,arr+j*8)[0]
   rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in selected:
    out.setdefault(rv,[]).append({"module":mod["module"],"method_index":j,
     "method_token":hex(0x06000000|(j+1))})
 return out
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=base.sha(dll);ms=base.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,imagebase=base.parse_pe(dll)
 if imagebase!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=base.pdata_functions(m,secs,off)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True

 # Find direct callers of the focused methods, but validate every E8 candidate
 # by decoding the containing .pdata function before accepting it.
 candidate_sites={x:[] for x in FOCUS if x != RESOLVER}
 for sec in secs:
  if not (sec["flags"]&0x20000000):continue
  lo=sec["raw"];hi=min(len(m),lo+sec["rs"])
  for p in range(lo,hi-4):
   if m[p]!=0xE8:continue
   rel=struct.unpack_from("<i",m,p+1)[0]
   site=sec["va"]+(p-lo);target=site+5+rel
   if target in candidate_sites:candidate_sites[target].append(site)
 candidate_owners={}
 for target,sites in candidate_sites.items():
  for site in sites:
   st=base.owner(site,funcs,starts)
   if st is not None:candidate_owners.setdefault(st,[]).append((site,target))
 owner_ins={}
 for st in candidate_owners:
  en,fo=funcs[st]
  owner_ins[st]=list(md.disasm(m[fo:fo+en-st],BASE+st))
 validated_callers=[];caller_functions=set()
 for st,pairs in candidate_owners.items():
  ins_by_addr={ins.address-BASE:ins for ins in owner_ins[st]}
  for site,target in pairs:
   ins=ins_by_addr.get(site)
   if ins is None or ins.id!=X86_INS_CALL or not ins.operands:continue
   op=ins.operands[0]
   if op.type==X86_OP_IMM and op.imm-BASE==target:
    validated_callers.append({"target_rva":hex(target),"target_label":FOCUS[target],
     "caller_rva":hex(st),"call_site_rva":hex(site),"caller_size":funcs[st][0]-st})
    caller_functions.add(st)

 focus_owners={base.owner(x,funcs,starts) for x in FOCUS}
 focus_owners.discard(None)
 selected=set(focus_owners)|caller_functions
 resolver_owner=base.owner(RESOLVER,funcs,starts)
 if resolver_owner is not None:selected.add(resolver_owner)
 if len(selected)>1500:raise SystemExit("FOCUSED_FUNCTION_LIMIT="+str(len(selected)))

 ins_cache={}
 for st in sorted(selected):
  if st in owner_ins:ins_cache[st]=owner_ins[st]
  else:
   en,fo=funcs[st];ins_cache[st]=list(md.disasm(m[fo:fo+en-st],BASE+st))

 mods=base.modules(m,secs,off,secname)
 method_lookup=module_map(mods,m,selected)
 resolver_rows=[];global_rows=[];focus_dump=[]
 for st in sorted(selected):
  insns=ins_cache[st];label=FOCUS.get(st,"validated direct caller")
  for i,ins in enumerate(insns):
   if ins.id!=X86_INS_CALL or not ins.operands or ins.operands[0].type!=X86_OP_IMM:continue
   if ins.operands[0].imm-BASE!=RESOLVER:continue
   site=ins.address-BASE;string_rva=None;arg_ins=""
   for prev in reversed(insns[max(0,i-8):i]):
    if prev.mnemonic=="lea" and len(prev.operands)>=2 and prev.operands[0].type==X86_OP_REG and prev.reg_name(prev.operands[0].reg)=="rcx" and prev.operands[1].type==X86_OP_MEM and prev.operands[1].mem.base==X86_REG_RIP:
     string_rva=prev.address+prev.size+prev.operands[1].mem.disp-BASE
     arg_ins=prev.mnemonic+" "+prev.op_str
     break
   string=cstr(m,off,string_rva) if string_rva is not None else ""
   cache_cell=None;accessor_site=None;field_offset="";field_base="";field_instruction="";call_index=None
   for k in range(i+1,min(len(insns),i+40)):
    x=insns[k]
    if x.mnemonic=="mov" and len(x.operands)>=2 and x.operands[0].type==X86_OP_MEM and x.operands[1].type==X86_OP_REG and x.reg_name(x.operands[1].reg)=="rax" and x.operands[0].mem.base==X86_REG_RIP:
     cache_cell=x.address+x.size+x.operands[0].mem.disp-BASE
    if x.id==X86_INS_CALL and x.operands and x.operands[0].type==X86_OP_REG and x.reg_name(x.operands[0].reg)=="rax":
     accessor_site=x.address-BASE;call_index=k;break
   if call_index is not None:
    for x in insns[call_index+1:min(len(insns),call_index+18)]:
     if x.mnemonic=="mov" and len(x.operands)>=2 and x.operands[0].type==X86_OP_MEM and x.operands[1].type==X86_OP_REG and x.reg_name(x.operands[1].reg)=="eax":
      d=x.operands[0].mem.disp
      field_offset=hex(d) if d>=0 else "-"+hex(-d)
      field_base=x.reg_name(x.operands[0].mem.base) if x.operands[0].mem.base else ""
      field_instruction=x.mnemonic+" "+x.op_str
      break
   mm=method_lookup.get(st,[])
   resolver_rows.append({"function_rva":hex(st),"function_label":label,
    "module":";".join(sorted(set(x["module"] for x in mm))),
    "method_token":";".join(x["method_token"] for x in mm),
    "resolver_call_rva":hex(site),"string_rva":hex(string_rva) if string_rva is not None else "",
    "resolver_string":string,"argument_instruction":arg_ins,
    "cache_cell_rva":hex(cache_cell) if cache_cell is not None else "",
    "accessor_call_rva":hex(accessor_site) if accessor_site is not None else "",
    "result_field_base":field_base,"result_field_offset":field_offset,
    "result_store_instruction":field_instruction})
  if st in focus_owners or st in caller_functions:
   for ins in insns:
    for op in ins.operands:
     if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
      cell=ins.address+ins.size+op.mem.disp-BASE
      if cell in base.KNOWN:
       co=off(cell);q=struct.unpack_from("<Q",m,co)[0] if co is not None and co+8<=len(m) else 0
       global_rows.append({"function_rva":hex(st),"function_label":label,
        "site":hex(ins.address-BASE),"cell_rva":hex(cell),"known_name":base.KNOWN[cell],
        "qword":hex(q),"instruction":ins.mnemonic+" "+ins.op_str})

 by_owner={}
 for row in resolver_rows:by_owner.setdefault(row["function_rva"],[]).append(row)
 owner_rows=[]
 for owner_rva,rows in sorted(by_owner.items(),key=lambda x:int(x[0],16)):
  first=rows[0];names=sorted(set(x["resolver_string"] for x in rows if x["resolver_string"]))
  owner_rows.append({"function_rva":owner_rva,"function_label":first["function_label"],
   "module":first["module"],"method_token":first["method_token"],
   "resolver_calls":len(rows),"literal_names":" | ".join(names[:16])})
 focus_rows=[]
 for rva,label in FOCUS.items():
  if rva==RESOLVER:continue
  for x in method_lookup.get(rva,[]):
   focus_rows.append({"function_label":label,"function_rva":hex(rva),"module":x["module"],
    "method_index":x["method_index"],"method_token":x["method_token"]})
 for rva,label in sorted(FOCUS.items()):
  st=base.owner(rva,funcs,starts)
  if st is None or st not in ins_cache:continue
  focus_dump.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(rva)+" LABEL="+label)
  for ins in ins_cache[st]:
   focus_dump.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))

 csvout(out/"01_resolver_calls.csv",["function_rva","function_label","module","method_token",
  "resolver_call_rva","string_rva","resolver_string","argument_instruction","cache_cell_rva",
  "accessor_call_rva","result_field_base","result_field_offset","result_store_instruction"],resolver_rows)
 csvout(out/"02_resolver_functions.csv",["function_rva","function_label","module","method_token",
  "resolver_calls","literal_names"],owner_rows)
 csvout(out/"03_focus_method_map.csv",["function_label","function_rva","module","method_index","method_token"],focus_rows)
 csvout(out/"04_validated_focus_callers.csv",["target_rva","target_label","caller_rva","call_site_rva","caller_size"],validated_callers)
 csvout(out/"05_static_cell_refs.csv",["function_rva","function_label","site","cell_rva","known_name","qword","instruction"],global_rows)
 (out/"06_focus_disasm.txt").write_text("\n".join(focus_dump)+"\n",encoding="utf-8")
 strings={}
 for r in resolver_rows:
  if r["resolver_string"]:strings.setdefault(r["resolver_string"],[]).append(r)
 string_rows=[]
 for name,rows in sorted(strings.items()):
  string_rows.append({"resolver_string":name,"occurrences":len(rows),
   "functions":";".join(sorted(set(x["function_rva"] for x in rows))),
   "result_fields":";".join(sorted(set(x["result_field_offset"] for x in rows if x["result_field_offset"])))})
 csvout(out/"07_resolver_strings.csv",["resolver_string","occurrences","functions","result_fields"],string_rows)
 notes=[
  "ANIIMO GA76 FOCUSED LATE-BOUND RESOLVER / FOLIAGE CONFIG TRACE",
  "Static offline analysis only. No process handle, process-memory API, runtime patch, or game/UAB file modification is used.",
  "This revision avoids broad E8-byte candidate ownership. Every focus caller is accepted only after Capstone confirms an actual CALL instruction at the candidate site and validates its relative target.",
  "Indirect resolver calls are inspected only in the focused methods and their validated direct callers; this deliberately avoids interpreting unrelated engine-wide resolver calls.",
  "Resolver literal names, cache cells, accessor call sites and nearby result-field stores are structural evidence, not proof by themselves that a property controls visible grass density.",
  "Type-5 metadata values remain encoded. No decryption of global-metadata.dat is attempted.",
  "Do not modify any setting until a property-to-generated-count-to-visible-draw data path is demonstrated."
 ]
 (out/"08_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 summary=[
  "ANIIMO GA76 FOCUSED RESOLVER / FOLIAGE TRACE (READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "FOCUS_METHODS="+str(len(FOCUS)),
  "FOCUS_METHODS_FOUND="+str(len(focus_owners)),
  "FOCUS_CALLER_CANDIDATES="+str(sum(len(v) for v in candidate_sites.values())),
  "VALIDATED_DIRECT_CALLERS="+str(len(validated_callers)),
  "VALIDATED_CALLER_FUNCTIONS="+str(len(caller_functions)),
  "SELECTED_FUNCTIONS="+str(len(selected)),
  "RESOLVER_RVA="+hex(RESOLVER),
  "RESOLVER_CALL_ROWS_IN_FOCUS="+str(len(resolver_rows)),
  "RESOLVER_LITERAL_STRINGS="+str(len(strings)),
  "RESOLVER_ROWS_WITH_LITERAL="+str(sum(1 for x in resolver_rows if x["resolver_string"])),
  "RESOLVER_ROWS_WITH_CACHE_CELL="+str(sum(1 for x in resolver_rows if x["cache_cell_rva"])),
  "RESOLVER_ROWS_WITH_ACCESSOR_CALL="+str(sum(1 for x in resolver_rows if x["accessor_call_rva"])),
  "RESOLVER_ROWS_WITH_RESULT_FIELD="+str(sum(1 for x in resolver_rows if x["result_field_offset"])),
  "FOCUS_FUNCTIONS_MAPPED="+str(len(set(x["function_rva"] for x in focus_rows))),
  "STATIC_CELL_REF_ROWS="+str(len(global_rows)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=9"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary))
 print("\nFOCUS RESOLVER CALLS")
 for x in resolver_rows:
  print(x["function_rva"],x["resolver_call_rva"],"NAME="+x["resolver_string"],
   "CACHE="+x["cache_cell_rva"],"ACCESSOR="+x["accessor_call_rva"],"FIELD="+x["result_field_offset"])
 m.close();f.close()
if __name__=="__main__":main()
