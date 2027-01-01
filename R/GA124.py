#!/usr/bin/env python3
"""GA124: trace resource field +0x30/+0x148 from generation toward native vegetation render APIs."""
import argparse,csv,hashlib,json,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
CORE={
 0x17a7a00:"generation_initializer",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",
 0x17a8e70:"generated_position_helper",0x17a9120:"GrowDensity_route",
 0x17a93a0:"Blossom_route"
}
HELPERS={
 0x22d45b0:"property_value_sink",0x22d6e70:"resource_property_accessor",
 0x2d5b30:"property_resolver",0x6594e0:"numeric_conversion",
 0x17a7da0:"position_list_helper",0x17a9050:"generation_resource_helper"
}
RENDER={
 0x1edac00:"VegetationMultiDraw_Init_native",
 0x443bef0:"VegetationMultiDraw_Dispose_A",0x443c020:"VegetationMultiDraw_Dispose_B",
 0x443c120:"VegetationMultiDraw_Init_B",0x443c170:"VegetationMultiDraw_Init_C",
 0x443c210:"VegetationMultiDraw_SetMeshIndexList",0x443c280:"VegetationMultiDraw_SetSubMeshIndexList",
 0x443c2f0:"VegetationMultiDraw_SetMaterialIndexList",0x443c360:"VegetationMultiDraw_SetBoundsList",
 0x1ed7180:"CaptureMultiDrawIndirectVegetation_A",
 0x4486890:"CaptureMultiDrawIndirectVegetation_B",
 0x44879f0:"CaptureMultiDrawIndirectVegetation_C",
 0x1ed3660:"VegetationCullingJob_A",0x1ed39f6:"VegetationCullingJob_B",
 0x1ed3e2f:"VegetationCullingJob_C",0x4511360:"VegetationCullingJob_D",
 0x4511700:"VegetationCullingJob_E",
 0x445a5a0:"ComputeShader_DispatchIndirect_A",0x445a620:"ComputeShader_DispatchIndirectGraphicsBuffer_A",
 0x445b9f0:"ComputeShader_DispatchIndirect_B",0x445bb70:"ComputeShader_DispatchIndirect_C",
 0x445bce0:"ComputeShader_DispatchIndirectGraphicsBuffer_B",0x445be60:"ComputeShader_DispatchIndirectGraphicsBuffer_C",
 0x445a2a0:"ComputeShader_InternalSetBuffer_A",0x445b740:"ComputeShader_InternalSetBuffer_B",
 0x1f4a6a0:"ComputeShader_SetFloat_A",0x1f4a8a4:"ComputeShader_SetFloat_B",
 0x4459da0:"ComputeShader_SetFloat_C",0x445ad50:"ComputeShader_SetFloat_D",
 0x4459f60:"ComputeShader_SetFloatArray_A",0x445b1b0:"ComputeShader_SetFloatArray_B"
}
KNOWN={**CORE,**HELPERS,**RENDER}
WATCH_TARGETS={**KNOWN}
FIELD_OFFSETS={0x18,0x20,0x28,0x30,0x38,0x3c,0x40,0x48,0x50,0x5c,0x64,0x68,0xc0,0xc8,0x148,0x150,0x1e8}
RESOURCE_FIELDS={0x30,0x148}
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mids(lookup,st):return ",".join(map(str,lookup.get(st,[])))
def access_counts(d):
 out={}
 for reg,fields in d.items():
  out[reg]={hex(off):{k:v for k,v in counts.items() if v}
   for off,counts in fields.items() if any(counts.values())}
 return out
def scan_part(args):
 m,part,lookup,call_targets,known=args
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 candidates=[];accesses=[];calls=[]
 n30=n148=same_n=cross_n=0
 for st,en,fo in part:
  byreg={};hits=[];local_calls=[]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in FIELD_OFFSETS:continue
    reg=ins.reg_name(me.base);disp=me.disp;ac=g.access(op,ins)
    d=byreg.setdefault(reg,{})
    c=d.setdefault(disp,{"R":0,"W":0,"RW":0,"?":0})
    c[ac if ac in c else "?"]+=1
    if disp in RESOURCE_FIELDS:
     hits.append({"function_rva":hex(st),"methods":mids(lookup,st),
      "site_rva":hex(ins.address-BASE),"base_register":reg,
      "field_offset":hex(disp),"access":ac,"instruction":ins.mnemonic+" "+ins.op_str})
   if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr in call_targets:
     local_calls.append({"function_rva":hex(st),"methods":mids(lookup,st),
      "call_site_rva":hex(ins.address-BASE),"target_rva":hex(tr),
      "target_role":call_targets[tr],"instruction":ins.mnemonic+" "+ins.op_str})
  regs30={r for r,d in byreg.items() if 0x30 in d}
  regs148={r for r,d in byreg.items() if 0x148 in d}
  has30=bool(regs30);has148=bool(regs148);same=bool(regs30&regs148)
  if has30:n30+=1
  if has148:n148+=1
  if same:same_n+=1
  elif has30 and has148:cross_n+=1
  reasons=[]
  if same:reasons.append("SAME_BASE_30_148")
  elif has30 and has148:reasons.append("CROSS_BASE_30_148")
  elif has30:reasons.append("FIELD30_ONLY")
  elif has148:reasons.append("FIELD148_ONLY")
  if local_calls:reasons.append("DIRECT_CALL_TO_FOCUS_API")
  if st in known:reasons.append("FOCUS_FUNCTION")
  if reasons:
   summary={"function_rva":hex(st),"methods":mids(lookup,st),
    "size":en-st,"reason":";".join(reasons),
    "registers_30":",".join(sorted(regs30)),"registers_148":",".join(sorted(regs148)),
    "same_base_30_148":str(same).lower(),
    "field_access_counts":json.dumps(access_counts(byreg),separators=(",",":"))}
   candidates.append(summary)
   accesses.extend(hits)
   calls.extend(local_calls)
 return candidates,accesses,calls,(n30,n148,same_n,cross_n)
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=7)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" SCRIPT_OWNERS="+str(len(lookup))+" MODULE_ARRAY_RVA="+hex(sm["array_rva"]),flush=True)
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 chunk=(len(entries)+a.workers-1)//a.workers
 parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 results=[];all_candidates=[];all_access=[];all_calls=[]
 t=time.monotonic()
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  fut=[ex.submit(scan_part,(m,p,lookup,WATCH_TARGETS,KNOWN)) for p in parts]
  for done,fu in enumerate(as_completed(fut),1):
   c,x,k,stats=fu.result();results.append(stats);all_candidates.extend(c);all_access.extend(x);all_calls.extend(k)
   print("PHASE=RESOURCE_FIELD_PROGRESS "+str(done)+"/"+str(len(fut))+
    " CANDIDATES="+str(len(all_candidates))+" FIELD_ACCESS_ROWS="+str(len(all_access))+
    " API_CALLS="+str(len(all_calls)),flush=True)
 totals=[sum(x[i] for x in results) for i in range(4)]
 print("PHASE=RESOURCE_FIELD_COMPLETE ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)
 # Deduplicate direct calls and field accesses by instruction site.
 def uniq(rows,key):
  d={tuple(x[k] for k in key):x for x in rows}
  return sorted(d.values(),key=lambda x:(int(x["function_rva"],16),int(x.get("site_rva",x.get("call_site_rva","0")),16)))
 all_candidates=uniq(all_candidates,["function_rva"])
 all_access=uniq(all_access,["function_rva","site_rva"])
 all_calls=uniq(all_calls,["function_rva","call_site_rva","target_rva"])
 # Candidate priority is object identity first, then API call sites, then the fixed targets.
 def rank(x):
  r=x["reason"]
  return (0 if "SAME_BASE_30_148" in r else 1 if "CROSS_BASE_30_148" in r else 2 if "DIRECT_CALL_TO_FOCUS_API" in r else 3,int(x["function_rva"],16))
 all_candidates.sort(key=rank)
 # Map the relevant Scripts module method pointers to exact cells in the codegen module array.
 method_rows=[]
 for idx in range(max(0,19520),min(sm["count"],19595)):
  if idx not in byidx:continue
  own=byidx[idx];v=struct.unpack_from("<Q",m,sm["array_off"]+idx*8)[0]
  rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
  cell=sm["array_rva"]+idx*8
  method_rows.append({"method_index":idx,"method_token":"0x%08x"%(0x06000000|(idx+1)),
   "pointer_cell_rva":hex(cell),"pointer_rva":hex(rv) if rv>=0 else "",
   "owner_function_rva":hex(own),"owner_role":KNOWN.get(own,""),
   "cell_matches_pointer":str(rv==own).lower()})
 focus_rows=[]
 for rv,role in KNOWN.items():
  ids=lookup.get(rv,[])
  for idx in ids:
   v=struct.unpack_from("<Q",m,sm["array_off"]+idx*8)[0]
   pr=v-BASE if BASE<=v<BASE+0x80000000 else -1
   focus_rows.append({"function_rva":hex(rv),"role":role,"method_index":idx,
    "method_token":"0x%08x"%(0x06000000|(idx+1)),
    "module_pointer_cell_rva":hex(sm["array_rva"]+idx*8),
    "module_pointer_rva":hex(pr) if pr>=0 else "",
    "pointer_matches_function":str(pr==rv).lower()})
 # Select exact code for generation functions, API wrappers, API callers and strongest +30/+148 matches.
 api_callers={int(x["function_rva"],16) for x in all_calls}
 strong=[int(x["function_rva"],16) for x in all_candidates if "SAME_BASE_30_148" in x["reason"]]
 cross=[int(x["function_rva"],16) for x in all_candidates if "CROSS_BASE_30_148" in x["reason"]]
 f30=[int(x["function_rva"],16) for x in all_candidates if "FIELD30_ONLY" in x["reason"]]
 f148=[int(x["function_rva"],16) for x in all_candidates if "FIELD148_ONLY" in x["reason"]]
 priority=list(CORE)+list(HELPERS)+list(RENDER)+sorted(api_callers)+strong[:120]+cross[:40]+f30[:250]+f148[:150]
 selected=[];seen=set();budget=4_000_000
 for rv in priority:
  if rv in seen or rv not in funcs:continue
  size=funcs[rv][0]-rv
  if size>budget:continue
  selected.append(rv);seen.add(rv);budget-=size
 dis=g.disassemble(m,funcs,set(selected),lookup,"FUNCTION")
 # Context windows around resource field +0x30/+0x148 references.
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 context=[];context_count=0
 context_functions=set(str(x["function_rva"]) for x in all_candidates if "SAME_BASE_30_148" in x["reason"] or "CROSS_BASE_30_148" in x["reason"])
 for st_hex in sorted(context_functions,key=lambda z:int(z,16)):
  st=int(st_hex,16)
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));ix=[]
  for i,z in enumerate(ins):
   if any(op.type==X86_OP_MEM and op.mem.base not in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) and not op.mem.index and op.mem.disp in RESOURCE_FIELDS for op in z.operands):
    ix.append(i)
  if not ix:continue
  context.append("\n"+"="*84+"\nFUNCTION="+hex(st)+" METHODS="+mids(lookup,st))
  last=-99
  for i in ix:
   if i-last<6:continue
   context.append("FIELD_ACCESS_CONTEXT="+hex(ins[i].address-BASE))
   for j in range(max(0,i-5),min(len(ins),i+6)):
    z=ins[j];context.append((">>" if j==i else "  ")+" %08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
   last=i;context_count+=1
   if context_count>=600:break
  if context_count>=600:break
 ctx="\n".join(context)+"\n"
 summary=[
  "ANIIMO GA124 RESOURCE FIELD AND VEGETATION API DATAFLOW TRACE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "SCRIPTS_METHOD_OWNERS="+str(len(lookup)),"CODEGEN_METHOD_POINTER_ARRAY_RVA="+hex(sm["array_rva"]),
  "FIELD30_FUNCTIONS="+str(totals[0]),"FIELD148_FUNCTIONS="+str(totals[1]),
  "SAME_BASE_FIELD30_AND_148_FUNCTIONS="+str(totals[2]),
  "CROSS_BASE_FIELD30_AND_148_FUNCTIONS="+str(totals[3]),
  "RESOURCE_FIELD_CANDIDATE_FUNCTIONS="+str(len(all_candidates)),
  "RESOURCE_FIELD_ACCESS_ROWS="+str(len(all_access)),
  "DIRECT_CALLS_TO_FOCUS_API_OR_HELPERS="+str(len(all_calls)),
  "DIRECT_API_CALLER_FUNCTIONS="+str(len(api_callers)),
  "METHOD_POINTER_ROWS_19520_19594="+str(len(method_rows)),
  "SELECTED_DISASSEMBLY_FUNCTIONS="+str(len(selected)),
  "FIELD_CONTEXT_WINDOWS="+str(context_count),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=8","GA124_TRACE_COMPLETE=True"]
 reports=[
  ("00_focus_method_map.csv",["function_rva","role","method_index","method_token","module_pointer_cell_rva","module_pointer_rva","pointer_matches_function"],focus_rows),
  ("01_resource_field_candidates.csv",["function_rva","methods","size","reason","registers_30","registers_148","same_base_30_148","field_access_counts"],all_candidates),
  ("02_resource_field_accesses.csv",["function_rva","methods","site_rva","base_register","field_offset","access","instruction"],all_access),
  ("03_native_api_direct_calls.csv",["function_rva","methods","call_site_rva","target_rva","target_role","instruction"],all_calls),
  ("04_method_pointer_map.csv",["method_index","method_token","pointer_cell_rva","pointer_rva","owner_function_rva","owner_role","cell_matches_pointer"],method_rows)]
 for n,fields,rows in reports:csvout(out/n,fields,rows)
 (out/"05_selected_disassembly.txt").write_text(dis,encoding="utf-8")
 (out/"06_resource_field_contexts.txt").write_text(ctx,encoding="utf-8")
 (out/"07_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== SAME-BASE +0x30/+0x148 CANDIDATES =====",flush=True)
 for x in all_candidates:
  if "SAME_BASE_30_148" in x["reason"]:print(x["function_rva"]+","+x["methods"]+","+x["registers_30"]+","+x["field_access_counts"],flush=True)
 print("===== DIRECT CALLS TO VEGETATION / COMPUTE API =====",flush=True)
 for x in all_calls:print(x["function_rva"]+","+x["call_site_rva"]+","+x["target_rva"]+","+x["target_role"],flush=True)
 print("===== FOCUS METHOD-POINTER MAPPING =====",flush=True)
 for x in focus_rows:print(x["function_rva"]+","+str(x["method_index"])+","+x["module_pointer_cell_rva"]+","+x["pointer_matches_function"],flush=True)
 m.close();f.close()
if __name__=="__main__":main()
