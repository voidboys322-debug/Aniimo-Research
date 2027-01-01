#!/usr/bin/env python3
"""GA121: trace Aniimo generator property globals and actual callers of Unity vegetation/GPU binding wrappers."""
import argparse,csv,hashlib,re,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
CORE={0x17a7a00,0x17a80b0,0x17a8260,0x17a82e0,0x17a8750,0x17a8c10,0x17a8e70,0x17a9120,0x17a93a0}
HELPERS={0x22d45b0,0x22d6e70,0x2d5b30,0x6594e0}
WRAPPERS={
 0x445a5a0:"ComputeShader_DispatchIndirect_A",
 0x445b9f0:"ComputeShader_DispatchIndirect_B",
 0x445bb70:"ComputeShader_DispatchIndirect_C",
 0x445a620:"ComputeShader_DispatchIndirectGraphicsBuffer_A",
 0x445bce0:"ComputeShader_DispatchIndirectGraphicsBuffer_B",
 0x445be60:"ComputeShader_DispatchIndirectGraphicsBuffer_C",
 0x445a2a0:"ComputeShader_InternalSetBuffer_A",
 0x445b740:"ComputeShader_InternalSetBuffer_B",
 0x1f4a6a0:"ComputeShader_SetFloat_A",
 0x1f4a8a4:"ComputeShader_SetFloat_B",
 0x4459da0:"ComputeShader_SetFloat_C",
 0x445ad50:"ComputeShader_SetFloat_D",
 0x4459f60:"ComputeShader_SetFloatArray_A",
 0x445b1b0:"ComputeShader_SetFloatArray_B",
 0x1ed7180:"CommandBuffer_CaptureMultiDrawIndirectVegetation_A",
 0x4486890:"CommandBuffer_CaptureMultiDrawIndirectVegetation_B",
 0x44879f0:"CommandBuffer_CaptureMultiDrawIndirectVegetation_C",
 0x1ed3660:"VegetationCullingJob_A",
 0x1ed39f6:"VegetationCullingJob_B",
 0x1ed3e2f:"VegetationCullingJob_C",
 0x4511360:"VegetationCullingJob_D",
 0x4511700:"VegetationCullingJob_E",
 0x443bef0:"VegetationMultiDraw_Dispose_A",
 0x443c020:"VegetationMultiDraw_Dispose_B",
 0x443c108:"VegetationMultiDraw_Dispose_C",
 0x443c1c0:"VegetationMultiDraw_Dispose_D",
 0x1edac00:"VegetationMultiDraw_Init_A",
 0x443c120:"VegetationMultiDraw_Init_B",
 0x443c170:"VegetationMultiDraw_Init_C",
 0x443c360:"VegetationMultiDraw_SetBoundsList",
 0x443c2f0:"VegetationMultiDraw_SetMaterialIndexList",
 0x443c210:"VegetationMultiDraw_SetMeshIndexList",
 0x443c280:"VegetationMultiDraw_SetSubMeshIndexList"
}
FOCUS={0x17a7a00:"generation_object_initializer",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",
 0x17a8e70:"generated_position_helper",0x17a9120:"GrowDensity_route_A",
 0x17a93a0:"Blossom_route_B",0x22d45b0:"property_value_sink",
 0x22d6e70:"resource_property_accessor",0x2d5b30:"property_resolver",
 0x6594e0:"numeric_conversion"}
FOCUS.update(WRAPPERS)
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mids(lookup,st):return ",".join(map(str,lookup.get(st,[])))
def direct_rows(m,secs,off,funcs,starts,targets,lookup,tier):
 raw=g.direct_calls(m,secs,off,funcs,starts,set(targets));out=[]
 for x in raw:
  y=x.copy();tr=int(y["target_rva"],16);cr=int(y["caller_rva"],16)
  y["tier"]=tier;y["target_role"]=FOCUS.get(tr,"");y["caller_methods"]=mids(lookup,cr)
  out.append(y)
 return out
def ptr_text(m,off,rv):
 if not BASE<=rv<BASE+0x80000000:return ""
 o=off(rv-BASE)
 if o is None:return ""
 b=bytes(m[o:min(o+256,len(m))]).split(b"\0",1)[0]
 if len(b)<4 or any(x<0x20 or x>0x7e for x in b):return ""
 return b.decode("ascii","replace")
def generation_globals(m,off,funcs,lookup):
 rows=[];wanted={0x17a8c10,0x17a8d70,0x17a9120,0x17a93a0,0x17a8b90,0x17a8bb0}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 for st in sorted(wanted):
  if st not in funcs:continue
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    cell=ins.address+ins.size+op.mem.disp-BASE
    co=off(cell)
    if co is None or co+8>len(m):continue
    q=struct.unpack_from("<Q",m,co)[0];d=struct.unpack_from("<I",m,co)[0]
    rows.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(ins.address-BASE),
      "cell_rva":hex(cell),"instruction":ins.mnemonic+" "+ins.op_str,
      "raw_qword":"0x%016x"%q,"raw_dword":"0x%08x"%d,
      "decoded_pointer_string":ptr_text(m,off,q)})
 return rows
def ascii_vegetation_strings(m,secs):
 rows=[]
 pat=re.compile(rb"[\x20-\x7e]{4,280}\x00")
 terms=("grow","blossom","foliagevoxel","vegetation","multidraw","indirect")
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  b=bytes(m[s["raw"]:min(len(m),s["raw"]+s["rs"])])
  for mt in pat.finditer(b):
   raw=mt.group()[:-1];st=raw.decode("ascii","replace")
   if any(t in st.lower() for t in terms):
    rows.append({"section":s["name"],"string_rva":hex(s["va"]+mt.start()),"string":st})
 return rows
def static_function_pointers(m,secs,targets):
 rows=[];cells={}
 wanted={BASE+x for x in targets}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0]
   if v in wanted:
    cell=s["va"]+p-s["raw"];tr=v-BASE;cells[cell]=tr
    rows.append({"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(tr),"target_role":FOCUS.get(tr,"")})
 return rows,cells
def scan_cell_xrefs_chunk(args):
 m,part,cells,lookup=args;md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[]
 for st,en,fo in part:
  mm=m[fo:fo+en-st];methods=mids(lookup,st)
  for ins in md.disasm(mm,BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    cell=ins.address+ins.size+op.mem.disp-BASE
    if cell in cells:
     out.append({"function_rva":hex(st),"methods":methods,"site_rva":hex(ins.address-BASE),
      "cell_rva":hex(cell),"target_rva":hex(cells[cell]),"target_role":FOCUS.get(cells[cell],""),
      "instruction":ins.mnemonic+" "+ins.op_str})
 return out
def disasm_selected(m,funcs,selected,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[];ind=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  out.append("\n"+"="*84+"\nFUNCTION="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(en-st))
  for i,z in enumerate(ins):
   out.append("%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
   if z.group(CS_GRP_CALL) and z.operands and z.operands[0].type!=X86_OP_IMM:
    ind.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(z.address-BASE),"operand":z.op_str,"kind":"INDIRECT_CALL"})
   elif z.group(CS_GRP_JUMP) and z.operands and z.operands[0].type==X86_OP_MEM:
    ind.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(z.address-BASE),"operand":z.op_str,"kind":"INDIRECT_JUMP"})
 return "\n".join(out)+"\n",ind
def call_contexts(m,funcs,selected,lookup,calls):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;by={}
 for x in calls:by.setdefault(int(x["caller_rva"],16),{}).setdefault(int(x["call_site_rva"],16),[]).append(x)
 out=[]
 for st in sorted(selected):
  if st not in funcs or st not in by:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));ix={z.address:i for i,z in enumerate(ins)}
  for site,xs in by[st].items():
   i=ix.get(BASE+site)
   if i is None:continue
   out.append("\nCALLER="+hex(st)+" METHODS="+mids(lookup,st)+" SITE="+hex(site)+
    " TARGETS="+",".join(sorted({x["target_role"] for x in xs})))
   for j in range(max(0,i-9),min(len(ins),i+7)):
    z=ins[j];out.append((">>" if j==i else "  ")+" %08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return "\n".join(out)+"\n"
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=7);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" SCRIPT_OWNERS="+str(len(lookup)),flush=True)
 missing=sorted(CORE-set(funcs))
 if missing:raise SystemExit("CORE_METHOD_MISSING="+",".join(hex(x) for x in missing))
 targets=set(FOCUS)
 direct=direct_rows(m,secs,off,funcs,starts,targets,lookup,"DIRECT_INBOUND")
 callers={int(x["caller_rva"],16) for x in direct}
 print("PHASE=DIRECT_INBOUND TARGETS="+str(len(targets))+" ROWS="+str(len(direct))+" CALLERS="+str(len(callers)),flush=True)
 upstream=direct_rows(m,secs,off,funcs,starts,callers,lookup,"UPSTREAM_CALLER") if len(callers)<=1200 else []
 upowners={int(x["caller_rva"],16) for x in upstream}
 selected=set(CORE)|targets|callers|upowners
 selected={x for x in selected if x in funcs}
 if len(selected)>2600:raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>100_000_000:raise SystemExit("SELECTED_CODE_LIMIT="+str(codebytes))
 globals_rows=generation_globals(m,off,funcs,lookup)
 vegetation_strings=ascii_vegetation_strings(m,secs)
 ptr_rows,ptr_cells=static_function_pointers(m,secs,WRAPPERS)
 print("PHASE=STATIC_POINTERS CELLS="+str(len(ptr_cells))+" GEN_GLOBALS="+str(len(globals_rows))+" VEG_STRINGS="+str(len(vegetation_strings)),flush=True)
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 chunk=(len(entries)+a.workers-1)//a.workers;parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 t=time.monotonic();cell_xrefs=[]
 if ptr_cells:
  with ThreadPoolExecutor(max_workers=a.workers) as ex:
   futures=[ex.submit(scan_cell_xrefs_chunk,(m,p,ptr_cells,lookup)) for p in parts]
   for done,fu in enumerate(as_completed(futures),1):
    cell_xrefs.extend(fu.result());print("PHASE=POINTER_XREF_PROGRESS "+str(done)+"/"+str(len(futures)),flush=True)
 print("PHASE=POINTER_XREFS ROWS="+str(len(cell_xrefs))+" ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)
 dis,ind=disasm_selected(m,funcs,selected,lookup)
 ctx=call_contexts(m,funcs,selected,lookup,direct+upstream)
 targetrows=[]
 for rv,role in FOCUS.items():
  targetrows.append({"target_rva":hex(rv),"role":role,"methods":mids(lookup,rv),
   "exact_pdata_start":str(rv in funcs).lower(),
   "direct_inbound":sum(1 for x in direct if int(x["target_rva"],16)==rv)})
 by={}
 for x in direct:by.setdefault(x["caller_rva"],set()).add(x["target_role"])
 shared=[{"caller_rva":k,"methods":mids(lookup,int(k,16)),"target_roles":";".join(sorted(v))}
  for k,v in by.items() if len(v)>1]
 wrapper_inbound=[x for x in direct if int(x["target_rva"],16) in WRAPPERS]
 core_wrapper=[x for x in wrapper_inbound if int(x["caller_rva"],16) in CORE]
 wrapper_paths=[x for x in upstream if int(x["caller_rva"],16) in CORE or int(x["target_rva"],16) in CORE]
 summary=[
 "ANIIMO GA121 GENERATOR PROPERTY GLOBALS AND UNITY VEGETATION WRAPPER CALLERS (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
 "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
 "FOCUS_TARGETS="+str(len(FOCUS)),"DIRECT_INBOUND_ROWS="+str(len(direct)),
 "DIRECT_CALLER_OWNERS="+str(len(callers)),"UPSTREAM_CALL_ROWS="+str(len(upstream)),
 "UPSTREAM_CALLER_OWNERS="+str(len(upowners)),"MULTI_TARGET_CALLERS="+str(len(shared)),
 "UNITY_WRAPPER_TARGETS="+str(len(WRAPPERS)),"UNITY_WRAPPER_DIRECT_INBOUND="+str(len(wrapper_inbound)),
 "GENERATOR_CORE_DIRECT_CALLS_TO_UNITY_WRAPPERS="+str(len(core_wrapper)),
 "STATIC_FUNCTION_POINTER_CELLS="+str(len(ptr_rows)),"CODE_XREFS_TO_FUNCTION_POINTER_CELLS="+str(len(cell_xrefs)),
 "GENERATION_METHOD_GLOBAL_REFERENCES="+str(len(globals_rows)),
 "VEGETATION_AND_GROWTH_STRINGS="+str(len(vegetation_strings)),
 "SELECTED_OWNERS="+str(len(selected)),"SELECTED_CODE_BYTES="+str(codebytes),
 "INDIRECT_CALL_OR_JUMP_SITES="+str(len(ind)),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
 "REPORT_FILES=11","GA121_TRACE_COMPLETE=True"]
 names=[
 ("00_focus_targets.csv",["target_rva","role","methods","exact_pdata_start","direct_inbound"],targetrows),
 ("01_direct_inbound.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],direct),
 ("02_upstream_callers.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],upstream),
 ("03_shared_callers.csv",["caller_rva","methods","target_roles"],shared),
 ("04_generation_global_references.csv",["function_rva","methods","site_rva","cell_rva","instruction","raw_qword","raw_dword","decoded_pointer_string"],globals_rows),
 ("05_static_unity_function_pointers.csv",["section","cell_rva","target_rva","target_role"],ptr_rows),
 ("06_code_xrefs_to_unity_function_pointers.csv",["function_rva","methods","site_rva","cell_rva","target_rva","target_role","instruction"],cell_xrefs),
 ("07_vegetation_growth_strings.csv",["section","string_rva","string"],vegetation_strings),
 ("08_indirect_calls_jumps.csv",["function_rva","methods","site_rva","operand","kind"],ind)
 ]
 for n,fields,rows in names:csvout(out/n,fields,rows)
 (out/"09_selected_disasm_and_contexts.txt").write_text(dis+"\n===== CALL CONTEXTS =====\n"+ctx,encoding="utf-8")
 (out/"10_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== UNITY WRAPPER DIRECT INBOUND (FIRST 140) =====",flush=True)
 for x in wrapper_inbound[:140]:print(",".join([x["target_rva"],x["target_role"],x["caller_rva"],x["caller_methods"],x["call_site_rva"]]),flush=True)
 print("===== GENERATOR GLOBAL REFERENCES =====",flush=True)
 for x in globals_rows:print(",".join([x["function_rva"],x["site_rva"],x["cell_rva"],x["raw_qword"],x["decoded_pointer_string"]]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
