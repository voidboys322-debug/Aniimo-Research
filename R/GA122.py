#!/usr/bin/env python3
"""GA122: targeted bridge from Aniimo generator/config fields to shader and vegetation draw wrappers."""
import argparse,csv,hashlib,struct,time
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
LINKS={0x1c523f0,0x1ee1cd9,0x1efb73d,0x1ed7180,0x4486890,0x44879f0,0x1ed3660,0x1ed39f6,0x1ed3e2f,0x4511360,0x4511700}
WRAPPERS={
 0x445a5a0:"ComputeShader_DispatchIndirect_A",0x445b9f0:"ComputeShader_DispatchIndirect_B",
 0x445bb70:"ComputeShader_DispatchIndirect_C",0x445a620:"ComputeShader_DispatchIndirectGraphicsBuffer_A",
 0x445bce0:"ComputeShader_DispatchIndirectGraphicsBuffer_B",0x445be60:"ComputeShader_DispatchIndirectGraphicsBuffer_C",
 0x445a2a0:"ComputeShader_InternalSetBuffer_A",0x445b740:"ComputeShader_InternalSetBuffer_B",
 0x1f4a6a0:"ComputeShader_SetFloat_A",0x1f4a8a4:"ComputeShader_SetFloat_B",
 0x4459da0:"ComputeShader_SetFloat_C",0x445ad50:"ComputeShader_SetFloat_D",
 0x4459f60:"ComputeShader_SetFloatArray_A",0x445b1b0:"ComputeShader_SetFloatArray_B",
 0x1ed7180:"CommandBuffer_CaptureMultiDrawIndirectVegetation_A",
 0x4486890:"CommandBuffer_CaptureMultiDrawIndirectVegetation_B",
 0x44879f0:"CommandBuffer_CaptureMultiDrawIndirectVegetation_C",
 0x1ed3660:"VegetationCullingJob_A",0x1ed39f6:"VegetationCullingJob_B",
 0x1ed3e2f:"VegetationCullingJob_C",0x4511360:"VegetationCullingJob_D",
 0x4511700:"VegetationCullingJob_E",0x443bef0:"VegetationMultiDraw_Dispose_A",
 0x443c020:"VegetationMultiDraw_Dispose_B",0x443c108:"VegetationMultiDraw_Dispose_C",
 0x443c1c0:"VegetationMultiDraw_Dispose_D",0x1edac00:"VegetationMultiDraw_Init_A",
 0x443c120:"VegetationMultiDraw_Init_B",0x443c170:"VegetationMultiDraw_Init_C",
 0x443c360:"VegetationMultiDraw_SetBoundsList",0x443c2f0:"VegetationMultiDraw_SetMaterialIndexList",
 0x443c210:"VegetationMultiDraw_SetMeshIndexList",0x443c280:"VegetationMultiDraw_SetSubMeshIndexList"
}
FOCUS={0x17a7a00:"generation_object_initializer",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",0x17a8750:"spatial_sampler",
 0x17a8c10:"generation_gate",0x17a8e70:"generated_position_helper",
 0x17a9120:"GrowDensity_route_A",0x17a93a0:"Blossom_route_B",
 0x22d45b0:"property_value_sink",0x22d6e70:"resource_property_accessor",
 0x2d5b30:"property_resolver",0x6594e0:"numeric_conversion",
 0x1c523f0:"five_parameter_SetFloat_caller",
 0x1ee1cd9:"VegetationMultiDraw_Init_caller_A",0x1efb73d:"VegetationMultiDraw_Init_caller_B",
 0x1ed7180:"CommandBuffer_CaptureVegetation_wrapper_A",
 0x4486890:"CommandBuffer_CaptureVegetation_wrapper_B",0x44879f0:"CommandBuffer_CaptureVegetation_wrapper_C",
 0x1ed3660:"VegetationCulling_wrapper_A",0x1ed39f6:"VegetationCulling_wrapper_B",
 0x1ed3e2f:"VegetationCulling_wrapper_C",0x4511360:"VegetationCulling_wrapper_D",
 0x4511700:"VegetationCulling_wrapper_E"
}
FOCUS.update(WRAPPERS)
TOKEN_NAMES={
 0xa0011537:"_GrowGroupCount",0xa0011535:"_GrowDensity",0xa0011543:"_GrowRange",
 0xa00105b9:"_Blossom_GrowRange",0xa00105b7:"_Blossom_GrowGroupCount",
 0xa00126bd:"_Slope",0xa0012b77:"_Toe",0xa0012615:"_Shoulder",
 0xa0010539:"_BlackClip",0xa0012fe7:"_WhiteClip"
}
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
def decode_cell(m,off,cell):
 o=off(cell)
 if o is None or o+8>len(m):return None
 q=struct.unpack_from("<Q",m,o)[0]
 token=TOKEN_NAMES.get(q,"")
 ptr=""
 if BASE<=q<BASE+0x80000000:
  po=off(q-BASE)
  if po is not None:
   b=bytes(m[po:min(po+192,len(m))]).split(b"\0",1)[0]
   if len(b)>=4 and all(0x20<=z<=0x7e for z in b):ptr=b.decode("ascii","replace")
 return q,token,ptr
def global_refs(m,off,funcs,selected,lookup):
 rows=[];md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    cell=ins.address+ins.size+op.mem.disp-BASE
    dec=decode_cell(m,off,cell)
    if dec is None:continue
    q,token,ptr=dec
    rows.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(ins.address-BASE),
     "cell_rva":hex(cell),"instruction":ins.mnemonic+" "+ins.op_str,
     "raw_qword":"0x%016x"%q,"raw_dword":"0x%08x"%struct.unpack("<I",struct.pack("<Q",q)[:4])[0],
     "property_token_name":token,"decoded_pointer_string":ptr})
 return rows
def pointer_cells(m,secs):
 targets=set(WRAPPERS);rows=[];cells={}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0];rv=v-BASE
   if rv in targets:
    cell=s["va"]+p-s["raw"];cells[cell]=rv
    rows.append({"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(rv),"target_role":FOCUS.get(rv,"")})
 return rows,cells
def pointer_neighborhood(m,secs,ptr_rows,funcs):
 out=[];seen=set()
 byname={s["name"]:s for s in secs}
 for row in ptr_rows:
  s=byname[row["section"]];cell=int(row["cell_rva"],16)
  rawcenter=s["raw"]+(cell-s["va"])
  for delta in range(-0x20,0x28,8):
   p=rawcenter+delta
   if p<s["raw"] or p+8>min(len(m),s["raw"]+s["rs"]):continue
   cellrv=cell+delta
   if cellrv in seen:continue
   seen.add(cellrv);q=struct.unpack_from("<Q",m,p)[0]
   tr=q-BASE if BASE<=q<BASE+0x80000000 else -1
   out.append({"section":s["name"],"cell_rva":hex(cellrv),"delta_from_known_pointer":delta,
    "raw_qword":"0x%016x"%q,"target_rva":hex(tr) if tr>=0 else "",
    "target_role":FOCUS.get(tr,""),"target_is_pdata_start":str(tr in funcs).lower() if tr>=0 else ""})
 return sorted(out,key=lambda x:(x["section"],int(x["cell_rva"],16)))
def selected_cell_xrefs(m,funcs,selected,lookup,cells):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    cell=ins.address+ins.size+op.mem.disp-BASE
    if cell in cells:
     tr=cells[cell]
     out.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(ins.address-BASE),
      "cell_rva":hex(cell),"target_rva":hex(tr),"target_role":FOCUS.get(tr,""),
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
   if (z.group(CS_GRP_CALL) and z.operands and z.operands[0].type!=X86_OP_IMM) or (z.group(CS_GRP_JUMP) and z.operands and z.operands[0].type==X86_OP_MEM):
    ind.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(z.address-BASE),
     "operand":z.op_str,"kind":"INDIRECT_CALL" if z.group(CS_GRP_CALL) else "INDIRECT_JUMP",
     "context":" | ".join("%08X %s %s"%(q.address-BASE,q.mnemonic,q.op_str) for q in ins[max(0,i-5):min(len(ins),i+2)])})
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
   for j in range(max(0,i-8),min(len(ins),i+6)):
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
 targets=set(FOCUS)
 missing=sorted((CORE|LINKS|HELPERS)-set(funcs))
 if missing:print("FOCUS_MISSING="+",".join(hex(x) for x in missing),flush=True)
 targets={x for x in targets if x in funcs}
 direct=direct_rows(m,secs,off,funcs,starts,targets,lookup,"DIRECT_INBOUND")
 callers={int(x["caller_rva"],16) for x in direct}
 print("PHASE=DIRECT_INBOUND TARGETS="+str(len(targets))+" ROWS="+str(len(direct))+" CALLERS="+str(len(callers)),flush=True)
 upstream=direct_rows(m,secs,off,funcs,starts,callers,lookup,"UPSTREAM_CALLER") if len(callers)<=1200 else []
 upowners={int(x["caller_rva"],16) for x in upstream}
 selected=set(CORE)|set(HELPERS)|set(LINKS)|targets|callers|upowners
 selected={x for x in selected if x in funcs}
 if len(selected)>3000:raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>100_000_000:raise SystemExit("SELECTED_CODE_LIMIT="+str(codebytes))
 # Critical property globals: generator routes, the 5x SetFloat caller, draw init callers and upstream.
 critical=set(CORE)|set(LINKS)|callers|upowners
 globs=global_refs(m,off,funcs,critical,lookup)
 ptr_rows,ptr_cells=pointer_cells(m,secs)
 neighborhood=pointer_neighborhood(m,secs,ptr_rows,funcs)
 nearby_cells={int(x["cell_rva"],16):int(x["target_rva"],16) for x in neighborhood if x["target_rva"]}
 codeptr=selected_cell_xrefs(m,funcs,critical,lookup,nearby_cells)
 print("PHASE=PROPERTY_GLOBALS ROWS="+str(len(globs))+" POINTERS="+str(len(ptr_rows))+
  " POINTER_NEIGHBOR_CELLS="+str(len(neighborhood))+" SELECTED_CELL_XREFS="+str(len(codeptr)),flush=True)
 dis,ind=disasm_selected(m,funcs,selected,lookup)
 ctx=call_contexts(m,funcs,selected,lookup,direct+upstream)
 targets_out=[]
 for rv,role in FOCUS.items():
  targets_out.append({"target_rva":hex(rv),"role":role,"methods":mids(lookup,rv),
   "exact_pdata_start":str(rv in funcs).lower(),
   "direct_inbound":sum(1 for x in direct if int(x["target_rva"],16)==rv)})
 by={}
 for x in direct:by.setdefault(x["caller_rva"],set()).add(x["target_role"])
 shared=[{"caller_rva":k,"methods":mids(lookup,int(k,16)),"target_roles":";".join(sorted(v))}
  for k,v in by.items() if len(v)>1]
 wraprows=[x for x in direct if int(x["target_rva"],16) in WRAPPERS]
 setfloatcaller=[x for x in direct if int(x["target_rva"],16)==0x1c523f0]
 drawcaller=[x for x in direct if int(x["target_rva"],16) in {0x1ed7180,0x4486890,0x44879f0}]
 cullingcaller=[x for x in direct if int(x["target_rva"],16) in {0x1ed3660,0x1ed39f6,0x1ed3e2f,0x4511360,0x4511700}]
 summary=[
 "ANIIMO GA122 TARGETED CONFIG-TO-SHADER-TO-DRAW TRACE (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
 "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
 "FOCUS_TARGETS_FOUND="+str(len(targets)),"DIRECT_INBOUND_ROWS="+str(len(direct)),
 "DIRECT_CALLER_OWNERS="+str(len(callers)),"UPSTREAM_CALL_ROWS="+str(len(upstream)),
 "UPSTREAM_CALLER_OWNERS="+str(len(upowners)),"MULTI_TARGET_CALLERS="+str(len(shared)),
 "SETFLOAT_CALLER_INBOUND="+str(len(setfloatcaller)),
 "VEGETATION_MULTIDRAW_CALLER_INBOUND="+str(len([x for x in direct if int(x["target_rva"],16)==0x1edac00])),
 "INDIRECT_DRAW_WRAPPER_CALLERS="+str(len(drawcaller)),"VEGETATION_CULLING_CALLERS="+str(len(cullingcaller)),
 "GENERATION_AND_LINK_GLOBAL_REFERENCES="+str(len(globs)),
 "GLOBAL_REFS_TO_KNOWN_PROPERTY_TOKENS="+str(sum(1 for x in globs if x["property_token_name"])),
 "STATIC_UNITY_FUNCTION_POINTER_CELLS="+str(len(ptr_rows)),
 "FUNCTION_POINTER_NEIGHBOR_CELLS="+str(len(neighborhood)),
 "SELECTED_CODE_XREFS_TO_POINTER_CELLS="+str(len(codeptr)),
 "INDIRECT_CALL_OR_JUMP_SITES="+str(len(ind)),
 "SELECTED_OWNERS="+str(len(selected)),"SELECTED_CODE_BYTES="+str(codebytes),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
 "REPORT_FILES=11","GA122_TRACE_COMPLETE=True"]
 reportdefs=[
 ("00_focus_targets.csv",["target_rva","role","methods","exact_pdata_start","direct_inbound"],targets_out),
 ("01_direct_inbound.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],direct),
 ("02_upstream_callers.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],upstream),
 ("03_shared_callers.csv",["caller_rva","methods","target_roles"],shared),
 ("04_generation_global_references.csv",["function_rva","methods","site_rva","cell_rva","instruction","raw_qword","raw_dword","property_token_name","decoded_pointer_string"],globs),
 ("05_static_unity_function_pointers.csv",["section","cell_rva","target_rva","target_role"],ptr_rows),
 ("06_pointer_table_neighborhood.csv",["section","cell_rva","delta_from_known_pointer","raw_qword","target_rva","target_role","target_is_pdata_start"],neighborhood),
 ("07_code_xrefs_to_pointer_neighborhood.csv",["function_rva","methods","site_rva","cell_rva","target_rva","target_role","instruction"],codeptr),
 ("08_indirect_calls_jumps.csv",["function_rva","methods","site_rva","operand","kind","context"],ind)
 ]
 for n,fields,rows in reportdefs:csvout(out/n,fields,rows)
 (out/"09_selected_disasm_and_contexts.txt").write_text(dis+"\n===== CALL CONTEXTS =====\n"+ctx,encoding="utf-8")
 (out/"10_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== SETFLOAT FUNCTION INBOUND =====",flush=True)
 for x in setfloatcaller:print(",".join([x["caller_rva"],x["caller_methods"],x["call_site_rva"]]),flush=True)
 print("===== VEGETATION DRAW WRAPPER INBOUND =====",flush=True)
 for x in drawcaller:print(",".join([x["target_rva"],x["target_role"],x["caller_rva"],x["caller_methods"],x["call_site_rva"]]),flush=True)
 print("===== KNOWN PROPERTY TOKEN REFERENCES =====",flush=True)
 for x in globs:
  if x["property_token_name"]:print(",".join([x["function_rva"],x["site_rva"],x["cell_rva"],x["property_token_name"],x["raw_qword"]]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
