#!/usr/bin/env python3
"""GA123: all-code references to static function-pointer tables plus indirect virtual dispatch slots."""
import argparse,csv,hashlib,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
CORE={0x17a7a00,0x17a80b0,0x17a8260,0x17a82e0,0x17a8750,0x17a8c10,0x17a8e70,0x17a9120,0x17a93a0}
HELPERS={0x22d45b0,0x22d6e70,0x2d5b30,0x6594e0}
LINKS={0x1c523f0,0x1ee1cd9,0x1efb73d,0x1ed7180,0x4486890,0x44879f0,
 0x1ed3660,0x1ed39f6,0x1ed3e2f,0x4511360,0x4511700}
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
 0x1ee1cd9:"VegetationMultiDraw_Init_caller_A",0x1efb73d:"VegetationMultiDraw_Init_caller_B"}
FOCUS.update(WRAPPERS)
TOKEN_NAMES={
 0xa0011537:"_GrowGroupCount",0xa0011535:"_GrowDensity",0xa0011543:"_GrowRange",
 0xa00105b9:"_Blossom_GrowRange",0xa00105b7:"_Blossom_GrowGroupCount",
 0xa00126bd:"_Slope",0xa0012b77:"_Toe",0xa0012615:"_Shoulder",
 0xa0010539:"_BlackClip",0xa0012fe7:"_WhiteClip",
 0xa00126e1:"UNKNOWN_SetFloat_1",0xa0012b9b:"UNKNOWN_SetFloat_2",
 0xa0012639:"UNKNOWN_SetFloat_3",0xa001055d:"UNKNOWN_SetFloat_4",
 0xa001300b:"UNKNOWN_SetFloat_5",0xa0011715:"UNKNOWN_SetFloat_6",
 0xa0011dcd:"UNKNOWN_SetFloat_7"
}
VTABLE_SLOTS={0xc0,0xd0,0xe0,0xf0,0x100,0x110,0x120,0x130,0x140,0x150,0x160,0x170,0x180,0x190,0x1a0,0x1b0,0x1c0,0x1d0,0x1e0,0x1f0,0x2d0,0x2f0}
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
def scan_data_cells(m,secs,funcs):
 rows=[];cells={};rawhits=[]
 targets=set(FOCUS)
 for s in secs:
  if s["name"] not in (".data",".rdata"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   q=struct.unpack_from("<Q",m,p)[0]
   tr=q-BASE if BASE<=q<BASE+0x80000000 else -1
   if tr in targets and tr in funcs:
    cell=s["va"]+p-s["raw"];cells[cell]=tr
    row={"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(tr),
     "target_role":FOCUS.get(tr,""),"function_size":funcs[tr][0]-tr}
    rows.append(row)
    rawhits.append((s,p,cell,tr))
 return rows,cells,rawhits
def table_neighborhood(m,secs,funcs,rawhits):
 out=[];seen=set()
 for s,p,cell,tr in rawhits:
  lo=max(s["raw"],p-0x40);hi=min(len(m),s["raw"]+s["rs"],p+0x48)
  lo=(lo+7)&~7
  for qpos in range(lo,hi,8):
   c=s["va"]+qpos-s["raw"]
   if c in seen:continue
   seen.add(c);q=struct.unpack_from("<Q",m,qpos)[0]
   rv=q-BASE if BASE<=q<BASE+0x80000000 else -1
   out.append({"section":s["name"],"cell_rva":hex(c),"delta_from_target_cell":c-cell,
    "raw_qword":"0x%016x"%q,"target_rva":hex(rv) if rv>=0 else "",
    "target_role":FOCUS.get(rv,""),"target_is_pdata_start":str(rv in funcs).lower() if rv>=0 else ""})
 return sorted(out,key=lambda x:(x["section"],int(x["cell_rva"],16)))
def scan_token_cells(m,secs):
 rows=[]
 for s in secs:
  if s["name"] not in (".data",".rdata"):continue
  lo=s["raw"];hi=min(len(m),lo+s["rs"])-4
  for p in range((lo+3)&~3,hi,4):
   v=struct.unpack_from("<I",m,p)[0]
   if v in TOKEN_NAMES:
    rows.append({"section":s["name"],"cell_rva":hex(s["va"]+p-s["raw"]),
     "token":"0x%08x"%v,"property_name":TOKEN_NAMES[v]})
 return rows
def scan_chunk(args):
 m,part,cells,lookup=args
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 xrefs=[];vslots=[]
 for st,en,fo in part:
  ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  methods=mids(lookup,st)
  for i,z in enumerate(ins):
   # RIP-relative references to static function-pointer/table cells.
   for op in z.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=z.address+z.size+op.mem.disp-BASE
     if cell in cells:
      tr=cells[cell]
      xrefs.append({"function_rva":hex(st),"methods":methods,"site_rva":hex(z.address-BASE),
       "cell_rva":hex(cell),"target_rva":hex(tr),"target_role":FOCUS.get(tr,""),
       "instruction":z.mnemonic+" "+z.op_str})
   # Resolve common virtual-slot calls by pairing a loaded vtable slot with CALL reg.
   if not z.group(CS_GRP_CALL) or not z.operands or z.operands[0].type!=X86_OP_REG:continue
   reg=z.operands[0].reg
   match=None
   for prev in reversed(ins[max(0,i-6):i]):
    if len(prev.operands)<2 or prev.operands[0].type!=X86_OP_REG or prev.operands[0].reg!=reg:continue
    src=prev.operands[1]
    if src.type==X86_OP_MEM and src.mem.disp in VTABLE_SLOTS:
     match=prev;break
   if match is not None:
    vslots.append({"function_rva":hex(st),"methods":methods,"call_site_rva":hex(z.address-BASE),
     "slot_disp":hex(match.operands[1].mem.disp),"call_register":z.op_str,
     "load_site_rva":hex(match.address-BASE),
     "load_instruction":match.mnemonic+" "+match.op_str,
     "call_context":" | ".join("%08X %s %s"%(q.address-BASE,q.mnemonic,q.op_str) for q in ins[max(0,i-5):min(len(ins),i+2)])})
 return xrefs,vslots
def disasm_selected(m,funcs,selected,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  out.append("\n"+"="*84+"\nFUNCTION="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(en-st))
  for z in md.disasm(m[fo:fo+en-st],BASE+st):
   out.append("%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return "\n".join(out)+"\n"
def selected_globals(m,secs,off,funcs,selected,lookup):
 rows=[];md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    cell=ins.address+ins.size+op.mem.disp-BASE;co=off(cell)
    if co is None or co+8>len(m):continue
    q=struct.unpack_from("<Q",m,co)[0]
    tok=TOKEN_NAMES.get(q,"")
    rows.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(ins.address-BASE),
     "cell_rva":hex(cell),"instruction":ins.mnemonic+" "+ins.op_str,
     "raw_qword":"0x%016x"%q,"raw_dword":"0x%08x"%(q&0xffffffff),
     "property_name":tok})
 return rows
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=7);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" SCRIPT_OWNERS="+str(len(lookup)),flush=True)
 targets=set(FOCUS)
 direct=direct_rows(m,secs,off,funcs,starts,targets,lookup,"DIRECT_INBOUND")
 callers={int(x["caller_rva"],16) for x in direct}
 upstream=direct_rows(m,secs,off,funcs,starts,callers,lookup,"UPSTREAM_CALLER") if len(callers)<=1500 else []
 upowners={int(x["caller_rva"],16) for x in upstream}
 selected=set(CORE)|set(HELPERS)|set(LINKS)|callers|upowners
 selected={x for x in selected if x in funcs}
 if len(selected)>2500:raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>100_000_000:raise SystemExit("SELECTED_CODE_LIMIT="+str(codebytes))
 ptr_rows,ptr_cells,rawhits=scan_data_cells(m,secs,funcs)
 neigh=table_neighborhood(m,secs,funcs,rawhits)
 neigh_cells={int(x["cell_rva"],16):int(x["target_rva"],16) for x in neigh if x["target_rva"]}
 token_rows=scan_token_cells(m,secs)
 print("PHASE=TABLES TARGET_POINTER_CELLS="+str(len(ptr_rows))+" NEIGHBOR_CELLS="+str(len(neigh))+
  " PROPERTY_TOKEN_CELLS="+str(len(token_rows)),flush=True)
 # Search the complete PDATA population, not only the selected call graph.
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 chunk=(len(entries)+a.workers-1)//a.workers
 parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 t=time.monotonic();allx=[];allv=[]
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  futures=[ex.submit(scan_chunk,(m,p,neigh_cells,lookup)) for p in parts]
  for done,fu in enumerate(as_completed(futures),1):
   x,v=fu.result();allx.extend(x);allv.extend(v)
   print("PHASE=ALL_CODE_PROGRESS "+str(done)+"/"+str(len(futures))+
    " CELL_XREFS="+str(len(allx))+" VIRTUAL_CALLS="+str(len(allv)),flush=True)
 print("PHASE=ALL_CODE_COMPLETE CELL_XREFS="+str(len(allx))+
  " VIRTUAL_CALLS="+str(len(allv))+" ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)
 # Checkpoint the expensive phase immediately.
 csvout(out/"05_all_code_cell_xrefs.csv",["function_rva","methods","site_rva","cell_rva","target_rva","target_role","instruction"],allx)
 csvout(out/"06_all_code_virtual_slot_calls.csv",["function_rva","methods","call_site_rva","slot_disp","call_register","load_site_rva","load_instruction","call_context"],allv)
 selected|={int(x["function_rva"],16) for x in allx}
 selected|={int(x["function_rva"],16) for x in allv if int(x["function_rva"],16) in CORE|LINKS|callers|upowners}
 globs=selected_globals(m,secs,off,funcs,selected,lookup)
 dis=disasm_selected(m,funcs,selected,lookup)
 targetrows=[]
 for rv,role in FOCUS.items():
  targetrows.append({"target_rva":hex(rv),"role":role,"methods":mids(lookup,rv),
   "exact_pdata_start":str(rv in funcs).lower(),
   "direct_inbound":sum(1 for x in direct if int(x["target_rva"],16)==rv),
   "static_pointer_cells":sum(1 for x in ptr_rows if int(x["target_rva"],16)==rv)})
 by={}
 for x in direct:by.setdefault(x["caller_rva"],set()).add(x["target_role"])
 shared=[{"caller_rva":k,"methods":mids(lookup,int(k,16)),"target_roles":";".join(sorted(v))}
  for k,v in by.items() if len(v)>1]
 slot_counts={}
 for x in allv:slot_counts[x["slot_disp"]]=slot_counts.get(x["slot_disp"],0)+1
 summary=[
 "ANIIMO GA123 ALL-CODE FUNCTION POINTER AND VIRTUAL DISPATCH TRACE (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
 "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
 "FOCUS_TARGETS="+str(len(FOCUS)),"DIRECT_INBOUND_ROWS="+str(len(direct)),
 "DIRECT_CALLER_OWNERS="+str(len(callers)),"UPSTREAM_CALL_ROWS="+str(len(upstream)),
 "UPSTREAM_CALLER_OWNERS="+str(len(upowners)),"MULTI_TARGET_CALLERS="+str(len(shared)),
 "STATIC_POINTER_CELLS_TO_FOCUS="+str(len(ptr_rows)),
 "POINTER_NEIGHBOR_CELLS="+str(len(neigh)),
 "ALL_CODE_RIP_XREFS_TO_POINTER_NEIGHBOR_CELLS="+str(len(allx)),
 "ALL_CODE_INDIRECT_CALLS_MATCHING_VTABLE_SLOTS="+str(len(allv)),
 "VIRTUAL_SLOT_COUNTS="+",".join(k+":"+str(v) for k,v in sorted(slot_counts.items())),
 "PROPERTY_TOKEN_DATA_OCCURRENCES="+str(len(token_rows)),
 "SELECTED_GLOBAL_REFERENCES="+str(len(globs)),
 "SELECTED_OWNERS="+str(len(selected)),"SELECTED_CODE_BYTES="+str(codebytes),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
 "REPORT_FILES=11","GA123_TRACE_COMPLETE=True"]
 reports=[
 ("00_focus_targets.csv",["target_rva","role","methods","exact_pdata_start","direct_inbound","static_pointer_cells"],targetrows),
 ("01_direct_inbound.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],direct),
 ("02_upstream_callers.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],upstream),
 ("03_shared_callers.csv",["caller_rva","methods","target_roles"],shared),
 ("04_static_function_pointer_cells.csv",["section","cell_rva","target_rva","target_role","function_size"],ptr_rows),
 ("07_pointer_table_neighborhood.csv",["section","cell_rva","delta_from_target_cell","raw_qword","target_rva","target_role","target_is_pdata_start"],neigh),
 ("08_property_token_data_occurrences.csv",["section","cell_rva","token","property_name"],token_rows),
 ("09_selected_global_references.csv",["function_rva","methods","site_rva","cell_rva","instruction","raw_qword","raw_dword","property_name"],globs)
 ]
 for n,fields,rows in reports:csvout(out/n,fields,rows)
 (out/"10_selected_disassembly.txt").write_text(dis,encoding="utf-8")
 (out/"10_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== POINTERS TO KEY FUNCTIONS =====",flush=True)
 for x in ptr_rows:
  if int(x["target_rva"],16) in {0x1c523f0,0x1ee1cd9,0x1efb73d,0x1ed7180,0x4486890,0x44879f0,0x1edac00,0x17a7a00,0x17a9120,0x17a93a0}:
   print(",".join([x["cell_rva"],x["target_rva"],x["target_role"]]),flush=True)
 print("===== ALL-CODE XREFS TO KEY TABLE CELLS =====",flush=True)
 for x in allx[:240]:
  if int(x["target_rva"],16) in {0x1c523f0,0x1ee1cd9,0x1efb73d,0x1ed7180,0x4486890,0x44879f0,0x1edac00}:
   print(",".join([x["function_rva"],x["site_rva"],x["cell_rva"],x["target_rva"],x["target_role"]]),flush=True)
 print("===== VIRTUAL SLOT COUNTS =====",flush=True)
 for k,v in sorted(slot_counts.items()):print(k+","+str(v),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
