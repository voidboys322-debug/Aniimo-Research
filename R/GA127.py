#!/usr/bin/env python3
"""GA127: targeted static pointer and indirect-dispatch trace for the generator resource consumer."""
import argparse,csv,hashlib,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
TARGETS={
 0x17a7a00:"generation_initializer",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",
 0x17a8d70:"generation_data_cleanup",0x17a8e70:"generated_position_helper",
 0x17a9050:"generation_resource_helper",0x17a9120:"GrowDensity_route",
 0x17a93a0:"Blossom_route",0x39508c1:"resource_layout_consumer_candidate",
 0x42e7990:"resource_layout_candidate_42e7990",0x48410:"copy_layout_candidate_48410",
 0x2053860:"layout_candidate_2053860",0x23a4647:"layout_candidate_23a4647",
 0x23a4950:"layout_candidate_23a4950",0x23a8467:"layout_candidate_23a8467",
 0x23a8770:"layout_candidate_23a8770",0x32b8760:"layout_candidate_32b8760",
 0x32bfff0:"layout_candidate_32bfff0",0x3c944b0:"layout_candidate_3c944b0",
 0x1edac00:"VegetationMultiDraw_Init_native",
 0x1ed7180:"CaptureMultiDrawIndirectVegetation_A",
 0x4486890:"CaptureMultiDrawIndirectVegetation_B",
 0x44879f0:"CaptureMultiDrawIndirectVegetation_C",
 0x1ed3660:"VegetationCullingJob_A",0x4511360:"VegetationCullingJob_D",
 0x4511700:"VegetationCullingJob_E",
 0x445a5a0:"ComputeShader_DispatchIndirect_A",
 0x445a620:"ComputeShader_DispatchIndirectGraphicsBuffer_A",
 0x445b9f0:"ComputeShader_DispatchIndirect_B",
 0x445bb70:"ComputeShader_DispatchIndirect_C",
 0x445bce0:"ComputeShader_DispatchIndirectGraphicsBuffer_B",
 0x445be60:"ComputeShader_DispatchIndirectGraphicsBuffer_C",
 0x445a2a0:"ComputeShader_InternalSetBuffer_A",
 0x445b740:"ComputeShader_InternalSetBuffer_B"
}
WATCH_SLOTS={0xc0,0xc8,0xd0,0xd8,0xe0,0xe8,0xf0,0xf8,
 0x100,0x108,0x110,0x118,0x120,0x128,0x130,0x138,0x140,0x148,0x150,0x158,0x160}
FOCUS_FUNCTIONS={0x17a80b0,0x17a8260,0x17a8c10,0x17a8d70,0x17a8e70,0x17a9050,0x17a9120,0x17a93a0,0x39508c1}
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mids(lookup,st):return ",".join(map(str,lookup.get(st,[])))
def scan_data(m,secs,funcs):
 rows=[];cells={};near=[];seen=set()
 for s in secs:
  if s["name"] not in (".data",".rdata"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   q=struct.unpack_from("<Q",m,p)[0]
   tr=q-BASE if BASE<=q<BASE+0x80000000 else -1
   if tr in TARGETS:
    cell=s["va"]+p-s["raw"];cells[cell]=tr
    rows.append({"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(tr),
      "target_role":TARGETS[tr],"function_size":funcs[tr][0]-tr if tr in funcs else 0})
    for qp in range(max(s["raw"],p-0x80),min(len(m),s["raw"]+s["rs"],p+0x88),8):
     c=s["va"]+qp-s["raw"]
     if c in seen:continue
     seen.add(c);v=struct.unpack_from("<Q",m,qp)[0]
     vr=v-BASE if BASE<=v<BASE+0x80000000 else -1
     if vr in funcs:
      near.append({"section":s["name"],"cell_rva":hex(c),
       "delta_from_target_cell":c-cell,"target_cell_rva":hex(cell),
       "value_rva":hex(vr),"value_role":TARGETS.get(vr,""),
       "is_target":str(vr in TARGETS).lower()})
 return rows,near,cells
def scan_part(args):
 m,part,lookup,pointer_cells=args
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 direct=[];xrefs=[];slots=[]
 for st,en,fo in part:
  ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  methods=mids(lookup,st)
  for i,z in enumerate(ins):
   if (z.group(CS_GRP_CALL) or z.group(CS_GRP_JUMP)) and z.operands and z.operands[0].type==X86_OP_IMM:
    tr=z.operands[0].imm-BASE
    if tr in TARGETS:
     direct.append({"caller_rva":hex(st),"caller_methods":methods,
      "site_rva":hex(z.address-BASE),"target_rva":hex(tr),
      "target_role":TARGETS[tr],"kind":"call" if z.group(CS_GRP_CALL) else "jump",
      "instruction":z.mnemonic+" "+z.op_str})
   for op in z.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=z.address+z.size+op.mem.disp-BASE
     if cell in pointer_cells:
      target=pointer_cells[cell]
      reg="";dispatch=""
      if z.mnemonic.lower()=="mov" and z.operands and z.operands[0].type==X86_OP_REG:
       reg=z.reg_name(z.operands[0].reg)
       for q in ins[i+1:min(i+7,len(ins))]:
        if q.mnemonic.lower() not in ("call","jmp") or not q.operands:continue
        if q.operands[0].type==X86_OP_REG and q.reg_name(q.operands[0].reg)==reg:
         dispatch=hex(q.address-BASE);break
      xrefs.append({"function_rva":hex(st),"methods":methods,
       "site_rva":hex(z.address-BASE),"cell_rva":hex(cell),
       "target_rva":hex(target),"target_role":TARGETS[target],
       "loaded_register":reg,"indirect_dispatch_site":dispatch,
       "instruction":z.mnemonic+" "+z.op_str})
   # Also catch a function address materialized directly as an immediate,
   # then invoked through the destination register.
   if z.mnemonic.lower() in ("mov","movabs") and len(z.operands)>=2 and z.operands[0].type==X86_OP_REG and z.operands[1].type==X86_OP_IMM:
    tr=z.operands[1].imm-BASE
    if tr in TARGETS:
     reg=z.reg_name(z.operands[0].reg);dispatch=""
     for q in ins[i+1:min(i+7,len(ins))]:
      if q.mnemonic.lower() not in ("call","jmp") or not q.operands:continue
      if q.operands[0].type==X86_OP_REG and q.reg_name(q.operands[0].reg)==reg:
       dispatch=hex(q.address-BASE);break
     xrefs.append({"function_rva":hex(st),"methods":methods,
      "site_rva":hex(z.address-BASE),"cell_rva":"IMMEDIATE",
      "target_rva":hex(tr),"target_role":TARGETS[tr],
      "loaded_register":reg,"indirect_dispatch_site":dispatch,
      "instruction":z.mnemonic+" "+z.op_str})
   if z.mnemonic.lower()!="mov" or len(z.operands)<2:continue
   dst,src=z.operands[0],z.operands[1]
   if dst.type!=X86_OP_REG or src.type!=X86_OP_MEM or src.mem.disp not in WATCH_SLOTS or src.mem.index:continue
   reg=z.reg_name(dst.reg);slot=src.mem.disp
   for q in ins[i+1:min(i+7,len(ins))]:
    if q.mnemonic.lower() not in ("call","jmp") or not q.operands:continue
    if q.operands[0].type==X86_OP_REG and q.reg_name(q.operands[0].reg)==reg:
     slots.append({"function_rva":hex(st),"methods":methods,
      "load_site_rva":hex(z.address-BASE),"dispatch_site_rva":hex(q.address-BASE),
      "slot":hex(slot),"register":reg,
      "load_instruction":z.mnemonic+" "+z.op_str,
      "dispatch_instruction":q.mnemonic+" "+q.op_str,
      "context":" | ".join("%08X %s %s"%(v.address-BASE,v.mnemonic,v.op_str) for v in ins[max(0,i-3):min(len(ins),i+4)])})
     break
 return direct,xrefs,slots
def disasm(m,funcs,selected,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);out=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  out.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(en-st))
  for z in md.disasm(m[fo:fo+en-st],BASE+st):out.append("%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return "\n".join(out)+"\n"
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
 missing=[hex(x) for x in TARGETS if x not in funcs]
 if missing:raise SystemExit("TARGETS_NOT_PDATA_STARTS="+",".join(missing))
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" TARGETS="+str(len(TARGETS)),flush=True)
 ptr_rows,near_rows,ptr_cells=scan_data(m,secs,funcs)
 print("PHASE=DATA_POINTER_SCAN TARGET_POINTER_CELLS="+str(len(ptr_rows))+" NEIGHBOR_FUNCTION_POINTERS="+str(len(near_rows)),flush=True)
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 chunk=(len(entries)+a.workers-1)//a.workers
 parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 direct=[];xrefs=[];slots=[];t=time.monotonic()
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  fut=[ex.submit(scan_part,(m,p,lookup,ptr_cells)) for p in parts]
  for done,fu in enumerate(as_completed(fut),1):
   d,x,v=fu.result();direct.extend(d);xrefs.extend(x);slots.extend(v)
   print("PHASE=ALL_CODE_SCAN "+str(done)+"/"+str(len(fut))+" DIRECT="+str(len(direct))+" PTR_XREF="+str(len(xrefs))+" VIRTUAL="+str(len(slots)),flush=True)
 print("PHASE=ALL_CODE_COMPLETE ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)
 def uniq(rows,keys):
  seen={}
  for x in rows:seen[tuple(x[k] for k in keys)]=x
  return sorted(seen.values(),key=lambda x:(int(x.get("function_rva",x.get("caller_rva","0")),16),int(x.get("site_rva",x.get("load_site_rva","0")),16)))
 direct=uniq(direct,["caller_rva","site_rva","target_rva"])
 xrefs=uniq(xrefs,["function_rva","site_rva","cell_rva"])
 slots=uniq(slots,["function_rva","dispatch_site_rva","slot"])
 selected=set(TARGETS)
 selected|={int(x["caller_rva"],16) for x in direct}
 selected|={int(x["function_rva"],16) for x in xrefs}
 # Include caller functions which use vtable slots matching those used by target consumer.
 candidate_slots={int(x["slot"],16) for x in slots if int(x["function_rva"],16) in {0x39508c1,0x17a9120,0x17a93a0}}
 relevant_slots=[x for x in slots if int(x["slot"],16) in candidate_slots and
   (int(x["function_rva"],16) in FOCUS_FUNCTIONS or int(x["function_rva"],16) in selected)]
 selected|={int(x["function_rva"],16) for x in relevant_slots}
 selected={x for x in selected if x in funcs}
 budget=8_000_000;chosen=[]
 for st in sorted(selected,key=lambda x:(0 if x in TARGETS else 1,x)):
  n=funcs[st][0]-st
  if n<=budget:chosen.append(st);budget-=n
 # Candidate field access context only, to avoid redoing generic full field scan.
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;fieldrows=[]
 for st in sorted(set(TARGETS)|{0x39508c1,0x42e7990,0x48410,0x2053860,0x23a4647,0x23a4950,0x23a8467,0x23a8770,0x32b8760,0x32bfff0,0x3c944b0}):
  en,fo=funcs[st]
  for z in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in z.operands:
    if op.type!=X86_OP_MEM or op.mem.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or op.mem.index or op.mem.disp not in (0x30,0x148):continue
    fieldrows.append({"function_rva":hex(st),"methods":mids(lookup,st),
     "site_rva":hex(z.address-BASE),"base_register":z.reg_name(op.mem.base),
     "offset":hex(op.mem.disp),"operand_size":op.size,"instruction":z.mnemonic+" "+z.op_str})
 methodrows=[]
 for idx in range(19520,19621):
  if idx in byidx:
   rv=byidx[idx];methodrows.append({"method_index":idx,"function_rva":hex(rv),
    "target_role":TARGETS.get(rv,""),"pointer_cell_rva":hex(sm["array_rva"]+idx*8)})
 chosen_dis=disasm(m,funcs,set(chosen),lookup)
 summary=[
  "ANIIMO GA127 TARGETED STATIC FUNCTION POINTER / INDIRECT DISPATCH TRACE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "TARGET_FUNCTIONS="+str(len(TARGETS)),"DATA_POINTER_CELLS_TO_TARGETS="+str(len(ptr_rows)),
  "POINTER_NEIGHBOR_FUNCTION_POINTERS="+str(len(near_rows)),
  "ALL_CODE_RIP_XREFS_TO_TARGET_POINTER_CELLS="+str(len(xrefs)),
  "ALL_CODE_DIRECT_CALL_OR_JUMP_EDGES_TO_TARGETS="+str(len(direct)),
  "ALL_CODE_VIRTUAL_SLOT_CALL_SHAPES="+str(len(slots)),
  "RELEVANT_SHARED_VIRTUAL_SLOT_CALLS="+str(len(relevant_slots)),
  "SELECTED_FUNCTIONS_DISASSEMBLED="+str(len(chosen)),
  "CANDIDATE_FIELD_ACCESS_ROWS="+str(len(fieldrows)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=9","GA127_TRACE_COMPLETE=True"]
 reports=[
  ("00_summary.txt",None,summary),
  ("01_target_pointer_cells.csv",["section","cell_rva","target_rva","target_role","function_size"],ptr_rows),
  ("02_pointer_neighborhood.csv",["section","cell_rva","delta_from_target_cell","target_cell_rva","value_rva","value_role","is_target"],near_rows),
  ("03_code_pointer_xrefs.csv",["function_rva","methods","site_rva","cell_rva","target_rva","target_role","loaded_register","indirect_dispatch_site","instruction"],xrefs),
  ("04_direct_edges.csv",["caller_rva","caller_methods","site_rva","target_rva","target_role","kind","instruction"],direct),
  ("05_indirect_slot_calls.csv",["function_rva","methods","load_site_rva","dispatch_site_rva","slot","register","load_instruction","dispatch_instruction","context"],slots),
  ("07_candidate_field_accesses.csv",["function_rva","methods","site_rva","base_register","offset","operand_size","instruction"],fieldrows),
  ("08_method_window.csv",["method_index","function_rva","target_role","pointer_cell_rva"],methodrows)]
 for n,fields,rows in reports:
  if fields is None:(out/n).write_text("\n".join(rows)+"\n",encoding="utf-8")
  else:csvout(out/n,fields,rows)
 (out/"06_selected_disassembly.txt").write_text(chosen_dis,encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== TARGET POINTER CELLS =====",flush=True)
 for x in ptr_rows:print(x["cell_rva"]+","+x["target_rva"]+","+x["target_role"],flush=True)
 print("===== CODE XREFS TO TARGET POINTER CELLS =====",flush=True)
 for x in xrefs:print(x["function_rva"]+","+x["site_rva"]+","+x["cell_rva"]+","+x["target_rva"]+","+x["target_role"]+","+x["indirect_dispatch_site"],flush=True)
 print("===== DIRECT INBOUND EDGES =====",flush=True)
 for x in direct:print(x["caller_rva"]+","+x["site_rva"]+","+x["target_rva"]+","+x["target_role"]+","+x["kind"],flush=True)
 print("===== SHARED SLOT CALL SHAPES FOR 0x100/0x108 ETC =====",flush=True)
 for x in relevant_slots[:400]:print(x["function_rva"]+","+x["methods"]+","+x["slot"]+","+x["load_site_rva"]+","+x["dispatch_site_rva"],flush=True)
 m.close();f.close()
if __name__=="__main__":main()
