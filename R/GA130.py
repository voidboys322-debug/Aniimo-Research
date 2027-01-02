#!/usr/bin/env python3
"""GA130: generator/resource/consumer object identity and typed argument lineage."""
import argparse,csv,hashlib,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"

FOCUS={
 0x17a7a00:"generation_initializer_candidate",
 0x17a7da0:"generation_position_list_helper",
 0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",
 0x17a82e0:"voxel_builder",
 0x17a8750:"spatial_sampler",
 0x17a8c10:"generation_gate",
 0x17a8d70:"generation_resource_helper",
 0x17a8e70:"generated_position_helper",
 0x17a9050:"generation_resource_lookup",
 0x17a9120:"GrowDensity_route",
 0x17a93a0:"Blossom_route",
 0x3950890:"consumer_entry_candidate",
 0x39508c1:"consumer_body_candidate",
 0x394f958:"consumer_caller_A",
 0x395340c:"consumer_caller_B",
 0x3957890:"consumer_caller_C",
 0x1edac00:"VegetationMultiDraw_Init",
 0x1ed7180:"CaptureMultiDrawIndirectVegetation",
 0x1ed3660:"VegetationCullingJob",
 0x1edf500:"render_object_pair_cleanup"
}
WATCH={0x30:4,0x3c:4,0x50:8,0x140:8,0x148:8}
GEN_LO,GEN_HI=19530,19620
VOLATILE=("rax","rcx","rdx","r8","r9","r10","r11")

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def mids(lookup,st):
 return ",".join(map(str,lookup.get(st,[])))

def field_scan_part(args):
 m,part,lookup=args
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 accesses=[];groups=[]
 for st,en,fo in part:
  methods=mids(lookup,st);local={}
  insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
  for ins in insns:
   for op in ins.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in WATCH:continue
    if op.size!=WATCH[me.disp]:continue
    br=ins.reg_name(me.base);ac=g.access(op,ins)
    row={"function_rva":hex(st),"methods":methods,"site_rva":hex(ins.address-BASE),
      "base_register":br,"offset":hex(me.disp),"size":op.size,"access":ac,
      "instruction":ins.mnemonic+" "+ins.op_str}
    accesses.append(row);local.setdefault(br,{}).setdefault(me.disp,[]).append(row)
  for br,ofs in local.items():
   def cnt(off,kind):
    return sum(1 for x in ofs.get(off,[]) if x["access"] in (kind,"RW"))
   r30,w30=cnt(0x30,"R"),cnt(0x30,"W")
   r3c,w3c=cnt(0x3c,"R"),cnt(0x3c,"W")
   r50,w50=cnt(0x50,"R"),cnt(0x50,"W")
   r140,w140=cnt(0x140,"R"),cnt(0x140,"W")
   r148,w148=cnt(0x148,"R"),cnt(0x148,"W")
   pair_read=r140>0 and r148>0
   pair_write=w140>0 and w148>0
   amount_pair=(0x30 in ofs and 0x3c in ofs)
   resource_link=(0x50 in ofs)
   method_ids=lookup.get(st,[])
   gen_method=any(GEN_LO<=x<=GEN_HI for x in method_ids)
   store_indices=[]
   for i,ins in enumerate(insns):
    for op in ins.operands:
     if op.type==X86_OP_MEM and op.mem.base not in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) and not op.mem.index and op.mem.disp in (0x50,0x140,0x148) and op.size==8 and ins.reg_name(op.mem.base)==br and g.access(op,ins) in ("W","RW"):
      store_indices.append(i)
   barrier_indices=set()
   for i in store_indices:
    for j in range(i+1,min(len(insns),i+10)):
     if insns[j].mnemonic.lower().endswith("or") and 0xf0 in insns[j].prefix:
      barrier_indices.add(j);break
   gc_barriers=len(barrier_indices)
   score=(12 if pair_write else 0)+(7 if pair_read else 0)+(4 if amount_pair else 0)+(3 if resource_link else 0)+(5 if gen_method else 0)+(min(gc_barriers,4))
   groups.append({"function_rva":hex(st),"methods":methods,"base_register":br,
    "offsets":",".join(hex(x) for x in sorted(ofs)),
    "r30":r30,"w30":w30,"r3c":r3c,"w3c":w3c,"r50":r50,"w50":w50,
    "r140_qword":r140,"w140_qword":w140,"r148_qword":r148,"w148_qword":w148,
    "pair_read":str(pair_read).lower(),"pair_write":str(pair_write).lower(),
    "amount_pair":str(amount_pair).lower(),"resource_link":str(resource_link).lower(),
    "generator_method":str(gen_method).lower(),"gc_barrier_count":gc_barriers,"score":score})
 return accesses,groups

def call_arg_rows(m,funcs,edges,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 bycaller={}
 for e in edges:bycaller.setdefault(int(e["caller_rva"],16),[]).append(e)
 rows=[];contexts=[]
 for st,targets in sorted(bycaller.items()):
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  regs={"rcx":"arg0","rdx":"arg1","r8":"arg2","r9":"arg3"}
  for i,z in enumerate(ins):
   if z.group(CS_GRP_CALL) and z.operands and z.operands[0].type==X86_OP_IMM:
    tr=z.operands[0].imm-BASE
    matches=[e for e in targets if int(e["target_rva"],16)==tr and int(e["call_site_rva"],16)==z.address-BASE]
    for e in matches:
     rows.append({"target_rva":hex(tr),"target_role":FOCUS.get(tr,"typed_pair_writer"),
      "caller_rva":hex(st),"caller_methods":mids(lookup,st),"call_site_rva":hex(z.address-BASE),
      "arg0_origin":regs.get("rcx","?"),"arg1_origin":regs.get("rdx","?"),
      "arg2_origin":regs.get("r8","?"),"arg3_origin":regs.get("r9","?"),
      "arg0_register":"rcx","arg1_register":"rdx","arg2_register":"r8","arg3_register":"r9"})
     contexts.append({"function_rva":hex(st),"call_site_rva":hex(z.address-BASE),
      "target_rva":hex(tr),"context":" | ".join("%08X %s %s"%(x.address-BASE,x.mnemonic,x.op_str) for x in ins[max(0,i-6):min(len(ins),i+4)])})
    for r in VOLATILE:regs.pop(r,None)
    regs["rax"]="return@"+hex(z.address-BASE)
    continue
   if not z.operands or z.operands[0].type!=X86_OP_REG:continue
   dst=z.reg_name(z.operands[0].reg);origin=None;mn=z.mnemonic.lower()
   if mn=="mov" and len(z.operands)>1:
    src=z.operands[1]
    if src.type==X86_OP_REG:origin=regs.get(z.reg_name(src.reg),"reg:"+z.reg_name(src.reg))
    elif src.type==X86_OP_MEM:
     b=z.reg_name(src.mem.base) if src.mem.base else "?"
     bo=regs.get(b,"?");origin="load("+bo+","+hex(src.mem.disp)+")"
    elif src.type==X86_OP_IMM:origin="imm:"+hex(src.imm & 0xffffffffffffffff)
   elif mn=="lea" and len(z.operands)>1 and z.operands[1].type==X86_OP_MEM:
    src=z.operands[1];b=z.reg_name(src.mem.base) if src.mem.base else "?"
    origin="addr("+regs.get(b,"?")+","+hex(src.mem.disp)+")"
   elif mn=="xor" and len(z.operands)>1 and z.operands[1].type==X86_OP_REG and z.operands[1].reg==z.operands[0].reg:
    origin="zero"
   if origin is not None:regs[dst]=origin
   else:regs.pop(dst,None)
 return rows,contexts

def disasm(m,funcs,selected,lookup,budget,max_functions):
 md=Cs(CS_ARCH_X86,CS_MODE_64);out=[];chosen=[];used=0
 for st in selected:
  if st not in funcs or st in chosen or len(chosen)>=max_functions:continue
  en,fo=funcs[st];size=en-st
  if size>budget-used:continue
  chosen.append(st);used+=size
  out.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(size))
  for z in md.disasm(m[fo:fo+size],BASE+st):
   out.append("%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return "\n".join(out)+"\n",chosen,used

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
 missing=[hex(x) for x in FOCUS if x not in funcs]
 if missing:raise SystemExit("FOCUS_TARGETS_NOT_PDATA="+",".join(missing))
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"]),flush=True)

 # Full-code type-constrained scan of the five relevant object offsets.
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 n=max(1,a.workers*2);chunk=(len(entries)+n-1)//n
 parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 access_rows=[];group_rows=[];t=time.monotonic()
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  fut=[ex.submit(field_scan_part,(m,p,lookup)) for p in parts]
  for done,fu in enumerate(as_completed(fut),1):
   x,y=fu.result();access_rows.extend(x);group_rows.extend(y)
   print("PHASE=OBJECT_FIELDS "+str(done)+"/"+str(len(fut))+" ACCESSES="+str(len(access_rows))+" GROUPS="+str(len(group_rows)),flush=True)
 print("PHASE=OBJECT_FIELDS_COMPLETE ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)

 def uniq(rows,keys):
  d={}
  for x in rows:d[tuple(x[k] for k in keys)]=x
  return sorted(d.values(),key=lambda x:(int(x.get("function_rva","0"),16),int(x.get("site_rva","0"),16)))
 access_rows=uniq(access_rows,["function_rva","site_rva","base_register","offset"])
 group_rows=uniq(group_rows,["function_rva","base_register"])
 pair_writers=[x for x in group_rows if x["pair_write"]=="true"]
 pair_readers=[x for x in group_rows if x["pair_read"]=="true"]
 gen_groups=[x for x in group_rows if x["generator_method"]=="true"]
 pair_writers.sort(key=lambda x:(-int(x["score"]),-int(x["w140_qword"])-int(x["w148_qword"]),int(x["function_rva"],16)))
 pair_readers.sort(key=lambda x:(-int(x["score"]),int(x["function_rva"],16)))
 gen_groups.sort(key=lambda x:(-int(x["score"]),int(x["function_rva"],16)))

 # Direct caller sweep across generator, consumer, renderer and all typed pair writers.
 candidate_targets={int(x["function_rva"],16) for x in pair_writers}
 candidate_targets|={int(x["function_rva"],16) for x in gen_groups}
 focus_targets=set(FOCUS)
 all_targets=focus_targets|candidate_targets
 edges=g.direct_calls(m,secs,off,funcs,starts,all_targets)
 writer_targets=set(x for x in candidate_targets)
 writer_edges=[x for x in edges if int(x["target_rva"],16) in writer_targets]
 callers=sorted({int(x["caller_rva"],16) for x in edges})
 print("PHASE=CALL_GRAPH TARGETS="+str(len(all_targets))+" EDGES="+str(len(edges))+" WRITER_EDGES="+str(len(writer_edges)),flush=True)

 # Recover approximate x64 register origins at each direct call site. This is linear
 # instruction-order analysis, not path-sensitive SSA; unknowns remain '?'.
 arg_rows,context_rows=call_arg_rows(m,funcs,edges,lookup)

 # Choose disassembly in priority order: generator family, consumer, render path,
 # pair writers with inbound callers, then high-scoring typed layout candidates.
 priority=[]
 priority.extend(sorted(FOCUS))
 priority.extend(byidx[i] for i in sorted(byidx) if GEN_LO<=i<=GEN_HI)
 priority.extend(int(x["function_rva"],16) for x in pair_writers)
 priority.extend(callers)
 priority.extend(int(x["function_rva"],16) for x in pair_readers[:80])
 seen=set();priority=[x for x in priority if not (x in seen or seen.add(x))]
 dis_text,chosen,used=disasm(m,funcs,priority,lookup,15_000_000,240)

 # Static direct pointers to the same target set.
 ptrmap={}
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  lo=((sec["raw"]+7)//8)*8;hi=min(len(m),sec["raw"]+sec["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0]
   if BASE<=v<BASE+0x80000000 and (v-BASE) in all_targets:
    rv=v-BASE;cell=sec["va"]+p-sec["raw"]
    ptrmap[(sec["name"],cell,rv)]={"section":sec["name"],"cell_rva":hex(cell),
      "target_rva":hex(rv),"target_role":FOCUS.get(rv,"typed_pair_writer")}
 pointer_rows=sorted(ptrmap.values(),key=lambda x:(x["section"],int(x["cell_rva"],16)))

 wanted=set(chosen)|set(callers)|all_targets
 method_rows=[]
 for idx,rv in sorted(byidx.items()):
  if rv in wanted or GEN_LO<=idx<=GEN_HI:
   method_rows.append({"method_index":idx,"method_token":hex(0x06000000|(idx+1)),
    "function_rva":hex(rv),"pointer_cell_rva":hex(sm["array_rva"]+idx*8),
    "in_generation_family":str(GEN_LO<=idx<=GEN_HI).lower()})

 summary=[
  "ANIIMO GA130 GENERATOR / RESOURCE / CONSUMER OBJECT IDENTITY AND TYPED ARGUMENT LINEAGE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "WATCHED_FIELD_ACCESS_ROWS="+str(len(access_rows)),"TYPED_OBJECT_GROUPS="+str(len(group_rows)),
  "PAIR_WRITER_GROUPS="+str(len(pair_writers)),"PAIR_READER_GROUPS="+str(len(pair_readers)),
  "GENERATION_FAMILY_GROUPS="+str(len(gen_groups)),
  "DIRECT_CALL_TARGETS="+str(len(all_targets)),"DIRECT_CALL_EDGES="+str(len(edges)),
  "PAIR_WRITER_INBOUND_EDGES="+str(len(writer_edges)),
  "CALL_ARGUMENT_ROWS="+str(len(arg_rows)),"CALL_CONTEXT_ROWS="+str(len(context_rows)),
  "STATIC_POINTER_CELLS="+str(len(pointer_rows)),
  "SELECTED_FUNCTIONS_DISASSEMBLED="+str(len(chosen)),"DISASSEMBLY_BYTES="+str(used),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=13","GA130_TRACE_COMPLETE=True"]

 csvout(out/"01_direct_edges.csv",["target_rva","caller_rva","call_site_rva","caller_size"],edges)
 csvout(out/"02_call_argument_lineage.csv",["target_rva","target_role","caller_rva","caller_methods","call_site_rva","arg0_origin","arg1_origin","arg2_origin","arg3_origin","arg0_register","arg1_register","arg2_register","arg3_register"],arg_rows)
 csvout(out/"03_typed_field_accesses.csv",["function_rva","methods","site_rva","base_register","offset","size","access","instruction"],access_rows)
 csvout(out/"04_typed_object_groups.csv",["function_rva","methods","base_register","offsets","r30","w30","r3c","w3c","r50","w50","r140_qword","w140_qword","r148_qword","w148_qword","pair_read","pair_write","amount_pair","resource_link","generator_method","gc_barrier_count","score"],group_rows)
 csvout(out/"05_pair_writer_candidates.csv",["function_rva","methods","base_register","offsets","r30","w30","r3c","w3c","r50","w50","r140_qword","w140_qword","r148_qword","w148_qword","pair_read","pair_write","amount_pair","resource_link","generator_method","gc_barrier_count","score"],pair_writers)
 csvout(out/"06_pair_writer_inbound.csv",["target_rva","caller_rva","call_site_rva","caller_size"],writer_edges)
 csvout(out/"07_call_contexts.txt",["function_rva","call_site_rva","target_rva","context"],context_rows)
 (out/"08_selected_disasm.txt").write_text(dis_text,encoding="utf-8")
 csvout(out/"09_static_pointer_cells.csv",["section","cell_rva","target_rva","target_role"],pointer_rows)
 csvout(out/"10_method_map.csv",["method_index","method_token","function_rva","pointer_cell_rva","in_generation_family"],method_rows)
 csvout(out/"11_generator_groups.csv",["function_rva","methods","base_register","offsets","r30","w30","r3c","w3c","r50","w50","r140_qword","w140_qword","r148_qword","w148_qword","pair_read","pair_write","amount_pair","resource_link","generator_method","gc_barrier_count","score"],gen_groups)
 (out/"00_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"12_notes.txt").write_text("\n".join([
  "GA130 STATIC ANALYSIS NOTES",
  "The scan compares +0x30/+0x3C as 4-byte fields and +0x50/+0x140/+0x148 as 8-byte fields.",
  "The generator family includes Script method indices 19530-19620. Its +0x50 pointer is tracked separately from the consumer's +0x140/+0x148 collections.",
  "Direct call argument origins are reconstructed with conservative linear register tracking. They are not path-sensitive SSA and do not prove runtime object identity.",
  "Pair writers are grouped by function and base register. A same-register pair can still reflect register reuse; callers, constructor patterns, and field semantics must corroborate it.",
  "GC write-barrier patterns are counted as context only. They do not identify the managed type.",
  "0x1EDF500 accesses and clears +0x140/+0x148 in the renderer path; this is cleanup evidence, not evidence of vegetation generation.",
  "No direct call edge does not exclude virtual/interface dispatch or function-pointer invocation.",
  "No process memory is accessed; no game files, metadata, UAB bundles, or installed files are modified."
 ])+"\n",encoding="utf-8")
 expected={"00_summary.txt","01_direct_edges.csv","02_call_argument_lineage.csv","03_typed_field_accesses.csv","04_typed_object_groups.csv","05_pair_writer_candidates.csv","06_pair_writer_inbound.csv","07_call_contexts.txt","08_selected_disasm.txt","09_static_pointer_cells.csv","10_method_map.csv","11_generator_groups.csv","12_notes.txt"}
 actual={p.name for p in out.iterdir() if p.is_file()}
 if actual!=expected:raise SystemExit("REPORT_SET_MISMATCH")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== GENERATOR GROUPS =====",flush=True)
 for x in gen_groups[:100]:
  print(",".join(map(str,[x["function_rva"],x["methods"],x["base_register"],x["offsets"],x["w50"],x["r30"],x["w30"],x["w3c"],x["score"]])),flush=True)
 print("===== TOP PAIR WRITERS =====",flush=True)
 for x in pair_writers[:100]:
  print(",".join(map(str,[x["function_rva"],x["methods"],x["base_register"],x["offsets"],x["w140_qword"],x["w148_qword"],x["r50"],x["w50"],x["score"]])),flush=True)
 print("===== CALL ARGUMENT LINEAGE =====",flush=True)
 for x in arg_rows[:240]:
  print(",".join(map(str,[x["target_rva"],x["target_role"],x["caller_rva"],x["call_site_rva"],x["arg0_origin"],x["arg1_origin"],x["arg2_origin"],x["arg3_origin"]])),flush=True)
 print("===== WRITER INBOUND =====",flush=True)
 for x in writer_edges[:160]:
  print(",".join(map(str,[x["target_rva"],x["caller_rva"],x["call_site_rva"],x["caller_size"]])),flush=True)
 m.close();f.close()

if __name__=="__main__":main()
