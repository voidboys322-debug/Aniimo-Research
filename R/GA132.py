#!/usr/bin/env python3
"""GA132: trace ownership and object handoff around GA131 +0x50 writer."""
import argparse,csv,struct,time
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
IDX_LO,IDX_HI=19530,19770
FOCUS_INDEXES={19569,19570,19571,19572,19573,19574,19671,19674,19677,19678,19700,19701,19711,19733,19739,19741,19744,19749,19753,19755}
KEY_RVAS={
 0x17a8c10:"generator_19569_gate",0x17a8d70:"generator_19570_reset",
 0x17a8e70:"generator_19571_positions",0x17a9050:"generator_19572_resource",
 0x17a9120:"generator_19573_grow_density",0x17a93a0:"generator_19574_blossom",
 0x17b32a0:"candidate_19671_plus50_check",0x17b35b0:"candidate_19674_dispatch",
 0x17b3700:"candidate_19677_plus50_writer",0x17b3be0:"candidate_19678",
 0x17b4ee0:"candidate_19700_plus78_check",0x17b4fb0:"candidate_19701_numeric_plus50",
 0x17b67d0:"candidate_19711",0x17b79f0:"candidate_19733",
 0x17b7d40:"candidate_19739",0x17b8000:"candidate_19741",
 0x17b8650:"candidate_19744",0x17b8fc0:"candidate_19749",
 0x17b99e0:"candidate_19753",0x17b9bc0:"candidate_19755",
 0x56dd20:"allocator_or_factory_56dd20",0x2ed0:"constructor_or_helper_2ed0"
}
WATCH={0x18:4,0x20:4,0x24:4,0x28:4,0x30:4,0x34:4,0x38:4,0x3c:4,
 0x40:8,0x48:4,0x50:8,0x54:4,0x58:8,0x5c:4,0x60:8,0x64:4,0x68:8,
 0x70:8,0x78:8,0x80:8,0xb8:8,0xc0:4,0x140:8,0x148:8}
VOL=("rax","rcx","rdx","r8","r9","r10","r11")
ALIAS={"eax":"rax","ax":"rax","al":"rax","ah":"rax","ecx":"rcx","cx":"rcx","cl":"rcx",
 "edx":"rdx","dx":"rdx","dl":"rdx","ebx":"rbx","bx":"rbx","bl":"rbx",
 "esi":"rsi","si":"rsi","edi":"rdi","di":"rdi","ebp":"rbp","bp":"rbp",
 "esp":"rsp","sp":"rsp","r8d":"r8","r8w":"r8","r8b":"r8","r9d":"r9","r9w":"r9","r9b":"r9",
 "r10d":"r10","r10w":"r10","r10b":"r10","r11d":"r11","r11w":"r11","r11b":"r11",
 "r12d":"r12","r12w":"r12","r12b":"r12","r13d":"r13","r13w":"r13","r13b":"r13",
 "r14d":"r14","r14w":"r14","r14b":"r14","r15d":"r15","r15w":"r15","r15b":"r15"}
def canon(x): return ALIAS.get(x,x)
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mids(lookup,st): return ",".join(map(str,lookup.get(st,[])))
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=g.sha(dll),g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 byrv={rv:idxs for rv,idxs in lookup.items()}
 index_to_rva={i:rv for i,rv in byidx.items()}
 missing=sorted(i for i in FOCUS_INDEXES if i not in index_to_rva)
 if missing:print("FOCUS_METHOD_INDEX_UNMAPPED="+",".join(map(str,missing)),flush=True)
 neighborhood={rv for i,rv in byidx.items() if IDX_LO<=i<=IDX_HI}
 focus={index_to_rva[i] for i in FOCUS_INDEXES if i in index_to_rva}
 helper={x for x in (0x56dd20,0x2ed0,0x29686c0,0x296f2b0,0x2c79300,0x2d5b30,0x22d34b0,0x22d45b0,0x22d6e70) if x in funcs}
 helper_owners={g.owner(x,funcs,starts) for x in helper}
 helper_owners.discard(None)
 targets=set(neighborhood)|focus|helper|helper_owners
 if len(targets)>700:raise SystemExit("TARGET_LIMIT="+str(len(targets)))
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" NEIGHBOR_METHODS="+str(len(neighborhood))+" FOCUS_METHODS="+str(len(focus)),flush=True)

 # One full-code caller sweep, restricted to the neighborhood and key generator helpers.
 t=time.monotonic()
 edges=g.direct_calls(m,secs,off,funcs,starts,targets)
 target_focus={index_to_rva[i] for i in FOCUS_INDEXES if i in index_to_rva}
 focus_edges=[x for x in edges if int(x["target_rva"],16) in target_focus]
 inbound_callers={int(x["caller_rva"],16) for x in focus_edges}
 print("PHASE=CALLERS TARGETS="+str(len(targets))+" EDGES="+str(len(edges))+" FOCUS_INBOUND="+str(len(focus_edges))+" ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)

 # Resolve out-of-range direct branch targets from core methods, especially method 19671's cold tail.
 pre_branch_owners=set()
 md_pre=Cs(CS_ARCH_X86,CS_MODE_64);md_pre.detail=True
 for st in focus:
  en,fo=funcs[st]
  for z in md_pre.disasm(m[fo:fo+en-st],BASE+st):
   if not z.group(CS_GRP_JUMP) or not z.operands or z.operands[0].type!=X86_OP_IMM:continue
   va=z.operands[0].imm
   if BASE<=va<BASE+0x80000000:
    ow=g.owner(va-BASE,funcs,starts)
    if ow is not None and ow not in targets:pre_branch_owners.add(ow)
 # Include exact direct callers and split cold-code owners of focus functions.
 selected=set(targets)|inbound_callers|pre_branch_owners
 if len(selected)>850:raise SystemExit("SELECTED_FUNCTION_LIMIT="+str(len(selected)))
 branch_owner_rows=[];call_rows=[];indirect_rows=[];arg_rows=[];field_rows=[];write_rows=[];store_rows=[];contexts=[]
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dis=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));mi=lookup.get(st,[])
  dis.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+",".join(map(str,mi))+" ROLE="+KEY_RVAS.get(st,"neighborhood_or_inbound_caller")+" SIZE="+str(en-st))
  regs={"rcx":"arg0_this","rdx":"arg1","r8":"arg2","r9":"arg3"}
  for i,z in enumerate(ins):
   addr=z.address-BASE
   dis.append("%08X %-8s %s"%(addr,z.mnemonic,z.op_str))
   # typed object field observations
   for oi,op in enumerate(z.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in WATCH:continue
    br=canon(z.reg_name(me.base));bor=regs.get(br,"reg:"+br);ac=g.access(op,z)
    src=""
    if ac in ("W","RW"):
     other=next((q for j,q in enumerate(z.operands) if j!=oi and q.type==X86_OP_REG),None)
     if other is not None:
      sr=canon(z.reg_name(other.reg));src=regs.get(sr,"reg:"+sr)
     elif len(z.operands)>1 and z.operands[1].type==X86_OP_IMM:src="imm:"+hex(z.operands[1].imm & 0xffffffffffffffff)
     row={"function_rva":hex(st),"methods":",".join(map(str,mi)),"site_rva":hex(addr),
       "base_register":br,"base_origin":bor,"offset":hex(me.disp),"size":op.size,"access":ac,
       "source_origin":src,"instruction":z.mnemonic+" "+z.op_str}
     write_rows.append(row)
     if me.disp==0x50 and op.size==8:
      store_rows.append(row.copy())
      lo=max(0,i-12);hi=min(len(ins),i+14)
      contexts.append("FUNCTION="+hex(st)+" METHODS="+",".join(map(str,mi))+" STORE50="+hex(addr)+"\n"+
       "\n".join("%08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str) for x in ins[lo:hi]))
    field_rows.append({"function_rva":hex(st),"methods":",".join(map(str,mi)),"site_rva":hex(addr),
      "base_register":br,"base_origin":bor,"offset":hex(me.disp),"size":op.size,
      "access":ac,"source_origin":src,"instruction":z.mnemonic+" "+z.op_str})
   # direct and indirect call/jump edges, with conservative linear register provenance
   if z.group(CS_GRP_CALL) or z.group(CS_GRP_JUMP):
    kind="CALL" if z.group(CS_GRP_CALL) else "JUMP"
    target="";target_origin=""
    if z.operands and z.operands[0].type==X86_OP_IMM:
     va=z.operands[0].imm
     target=hex(va-BASE) if BASE<=va<BASE+0x80000000 else hex(va)
     tr=va-BASE if BASE<=va<BASE+0x80000000 else -1
     owner=g.owner(tr,funcs,starts) if tr>=0 else None
     if tr>=0 and owner is not None and owner not in selected:
      branch_owner_rows.append({"source_function":hex(st),"source_methods":",".join(map(str,mi)),
       "site_rva":hex(addr),"branch_kind":kind,"target_rva":hex(tr),"target_owner_rva":hex(owner),
       "target_methods":mids(lookup,owner),"target_role":KEY_RVAS.get(owner,"branch_target_owner")})
    else:
     if z.operands:
      op=z.operands[0]
      if op.type==X86_OP_REG:
       rr=canon(z.reg_name(op.reg));target_origin=regs.get(rr,"reg:"+rr)
      elif op.type==X86_OP_MEM:
       bb=canon(z.reg_name(op.mem.base)) if op.mem.base else "?"
       target_origin="load("+regs.get(bb,"reg:"+bb)+","+hex(op.mem.disp)+")"
     target_origin=target_origin or "indirect_unknown"
    args=[regs.get(k,"?") for k in ("rcx","rdx","r8","r9")]
    row={"kind":kind+"_DIRECT" if target else kind+"_INDIRECT","function_rva":hex(st),
      "methods":",".join(map(str,mi)),"site_rva":hex(addr),"target_rva":target,
      "target_origin":target_origin,"arg0":args[0],"arg1":args[1],"arg2":args[2],"arg3":args[3],
      "instruction":z.mnemonic+" "+z.op_str}
    call_rows.append(row)
    if not target:
     indirect_rows.append(row.copy())
    if st in focus or any(x in FOCUS_INDEXES for x in mi):
     arg_rows.append(row.copy())
    # Any direct branch into a different pdata fragment is kept for object/control-flow tracing.
    if z.group(CS_GRP_CALL):
     for rr in VOL:regs.pop(rr,None)
     regs["rax"]="return@"+hex(addr)
     continue
   # limited linear symbolic register transfer
   if not z.operands or z.operands[0].type!=X86_OP_REG:continue
   dst=canon(z.reg_name(z.operands[0].reg));origin=None;mn=z.mnemonic.lower()
   if mn.startswith("mov") and len(z.operands)>1:
    q=z.operands[1]
    if q.type==X86_OP_REG:
     sr=canon(z.reg_name(q.reg));origin=regs.get(sr,"reg:"+sr)
    elif q.type==X86_OP_MEM:
     if q.mem.base==X86_REG_RIP:origin="static@"+hex(addr+z.size+q.mem.disp)
     else:
      bb=canon(z.reg_name(q.mem.base)) if q.mem.base else "?"
      origin="load("+regs.get(bb,"reg:"+bb)+","+hex(q.mem.disp)+")"
    elif q.type==X86_OP_IMM:origin="imm:"+hex(q.imm & 0xffffffffffffffff)
   elif mn=="lea" and len(z.operands)>1 and z.operands[1].type==X86_OP_MEM:
    q=z.operands[1];bb=canon(z.reg_name(q.mem.base)) if q.mem.base else "?"
    origin="addr("+regs.get(bb,"reg:"+bb)+","+hex(q.mem.disp)+")"
   elif mn=="xor" and len(z.operands)>1 and z.operands[1].type==X86_OP_REG and z.operands[1].reg==z.operands[0].reg:
    origin="zero"
   if origin is not None:regs[dst]=origin
   else:regs.pop(dst,None)
  print("PHASE=DISASM "+str(len(dis))+" FUNCTIONS="+str(len(selected))+" FIELDS="+str(len(field_rows))+" CALLS="+str(len(call_rows)),flush=True)

 # Method map and exact focus labels.
 method_rows=[]
 for idx in sorted(byidx):
  if IDX_LO<=idx<=IDX_HI or idx in FOCUS_INDEXES:
   rv=byidx[idx]
   method_rows.append({"method_index":idx,"method_token":hex(0x06000000|(idx+1)),
    "function_rva":hex(rv),"pointer_cell_rva":hex(sm["array_rva"]+idx*8),
    "function_size":funcs[rv][0]-rv,"focus":str(idx in FOCUS_INDEXES).lower(),
    "role":KEY_RVAS.get(rv,"neighborhood_method")})
 focus_method_rows=[x for x in method_rows if x["focus"]=="true"]
 static_cells=[]
 ptr_targets={rv for rv in focus}|{rv for rv in neighborhood}
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  lo=((sec["raw"]+7)//8)*8;hi=min(len(m),sec["raw"]+sec["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0]
   if BASE<=v<BASE+0x80000000 and v-BASE in ptr_targets:
    static_cells.append({"section":sec["name"],"cell_rva":hex(sec["va"]+p-sec["raw"]),
      "target_rva":hex(v-BASE),"target_methods":mids(lookup,v-BASE),
      "target_role":KEY_RVAS.get(v-BASE,"neighborhood_method")})
 # Filter high-value call graph rows and preserve broad rows in full report.
 focus_caller_rows=[x for x in edges if int(x["target_rva"],16) in target_focus]
 summary=[
  "ANIIMO GA132 - OBJECT HANDOFF / RESOURCE IDENTITY / VIRTUAL CALL TRACE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPT_METHODS="+str(sm["count"]),
  "METHOD_RANGE="+str(IDX_LO)+"-"+str(IDX_HI),"NEIGHBOR_METHOD_FUNCTIONS="+str(len(neighborhood)),
  "FOCUS_METHODS_MAPPED="+str(len(focus_method_rows)),"SELECTED_FUNCTIONS="+str(len(selected)),
  "TYPED_FIELD_ACCESS_ROWS="+str(len(field_rows)),"TYPED_FIELD_WRITE_ROWS="+str(len(write_rows)),
  "PLUS50_QWORD_STORES="+str(sum(1 for x in store_rows if x["size"]==8)),
  "DIRECT_CALL_EDGES_TO_SELECTED="+str(len(edges)),"FOCUS_DIRECT_CALLER_EDGES="+str(len(focus_caller_rows)),
  "DIRECT_AND_INDIRECT_BRANCH_ROWS="+str(len(call_rows)),"FOCUS_ARGUMENT_LINEAGE_ROWS="+str(len(arg_rows)),
  "INDIRECT_CALL_ROWS="+str(len(indirect_rows)),"BRANCH_TARGET_OWNER_ROWS="+str(len(branch_owner_rows)),
  "STATIC_POINTER_CELLS_TO_NEIGHBORHOOD="+str(len(static_cells)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=14","GA132_TRACE_COMPLETE=True"]
 csvout(out/"01_focus_methods.csv",["method_index","method_token","function_rva","pointer_cell_rva","function_size","focus","role"],method_rows)
 csvout(out/"02_field_accesses.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],field_rows)
 csvout(out/"03_field_writes.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],write_rows)
 csvout(out/"04_call_edges.csv",["target_rva","caller_rva","call_site_rva","caller_size"],edges)
 csvout(out/"05_indirect_calls.csv",["kind","function_rva","methods","site_rva","target_rva","target_origin","arg0","arg1","arg2","arg3","instruction"],indirect_rows)
 csvout(out/"06_argument_lineage.csv",["kind","function_rva","methods","site_rva","target_rva","target_origin","arg0","arg1","arg2","arg3","instruction"],arg_rows)
 csvout(out/"07_store_lineage.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","size","source_origin","instruction"],store_rows)
 csvout(out/"08_focus_callers.csv",["target_rva","caller_rva","call_site_rva","caller_size"],focus_caller_rows)
 csvout(out/"09_branch_target_owners.csv",["source_function","source_methods","site_rva","branch_kind","target_rva","target_owner_rva","target_methods","target_role"],branch_owner_rows)
 csvout(out/"10_static_pointer_cells.csv",["section","cell_rva","target_rva","target_methods","target_role"],static_cells)
 (out/"11_focus_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 (out/"12_store_contexts.txt").write_text("\n\n".join(contexts)+"\n",encoding="utf-8")
 (out/"00_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"13_notes.txt").write_text("\n".join([
  "GA132 STATIC ANALYSIS NOTES",
  "The central +0x50 pointer writer is function 0x17b3700 / Script method 19677, with the observed assignment at 0x17b38ea.",
  "GA131 showed its source as return@0x17b38b8. GA132 adds the whole method, direct callers, call arguments, nearby virtual dispatch, and generator methods 19569-19574.",
  "The register-origin analysis is linear and conservative, not path-sensitive SSA; unknowns remain unknown.",
  "Direct call edges and matching field offsets do not establish runtime object identity. Static method-pointer cells are not equivalent to vtable slot resolution.",
  "No process memory was accessed or modified. GameAssembly.dll, global-metadata.dat, and UAB assets are read-only inputs.",
  "No game files, metadata, bundles, or process state were modified."
 ])+"\n",encoding="utf-8")
 expected={"00_summary.txt","01_focus_methods.csv","02_field_accesses.csv","03_field_writes.csv","04_call_edges.csv","05_indirect_calls.csv","06_argument_lineage.csv","07_store_lineage.csv","08_focus_callers.csv","09_branch_target_owners.csv","10_static_pointer_cells.csv","11_focus_disasm.txt","12_store_contexts.txt","13_notes.txt"}
 # This experiment intentionally writes fourteen artifacts.
 if {p.name for p in out.iterdir() if p.is_file()}!=expected:raise SystemExit("REPORT_SET_MISMATCH")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== +0x50 STORE LINEAGE =====",flush=True)
 for x in store_rows:
  print(",".join(str(x[k]) for k in ("function_rva","methods","site_rva","base_origin","size","source_origin","instruction")),flush=True)
 print("===== FOCUS CALLERS =====",flush=True)
 for x in focus_caller_rows[:180]:
  print(",".join(str(x[k]) for k in ("target_rva","caller_rva","call_site_rva","caller_size")),flush=True)
 print("===== FOCUS INDIRECT CALLS =====",flush=True)
 for x in indirect_rows:
  print(",".join(str(x[k]) for k in ("function_rva","methods","site_rva","target_origin","arg0","arg1","arg2","arg3","instruction")),flush=True)
 print("===== BRANCH TARGET OWNERS =====",flush=True)
 for x in branch_owner_rows[:180]:
  print(",".join(str(x[k]) for k in ("source_function","source_methods","site_rva","branch_kind","target_rva","target_owner_rva","target_methods")),flush=True)
 f.close();m.close()
if __name__=="__main__":main()
