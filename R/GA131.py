#!/usr/bin/env python3
"""GA131: focused generation-object constructor, resource-pointer and field lineage."""
import argparse,csv,hashlib,struct,time
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
IDX_LO,IDX_HI=19480,19760
WATCH={0x18:4,0x20:4,0x24:4,0x28:4,0x30:4,0x34:4,0x38:4,0x3c:4,0x40:8,
       0x48:4,0x50:8,0x54:4,0x58:8,0x5c:4,0x60:8,0x64:4,0x68:8,
       0x70:8,0x78:4,0x7c:4,0x80:8,0xa0:8,0xa8:8,0xb0:8,0xb8:8,0xc0:4}
KEY={
 0x17a7a00:"method19540_initializer",
 0x17a80b0:"method19560_dispatcher",
 0x17a8260:"method19563_callback",
 0x17a82e0:"method19564_voxel_builder",
 0x17a8750:"method19565_spatial_sampler",
 0x17a8c10:"method19569_generation_gate",
 0x17a8d70:"method19570_resource_reset",
 0x17a8e70:"method19571_generated_position_helper",
 0x17a9050:"method19572_resource_lookup",
 0x17a9120:"method19573_grow_density",
 0x17a93a0:"method19574_blossom",
 0x17ac7a0:"method19599_async_init",
 0x17ac900:"method19600_async_update",
 0x17ad6b0:"method19612_other_initializer",
 0x17addf0:"method19616_value_calc"
}
VOL=("rax","rcx","rdx","r8","r9","r10","r11")
ALIASES={"eax":"rax","ax":"rax","al":"rax","ah":"rax","ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx",
"edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx","ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
"esi":"rsi","si":"rsi","sil":"rsi","edi":"rdi","di":"rdi","dil":"rdi","ebp":"rbp","bp":"rbp",
"esp":"rsp","sp":"rsp","spl":"rsp","r8d":"r8","r8w":"r8","r8b":"r8","r9d":"r9","r9w":"r9",
"r9b":"r9","r10d":"r10","r10w":"r10","r10b":"r10","r11d":"r11","r11w":"r11","r11b":"r11",
"r12d":"r12","r12w":"r12","r12b":"r12","r13d":"r13","r13w":"r13","r13b":"r13",
"r14d":"r14","r14w":"r14","r14b":"r14","r15d":"r15","r15w":"r15","r15b":"r15"}
def canon(x): return ALIASES.get(x,x)
def sval(x): return str(x)
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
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
 sm=g.scripts_module(m,secs,off,secname);lookup,byidx,all_method_rows=g.method_map(m,sm,funcs,starts)
 method_map={i:rv for i,rv in byidx.items() if IDX_LO<=i<=IDX_HI}
 selected=sorted(set(method_map.values()))
 if not selected:raise SystemExit("NO_GENERATION_NEIGHBORHOOD_METHODS")
 codebytes=sum(funcs[x][0]-x for x in selected)
 if len(selected)>600 or codebytes>25_000_000:raise SystemExit("NEIGHBORHOOD_LIMIT")
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" NEIGHBOR_FUNCTIONS="+str(len(selected))+" CODE_BYTES="+str(codebytes),flush=True)

 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 method_rows=[];field_rows=[];write_rows=[];branch_rows=[];rip_rows=[];dis=[];contexts=[]
 ptr_cells={}
 table_cells={sm["array_rva"]+i*8:i for i in method_map}
 ptr_to_methods={}
 for idx,rv in method_map.items():ptr_to_methods.setdefault(rv,[]).append(idx)

 for no,st in enumerate(selected,1):
  en,fo=funcs[st];insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
  mids=lookup.get(st,[])
  method_rows.extend([{"method_index":i,"method_token":hex(0x06000000|(i+1)),"function_rva":hex(st),
     "method_pointer_cell_rva":hex(sm["array_rva"]+i*8),"method_name":KEY.get(st,"") } for i in mids if IDX_LO<=i<=IDX_HI])
  regs={"rcx":"arg0_this","rdx":"arg1","r8":"arg2","r9":"arg3"}
  dis.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+",".join(map(str,mids))+" SIZE="+str(en-st))
  for i,z in enumerate(insns):
   addr=z.address-BASE
   dis.append("%08X %-8s %s"%(addr,z.mnemonic,z.op_str))
   for oi,op in enumerate(z.operands):
    if op.type==X86_OP_MEM:
     me=op.mem
     if me.base==X86_REG_RIP and not me.index:
      cell=addr+z.size+me.disp
      if cell in table_cells:
       idx=table_cells[cell]
       rip_rows.append({"function_rva":hex(st),"methods":",".join(map(str,mids)),"site_rva":hex(addr),
        "cell_rva":hex(cell),"cell_kind":"method_table_entry","method_index":idx,
        "target_function_rva":hex(method_map[idx]),"instruction":z.mnemonic+" "+z.op_str})
      elif cell in ptr_cells:
       v=ptr_cells[cell]
       rip_rows.append({"function_rva":hex(st),"methods":",".join(map(str,mids)),"site_rva":hex(addr),
        "cell_rva":hex(cell),"cell_kind":"static_function_pointer","method_index":",".join(map(str,ptr_to_methods.get(v,[]))),
        "target_function_rva":hex(v),"instruction":z.mnemonic+" "+z.op_str})
     if me.base not in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) and not me.index and me.disp in WATCH and (op.size==WATCH[me.disp] or (op.size==16 and me.disp in (0x40,0x50))):
      br=canon(z.reg_name(me.base));bor=regs.get(br,"reg:"+br);ac=g.access(op,z)
      src=""; 
      if ac in ("W","RW"):
       other=next((q for j,q in enumerate(z.operands) if j!=oi and q.type==X86_OP_REG),None)
       if other is not None:
        sr=canon(z.reg_name(other.reg));src=regs.get(sr,"reg:"+sr)
       elif len(z.operands)>1 and z.operands[1].type==X86_OP_IMM:src="imm:"+hex(z.operands[1].imm & 0xffffffffffffffff)
      row={"function_rva":hex(st),"methods":",".join(map(str,mids)),"site_rva":hex(addr),
       "base_register":br,"base_origin":bor,"offset":hex(me.disp),"size":op.size,"access":ac,
       "source_origin":src,"instruction":z.mnemonic+" "+z.op_str}
      field_rows.append(row)
      if ac in ("W","RW"):
       write_rows.append(row.copy())
       if me.disp in (0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x54,0x58,0x5c,0x60,0x64,0x68):
        lo=max(0,i-5);hi=min(len(insns),i+6)
        contexts.append("FUNCTION="+hex(st)+" METHODS="+",".join(map(str,mids))+" WRITE="+hex(addr)+" BASE="+bor+" FIELD="+hex(me.disp)+"\n"+
          "\n".join("%08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str) for x in insns[lo:hi]))
   if z.group(CS_GRP_CALL) or z.group(CS_GRP_JUMP):
    kind="CALL" if z.group(CS_GRP_CALL) else "JUMP"
    target=""
    if z.operands and z.operands[0].type==X86_OP_IMM:
     tr=z.operands[0].imm-BASE
     target=hex(tr)
     if tr in ptr_to_methods or tr in KEY:
      branch_rows.append({"kind":kind,"caller_rva":hex(st),"caller_methods":",".join(map(str,mids)),
       "site_rva":hex(addr),"target_rva":hex(tr),"target_methods":",".join(map(str,ptr_to_methods.get(tr,[]))),
       "target_role":KEY.get(tr,"generation_neighborhood_method"),"arg0":regs.get("rcx","?"),
       "arg1":regs.get("rdx","?"),"arg2":regs.get("r8","?"),"arg3":regs.get("r9","?"),
       "instruction":z.mnemonic+" "+z.op_str})
    else:
     branch_rows.append({"kind":kind+"_INDIRECT","caller_rva":hex(st),"caller_methods":",".join(map(str,mids)),
       "site_rva":hex(addr),"target_rva":"","target_methods":"","target_role":"",
       "arg0":regs.get("rcx","?"),"arg1":regs.get("rdx","?"),"arg2":regs.get("r8","?"),"arg3":regs.get("r9","?"),
       "instruction":z.mnemonic+" "+z.op_str})
    if z.group(CS_GRP_CALL):
     for rr in VOL:regs.pop(rr,None)
     regs["rax"]="return@"+hex(addr)
     continue
   if not z.operands or z.operands[0].type!=X86_OP_REG:continue
   dst=canon(z.reg_name(z.operands[0].reg));origin=None;mn=z.mnemonic.lower()
   if mn=="mov" and len(z.operands)>1:
    q=z.operands[1]
    if q.type==X86_OP_REG:
     sr=canon(z.reg_name(q.reg));origin=regs.get(sr,"reg:"+sr)
    elif q.type==X86_OP_MEM:
     bb=canon(z.reg_name(q.mem.base)) if q.mem.base else "?"
     if q.mem.base==X86_REG_RIP:
      origin="static@"+hex(addr+z.size+q.mem.disp)
     else:origin="load("+regs.get(bb,"reg:"+bb)+","+hex(q.mem.disp)+")"
    elif q.type==X86_OP_IMM:origin="imm:"+hex(q.imm & 0xffffffffffffffff)
   elif mn=="lea" and len(z.operands)>1 and z.operands[1].type==X86_OP_MEM:
    q=z.operands[1];bb=canon(z.reg_name(q.mem.base)) if q.mem.base else "?"
    if q.mem.base==X86_REG_RIP:origin="addr_static@"+hex(addr+z.size+q.mem.disp)
    else:origin="addr("+regs.get(bb,"reg:"+bb)+","+hex(q.mem.disp)+")"
   elif mn=="xor" and len(z.operands)>1 and z.operands[1].type==X86_OP_REG and z.operands[1].reg==z.operands[0].reg:
    origin="zero"
   if origin is not None:regs[dst]=origin
   else:regs.pop(dst,None)
  print("PHASE=NEIGHBOR "+str(no)+"/"+str(len(selected))+" FIELDS="+str(len(field_rows))+" WRITES="+str(len(write_rows)),flush=True)

 # Static pointer cells to selected method code addresses, plus codegen method table references from neighborhood functions.
 ptr_cells={}
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  lo=((sec["raw"]+7)//8)*8;hi=min(len(m),sec["raw"]+sec["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0]
   if BASE<=v<BASE+0x80000000:
    rv=v-BASE
    if rv in ptr_to_methods:
     cell=sec["va"]+p-sec["raw"];ptr_cells[cell]=rv
 # RIP scan needs pointer table gathered before scan; record candidate references against direct pointers in a second pass.
 # Re-walk only neighborhood functions for references to resolved pointer cells.
 rip_rows=[]
 for st in selected:
  en,fo=funcs[st];mids=lookup.get(st,[])
  for z in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in z.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP and not op.mem.index:
     addr=z.address-BASE;cell=addr+z.size+op.mem.disp
     if cell in table_cells:
      idx=table_cells[cell];rip_rows.append({"function_rva":hex(st),"methods":",".join(map(str,mids)),"site_rva":hex(addr),
       "cell_rva":hex(cell),"cell_kind":"method_table_entry","method_index":idx,"target_function_rva":hex(method_map[idx]),"instruction":z.mnemonic+" "+z.op_str})
     elif cell in ptr_cells:
      v=ptr_cells[cell];rip_rows.append({"function_rva":hex(st),"methods":",".join(map(str,mids)),"site_rva":hex(addr),
       "cell_rva":hex(cell),"cell_kind":"static_function_pointer","method_index":",".join(map(str,ptr_to_methods.get(v,[]))),
       "target_function_rva":hex(v),"instruction":z.mnemonic+" "+z.op_str})

 # Direct E8 callers for critical targets, scanned across executable sections; direct tail jumps are enumerated in neighborhood above.
 target_rvas={0x17a7a00,0x17a80b0,0x17a8260,0x17a82e0,0x17a8750,0x17a8c10,0x17a8d70,0x17a8e70,0x17a9050,0x17a9120,0x17a93a0,0x17ac7a0,0x17ac900,0x17ad6b0,0x17addf0}
 target_rvas|=set(selected)
 direct=g.direct_calls(m,secs,off,funcs,starts,target_rvas)
 caller_rows=[]
 for e in direct:
  cr=int(e["caller_rva"],16);caller_rows.append({**e,"caller_methods":",".join(map(str,lookup.get(cr,[]))),
    "target_methods":",".join(map(str,ptr_to_methods.get(int(e["target_rva"],16),[]))),"target_role":KEY.get(int(e["target_rva"],16),"generation_neighborhood_method")})
 # Static pointer list output
 ptr_rows=[]
 for cell,rv in sorted(ptr_cells.items()):
  sec=next((s["name"] for s in secs if s["va"]<=cell<s["va"]+max(s["vs"],s["rs"])),"")
  ptr_rows.append({"section":sec,"cell_rva":hex(cell),"target_rva":hex(rv),"target_methods":",".join(map(str,ptr_to_methods.get(rv,[]))),"target_role":KEY.get(rv,"generation_neighborhood_method")})

 # Distill receiver +0x50 candidates and all generation-object scalar/linked field writes.
 this_w50=[x for x in write_rows if x["offset"]=="0x50" and x["size"] in (8,16) and x["base_origin"]=="arg0_this"]
 other_w50=[x for x in write_rows if x["offset"]=="0x50" and x["size"] in (8,16) and x["base_origin"]!="arg0_this"]
 family_rows=[x for x in field_rows if any(int(v) in range(19530,19621) for v in x["methods"].split(",") if v.isdigit())]
 summary=[
  "ANIIMO GA131 - GENERATOR OBJECT INITIALIZATION / RESOURCE POINTER / PARAMETER LINEAGE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"NEIGHBOR_METHOD_RANGE="+str(IDX_LO)+"-"+str(IDX_HI),
  "NEIGHBOR_FUNCTIONS="+str(len(selected)),"NEIGHBOR_CODE_BYTES="+str(codebytes),
  "FIELD_ACCESS_ROWS="+str(len(field_rows)),"FIELD_WRITE_ROWS="+str(len(write_rows)),
  "GENERATOR_FAMILY_FIELD_ROWS="+str(len(family_rows)),
  "THIS_PLUS50_WRITES_8_OR_16B="+str(len(this_w50)),"OTHER_OBJECT_PLUS50_WRITES_8_OR_16B="+str(len(other_w50)),
  "DIRECT_CALL_EDGES="+str(len(caller_rows)),"NEIGHBOR_DIRECT_BRANCH_ROWS="+str(len(branch_rows)),
  "RIP_REFERENCES_TO_METHOD_CELLS="+str(len(rip_rows)),"STATIC_METHOD_POINTER_CELLS="+str(len(ptr_rows)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=12",
  "GA131_TRACE_COMPLETE=True"]
 csvout(out/"01_method_map.csv",["method_index","method_token","function_rva","method_pointer_cell_rva","method_name"],method_rows)
 csvout(out/"02_field_accesses.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],field_rows)
 csvout(out/"03_field_writes.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],write_rows)
 csvout(out/"04_this_plus50_writers.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],this_w50)
 csvout(out/"05_other_plus50_writers.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],other_w50)
 csvout(out/"06_branch_links.csv",["kind","caller_rva","caller_methods","site_rva","target_rva","target_methods","target_role","arg0","arg1","arg2","arg3","instruction"],branch_rows)
 csvout(out/"07_direct_callers.csv",["target_rva","caller_rva","call_site_rva","caller_size","caller_methods","target_methods","target_role"],caller_rows)
 csvout(out/"08_rip_pointer_refs.csv",["function_rva","methods","site_rva","cell_rva","cell_kind","method_index","target_function_rva","instruction"],rip_rows)
 csvout(out/"09_static_method_pointers.csv",["section","cell_rva","target_rva","target_methods","target_role"],ptr_rows)
 (out/"00_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"10_write_contexts.txt").write_text("\n\n".join(contexts)+"\n",encoding="utf-8")
 (out/"11_neighborhood_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 expected={"00_summary.txt","01_method_map.csv","02_field_accesses.csv","03_field_writes.csv","04_this_plus50_writers.csv","05_other_plus50_writers.csv","06_branch_links.csv","07_direct_callers.csv","08_rip_pointer_refs.csv","09_static_method_pointers.csv","10_write_contexts.txt","11_neighborhood_disasm.txt"}
 if {p.name for p in out.iterdir() if p.is_file()}!=expected:raise SystemExit("REPORT_SET_MISMATCH")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== GENERATOR FAMILY FIELD ROWS =====",flush=True)
 for x in family_rows:
  print(",".join(map(str,[x["function_rva"],x["methods"],x["site_rva"],x["base_origin"],x["offset"],x["size"],x["access"],x["source_origin"],x["instruction"]])),flush=True)
 print("===== THIS +0x50 WRITERS =====",flush=True)
 for x in this_w50:print(",".join(map(str,[x["function_rva"],x["methods"],x["site_rva"],x["base_origin"],x["source_origin"],x["instruction"]])),flush=True)
 print("===== OTHER OBJECT +0x50 WRITERS =====",flush=True)
 for x in other_w50:print(",".join(map(str,[x["function_rva"],x["methods"],x["site_rva"],x["base_origin"],x["source_origin"],x["instruction"]])),flush=True)
 print("===== GENERATION BRANCH LINKS =====",flush=True)
 for x in branch_rows:print(",".join(map(str,[x["kind"],x["caller_rva"],x["caller_methods"],x["site_rva"],x["target_rva"],x["target_methods"],x["target_role"],x["arg0"],x["arg1"]])),flush=True)
 print("===== DIRECT CALLERS =====",flush=True)
 for x in caller_rows:print(",".join(map(str,[x["target_rva"],x["caller_rva"],x["call_site_rva"],x["caller_methods"]])),flush=True)
 f.close();m.close()
if __name__=="__main__":main()
