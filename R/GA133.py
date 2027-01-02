#!/usr/bin/env python3
"""GA133: trace vegetation generation amount, property setters, and input lineage."""
import argparse,csv,struct
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
METHODS={19540:"initializer",19557:"position_list",19560:"dispatcher",
 19569:"generation_gate",19570:"resource_reset",19571:"position_helper",
 19572:"resource_lookup",19573:"GrowDensity",19574:"Blossom",
 19576:"parameter_init",19674:"candidate_dispatch",19677:"candidate_pointer",
 19678:"candidate_amount"}
API={
 0x22d34b0:"property_value_helper_candidate",
 0x22d45b0:"float_property_helper_candidate",
 0x22d6e70:"property_get_or_validate_candidate",
 0x22d7a20:"resource_check_candidate",
 0x22d7750:"resource_update_candidate",
 0x2d5b30:"property_lookup_candidate",
 0x6594e0:"numeric_conversion_or_clamp_candidate"
}
WATCH={0x30:4,0x3c:4,0x48:4,0x50:8,0x148:8}
PROPS={
 0x6ff2520:"_Blossom_GrowRange",
 0x6ff2558:"_Blossom_GrowGroupCount",
 0x6ff2570:"_GrowGroupCount",
 0x6ff2578:"_GrowDensity",
 0x6ff2580:"_GrowRange",
 0x6ff2588:"_FoliageVoxel_GrassParticlesPerVoxel",
 0x6ff2590:"_FoliageVoxel_FlowerParticlesPerVoxel",
 0x6ff2610:"_FoliageVoxel_VoxelCount",
 0x6ff2530:"_Blossom_GrowDensity"
}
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
def norm_base(op,ins,regs):
 me=op.mem;br=canon(ins.reg_name(me.base)) if me.base else "?"
 return br,regs.get(br,"reg:"+br)
def xmm_update(z,regs,xmms):
 if not z.operands or z.operands[0].type!=X86_OP_REG:return
 dst=z.reg_name(z.operands[0].reg)
 if not dst.startswith("xmm"):return
 mn=z.mnemonic.lower();src=""
 if len(z.operands)>1:
  q=z.operands[1]
  if q.type==X86_OP_REG:
   sr=z.reg_name(q.reg);src=xmms.get(sr,"reg:"+sr)
  elif q.type==X86_OP_MEM:
   me=q.mem
   if me.base==X86_REG_RIP:src="static@"+hex(z.address+z.size+me.disp-BASE)
   else:
    br=canon(z.reg_name(me.base)) if me.base else "?"
    src="load("+regs.get(br,"reg:"+br)+","+hex(me.disp)+")"
  elif q.type==X86_OP_IMM:src="imm:"+hex(q.imm & 0xffffffffffffffff)
 if mn in ("xorps","pxor","xorpd") and len(z.operands)>1 and z.operands[1].type==X86_OP_REG and z.operands[1].reg==z.operands[0].reg:
  xmms[dst]="zero";return
 if mn in ("mulss","mulsd","addss","addsd","subss","subsd","divss","divsd","maxss","minss"):
  left=xmms.get(dst,"old:"+dst);xmms[dst]=mn+"("+left+","+src+")";return
 if mn in ("cvtdq2ps","cvtsi2ss","cvtsi2sd","cvtsd2ss","cvtss2sd"):
  xmms[dst]=mn+"("+src+")";return
 if mn.startswith(("mov","unpck","shuf","insert","extract")) and src:
  xmms[dst]=src;return
 xmms.pop(dst,None)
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
 focus={idx:byidx[idx] for idx in METHODS if idx in byidx}
 missing=[str(x) for x in METHODS if x not in focus]
 if missing:print("FOCUS_METHODS_UNMAPPED="+",".join(missing),flush=True)
 targets=set(focus.values())|set(API)
 edges=g.direct_calls(m,secs,off,funcs,starts,targets)
 inbound={int(x["caller_rva"],16) for x in edges}
 # prioritize callers from the vegetation code neighborhood and methods that call a selected target.
 all_callers=sorted(inbound,key=lambda st:(0 if any(19480<=i<=19780 for i in lookup.get(st,[])) else 1,st))
 chosen_callers=all_callers[:260]
 selected=set(focus.values())|set(chosen_callers)|set(API)
 selected={x for x in selected if x in funcs}
 if len(selected)>330:raise SystemExit("SELECTED_LIMIT="+str(len(selected)))
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" FOCUS="+str(len(focus)),flush=True)
 print("PHASE=CALLERS TARGETS="+str(len(targets))+" EDGES="+str(len(edges))+" CALLERS="+str(len(inbound))+" DISASM_CALLERS="+str(len(chosen_callers)),flush=True)

 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 method_rows=[];access_rows=[];write_rows=[];call_rows=[];contexts=[];dis=[];rip_rows=[]
 for idx,rv in sorted(byidx.items()):
  if 19480<=idx<=19780:
   method_rows.append({"method_index":idx,"function_rva":hex(rv),"method_token":hex(0x06000000|(idx+1)),
    "focus_role":METHODS.get(idx,"neighbor"),"function_size":funcs[rv][0]-rv})
 for st in sorted(selected):
  en,fo=funcs[st];mi=lookup.get(st,[])
  ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  role=",".join(METHODS.get(i,"neighbor") for i in mi if i in METHODS) or API.get(st,"caller")
  dis.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+",".join(map(str,mi))+" ROLE="+role+" SIZE="+str(en-st))
  regs={"rcx":"arg0_this","rdx":"arg1","r8":"arg2","r9":"arg3"};xmms={}
  for i,z in enumerate(ins):
   addr=z.address-BASE;dis.append("%08X %-8s %s"%(addr,z.mnemonic,z.op_str))
   for oi,op in enumerate(z.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) and me.base!=X86_REG_RIP:continue
    if me.base==X86_REG_RIP and not me.index:
     cell=addr+z.size+me.disp
     if cell in PROPS:
      rip_rows.append({"function_rva":hex(st),"methods":",".join(map(str,mi)),"site_rva":hex(addr),
       "cell_rva":hex(cell),"property":PROPS[cell],"instruction":z.mnemonic+" "+z.op_str})
     continue
    if me.base in (0,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in WATCH:continue
    if op.size!=WATCH[me.disp]:continue
    br,bor=norm_base(op,z,regs);ac=g.access(op,z);src=""
    if ac in ("W","RW"):
     other=next((q for j,q in enumerate(z.operands) if j!=oi and q.type==X86_OP_REG),None)
     if other is not None:
      sr=canon(z.reg_name(other.reg));src=xmms.get(z.reg_name(other.reg),regs.get(sr,"reg:"+sr))
     elif len(z.operands)>1 and z.operands[1].type==X86_OP_IMM:src="imm:"+hex(z.operands[1].imm & 0xffffffffffffffff)
    row={"function_rva":hex(st),"methods":",".join(map(str,mi)),"site_rva":hex(addr),
      "base_register":br,"base_origin":bor,"offset":hex(me.disp),"size":op.size,"access":ac,
      "source_origin":src,"instruction":z.mnemonic+" "+z.op_str}
    access_rows.append(row)
    if ac in ("W","RW"):write_rows.append(row.copy())
   if z.group(CS_GRP_CALL) or z.group(CS_GRP_JUMP):
    kind="CALL" if z.group(CS_GRP_CALL) else "JUMP";tr=None;target=""
    if z.operands and z.operands[0].type==X86_OP_IMM:
     va=z.operands[0].imm;tr=va-BASE if BASE<=va<BASE+0x80000000 else -1
     target=hex(tr) if tr>=0 else hex(va)
    if z.group(CS_GRP_CALL):
     is_api=tr in API if tr is not None else False
     if is_api or (st in focus.values() and (not target or target in [hex(x) for x in focus.values()])):
      call_rows.append({"caller_rva":hex(st),"caller_methods":",".join(map(str,mi)),
       "call_site_rva":hex(addr),"kind":kind+"_DIRECT" if target else kind+"_INDIRECT",
       "target_rva":target,"target_role":API.get(tr,METHODS.get(next((k for k,v in focus.items() if v==tr),-1),"other")),
       "arg0":regs.get("rcx","?"),"arg1":regs.get("rdx","?"),"arg2":regs.get("r8","?"),"arg3":regs.get("r9","?"),
       "xmm0":xmms.get("xmm0","?"),"xmm1":xmms.get("xmm1","?"),"xmm2":xmms.get("xmm2","?"),"xmm3":xmms.get("xmm3","?"),
       "instruction":z.mnemonic+" "+z.op_str})
      contexts.append("FUNCTION="+hex(st)+" METHODS="+",".join(map(str,mi))+" CALL="+hex(addr)+" TARGET="+(target or "indirect")+
       "\n"+"\n".join("%08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str) for x in ins[max(0,i-8):min(len(ins),i+5)]))
    if z.group(CS_GRP_CALL):
     for rr in VOL:regs.pop(rr,None)
     regs["rax"]="return@"+hex(addr)
     for rr in ("xmm0","xmm1","xmm2","xmm3"):xmms.pop(rr,None)
     continue
   if z.operands and z.operands[0].type==X86_OP_REG:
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
    elif mn=="xor" and len(z.operands)>1 and z.operands[1].type==X86_OP_REG and z.operands[1].reg==z.operands[0].reg:origin="zero"
    if origin is not None:regs[dst]=origin
    else:regs.pop(dst,None)
   xmm_update(z,regs,xmms)
  print("PHASE=DISASM FUNCTIONS="+str(len(dis))+" FIELDS="+str(len(access_rows))+" CALLS="+str(len(call_rows)),flush=True)

 # Read exact static property cells without writing anything.
 prop_rows=[]
 for cell,name in PROPS.items():
  po=off(cell)
  if po is None or po+8>len(m):
   prop_rows.append({"cell_rva":hex(cell),"property":name,"file_offset":"","qword":"","dword":"","pointer_rva":"","pointer_ascii":""})
   continue
  q=struct.unpack_from("<Q",m,po)[0];ptr=q-BASE if BASE<=q<BASE+0x80000000 else -1
  asc=""
  if ptr>=0:
   pto=off(ptr)
   if pto is not None:
    raw=bytes(m[pto: min(len(m),pto+80)]).split(b"\0",1)[0]
    asc="".join(chr(x) if 32<=x<127 else "." for x in raw)
  prop_rows.append({"cell_rva":hex(cell),"property":name,"file_offset":hex(po),
   "qword":hex(q),"dword":hex(struct.unpack_from("<I",m,po)[0]),
   "pointer_rva":hex(ptr) if ptr>=0 else "","pointer_ascii":asc})
 # Direct caller results by target; keep complete rows and distinguish API helper from generator method.
 edge_rows=[]
 for e in edges:
  tr=int(e["target_rva"],16)
  role=API.get(tr,next((METHODS[k] for k,v in focus.items() if v==tr),"focus_method"))
  edge_rows.append({**e,"target_role":role,"caller_methods":mids(lookup,int(e["caller_rva"],16))})
 # Caller function rank by number of calls to API wrappers, especially those carrying known properties.
 summary=[
  "ANIIMO GA133 - VEGETATION AMOUNT / PROPERTY SETTER / INPUT LINEAGE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPT_METHODS="+str(sm["count"]),
  "FOCUS_METHODS_MAPPED="+str(len(focus)),"FOCUS_TARGETS="+str(len(targets)),
  "DIRECT_CALL_EDGES="+str(len(edges)),"UNIQUE_CALLER_FUNCTIONS="+str(len(inbound)),
  "CALLER_FUNCTIONS_DISASSEMBLED="+str(len(chosen_callers)),
  "SELECTED_FUNCTIONS_DISASSEMBLED="+str(len(dis)),
  "TYPED_FIELD_ACCESS_ROWS="+str(len(access_rows)),"TYPED_FIELD_WRITE_ROWS="+str(len(write_rows)),
  "PROPERTY_API_CALL_ROWS="+str(len(call_rows)),"PROPERTY_STATIC_REFERENCE_ROWS="+str(len(rip_rows)),
  "PROPERTY_STATIC_CELL_ROWS="+str(len(prop_rows)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=11","GA133_TRACE_COMPLETE=True"]
 (out/"00_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01_focus_methods.csv",["method_index","function_rva","method_token","focus_role","function_size"],method_rows)
 csvout(out/"02_api_and_focus_callers.csv",["target_rva","caller_rva","call_site_rva","caller_size","target_role","caller_methods"],edge_rows)
 csvout(out/"03_property_api_calls.csv",["caller_rva","caller_methods","call_site_rva","kind","target_rva","target_role","arg0","arg1","arg2","arg3","xmm0","xmm1","xmm2","xmm3","instruction"],call_rows)
 csvout(out/"04_property_cells.csv",["cell_rva","property","file_offset","qword","dword","pointer_rva","pointer_ascii"],prop_rows)
 csvout(out/"05_field_accesses.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],access_rows)
 csvout(out/"06_field_writes.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],write_rows)
 csvout(out/"07_property_static_refs.csv",["function_rva","methods","site_rva","cell_rva","property","instruction"],rip_rows)
 (out/"08_selected_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 (out/"09_property_call_contexts.txt").write_text("\n\n".join(contexts)+"\n",encoding="utf-8")
 (out/"10_notes.txt").write_text("\n".join([
  "GA133 STATIC ANALYSIS NOTES",
  "Core density route: method 19569 branches to method 19573 (GrowDensity) or 19574 (Blossom). Both write a float to [resource+0x30] where resource is loaded from [this+0x50].",
  "GrowDensity derives its amount from the position-list count multiplied by a mode-dependent value from the script object. Blossom derives its amount from the position-list count multiplied by max(1, integer conversion of this+0x48).",
  "The scanner records call arguments and XMM register provenance immediately before the property API calls; this is linear instruction-order tracking, not path-sensitive SSA.",
  "Static property cells are read as raw qwords/dwords only. Their interpretation as string pointers or runtime values is not assumed unless the report supports it.",
  "Method 19677/19678 are kept as separate candidates; matching +0x50 or +0x30 offsets do not establish the same object as methods 19569-19574.",
  "No process memory was accessed or modified. GameAssembly.dll, global-metadata.dat, and UAB assets are read-only inputs."
 ])+"\n",encoding="utf-8")
 expected={"00_summary.txt","01_focus_methods.csv","02_api_and_focus_callers.csv","03_property_api_calls.csv","04_property_cells.csv","05_field_accesses.csv","06_field_writes.csv","07_property_static_refs.csv","08_selected_disasm.txt","09_property_call_contexts.txt","10_notes.txt"}
 if {p.name for p in out.iterdir() if p.is_file()}!=expected:raise SystemExit("REPORT_SET_MISMATCH")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== PROPERTY API CALLS =====",flush=True)
 for x in call_rows:
  print(",".join(str(x[k]) for k in ("caller_rva","caller_methods","call_site_rva","target_rva","target_role","arg0","arg1","arg2","arg3","xmm0","xmm1","xmm2","xmm3")),flush=True)
 print("===== PROPERTY CELLS =====",flush=True)
 for x in prop_rows:print(",".join(str(x[k]) for k in ("cell_rva","property","qword","dword","pointer_rva","pointer_ascii")),flush=True)
 print("===== RESOURCE / AMOUNT FIELD WRITES =====",flush=True)
 for x in write_rows:
  if x["offset"] in ("0x30","0x50","0x148"):
   print(",".join(str(x[k]) for k in ("function_rva","methods","site_rva","base_origin","offset","size","source_origin","instruction")),flush=True)
 print("===== DIRECT CALLER EDGE COUNTS =====",flush=True)
 by={}
 for x in edge_rows:by.setdefault(x["target_role"],0);by[x["target_role"]]+=1
 for k,v in sorted(by.items()):print(str(k)+"="+str(v),flush=True)
 f.close();m.close()
if __name__=="__main__":main()
