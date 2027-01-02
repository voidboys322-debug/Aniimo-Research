#!/usr/bin/env python3
"""GA134: global property xrefs, voxel generator path, and float property writer callers."""
import argparse,csv,struct,re
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
METHODS={
 19472:"neighbor_19472",19477:"neighbor_19477",
 19531:"neighbor_19531_property_update",19540:"initializer",
 19557:"position_list",19560:"dispatcher",19561:"neighbor_19561",
 19562:"neighbor_19562",19563:"generation_callback",
 19564:"voxel_builder",19565:"spatial_sampler",
 19566:"neighbor_19566",19567:"neighbor_19567",
 19569:"generation_gate",19570:"resource_reset",19571:"position_helper",
 19572:"resource_lookup",19573:"GrowDensity",19574:"Blossom",
 19576:"parameter_init",19577:"neighbor_19577",19578:"neighbor_19578"
}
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
API={
 0x22d34b0:"property_value_helper_candidate",
 0x22d45b0:"float_property_helper_candidate",
 0x22d4260:"property_metadata_resolver_candidate",
 0x22d6e70:"property_resource_validation_candidate",
 0x2d5b30:"property_slot_lookup_candidate",
 0x22d7a20:"resource_check_candidate",
 0x22d7750:"resource_update_candidate"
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
def xmm_update(z,regs,xmms):
 if not z.operands or z.operands[0].type!=X86_OP_REG:return
 dst=z.reg_name(z.operands[0].reg)
 if not dst.startswith("xmm"):return
 mn=z.mnemonic.lower();src=""
 if len(z.operands)>1:
  q=z.operands[1]
  if q.type==X86_OP_REG:src=xmms.get(z.reg_name(q.reg),"reg:"+z.reg_name(q.reg))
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
  xmms[dst]=mn+"("+xmms.get(dst,"old:"+dst)+","+src+")";return
 if mn in ("cvtdq2ps","cvtsi2ss","cvtsi2sd","cvtsd2ss","cvtss2sd"):
  xmms[dst]=mn+"("+src+")";return
 if mn.startswith(("mov","unpck","shuf","insert","extract")) and src:
  xmms[dst]=src;return
 xmms.pop(dst,None)
def reg_update(z,regs):
 if not z.operands or z.operands[0].type!=X86_OP_REG:return
 dst=canon(z.reg_name(z.operands[0].reg));origin=None;mn=z.mnemonic.lower()
 if mn.startswith("mov") and len(z.operands)>1:
  q=z.operands[1]
  if q.type==X86_OP_REG:
   sr=canon(z.reg_name(q.reg));origin=regs.get(sr,"reg:"+sr)
  elif q.type==X86_OP_MEM:
   if q.mem.base==X86_REG_RIP:origin="static@"+hex(z.address+z.size+q.mem.disp-BASE)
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
def target_rva(z):
 if not z.operands or z.operands[0].type!=X86_OP_IMM:return -1
 va=z.operands[0].imm
 return va-BASE if BASE<=va<BASE+0x80000000 else -1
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
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" OWNERS="+str(len(lookup))+" FOCUS="+str(len(focus)),flush=True)
 prop_xrefs=g.code_ptr_refs(m,funcs,lookup,set(PROPS),off)
 xref_funcs={int(x["function_rva"],16) for x in prop_xrefs}
 print("PHASE=PROPERTY_XREFS ROWS="+str(len(prop_xrefs))+" FUNCTIONS="+str(len(xref_funcs)),flush=True)
 direct_targets=set(focus.values())|set(API)
 edges=g.direct_calls(m,secs,off,funcs,starts,direct_targets)
 helper_targets={0x22d45b0,0x22d34b0}
 helper_edges=[x for x in edges if int(x["target_rva"],16) in helper_targets]
 helper_funcs={int(x["caller_rva"],16) for x in helper_edges}
 focus_call_edges=[x for x in edges if int(x["target_rva"],16) in set(focus.values())]
 print("PHASE=CALLERS TARGETS="+str(len(direct_targets))+" EDGES="+str(len(edges))+" FLOAT_HELPER_EDGES="+str(len(helper_edges))+" HELPER_CALLERS="+str(len(helper_funcs)),flush=True)
 method_band={v for i,v in byidx.items() if 19480<=i<=19780}
 selected=set(focus.values())|xref_funcs|helper_funcs
 if len(selected)>6000:raise SystemExit("SELECTED_FUNCTION_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected if x in funcs)
 if codebytes>45000000:raise SystemExit("SELECTED_CODE_BYTES_LIMIT="+str(codebytes))
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dis=[];call_rows=[];contexts=[];all_static=[]
 for st in sorted(selected):
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  mi=lookup.get(st,[])
  role=",".join(METHODS.get(i,"neighbor") for i in mi if i in METHODS) or ("property_xref_or_helper_caller")
  dis.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+",".join(map(str,mi))+" ROLE="+role+" SIZE="+str(en-st))
  regs={"rcx":"arg0_this","rdx":"arg1","r8":"arg2","r9":"arg3"};xmms={}
  for j,z in enumerate(ins):
   addr=z.address-BASE
   dis.append("%08X %-8s %s"%(addr,z.mnemonic,z.op_str))
   for op in z.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=addr+z.size+op.mem.disp
     if cell in PROPS:
      all_static.append({"function_rva":hex(st),"methods":",".join(map(str,mi)),"site_rva":hex(addr),"cell_rva":hex(cell),"property":PROPS[cell],"instruction":z.mnemonic+" "+z.op_str})
   if z.group(CS_GRP_CALL):
    tr=target_rva(z)
    if tr in API or tr in helper_targets:
     prop=regs.get("rdx","?")
     pm=re.fullmatch(r"static@(0x[0-9a-fA-F]+)",prop)
     cell=int(pm.group(1),16) if pm else -1
     call_rows.append({
      "caller_rva":hex(st),"methods":",".join(map(str,mi)),"call_site_rva":hex(addr),
      "target_rva":hex(tr),"target_role":API.get(tr,"float_property_helper"),
      "arg0_rcx":regs.get("rcx","?"),"arg1_rdx":prop,
      "property_cell":hex(cell) if cell>=0 else "",
      "property_name":PROPS.get(cell,""),
      "arg2_r8":regs.get("r8","?"),"arg3_r9":regs.get("r9","?"),
      "xmm3_value":xmms.get("xmm3","?"),"instruction":z.mnemonic+" "+z.op_str
     })
     ctx=["FUNCTION="+hex(st)+" METHODS="+",".join(map(str,mi))+" CALL="+hex(addr)+" TARGET="+hex(tr)]
     for x in ins[max(0,j-7):min(len(ins),j+4)]:
      ctx.append("%08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
     contexts.append("\n".join(ctx))
    for rr in VOL:regs.pop(rr,None)
    regs["rax"]="return@"+hex(addr)
    for rr in ("xmm0","xmm1","xmm2","xmm3"):xmms.pop(rr,None)
    continue
   if z.operands and z.operands[0].type==X86_OP_REG:reg_update(z,regs)
   xmm_update(z,regs,xmms)
  if st in helper_funcs:print("PHASE=HELPER_DISASM FUNCTIONS="+str(len(dis))+" CALL_ROWS="+str(len(call_rows)),flush=True)
 # property cell raw data, never assume qword token is a runtime value.
 cell_rows=[]
 for cell,name in PROPS.items():
  po=off(cell)
  if po is None or po+8>len(m):
   cell_rows.append({"cell_rva":hex(cell),"property":name,"file_offset":"","qword":"","dword":""})
  else:
   cell_rows.append({"cell_rva":hex(cell),"property":name,"file_offset":hex(po),
    "qword":hex(struct.unpack_from("<Q",m,po)[0]),"dword":hex(struct.unpack_from("<I",m,po)[0])})
 method_rows=[]
 for idx,rv in sorted(byidx.items()):
  if 19480<=idx<=19780 or idx in METHODS:
   method_rows.append({"method_index":idx,"function_rva":hex(rv),"role":METHODS.get(idx,"neighbor"),"function_size":funcs[rv][0]-rv})
 # Compact grouping of xrefs and setter calls by method.
 groups={}
 for x in prop_xrefs:
  k=(x["function_rva"],x["scripts_method_indices"])
  if k not in groups:groups[k]={}
  nm=PROPS.get(int(x["cell_rva"],16),"unknown")
  groups[k][nm]=groups[k].get(nm,0)+1
 group_rows=[{"function_rva":k[0],"methods":k[1],"property_count":len(v),"properties":";".join(sorted(v)),"xref_rows":sum(v.values())} for k,v in sorted(groups.items())]
 summary=[
  "ANIIMO GA134 - GLOBAL VEGETATION PROPERTY XREFS / VOXEL BUILDER / FLOAT WRITER",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPT_METHODS="+str(sm["count"]),"SCRIPT_OWNER_FUNCTIONS="+str(len(lookup)),
  "FOCUS_METHODS_MAPPED="+str(len(focus)),"MISSING_METHODS="+(",".join(missing) if missing else "none"),
  "PROPERTY_CELLS="+str(len(PROPS)),"SCRIPT_PROPERTY_XREF_ROWS="+str(len(prop_xrefs)),
  "SCRIPT_PROPERTY_XREF_FUNCTIONS="+str(len(xref_funcs)),
  "DIRECT_CALL_EDGE_ROWS="+str(len(edges)),"FLOAT_HELPER_CALL_ROWS="+str(len(helper_edges)),
  "FLOAT_HELPER_CALLER_FUNCTIONS="+str(len(helper_funcs)),
  "SELECTED_DISASSEMBLED_FUNCTIONS="+str(len(selected)),"SELECTED_DISASSEMBLY_BYTES="+str(codebytes),
  "PROPERTY_CALL_ROWS="+str(len(call_rows)),"PROPERTY_CALL_CONTEXTS="+str(len(contexts)),
  "PROPERTY_XREF_GROUPS="+str(len(group_rows)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=10","GA134_TRACE_COMPLETE=True"
 ]
 g.csvout(out/"01_focus_methods.csv",["method_index","function_rva","role","function_size"],method_rows)
 g.csvout(out/"02_generator_direct_calls.csv",["target_rva","caller_rva","call_site_rva","caller_size"],focus_call_edges)
 g.csvout(out/"03_float_property_calls.csv",["caller_rva","methods","call_site_rva","target_rva","target_role","arg0_rcx","arg1_rdx","property_cell","property_name","arg2_r8","arg3_r9","xmm3_value","instruction"],call_rows)
 g.csvout(out/"04_script_property_xrefs.csv",["function_rva","scripts_method_indices","site_rva","cell_rva","cell_qword","target_rva","instruction"],prop_xrefs)
 g.csvout(out/"05_property_function_groups.csv",["function_rva","methods","property_count","properties","xref_rows"],group_rows)
 g.csvout(out/"06_property_cells_raw.csv",["cell_rva","property","file_offset","qword","dword"],cell_rows)
 (out/"07_selected_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 (out/"08_property_call_contexts.txt").write_text("\n\n".join(contexts)+"\n",encoding="utf-8")
 g.csvout(out/"09_all_direct_calls.csv",["target_rva","caller_rva","call_site_rva","caller_size"],edges)
 (out/"10_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 expected={"01_focus_methods.csv","02_generator_direct_calls.csv","03_float_property_calls.csv","04_script_property_xrefs.csv","05_property_function_groups.csv","06_property_cells_raw.csv","07_selected_disasm.txt","08_property_call_contexts.txt","09_all_direct_calls.csv","10_summary.txt"}
 if {p.name for p in out.iterdir() if p.is_file()}!=expected:raise SystemExit("REPORT_SET_MISMATCH")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== FLOAT PROPERTY CALLS - GENERATOR / VOXEL / FOLIAGE =====",flush=True)
 for x in call_rows:
  if x["property_name"] or x["methods"] or x["target_rva"] in (hex(0x22d45b0),hex(0x22d34b0)):
   print(",".join(str(x[k]) for k in ("caller_rva","methods","call_site_rva","target_rva","property_name","arg0_rcx","arg1_rdx","xmm3_value")),flush=True)
 print("===== GLOBAL SCRIPT PROPERTY XREF GROUPS =====",flush=True)
 for x in group_rows:print(",".join(str(x[k]) for k in ("function_rva","methods","properties","xref_rows")),flush=True)
 f.close();m.close()
if __name__=="__main__":main()
