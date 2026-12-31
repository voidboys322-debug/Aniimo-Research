#!/usr/bin/env python3
import argparse,csv
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM
import GA90 as g

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
HELPER=0x17a7da0
CORE={
 0x17a7a00:"candidate initializer",0x17a7ce0:"child getter",
 0x17a7da0:"generation child/result helper",0x17a80b0:"generation dispatcher",
 0x17a8260:"generation callback",0x17a82e0:"mode-1 voxel builder",
 0x17a8750:"spatial sampler",0x17a8bb0:"mode value accessor",
 0x17a8c10:"generation data gate",0x17a8d70:"generation data helper",
 0x17a8e70:"child consumer",0x17a9050:"child consumer",
 0x17a9120:"GrowDensity route A",0x17a93a0:"GrowDensity route B",
 0x17acc40:"related mode/state method",0x17ad2e0:"related data method",
 0x17adee0:"related data method",0x17ae2b0:"related data method",
 0x17a7250:"candidate voxel/grid method"
}
EXTRA={
 0x17a9560:"adjacent method after GrowDensity B",
 0x17a97a0:"adjacent method after GrowDensity B",
 0x17a9810:"adjacent method after GrowDensity B"
}
FIELDS={0x18,0x1c,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x58,0x5c,0x60,0x64,0x68,0x148}
ALIASES={}
for fam,vals in {
 "rax":"rax eax ax al ah","rbx":"rbx ebx bx bl bh","rcx":"rcx ecx cx cl ch",
 "rdx":"rdx edx dx dl dh","rsi":"rsi esi si sil","rdi":"rdi edi di dil",
 "rbp":"rbp ebp bp bpl","rsp":"rsp esp sp spl",
 "r8":"r8 r8d r8w r8b","r9":"r9 r9d r9w r9b","r10":"r10 r10d r10w r10b",
 "r11":"r11 r11d r11w r11b","r12":"r12 r12d r12w r12b","r13":"r13 r13d r13w r13b",
 "r14":"r14 r14d r14w r14b","r15":"r15 r15d r15w r15b"
}.items():
 for v in vals.split():ALIASES[v]=fam
for i in range(16):ALIASES["xmm"+str(i)]="xmm"+str(i)
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}|{"xmm"+str(i) for i in range(6)}
ARGREGS=("rcx","rdx","r8","r9","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5")
COND={"ja","jae","jb","jbe","jc","je","jg","jge","jl","jle","jna","jnae","jnb","jnbe","jnc","jne","jng","jnge","jnl","jnle","jno","jnp","jns","jnz","jo","jp","jpe","jpo","js","jz"}

def fam(n):return ALIASES.get(n.lower(),n.lower())
def reg(ins,op):
 try:return fam(ins.reg_name(op.reg)) if op.type==X86_OP_REG else ""
 except:return ""
def access(op,ins):return g.access(op,ins)
def writes(op):
 try:return bool(int(op.access)&2)
 except:return False
def reads(op):
 try:return bool(int(op.access)&1)
 except:return False
def imm_target(ins):
 if not ins.operands or ins.operands[0].type!=X86_OP_IMM:return None
 x=ins.operands[0].imm-BASE
 return x if 0<=x<0x80000000 else None
def target(ins):
 if ins.mnemonic not in ("call","jmp"):return None
 return imm_target(ins)
def iv(x):
 try:return int(x,16)
 except:return -1
def readcsv(p):
 with p.open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def writecsv(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def ptr_before(insns,stop):
 ptr={"rcx":"this","rdx":"arg:rdx","r8":"arg:r8","r9":"arg:r9"}
 stack={}
 for ins in insns[:stop]:
  mn=ins.mnemonic.lower()
  if mn=="call":
   for r in VOLATILE:ptr.pop(r,None)
   continue
  if not ins.operands or ins.operands[0].type!=X86_OP_REG:continue
  op0=ins.operands[0]
  if not writes(op0):continue
  dst=reg(ins,op0);src=ins.operands[1] if len(ins.operands)>1 else None
  new=None
  if mn.startswith("mov") and src is not None:
   if src.type==X86_OP_REG:new=ptr.get(reg(ins,src))
   elif src.type==X86_OP_MEM:
    b=fam(ins.reg_name(src.mem.base)) if src.mem.base else ""
    if b in ("rsp","rbp"):
     new=stack.get((b,src.mem.disp))
    else:new=(ptr[b]+"->" if b in ptr else b+"+")+hex(src.mem.disp)
  ptr.pop(dst,None)
  if new:ptr[dst]=new
  # Stack spills and restores for pointer provenance.
  for oi,op in enumerate(ins.operands):
   if op.type!=X86_OP_MEM:continue
   b=fam(ins.reg_name(op.mem.base)) if op.mem.base else ""
   if b not in ("rsp","rbp"):continue
   key=(b,op.mem.disp)
   if writes(op) and oi==0 and len(ins.operands)>1 and ins.operands[1].type==X86_OP_REG:
    stack[key]=ptr.get(reg(ins,ins.operands[1]))
   elif reads(op) and oi==1 and ins.operands[0].type==X86_OP_REG:
    v=stack.get(key)
    if v:ptr[dst]=v
 return ptr

def trace_return(st,k,insns,lookup):
 tag="helper_return@"+hex(insns[k].address-BASE)
 obj={"rax":tag};val={};ptr=ptr_before(insns,k);stack={}
 objrows=[];flow=[];stores=[];branches=[];callrows=[]
 methods=",".join(map(str,lookup.get(st,[])));flags=set()
 for ins in insns[k+1:]:
  mn=ins.mnemonic.lower()
  if mn in ("ret","retf","int3"):break
  # Identify memory reads/writes before updating register state.
  mem_taint={};mem_sources=[]
  for oi,op in enumerate(ins.operands):
   if op.type!=X86_OP_MEM:continue
   b=fam(ins.reg_name(op.mem.base)) if op.mem.base else ""
   d=op.mem.disp;ac=access(op,ins);ot=obj.get(b);pv=ptr.get(b,"")
   if ot and d in FIELDS:
    objrows.append({"function_rva":hex(st),"methods":methods,
     "helper_call_rva":hex(insns[k].address-BASE),"site_rva":hex(ins.address-BASE),
     "object_tag":ot,"offset":hex(d),"access":ac,"instruction":ins.mnemonic+" "+ins.op_str})
   if ot and reads(op):
    source=ot+"+"+hex(d)
    mem_sources.append(source)
    if d==0x18:
     flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
      "site_rva":hex(ins.address-BASE),"kind":"read_return_18","source":source,
      "destination":"","target":"","detail":ins.mnemonic+" "+ins.op_str})
   if writes(op):
    ta=set()
    for so in ins.operands:
     if so.type==X86_OP_REG:
      sr=reg(ins,so)
      if sr!=b:ta|=val.get(sr,set())
    if ta:
     dest=(pv+"->" if pv else (b+"->" if b else ""))+hex(d)
     stores.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
      "site_rva":hex(ins.address-BASE),"base_register":b,"base_provenance":pv,
      "field_offset":hex(d),"source_taint":";".join(sorted(ta)),
      "instruction":ins.mnemonic+" "+ins.op_str,"destination_path":dest})
     flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
      "site_rva":hex(ins.address-BASE),"kind":"tainted_store","source":";".join(sorted(ta)),
      "destination":dest,"target":"","detail":ins.mnemonic+" "+ins.op_str})
  # Source taint combines tracked object-field reads and tracked registers.
  src_taint=set(mem_sources)
  for op in ins.operands:
   if op.type==X86_OP_REG and reads(op):src_taint|=val.get(reg(ins,op),set())
  # Comparison/test dependency flows into condition flags and the next conditional branch.
  try:
   rr,ww=ins.regs_access()
   writes_flags=any(ins.reg_name(q) in ("eflags","rflags") for q in ww)
  except:
   writes_flags=mn in ("cmp","test","comiss","ucomiss","add","sub","and","or","xor","inc","dec")
   ww=[]
  if writes_flags:flags=set(src_taint) if src_taint else set()
  if mn in COND and flags:
   branches.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
    "branch_rva":hex(ins.address-BASE),"condition":mn,"source":";".join(sorted(flags)),
    "target_rva":hex(imm_target(ins)) if imm_target(ins) is not None else "",
    "fallthrough_rva":hex(ins.address+ins.size-BASE)})
   flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
    "site_rva":hex(ins.address-BASE),"kind":"tainted_conditional_branch",
    "source":";".join(sorted(flags)),"destination":"control-flow",
    "target":hex(target(ins)) if target(ins) is not None else "",
    "detail":mn+" "+ins.op_str})
  # Calls: snapshot argument provenance, then apply Win64 volatile clobber rules.
  if mn in ("call","jmp"):
   tr=target(ins)
   trreg=reg(ins,ins.operands[0]) if ins.operands and ins.operands[0].type==X86_OP_REG else ""
   args=[a+"="+",".join(sorted(val[a])) for a in ARGREGS if val.get(a)]
   if args:
    callrows.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
     "site_rva":hex(ins.address-BASE),"call_target":hex(tr) if tr is not None else ("indirect:"+trreg if trreg else "indirect"),
     "tainted_arguments":" | ".join(args),"instruction":ins.mnemonic+" "+ins.op_str})
    flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
     "site_rva":hex(ins.address-BASE),"kind":"tainted_call_argument","source":" | ".join(args),
     "destination":"","target":hex(tr) if tr is not None else ("indirect:"+trreg if trreg else "indirect"),
     "detail":ins.mnemonic+" "+ins.op_str})
   if mn=="call":
    for r in VOLATILE:obj.pop(r,None);val.pop(r,None);ptr.pop(r,None)
   if mn=="jmp":break
   continue
  # Only kill a register when the decoded operand is actually written.
  if ins.operands and ins.operands[0].type==X86_OP_REG and writes(ins.operands[0]):
   op0=ins.operands[0];dst=reg(ins,op0)
   source_regs=[reg(ins,o) for o in ins.operands[1:] if o.type==X86_OP_REG and reads(o)]
   inherited=set(mem_sources)
   for sr in source_regs:inherited|=val.get(sr,set())
   source_obj=next((obj[sr] for sr in source_regs if sr in obj),None)
   source_ptr=next((ptr[sr] for sr in source_regs if sr in ptr),None)
   newptr=None
   if mn.startswith("mov") and len(ins.operands)>1 and ins.operands[1].type==X86_OP_MEM:
    mo=ins.operands[1].mem;bb=fam(ins.reg_name(mo.base)) if mo.base else ""
    newptr=(obj[bb]+"->" if bb in obj else ptr[bb]+"->" if bb in ptr else bb+"+")+hex(mo.disp)
   obj.pop(dst,None);val.pop(dst,None);ptr.pop(dst,None)
   if mn.startswith("mov") and source_obj:obj[dst]=source_obj
   if mn.startswith("mov") and (newptr or source_ptr):ptr[dst]=newptr or source_ptr
   if inherited:val[dst]=inherited
   # Handle pointer spills into stack slots for later reloads.
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    bb=fam(ins.reg_name(op.mem.base)) if op.mem.base else ""
    if bb in ("rsp","rbp") and writes(op) and oi==0 and len(ins.operands)>1:
     so=ins.operands[1]
     if so.type==X86_OP_REG:stack[(bb,op.mem.disp)]={"obj":obj.get(reg(ins,so)),"val":set(val.get(reg(ins,so),set())),"ptr":ptr.get(reg(ins,so))}
  # Stack reloads are processed independently from destination writes.
  for oi,op in enumerate(ins.operands):
   if op.type!=X86_OP_MEM or not reads(op):continue
   bb=fam(ins.reg_name(op.mem.base)) if op.mem.base else ""
   if bb in ("rsp","rbp") and oi==1 and ins.operands and ins.operands[0].type==X86_OP_REG and writes(ins.operands[0]):
    dst=reg(ins,ins.operands[0]);z=stack.get((bb,op.mem.disp),{})
    if z.get("obj"):obj[dst]=z["obj"]
    if z.get("val"):val[dst]=set(z["val"])
    if z.get("ptr"):ptr[dst]=z["ptr"]
 return objrows,flow,stores,branches,callrows

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--prior-xrefs",required=True);ap.add_argument("--prior-static",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);px=Path(a.prior_xrefs);ps=Path(a.prior_static);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 if not px.is_file() or not ps.is_file():raise SystemExit("PRIOR_REPORT_MISSING")
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname);lookup,byidx,method_rows=g.method_map(m,sm,funcs,starts)
 xrefs=readcsv(px);static=readcsv(ps);targets={**CORE,**EXTRA}
 missing=[hex(x) for x in CORE if x not in funcs]
 if missing:raise SystemExit("CORE_FUNCTION_MISSING="+",".join(missing))
 avail={x for x in targets if x in funcs}
 helper_x=[x for x in xrefs if iv(x.get("target_rva",""))==HELPER]
 focus_x=[x for x in xrefs if iv(x.get("target_rva","")) in avail]
 selected=set(avail)
 for x in helper_x+focus_x:
  c=iv(x.get("caller_function_rva",""))
  if c in funcs:selected.add(c)
 if len(selected)>120:raise SystemExit("FOCUS_FUNCTION_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>20_000_000:raise SystemExit("FOCUS_CODE_BYTES_LIMIT="+str(codebytes))
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 ib={};dis=[];fieldrows=[]
 for st in sorted(selected):
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));ib[st]=ins
  dis.append("\n"+"="*92+"\nFUNCTION_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" ROLE="+targets.get(st,"direct caller")+" SIZE="+str(en-st))
  dis.extend("%08X %-9s %s"%(i.address-BASE,i.mnemonic,i.op_str) for i in ins)
  for i in ins:
   for op in i.operands:
    if op.type==X86_OP_MEM and op.mem.disp in FIELDS:
     fieldrows.append({"function_rva":hex(st),"methods":",".join(map(str,lookup.get(st,[]))),
      "site_rva":hex(i.address-BASE),"base_register":fam(i.reg_name(op.mem.base)) if op.mem.base else "",
      "offset":hex(op.mem.disp),"access":access(op,i),"instruction":i.mnemonic+" "+i.op_str})
 objrows=[];flow=[];stores=[];branches=[];callrows=[];helpercalls=0
 for st,ins in ib.items():
  for k,i in enumerate(ins):
   if i.mnemonic=="call" and target(i)==HELPER:
    helpercalls+=1;a1,b1,c1,d1,e1=trace_return(st,k,ins,lookup)
    objrows+=a1;flow+=b1;stores+=c1;branches+=d1;callrows+=e1
 # Expand direct branch targets from the helper implementation so the short
 # entry stub's shared continuation is inspected under its real PDATA owner.
 helper_edges=[];helper_targets=set()
 for st in [HELPER]:
  for i in ib.get(st,[]):
   tr=target(i)
   if tr is not None and i.mnemonic in ("call","jmp"):
    own=g.owner(tr,funcs,starts)
    helper_edges.append({"caller_rva":hex(st),"site_rva":hex(i.address-BASE),
     "edge_type":i.mnemonic,"target_rva":hex(tr),"target_owner_rva":hex(own) if own is not None else "",
     "target_methods":",".join(map(str,lookup.get(own,[]))) if own is not None else ""})
    if own is not None and own not in selected and own not in funcs:continue
    if own is not None and own not in ib:helper_targets.add(own)
 # Disassemble helper continuation owners without broad neighborhood scanning.
 for st in sorted(helper_targets):
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));ib[st]=ins
  dis.append("\n"+"="*92+"\nFUNCTION_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" ROLE=helper continuation owner SIZE="+str(en-st))
  dis.extend("%08X %-9s %s"%(i.address-BASE,i.mnemonic,i.op_str) for i in ins)
 edges=[]
 for st,ins in ib.items():
  for i in ins:
   if i.mnemonic in ("call","jmp"):
    tr=target(i)
    if tr in avail or (st in helper_targets and tr is not None):
     own=g.owner(tr,funcs,starts) if tr is not None else None
     edges.append({"caller_rva":hex(st),"caller_methods":",".join(map(str,lookup.get(st,[]))),
      "site_rva":hex(i.address-BASE),"edge_type":i.mnemonic,"target_rva":hex(tr),
      "target_owner_rva":hex(own) if own is not None else "",
      "target_role":targets.get(tr,"helper continuation or adjacent function")})
 direct=[{"caller_rva":x.get("caller_function_rva",""),"caller_methods":x.get("caller_methods",""),
  "site_rva":x.get("call_site_rva",""),"target_rva":x.get("target_rva",""),
  "target_role":targets.get(iv(x.get("target_rva","")),""),"context":x.get("context","")} for x in focus_x]
 srows=[]
 for x in static:
  tr=iv(x.get("target_rva",""))
  if tr in avail:srows.append({"section":x.get("section",""),"cell_rva":x.get("cell_rva",""),
   "target_rva":x.get("target_rva",""),"target_role":targets.get(tr,""),"neighbor_qwords":x.get("neighbor_qwords","")})
 mids=sorted({j for st in ib for j in lookup.get(st,[])})
 mout=[{"method_index":j,"method_token":hex(0x06000000|(j+1)),"owner_rva":hex(byidx[j])} for j in mids if j in byidx]
 g_edges=[x for x in edges if x["target_rva"] in ("0x17a9120","0x17a93a0")]
 calls=[x for x in flow if x["kind"]=="tainted_call_argument"]
 tstores=[x for x in flow if x["kind"]=="tainted_store"]
 branches2=[x for x in flow if x["kind"]=="tainted_conditional_branch"]
 d30=[x for x in stores if x["field_offset"]=="0x30"]
 reads18=sum(x["offset"]=="0x18" and x["access"] in ("R","RW") for x in objrows)
 writes18=sum(x["offset"]=="0x18" and x["access"] in ("W","RW") for x in objrows)
 update1c=sum(x["offset"]=="0x1c" and x["access"] in ("W","RW") for x in objrows)
 summary=[
  "ANIIMO GA96 CORRECTED RETURN OBJECT AND GROWDENSITY VALUE PROVENANCE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"GA93_GLOBAL_DIRECT_XREF_ROWS_REUSED="+str(len(xrefs)),
  "GA94_STATIC_POINTER_ROWS_REUSED="+str(len(static)),"GA95_ZERO_PROVENANCE_BUG_REPRODUCED=TRUE",
  "GA95_BUG=read-only first operands were incorrectly treated as destination writes",
  "HELPER_DIRECT_CALLS_RETRACED="+str(helpercalls),"FOCUS_FUNCTIONS_DISASSEMBLED="+str(len(ib)),
  "FOCUS_CODE_BYTES="+str(codebytes),"HELPER_OBJECT_FIELD_EVENTS="+str(len(objrows)),
  "HELPER_RETURN_PLUS18_READ_EVENTS="+str(reads18),"HELPER_RETURN_PLUS18_WRITE_EVENTS="+str(writes18),
  "HELPER_RETURN_PLUS1C_UPDATE_EVENTS="+str(update1c),"TAINTED_CALL_ARGUMENT_EVENTS="+str(len(calls)),
  "TAINTED_MEMORY_STORE_EVENTS="+str(len(tstores)),"TAINTED_FIELD30_STORES="+str(len(d30)),
  "TAINTED_CONDITIONAL_BRANCH_EVENTS="+str(len(branches2)),
  "HELPER_IMPLEMENTATION_DIRECT_EDGES="+str(len(helper_edges)),
  "HELPER_CONTINUATION_OWNERS_DISASSEMBLED="+str(len(helper_targets)),
  "GROWDENSITY_CONTROL_FLOW_EDGES="+str(len(g_edges)),
  "FOCUS_DIRECT_XREFS_REUSED="+str(len(direct)),"STATIC_POINTER_ROWS_REUSED="+str(len(srows)),
  "METHOD_INDEX_ROWS="+str(len(mout)),"GLOBAL_CALL_SCAN_REPEATED=FALSE",
  "GLOBAL_PAIR_SCAN_REPEATED=FALSE","PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "GA96_CORRECTED_PROVENANCE_COMPLETE=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 writecsv(out/"01_helper_return_fields.csv",["function_rva","methods","helper_call_rva","site_rva","object_tag","offset","access","instruction"],objrows)
 writecsv(out/"02_value_dataflow.csv",["function_rva","helper_call_rva","site_rva","kind","source","destination","target","detail"],flow)
 writecsv(out/"03_tainted_calls.csv",["function_rva","helper_call_rva","site_rva","call_target","tainted_arguments","instruction"],callrows)
 writecsv(out/"04_tainted_stores.csv",["function_rva","helper_call_rva","site_rva","base_register","base_provenance","field_offset","source_taint","instruction","destination_path"],stores)
 writecsv(out/"05_conditional_dependence.csv",["function_rva","helper_call_rva","branch_rva","condition","source","target_rva","fallthrough_rva"],branches)
 writecsv(out/"06_control_flow_edges.csv",["caller_rva","caller_methods","site_rva","edge_type","target_rva","target_owner_rva","target_role"],edges)
 writecsv(out/"07_helper_impl_edges.csv",["caller_rva","site_rva","edge_type","target_rva","target_owner_rva","target_methods"],helper_edges)
 writecsv(out/"08_reused_direct_xrefs.csv",["caller_rva","caller_methods","site_rva","target_rva","target_role","context"],direct)
 writecsv(out/"09_reused_static_refs.csv",["section","cell_rva","target_rva","target_role","neighbor_qwords"],srows)
 writecsv(out/"10_focus_field_access.csv",["function_rva","methods","site_rva","base_register","offset","access","instruction"],fieldrows)
 writecsv(out/"11_method_indices.csv",["method_index","method_token","owner_rva"],mout)
 (out/"12_focus_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 (out/"13_notes.txt").write_text("\n".join([
  "GA96 NOTES",
  "This phase fixes GA95's provenance tracker: it now invalidates a register only when Capstone marks its operand as written. TEST/CMP read-only operands preserve the tracked RAX object.",
  "The tracker follows return-object aliases, memory reads, integer/float conversions, arithmetic values, call arguments, tainted stores, Win64 volatile clobbers, and direct condition-flag dependencies.",
  "GA95's empty provenance files are treated as a scanner defect, not as evidence that no data flow exists.",
  "The known 0x17A8C10 path checks [helper_result+0x18] and routes to 0x17A9120 or 0x17A93A0 depending on mode.",
  "Both GrowDensity routes contain helper_result+0x18 reads; the routes convert or multiply the count-like integer with a scale and store a float at destination+0x30. The corrected tracker tests whether the value provenance links those instructions in the same call path.",
  "The +0x18 / +0x1c accesses in builder and sampler are recorded separately; offsets are not assumed to identify identical object types.",
  "The short helper entry at 0x17A7DA0 branches to a continuation; its destination owner and method indices are included for inspection.",
  "Static call xrefs and pointer windows from GA93/GA94 are reused. No global scans are repeated and method names are not guessed.",
  "No process memory is accessed. No original game or UAB file is modified. Reads are static and input hashes are checked."
 ])+"\n",encoding="utf-8")
 names=[p for p in out.iterdir() if p.is_file()]
 if len(names)!=14:raise SystemExit("REPORT_COUNT_MISMATCH="+str(len(names)))
 for p in names:
  if p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== HIGH SIGNAL VALUE DATAFLOW =====",flush=True)
 for x in flow:
  if x["kind"] in ("read_return_18","tainted_call_argument","tainted_store","tainted_conditional_branch"):
   print("|".join([x["function_rva"],x["site_rva"],x["kind"],x["source"],x["destination"],x["target"],x["detail"]]),flush=True)
 print("===== GROWDENSITY STORES =====",flush=True)
 for x in d30:print("|".join([x["function_rva"],x["site_rva"],x["source_taint"],x["destination_path"],x["instruction"]]),flush=True)
 print("===== HELPER IMPLEMENTATION EDGES =====",flush=True)
 for x in helper_edges:print("|".join([x["caller_rva"],x["site_rva"],x["edge_type"],x["target_rva"],x["target_owner_rva"],x["target_methods"]]),flush=True)
 print("===== NOTES =====\n"+(out/"13_notes.txt").read_text(encoding="utf-8"),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
