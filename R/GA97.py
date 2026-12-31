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
 0x17a7a00:"candidate initializer",
 0x17a7ce0:"child getter",
 0x17a7da0:"lazy collection getter",
 0x17a80b0:"generation dispatcher",
 0x17a8260:"generation callback",
 0x17a82e0:"mode-1 position builder",
 0x17a8750:"spatial position sampler",
 0x17a8bb0:"mode-dependent value accessor",
 0x17a8c10:"collection count gate",
 0x17a8d70:"generation data helper",
 0x17a8e70:"collection count consumer",
 0x17a9050:"generation child consumer",
 0x17a9120:"GrowDensity route A",
 0x17a93a0:"GrowDensity route B",
 0x17a9560:"adjacent method 19575",
 0x17a97a0:"adjacent initializer/getter 19576",
 0x17a9810:"adjacent lazy collection getter 19578",
 0x17a98f0:"adjacent position/state consumer 19581",
 0x17acc40:"related mode/state method",
 0x17ad2e0:"related data method",
 0x17adee0:"related data method",
 0x17ae2b0:"related data method",
 0x17a7250:"candidate voxel/grid processor"
}
FIELDS={0x10,0x14,0x18,0x1c,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x58,0x5c,0x60,0x64,0x68,0x148}
ALIASES={}
for fam,vals in {
 "rax":"rax eax ax al ah","rbx":"rbx ebx bx bl bh","rcx":"rcx ecx cx cl ch",
 "rdx":"rdx edx dx dh","rsi":"rsi esi si sil","rdi":"rdi edi di dil",
 "rbp":"rbp ebp bp bpl","rsp":"rsp esp sp spl",
 "r8":"r8 r8d r8w r8b","r9":"r9 r9d r9w r9b","r10":"r10 r10d r10w r10b",
 "r11":"r11 r11d r11w r11b","r12":"r12 r12d r12w r12b","r13":"r13 r13d r13w r13b",
 "r14":"r14 r14d r14w r14b","r15":"r15 r15d r15w r15b"
}.items():
 for v in vals.split():ALIASES[v]=fam
for i in range(16):ALIASES["xmm"+str(i)]="xmm"+str(i)
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}|{"xmm"+str(i) for i in range(6)}
ARGREGS=("rcx","rdx","r8","r9","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5")
JCC={x for x in ("ja jae jb jbe jc je jg jge jl jle jna jnae jnb jnbe jnc jne jng jnge jnl jnle jno jnp jns jnz jo jp jpe jpo js jz").split()}
RMW={"add","sub","and","or","xor","imul","inc","dec","neg","not",
     "addss","addsd","subss","subsd","mulss","mulsd","divss","divsd",
     "minss","minsd","maxss","maxsd","sqrtss","sqrtsd","shl","shr","sar",
     "sal","rol","ror","xadd","cmpxchg"}

def fam(n):return ALIASES.get(n.lower(),n.lower())
def reg(ins,op):
 try:return fam(ins.reg_name(op.reg)) if op.type==X86_OP_REG else ""
 except:return ""
def target_any(ins):
 if not ins.operands or ins.operands[0].type!=X86_OP_IMM:return None
 x=ins.operands[0].imm-BASE
 return x if 0<=x<0x80000000 else None
def target(ins):
 return target_any(ins) if ins.mnemonic in ("call","jmp") else None
def access(op,ins):return g.access(op,ins)
def readmem(op,ins):return access(op,ins) in ("R","RW")
def writemem(op,ins):return access(op,ins) in ("W","RW")
def iv(x):
 try:return int(x,16)
 except:return -1
def readcsv(p):
 with p.open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def writecsv(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def disasm_range(m,off,rv,size):
 o=off(rv)
 if o is None:return "RAW_RANGE_UNMAPPED "+hex(rv)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=False
 end=min(len(m),o+size)
 return "\n".join("%08X %-9s %s"%(i.address-BASE,i.mnemonic,i.op_str) for i in md.disasm(m[o:end],BASE+rv))

def trace_helper_return(st,k,insns,lookup):
 tag="helper_return@"+hex(insns[k].address-BASE)
 obj={"rax":tag}
 vals={}
 ptr={"rcx":"this"}
 stack_vals={}
 stack_ptr={}
 rows=[];flow=[];stores=[];calls=[];branches=[]
 flag_sources=set()
 methods=",".join(map(str,lookup.get(st,[])))
 for ins in insns[k+1:]:
  mn=ins.mnemonic.lower()
  if mn in ("ret","retf","int3"):break
  try:
   r_idx,w_idx=ins.regs_access()
   rregs={fam(ins.reg_name(x)) for x in r_idx}
   wregs={fam(ins.reg_name(x)) for x in w_idx}
  except:
   rregs=set();wregs=set()
  mem_sources=set()
  for oi,op in enumerate(ins.operands):
   if op.type!=X86_OP_MEM:continue
   b=fam(ins.reg_name(op.mem.base)) if op.mem.base else ""
   d=op.mem.disp
   ac=access(op,ins)
   object_tag=obj.get(b)
   base_path=ptr.get(b,"")
   if object_tag and d in FIELDS:
    rows.append({"function_rva":hex(st),"methods":methods,
     "helper_call_rva":hex(insns[k].address-BASE),"site_rva":hex(ins.address-BASE),
     "object_tag":object_tag,"offset":hex(d),"access":ac,
     "instruction":ins.mnemonic+" "+ins.op_str})
   if object_tag and readmem(op,ins):
    src=object_tag+"+"+hex(d)
    mem_sources.add(src)
    if d==0x18:
     flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
      "site_rva":hex(ins.address-BASE),"kind":"read_count_18","source":src,
      "destination":"","target":"","detail":ins.mnemonic+" "+ins.op_str})
   if b in ("rsp","rbp"):
    key=(b,d)
    if readmem(op,ins) and key in stack_vals:
     mem_sources |= stack_vals[key]
    if writemem(op,ins):
     src=set()
     for rr in rregs:src |= vals.get(rr,set())
     if src:stack_vals[key]=src
     if len(ins.operands)>1 and ins.operands[1].type==X86_OP_REG:
      sr=reg(ins,ins.operands[1]);stack_ptr[key]=ptr.get(sr,"")
   if writemem(op,ins):
    src=set()
    for rr in rregs:src |= vals.get(rr,set())
    # A read/modify/write instruction may have a memory source too.
    src |= mem_sources
    if src:
     dest=(base_path+"->" if base_path else (b+"->" if b else ""))+hex(d)
     stores.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
      "site_rva":hex(ins.address-BASE),"base_register":b,"base_provenance":base_path,
      "field_offset":hex(d),"source_taint":";".join(sorted(src)),
      "instruction":ins.mnemonic+" "+ins.op_str,"destination_path":dest})
     flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
      "site_rva":hex(ins.address-BASE),"kind":"tainted_store","source":";".join(sorted(src)),
      "destination":dest,"target":"","detail":ins.mnemonic+" "+ins.op_str})
  src_taint=set(mem_sources)
  for rr in rregs:src_taint |= vals.get(rr,set())
  if mn in ("cmp","test","comiss","ucomiss","comisd","ucomisd") or (mn in RMW):
   if src_taint:flag_sources=set(src_taint)
   elif mn in ("cmp","test","comiss","ucomiss","comisd","ucomisd"):flag_sources=set()
  if mn in JCC and flag_sources:
   branches.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
    "branch_rva":hex(ins.address-BASE),"condition":mn,"source":";".join(sorted(flag_sources)),
    "target_rva":hex(target_any(ins)) if target_any(ins) is not None else "",
    "fallthrough_rva":hex(ins.address+ins.size-BASE)})
   flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
    "site_rva":hex(ins.address-BASE),"kind":"tainted_conditional_branch",
    "source":";".join(sorted(flag_sources)),"destination":"control-flow",
    "target":hex(target_any(ins)) if target_any(ins) is not None else "",
    "detail":mn+" "+ins.op_str})
  if mn in ("call","jmp"):
   tr=target(ins)
   treg=reg(ins,ins.operands[0]) if ins.operands and ins.operands[0].type==X86_OP_REG else ""
   args=[a+"="+",".join(sorted(vals[a])) for a in ARGREGS if vals.get(a)]
   if args:
    calls.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
     "site_rva":hex(ins.address-BASE),"call_target":hex(tr) if tr is not None else ("indirect:"+treg if treg else "indirect"),
     "tainted_arguments":" | ".join(args),"instruction":ins.mnemonic+" "+ins.op_str})
    flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
     "site_rva":hex(ins.address-BASE),"kind":"tainted_call_argument","source":" | ".join(args),
     "destination":"","target":hex(tr) if tr is not None else ("indirect:"+treg if treg else "indirect"),
     "detail":ins.mnemonic+" "+ins.op_str})
   if mn=="call":
    for rr in VOLATILE:
     obj.pop(rr,None);vals.pop(rr,None);ptr.pop(rr,None)
    flag_sources=set()
   else:break
   continue
  # Memory store source provenance and register transfer use Capstone's full register read/write sets.
  for wr in wregs:
   old_obj=obj.pop(wr,None);old_val=vals.pop(wr,None);old_ptr=ptr.pop(wr,None)
   if src_taint:vals[wr]=set(src_taint)
  if ins.operands and ins.operands[0].type==X86_OP_REG and mn.startswith("mov"):
   dst=reg(ins,ins.operands[0])
   source_regs=[reg(ins,o) for o in ins.operands[1:] if o.type==X86_OP_REG]
   source_obj=next((obj[s] for s in source_regs if s in obj),None)
   source_ptr=next((ptr[s] for s in source_regs if s in ptr),None)
   new_ptr=None
   if len(ins.operands)>1 and ins.operands[1].type==X86_OP_MEM:
    mo=ins.operands[1].mem;b=fam(ins.reg_name(mo.base)) if mo.base else ""
    if b in obj:new_ptr=obj[b]+"->"+hex(mo.disp)
    elif b in ptr:new_ptr=ptr[b]+"->"+hex(mo.disp)
    elif b in ("rsp","rbp"):new_ptr=stack_ptr.get((b,mo.disp))
   if source_obj:obj[dst]=source_obj
   if new_ptr or source_ptr:ptr[dst]=new_ptr or source_ptr
  elif ins.operands and ins.operands[0].type==X86_OP_REG and mn=="lea":
   dst=reg(ins,ins.operands[0]);mo=ins.operands[1].mem if len(ins.operands)>1 and ins.operands[1].type==X86_OP_MEM else None
   if mo:
    b=fam(ins.reg_name(mo.base)) if mo.base else ""
    if b in obj:ptr[dst]=obj[b]+"->"+hex(mo.disp)
    elif b in ptr:ptr[dst]=ptr[b]+"->"+hex(mo.disp)
  # Explicit register copies carry object identity. Values are already propagated via regs_access.
 return rows,flow,stores,branches,calls

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--prior-xrefs",required=True);ap.add_argument("--prior-static",required=True)
 ap.add_argument("--prior-ga96",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);px=Path(a.prior_xrefs);ps=Path(a.prior_static);p96=Path(a.prior_ga96);out=Path(a.out)
 out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 for q in (px,ps):
  if not q.is_file():raise SystemExit("PRIOR_REPORT_MISSING="+str(q))
 prior_edge_file=p96/"06_control_flow_edges.csv"
 if not prior_edge_file.is_file():raise SystemExit("PRIOR_REPORT_MISSING="+str(prior_edge_file))
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,method_rows=g.method_map(m,sm,funcs,starts)
 xrefs=readcsv(px);static=readcsv(ps);prior_edges=readcsv(p96/"06_control_flow_edges.csv")
 targets=dict(CORE)
 missing=[hex(x) for x in CORE if x not in funcs]
 if missing:raise SystemExit("CORE_FUNCTIONS_MISSING="+",".join(missing))
 available=set(CORE)
 helper_x=[x for x in xrefs if iv(x.get("target_rva",""))==HELPER]
 target_x=[x for x in xrefs if iv(x.get("target_rva","")) in available]
 selected=set(available)
 for x in helper_x+target_x:
  c=iv(x.get("caller_function_rva",""))
  if c in funcs:selected.add(c)
 if len(selected)>150:raise SystemExit("FOCUS_FUNCTION_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>25_000_000:raise SystemExit("FOCUS_CODE_BYTES_LIMIT="+str(codebytes))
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
 # Analyze all helper-return sites with full register read/write tracking.
 retrows=[];flow=[];stores=[];branches=[];calls=[];helpercalls=0
 for st,ins in ib.items():
  for k,i in enumerate(ins):
   if i.mnemonic=="call" and target(i)==HELPER:
    helpercalls+=1;a1,b1,c1,d1,e1=trace_helper_return(st,k,ins,lookup)
    retrows+=a1;flow+=b1;stores+=c1;branches+=d1;calls+=e1
 # Collection-like object field patterns in builders, sampler, helper consumers and GrowDensity.
 collection_rows=[];operation_rows=[]
 for st,ins in ib.items():
  for i in ins:
   for op in i.operands:
    if op.type!=X86_OP_MEM:continue
    d=op.mem.disp
    if d not in (0x10,0x14,0x18,0x1c,0x20,0x28):continue
    b=fam(i.reg_name(op.mem.base)) if op.mem.base else ""
    ac=access(op,i)
    role=""
    if d==0x10 and ac in ("R","RW"):role="backing_array_pointer_candidate"
    elif d==0x18 and ac in ("R","RW"):role="element_count_or_array_length"
    elif d==0x18 and ac in ("W","RW"):role="count_write_or_clear"
    elif d==0x1c and ac in ("W","RW"):role="version_increment_candidate"
    elif d==0x20:role="sync_or_first_element_field_candidate"
    elif d==0x28:role="third_component_or_adjacent_field_candidate"
    row={"function_rva":hex(st),"methods":",".join(map(str,lookup.get(st,[]))),
     "site_rva":hex(i.address-BASE),"base_register":b,"offset":hex(d),"access":ac,
     "role_candidate":role,"instruction":i.mnemonic+" "+i.op_str}
    collection_rows.append(row)
    if (st==0x17a82e0 and 0x17a8500<=i.address-BASE<=0x17a8640) or (st==0x17a8750 and 0x17a87d0<=i.address-BASE<=0x17a8ab0):
     operation_rows.append(row)
 # Conditional branch from the short lazy getter is important even if no call/jmp edge exists.
 helper_edges=[];helper_targets=set();helper_targets_raw=set()
 helper_ins=ib.get(HELPER,[])
 for i in helper_ins:
  if i.mnemonic not in JCC|{"call","jmp"}:continue
  tr=target_any(i)
  if tr is None:continue
  own=g.owner(tr,funcs,starts)
  helper_edges.append({"source_function":hex(HELPER),"site_rva":hex(i.address-BASE),
   "edge_type":i.mnemonic,"target_rva":hex(tr),
   "target_owner_rva":hex(own) if own is not None else "",
   "target_methods":",".join(map(str,lookup.get(own,[]))) if own is not None else "",
   "target_in_executable":str(g.secname(tr) in ("il2cpp",".text")).lower() if hasattr(g,"secname") else ""})
  if own is not None and own not in ib:helper_targets.add(own)
  else:helper_targets_raw.add(tr)
 helper_raw="\n===== HELPER CONDITIONAL/TAIL TARGETS =====\n"
 for tr in sorted(helper_targets_raw):
  helper_raw+="\nRAW_TARGET="+hex(tr)+"\n"+disasm_range(m,off,tr,0x100)+"\n"
 for st in sorted(helper_targets):
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));ib[st]=ins
  helper_raw+="\nFUNCTION_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st)+"\n"
  helper_raw+="\n".join("%08X %-9s %s"%(i.address-BASE,i.mnemonic,i.op_str) for i in ins)+"\n"
 # Function-level direct/tail control-flow links to known generation routes/getters.
 edge_rows=[]
 for st,ins in ib.items():
  for i in ins:
   if i.mnemonic not in ("call","jmp"):continue
   tr=target(i)
   if tr in available or (st in helper_targets and tr is not None):
    own=g.owner(tr,funcs,starts) if tr is not None else None
    edge_rows.append({"caller_rva":hex(st),"caller_methods":",".join(map(str,lookup.get(st,[]))),
     "site_rva":hex(i.address-BASE),"edge_type":i.mnemonic,"target_rva":hex(tr),
     "target_owner_rva":hex(own) if own is not None else "",
     "target_role":targets.get(tr,"helper continuation/other")})
 # Compact, manually anchored code chains for the two density routes.
 chain_specs=[
  ("route_A_initial_count",0x17a9120,0x17a9236,0x17a924d,0x17a926b,"helper Count -> float conversion -> runtime property call"),
  ("route_A_scaled_count",0x17a9120,0x17a9332,0x17a9341,0x17a934d,"helper Count -> float conversion -> multiply by scale -> this+0x50+0x30"),
  ("route_B_initial_count",0x17a93a0,0x17a94b1,0x17a94c8,0x17a94e6,"helper Count -> float conversion -> runtime property call"),
  ("route_B_scaled_count",0x17a93a0,0x17a9505,0x17a9514,0x17a951f,"integer factor * helper Count -> float -> this+0x50+0x30")
 ]
 grow_chains=[]
 for name,fn,callsite,readsite,endsite,desc in chain_specs:
  grow_chains.append({"chain":name,"function_rva":hex(fn),"helper_call_rva":hex(callsite),
   "count_read_rva":hex(readsite),"final_call_or_store_rva":hex(endsite),
   "description":desc})
 sampler=[]
 sin=ib.get(0x17a8750,[])
 for i in sin:
  rv=i.address-BASE
  if 0x17a8770<=rv<=0x17a8aA0 or (i.mnemonic in JCC and 0x17a8a20<=rv<=0x17a8a90):
   sampler.append({"site_rva":hex(rv),"instruction":i.mnemonic+" "+i.op_str,
    "role_candidate":"input_budget_or_spacing" if rv in (0x17a877f,0x17a87a3,0x17a8802,0x17a880a,0x17a8815) else
                     "collection_count_or_loop_control" if rv in (0x17a8a32,0x17a8a5e,0x17a8a94) else "spatial_sample_flow"})
 # Reuse prior direct xrefs and static windows; no global scan is repeated.
 direct=[{"caller_rva":x.get("caller_function_rva",""),"caller_methods":x.get("caller_methods",""),
  "site_rva":x.get("call_site_rva",""),"target_rva":x.get("target_rva",""),
  "target_role":targets.get(iv(x.get("target_rva","")),""),"context":x.get("context","")} for x in target_x]
 srows=[]
 for x in static:
  tr=iv(x.get("target_rva",""))
  if tr in available:srows.append({"section":x.get("section",""),"cell_rva":x.get("cell_rva",""),
   "target_rva":x.get("target_rva",""),"target_role":targets.get(tr,""),"neighbor_qwords":x.get("neighbor_qwords","")})
 mids=sorted({j for st in ib for j in lookup.get(st,[])})
 mout=[{"method_index":j,"method_token":hex(0x06000000|(j+1)),"owner_rva":hex(byidx[j])} for j in mids if j in byidx]
 d30=[x for x in stores if x["field_offset"]=="0x30"]
 tbranches=[x for x in flow if x["kind"]=="tainted_conditional_branch"]
 tcalls=[x for x in flow if x["kind"]=="tainted_call_argument"]
 tstores=[x for x in flow if x["kind"]=="tainted_store"]
 summary=[
  "ANIIMO GA97 COLLECTION COUNT, POSITION VECTOR AND GROWDENSITY CONTROL CHAIN (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "GA93_GLOBAL_DIRECT_XREF_ROWS_REUSED="+str(len(xrefs)),
  "GA94_STATIC_POINTER_ROWS_REUSED="+str(len(static)),
  "GA96_CONTROL_FLOW_ROWS_REUSED="+str(len(prior_edges)),
  "HELPER_RETURN_CALLS_RETRACED="+str(helpercalls),
  "FOCUS_FUNCTIONS_DISASSEMBLED="+str(len(ib)),
  "FOCUS_CODE_BYTES="+str(codebytes),
  "HELPER_RETURN_FIELD_EVENTS="+str(len(retrows)),
  "HELPER_RETURN_COUNT_18_READS="+str(sum(x["offset"]=="0x18" and x["access"] in ("R","RW") for x in retrows)),
  "HELPER_RETURN_COUNT_18_WRITES="+str(sum(x["offset"]=="0x18" and x["access"] in ("W","RW") for x in retrows)),
  "HELPER_RETURN_VERSION_1C_UPDATES="+str(sum(x["offset"]=="0x1c" and x["access"] in ("W","RW") for x in retrows)),
  "COLLECTION_LAYOUT_FIELD_ROWS="+str(len(collection_rows)),
  "BUILDER_SAMPLER_COLLECTION_OPERATION_ROWS="+str(len(operation_rows)),
  "RMW_AWARE_TAINTED_CALLS="+str(len(tcalls)),
  "RMW_AWARE_TAINTED_STORES="+str(len(tstores)),
  "RMW_AWARE_FIELD30_STORES="+str(len(d30)),
  "RMW_AWARE_CONDITIONAL_DEPENDENCIES="+str(len(tbranches)),
  "HELPER_BRANCH_TARGETS="+str(len(helper_edges)),
  "HELPER_BRANCH_TARGET_OWNERS="+str(len(helper_targets)),
  "HELPER_RAW_TARGETS_DISASSEMBLED="+str(len(helper_targets_raw)),
  "GROWDENSITY_EXPLICIT_CHAINS="+str(len(grow_chains)),
  "SAMPLER_INPUT_AND_COUNT_ROWS="+str(len(sampler)),
  "FOCUS_DIRECT_XREFS_REUSED="+str(len(direct)),
  "STATIC_POINTER_ROWS_REUSED="+str(len(srows)),
  "METHOD_INDEX_ROWS="+str(len(mout)),
  "GLOBAL_CALL_SCAN_REPEATED=FALSE","GLOBAL_PAIR_SCAN_REPEATED=FALSE",
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "GA97_COLLECTION_AND_DENSITY_CHAIN_COMPLETE=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 writecsv(out/"01_helper_return_fields.csv",["function_rva","methods","helper_call_rva","site_rva","object_tag","offset","access","instruction"],retrows)
 writecsv(out/"02_collection_layout.csv",["function_rva","methods","site_rva","base_register","offset","access","role_candidate","instruction"],collection_rows)
 writecsv(out/"03_collection_operations.csv",["function_rva","methods","site_rva","base_register","offset","access","role_candidate","instruction"],operation_rows)
 writecsv(out/"04_value_dataflow.csv",["function_rva","helper_call_rva","site_rva","kind","source","destination","target","detail"],flow)
 writecsv(out/"05_tainted_calls.csv",["function_rva","helper_call_rva","site_rva","call_target","tainted_arguments","instruction"],calls)
 writecsv(out/"06_tainted_stores.csv",["function_rva","helper_call_rva","site_rva","base_register","base_provenance","field_offset","source_taint","instruction","destination_path"],stores)
 writecsv(out/"07_conditional_dependence.csv",["function_rva","helper_call_rva","branch_rva","condition","source","target_rva","fallthrough_rva"],branches)
 writecsv(out/"08_growdensity_chains.csv",["chain","function_rva","helper_call_rva","count_read_rva","final_call_or_store_rva","description"],grow_chains)
 writecsv(out/"09_sampler_inputs.csv",["site_rva","role_candidate","instruction"],sampler)
 writecsv(out/"10_helper_branch_edges.csv",["source_function","site_rva","edge_type","target_rva","target_owner_rva","target_methods","target_in_executable"],helper_edges)
 (out/"11_helper_branch_disasm.txt").write_text(helper_raw+"\n",encoding="utf-8")
 writecsv(out/"12_control_flow_edges.csv",["caller_rva","caller_methods","site_rva","edge_type","target_rva","target_owner_rva","target_role"],edge_rows)
 writecsv(out/"13_reused_direct_xrefs.csv",["caller_rva","caller_methods","site_rva","target_rva","target_role","context"],direct)
 writecsv(out/"14_reused_static_refs.csv",["section","cell_rva","target_rva","target_role","neighbor_qwords"],srows)
 writecsv(out/"15_focus_field_access.csv",["function_rva","methods","site_rva","base_register","offset","access","instruction"],fieldrows)
 writecsv(out/"16_method_indices.csv",["method_index","method_token","owner_rva"],mout)
 (out/"17_focus_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 (out/"18_notes.txt").write_text("\n".join([
  "GA97 NOTES",
  "This phase reuses GA93's direct-call xrefs, GA94's static pointer windows and GA96's focused control-flow report. It does not repeat global call or paired-field scans.",
  "The +0x10/+0x18/+0x1c pattern is strongly compatible with a managed List<T>-style collection: backing-array pointer, element count, and version counter. It is not yet a formally recovered C# type name.",
  "The builder shows the collection's +0x18 size being read, compared with the backing array's +0x18 length, incremented, and used to address a new element. Each element is stored at a 12-byte stride with 8 bytes plus 4 bytes, compatible with a Vector3-like 3-float element.",
  "The builder and spatial sampler clear a collection by incrementing +0x1c and writing zero to +0x18. These operations further support the collection interpretation.",
  "The spatial sampler receives EDX from dispatcher field +0x34 and XMM2 from field +0x38. It converts the integer input through sqrt and uses the returned collection Count for loop/termination decisions. +0x34 is therefore a spatial sampling budget/input, not a proven final blade count.",
  "GrowDensity route A and route B read helper-return Count (+0x18), convert or multiply it by a scale/factor, and store a float into this+0x50+0x30. The numeric value is tied to the generated collection Count but is not itself proven to equal visible grass instances.",
  "The route-A and route-B call/store chains are reported independently. A taint trace is heuristic and is not full path-sensitive SSA.",
  "The helper 0x17A7DA0 tests this+0x60 and branches to a conditional target. Its target owner and raw disassembly are included; missing owner metadata does not imply no code.",
  "Adjacent methods 0x17A9560, 0x17A97A0, 0x17A9810 and 0x17A98F0 are exploratory. Similar receiver offsets are not assumed to prove identical object types.",
  "No process memory is accessed. No game or UAB file is modified. All files are static and hash-checked."
 ])+"\n",encoding="utf-8")
 names=[p for p in out.iterdir() if p.is_file()]
 if len(names)!=19:raise SystemExit("REPORT_COUNT_MISMATCH="+str(len(names)))
 for p in names:
  if p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== COLLECTION OPERATIONS =====",flush=True)
 for x in operation_rows:print("|".join([x["function_rva"],x["site_rva"],x["base_register"],x["offset"],x["access"],x["role_candidate"],x["instruction"]]),flush=True)
 print("===== GROWDENSITY TAINTED STORES =====",flush=True)
 for x in d30:print("|".join([x["function_rva"],x["site_rva"],x["source_taint"],x["destination_path"],x["instruction"]]),flush=True)
 print("===== HELPER BRANCH TARGETS =====",flush=True)
 for x in helper_edges:print("|".join([x["site_rva"],x["edge_type"],x["target_rva"],x["target_owner_rva"],x["target_methods"]]),flush=True)
 print("===== NOTES =====\n"+(out/"18_notes.txt").read_text(encoding="utf-8"),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
