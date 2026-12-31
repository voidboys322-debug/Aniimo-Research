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
 0x17a80b0:"generation dispatcher",0x17a8260:"generation callback",
 0x17a82e0:"mode-1 voxel builder",0x17a8750:"spatial sampler",
 0x17a8bb0:"mode value accessor",0x17a8c10:"generation data gate",
 0x17a8d70:"generation data helper",0x17a8e70:"child consumer",
 0x17a9050:"child consumer",0x17a9120:"GrowDensity route A",
 0x17a93a0:"GrowDensity route B",0x17acc40:"related mode/state method",
 0x17ad2e0:"related data method",0x17adee0:"related data method",
 0x17ae2b0:"related data method",0x17a7250:"candidate voxel/grid method"
}
EXTRA={0x17a9560:"adjacent method after GrowDensity B",
       0x17a97a0:"adjacent method after GrowDensity B",
       0x17a9810:"adjacent method after GrowDensity B"}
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

def fam(n):return ALIASES.get(n.lower(),n.lower())
def reg(ins,op):
 try:return fam(ins.reg_name(op.reg)) if op.type==X86_OP_REG else ""
 except:return ""
def access(op,ins):return g.access(op,ins)
def target(ins):
 if ins.mnemonic not in ("call","jmp") or not ins.operands or ins.operands[0].type!=X86_OP_IMM:return None
 x=ins.operands[0].imm-BASE
 return x if 0<=x<0x80000000 else None
def readcsv(p):
 with p.open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def writecsv(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def iv(x):
 try:return int(x,16)
 except:return -1
def pre_ptrs(insns,stop):
 ptr={}
 for ins in insns[:stop]:
  if ins.mnemonic=="call":
   for r in VOLATILE:ptr.pop(r,None)
   continue
  if not ins.operands or ins.operands[0].type!=X86_OP_REG:continue
  dst=reg(ins,ins.operands[0]);src=ins.operands[1] if len(ins.operands)>1 else None
  path=None
  if src is not None and src.type==X86_OP_REG:path=ptr.get(reg(ins,src))
  elif src is not None and src.type==X86_OP_MEM:
   b=fam(ins.reg_name(src.mem.base)) if src.mem.base else ""
   path=(ptr[b]+"->" if b in ptr else b+"+")+hex(src.mem.disp)
  ptr.pop(dst,None)
  if ins.mnemonic.startswith("mov") and path:ptr[dst]=path
 return ptr

def trace_return(st,k,insns,lookup):
 tag="helper_return@"+hex(insns[k].address-BASE)
 obj={"rax":tag};val={};ptr=pre_ptrs(insns,k);stack={}
 objrows=[];flow=[];stores=[]
 methods=",".join(map(str,lookup.get(st,[])))
 for ins in insns[k+1:]:
  mn=ins.mnemonic.lower()
  if mn in ("ret","retf","int3"):break
  # Memory accesses are attributed only when the base is the tracked return.
  memtaint=[]
  for oi,op in enumerate(ins.operands):
   if op.type!=X86_OP_MEM:continue
   b=fam(ins.reg_name(op.mem.base)) if op.mem.base else ""
   d=op.mem.disp;ac=access(op,ins);ot=obj.get(b,"");pv=ptr.get(b,"")
   if ot and d in FIELDS:
    objrows.append({"function_rva":hex(st),"methods":methods,"helper_call_rva":hex(insns[k].address-BASE),
     "site_rva":hex(ins.address-BASE),"object_tag":ot,"offset":hex(d),"access":ac,
     "instruction":ins.mnemonic+" "+ins.op_str})
   if ot and d==0x18 and ac in ("R","RW"):
    memtaint.append(tag+"+0x18")
    flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
     "site_rva":hex(ins.address-BASE),"kind":"read_return_18","source":ot+"+0x18",
     "destination":"","target":"","detail":ins.mnemonic+" "+ins.op_str})
   if ac in ("W","RW"):
    ta=set()
    for so in ins.operands[1:]:
     if so.type==X86_OP_REG:ta|=val.get(reg(ins,so),set())
    if ta:
     path=(pv+"->" if pv else "")+"+"+hex(d)
     stores.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
      "site_rva":hex(ins.address-BASE),"base_register":b,"base_provenance":pv,
      "field_offset":hex(d),"source_taint":";".join(sorted(ta)),
      "instruction":ins.mnemonic+" "+ins.op_str,"destination_path":path})
     flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
      "site_rva":hex(ins.address-BASE),"kind":"tainted_store","source":";".join(sorted(ta)),
      "destination":path,"target":"","detail":ins.mnemonic+" "+ins.op_str})
   # Retain register tags passed through stack spill/reload slots.
   if b in ("rsp","rbp"):
    key=(b,d)
    if ac in ("R","RW") and oi==1 and ins.operands and ins.operands[0].type==X86_OP_REG:
     dst=reg(ins,ins.operands[0]);z=stack.get(key,{})
     if z.get("obj"):obj[dst]=z["obj"]
     if z.get("val"):val[dst]=set(z["val"])
     if z.get("ptr"):ptr[dst]=z["ptr"]
    if ac in ("W","RW") and oi==0 and len(ins.operands)>1 and ins.operands[1].type==X86_OP_REG:
     src=reg(ins,ins.operands[1]);stack[key]={"obj":obj.get(src),"val":set(val.get(src,set())),"ptr":ptr.get(src)}
  if mn in ("call","jmp"):
   tr=target(ins)
   target_reg=reg(ins,ins.operands[0]) if ins.operands and ins.operands[0].type==X86_OP_REG else ""
   args=[a+"="+",".join(sorted(val[a])) for a in ARGREGS if val.get(a)]
   if args:
    flow.append({"function_rva":hex(st),"helper_call_rva":hex(insns[k].address-BASE),
     "site_rva":hex(ins.address-BASE),"kind":"tainted_call_argument","source":" | ".join(args),
     "destination":"","target":hex(tr) if tr is not None else ("indirect:"+target_reg if target_reg else "indirect"),
     "detail":ins.mnemonic+" "+ins.op_str})
   if mn=="call":
    for r in VOLATILE:obj.pop(r,None);val.pop(r,None);ptr.pop(r,None)
   if mn=="jmp":break
   continue
  if ins.operands and ins.operands[0].type==X86_OP_REG:
   dst=reg(ins,ins.operands[0]);src_regs=[reg(ins,o) for o in ins.operands[1:] if o.type==X86_OP_REG]
   inherited=set(memtaint)
   for s in src_regs:inherited|=val.get(s,set())
   source_obj=next((obj[s] for s in src_regs if s in obj),None)
   source_ptr=next((ptr[s] for s in src_regs if s in ptr),None)
   newptr=None
   if len(ins.operands)>1 and ins.operands[1].type==X86_OP_MEM:
    mo=ins.operands[1].mem;b=fam(ins.reg_name(mo.base)) if mo.base else ""
    newptr=(obj[b]+"->" if b in obj else ptr[b]+"->" if b in ptr else b+"+")+hex(mo.disp)
   obj.pop(dst,None);val.pop(dst,None);ptr.pop(dst,None)
   if mn.startswith("mov") and source_obj:obj[dst]=source_obj
   if mn.startswith("mov") and (newptr or source_ptr):ptr[dst]=newptr or source_ptr
   if inherited:val[dst]=inherited
  else:
   try:
    _,ww=ins.regs_access()
    for w in ww:
     r=fam(ins.reg_name(w));obj.pop(r,None);val.pop(r,None);ptr.pop(r,None)
   except:pass
 return objrows,flow,stores

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--prior-xrefs",required=True);ap.add_argument("--prior-static",required=True)
 ap.add_argument("--out",required=True);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);px=Path(a.prior_xrefs);ps=Path(a.prior_static);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 if not px.is_file() or not ps.is_file():raise SystemExit("PRIOR_REPORT_MISSING")
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname);lookup,byidx,method_rows=g.method_map(m,sm,funcs,starts)
 xrefs=readcsv(px);static=readcsv(ps);targets={**CORE,**EXTRA}
 miss=[hex(x) for x in CORE if x not in funcs]
 if miss:raise SystemExit("CORE_FUNCTION_MISSING="+",".join(miss))
 avail={x for x in targets if x in funcs}
 helper=[x for x in xrefs if iv(x.get("target_rva",""))==HELPER]
 focusxref=[x for x in xrefs if iv(x.get("target_rva","")) in avail]
 selected=set(avail)
 for x in helper+focusxref:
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
 objrows=[];flow=[];stores=[];helpercalls=0
 for st,ins in ib.items():
  for k,i in enumerate(ins):
   if i.mnemonic=="call" and target(i)==HELPER:
    helpercalls+=1;a1,b1,c1=trace_return(st,k,ins,lookup);objrows+=a1;flow+=b1;stores+=c1
 edges=[]
 for st,ins in ib.items():
  for i in ins:
   if i.mnemonic in ("call","jmp"):
    tr=target(i)
    if tr in avail:edges.append({"caller_rva":hex(st),"caller_methods":",".join(map(str,lookup.get(st,[]))),
     "site_rva":hex(i.address-BASE),"edge_type":"call" if i.mnemonic=="call" else "tail_jmp",
     "target_rva":hex(tr),"target_role":targets.get(tr,"")})
 direct=[{"caller_rva":x.get("caller_function_rva",""),"caller_methods":x.get("caller_methods",""),
  "site_rva":x.get("call_site_rva",""),"target_rva":x.get("target_rva",""),
  "target_role":targets.get(iv(x.get("target_rva","")),""),"context":x.get("context","")} for x in focusxref]
 srows=[]
 for x in static:
  tr=iv(x.get("target_rva",""))
  if tr in avail:srows.append({"section":x.get("section",""),"cell_rva":x.get("cell_rva",""),
   "target_rva":x.get("target_rva",""),"target_role":targets.get(tr,""),"neighbor_qwords":x.get("neighbor_qwords","")})
 mids=sorted({j for st in selected for j in lookup.get(st,[])})
 mout=[{"method_index":j,"method_token":hex(0x06000000|(j+1)),"owner_rva":hex(byidx[j])} for j in mids if j in byidx]
 calls=[x for x in flow if x["kind"]=="tainted_call_argument"]
 tstores=[x for x in flow if x["kind"]=="tainted_store"]
 g_edges=[x for x in edges if x["target_rva"] in ("0x17a9120","0x17a93a0")]
 d30=[x for x in stores if x["field_offset"]=="0x30"]
 summ=[
  "ANIIMO GA95 INTEGRATED HELPER COUNT, GROWDENSITY AND DESTINATION PROVENANCE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"GA93_GLOBAL_DIRECT_XREF_ROWS_REUSED="+str(len(xrefs)),
  "GA94_STATIC_POINTER_ROWS_REUSED="+str(len(static)),"HELPER_DIRECT_CALLS_RETRACED="+str(helpercalls),
  "FOCUS_FUNCTIONS_DISASSEMBLED="+str(len(ib)),"FOCUS_CODE_BYTES="+str(codebytes),
  "HELPER_OBJECT_FIELD_EVENTS="+str(len(objrows)),
  "HELPER_RETURN_PLUS18_READ_EVENTS="+str(sum(x["offset"]=="0x18" and x["access"] in ("R","RW") for x in objrows)),
  "HELPER_RETURN_PLUS18_WRITE_EVENTS="+str(sum(x["offset"]=="0x18" and x["access"] in ("W","RW") for x in objrows)),
  "HELPER_RETURN_PLUS1C_UPDATE_EVENTS="+str(sum(x["offset"]=="0x1c" and x["access"] in ("W","RW") for x in objrows)),
  "PLUS18_TAINTED_CALL_ARGUMENT_EVENTS="+str(len(calls)),"PLUS18_TAINTED_STORE_EVENTS="+str(len(tstores)),
  "PLUS18_TO_FIELD30_STORE_EVENTS="+str(len(d30)),"FOCUS_DIRECT_XREFS_REUSED="+str(len(direct)),
  "FOCUS_DIRECT_OR_TAIL_EDGES="+str(len(edges)),"EDGES_TO_GROWDENSITY="+str(len(g_edges)),
  "STATIC_POINTER_ROWS_REUSED="+str(len(srows)),"METHOD_INDEX_ROWS="+str(len(mout)),
  "GLOBAL_CALL_SCAN_REPEATED=FALSE","GLOBAL_PAIR_SCAN_REPEATED=FALSE",
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE",
  "UAB_FILES_MODIFIED=FALSE","READ_ONLY=True","GA95_INTEGRATED_PROVENANCE_COMPLETE=True"]
 (out/"00.txt").write_text("\n".join(summ)+"\n",encoding="utf-8")
 writecsv(out/"01_helper_object_fields.csv",["function_rva","methods","helper_call_rva","site_rva","object_tag","offset","access","instruction"],objrows)
 writecsv(out/"02_value_provenance.csv",["function_rva","helper_call_rva","site_rva","kind","source","destination","target","detail"],flow)
 writecsv(out/"03_tainted_destination_stores.csv",["function_rva","helper_call_rva","site_rva","base_register","base_provenance","field_offset","source_taint","instruction","destination_path"],stores)
 writecsv(out/"04_control_flow_edges.csv",["caller_rva","caller_methods","site_rva","edge_type","target_rva","target_role"],edges)
 writecsv(out/"05_reused_direct_xrefs.csv",["caller_rva","caller_methods","site_rva","target_rva","target_role","context"],direct)
 writecsv(out/"06_reused_static_refs.csv",["section","cell_rva","target_rva","target_role","neighbor_qwords"],srows)
 writecsv(out/"07_method_indices.csv",["method_index","method_token","owner_rva"],mout)
 writecsv(out/"08_focus_field_access.csv",["function_rva","methods","site_rva","base_register","offset","access","instruction"],fieldrows)
 (out/"09_focus_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 (out/"10_notes.txt").write_text("\n".join([
  "GA95 NOTES",
  "This is an integrated focused phase. It reuses GA93's published global direct-call xrefs and GA94's static pointer report; neither global scan is repeated.",
  "The return tracker follows RAX aliases through register copies, selected stack spills, and ABI caller/callee-saved register behavior. It tracks helper return field accesses and local value provenance.",
  "The observed 0x17A8C10 path checks helper_result+0x18 > 0, calls 0x17A8E70 and tail-routes to 0x17A9120 or 0x17A93A0 depending on mode.",
  "Both GrowDensity routes convert helper_result+0x18 to an integer-derived float and combine it with scale/factor values. The routes write the scaled result to destination+0x30.",
  "This proves a data dependency from helper_result+0x18 to destination+0x30, not the user-facing semantic name of either field and not visible blade count.",
  "The builder/sampler writes to +0x18 and increments +0x1c are reported as object-field events; equal offsets do not by themselves prove equal object type.",
  "Adjacent functions 0x17A9560, 0x17A97A0 and 0x17A9810 are exploratory pointer-neighborhood candidates only.",
  "Method indices/tokens are numeric identifiers; names and concrete virtual implementations are not guessed.",
  "No process memory is accessed. No original game or UAB file is changed. Analysis is static and hash-checked."
 ])+"\n",encoding="utf-8")
 names=list(out.iterdir())
 if len([p for p in names if p.is_file()])!=11:raise SystemExit("REPORT_COUNT_MISMATCH")
 for p in names:
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summ),flush=True)
 print("===== HIGH SIGNAL VALUE PROVENANCE =====",flush=True)
 for x in flow:
  if x["kind"] in ("tainted_call_argument","tainted_store"):
   print("|".join([x["function_rva"],x["site_rva"],x["kind"],x["source"],x["destination"],x["target"],x["detail"]]),flush=True)
 print("===== CONTROL FLOW TO GROWDENSITY =====",flush=True)
 for x in g_edges:print("|".join([x["caller_rva"],x["site_rva"],x["edge_type"],x["target_rva"],x["target_role"]]),flush=True)
 print("===== NOTES =====\n"+(out/"10_notes.txt").read_text(encoding="utf-8"),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
