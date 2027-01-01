#!/usr/bin/env python3
"""GA113: targeted upstream object-flow scan for Aniimo vegetation generation."""
import argparse,csv,hashlib,time
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
IDX_LO,IDX_HI=19440,19660
FIELDS={0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68}
CORE={0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68}
TARGETS={
 0x17a6710:"method19530",0x17a6860:"method19531",0x17a7020:"method19535",
 0x17a7120:"method19536",0x17a71b0:"method19537",0x17a7250:"method19538",
 0x17a78f0:"method19539",0x17a7a00:"initializer_method19540",
 0x17a7aa0:"registry_method19541",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",
 0x17a8d70:"generation_fallback",0x17a8e70:"generated_position_helper",
 0x17a9120:"GrowDensity_route_A",0x17a93a0:"Blossom_route_B"
}
SPECIAL_PARENTS={0x82f740,0x17a6f30}
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11","eax","ecx","edx","r8d","r9d","r10d","r11d"}

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def methods(lookup,owner):
 return ",".join(map(str,lookup.get(owner,[])))

def regname(ins,reg):
 try:return ins.reg_name(reg).lower()
 except Exception:return ""

def field_scan(m,funcs,selected,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 accesses=[];writes=[];store_contexts=[];call_contexts=[]
 init_alias={"rcx":("arg0_rcx",0),"rdx":("arg1_rdx",0),"r8":("arg2_r8",0),"r9":("arg3_r9",0)}
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
  aliases=dict(init_alias);meth=methods(lookup,st)
  write_indexes=[]
  for ix,ins in enumerate(insns):
   for op in ins.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem;base=regname(ins,me.base);idx=regname(ins,me.index)
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or idx:continue
    disp=me.disp
    if disp not in FIELDS:continue
    ac=g.access(op,ins)
    origin,baseoff=aliases.get(base,("",0))
    effective=baseoff+disp
    row={"function_rva":hex(st),"methods":meth,"site_rva":hex(ins.address-BASE),
      "base_register":base,"base_origin":origin,"base_origin_offset":hex(baseoff),
      "field_offset":hex(disp),"effective_arg_offset":hex(effective) if origin else "",
      "access":ac,"instruction":ins.mnemonic+" "+ins.op_str}
    accesses.append(row)
    if ac in ("W","RW"):
     writes.append(row.copy());write_indexes.append(ix)
   # alias propagation after reading current instruction
   ops=ins.operands
   if len(ops)>=2 and ops[0].type==X86_OP_REG:
    dst=regname(ins,ops[0].reg);src=ops[1]
    if ins.mnemonic.lower() in ("mov","movabs") and src.type==X86_OP_REG:
     source=regname(ins,src.reg)
     if source in aliases:aliases[dst]=aliases[source]
     else:aliases.pop(dst,None)
    elif ins.mnemonic.lower()=="lea" and src.type==X86_OP_MEM:
     source=regname(ins,src.mem.base);idxname=regname(ins,src.mem.index)
     if source in aliases and not idxname:
      a,o=aliases[source];aliases[dst]=(a,o+src.mem.disp)
     else:aliases.pop(dst,None)
    elif ins.mnemonic.lower() in ("add","sub") and src.type==X86_OP_IMM and dst in aliases:
     a,o=aliases[dst];aliases[dst]=(a,o+(src.imm if ins.mnemonic.lower()=="add" else -src.imm))
    elif dst in aliases and ins.mnemonic.lower() not in ("cmp","test"):
     aliases.pop(dst,None)
   if ins.group(CS_GRP_CALL):
    for r in VOLATILE:aliases.pop(r,None)
  for ix in write_indexes:
   ins=insns[ix]
   store_contexts.append("\nSTORE_FUNCTION="+hex(st)+" METHODS="+meth+" SITE="+hex(ins.address-BASE))
   for j in range(max(0,ix-6),min(len(insns),ix+6)):
    x=insns[j]
    store_contexts.append((">>" if ix==j else "  ")+" %08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
  for ix,ins in enumerate(insns):
   if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-BASE
    if dest in TARGETS:
     call_contexts.append("\nCALLER="+hex(st)+" METHODS="+meth+" SITE="+hex(ins.address-BASE)+" TARGET="+hex(dest)+" ROLE="+TARGETS[dest])
     for j in range(max(0,ix-8),min(len(insns),ix+7)):
      x=insns[j];call_contexts.append((">>" if ix==j else "  ")+" %08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
  if st in SPECIAL_PARENTS or st not in selected:
   pass
 return accesses,writes,"\n".join(store_contexts)+"\n","\n".join(call_contexts)+"\n"

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,imagebase=g.parse_pe(dll)
 if imagebase!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPTS_OWNERS="+str(len(lookup)),flush=True)
 first=g.direct_calls(m,secs,off,funcs,starts,set(TARGETS))
 first_owners={int(x["caller_rva"],16) for x in first}
 second=g.direct_calls(m,secs,off,funcs,starts,SPECIAL_PARENTS)
 second_owners={int(x["caller_rva"],16) for x in second}
 band_owners={owner for idx,owner in byidx.items() if IDX_LO<=idx<=IDX_HI}
 explicit={x for x in TARGETS if x in funcs}
 selected=band_owners|first_owners|second_owners|explicit|SPECIAL_PARENTS
 selected={x for x in selected if x in funcs}
 if len(selected)>900:raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(selected)))
 print("PHASE=OWNERS BAND="+str(len(band_owners))+" FIRST_CALLERS="+str(len(first_owners))+" SECOND_CALLERS="+str(len(second_owners))+" SELECTED="+str(len(selected)),flush=True)
 accesses,writes,store_ctx,call_ctx=field_scan(m,funcs,selected,lookup)
 owner_rows=[]
 for st in sorted(selected):
  en,fo=funcs[st]
  owner_rows.append({"owner_rva":hex(st),"size":en-st,"scripts_methods":methods(lookup,st),
   "in_neighborhood":str(st in band_owners).lower(),"direct_caller_of_target":str(st in first_owners).lower(),
   "parent_of_special_caller":str(st in second_owners).lower(),"target_function":TARGETS.get(st,"")})
 call_rows=[]
 for label,rows in (("FOCUS_TARGET_CALLERS",first),("SPECIAL_PARENT_CALLERS",second)):
  for x in rows:
   x=x.copy();x["call_tier"]=label;x["caller_methods"]=methods(lookup,int(x["caller_rva"],16));call_rows.append(x)
 write_rows=[x for x in writes if int(x["field_offset"],16) in CORE]
 band_access=[x for x in accesses if x["function_rva"] in {hex(v) for v in band_owners}]
 external={int(x["owner_rva"],16) for x in owner_rows if x["in_neighborhood"]=="false"}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=False
 dis=[]
 for st in sorted(external):
  if st not in funcs:continue
  en,fo=funcs[st]
  dis.append("\n"+"="*88+"\nEXTERNAL_OWNER="+hex(st)+" METHODS="+methods(lookup,st)+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   dis.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 summary=[
  "ANIIMO GA113 TARGETED UPSTREAM FIELD ORIGIN SCAN (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
  "NEIGHBOR_METHOD_RANGE="+str(IDX_LO)+"-"+str(IDX_HI),
  "NEIGHBOR_METHOD_OWNERS="+str(len(band_owners)),
  "FOCUS_TARGETS="+str(len(TARGETS)),
  "DIRECT_CALL_XREF_ROWS="+str(len(first)),
  "DIRECT_CALLER_OWNERS="+str(len(first_owners)),
  "SPECIAL_PARENT_XREF_ROWS="+str(len(second)),
  "SPECIAL_PARENT_OWNERS="+str(len(second_owners)),
  "SELECTED_OWNERS="+str(len(selected)),
  "FIELD_ACCESS_ROWS="+str(len(accesses)),
  "FIELD_WRITE_ROWS="+str(len(writes)),
  "CORE_FIELD_WRITES="+str(len(write_rows)),
  "EXTERNAL_DISASM_OWNERS="+str(len(external)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=8","GA113_TARGETED_SCAN_COMPLETE=True"]
 csvout(out/"00_owners.csv",["owner_rva","size","scripts_methods","in_neighborhood","direct_caller_of_target","parent_of_special_caller","target_function"],owner_rows)
 csvout(out/"01_call_graph.csv",["call_tier","target_rva","caller_rva","caller_methods","call_site_rva","caller_size"],call_rows)
 csvout(out/"02_field_access.csv",["function_rva","methods","site_rva","base_register","base_origin","base_origin_offset","field_offset","effective_arg_offset","access","instruction"],accesses)
 csvout(out/"03_field_writes.csv",["function_rva","methods","site_rva","base_register","base_origin","base_origin_offset","field_offset","effective_arg_offset","access","instruction"],write_rows)
 (out/"04_external_callers_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 (out/"05_store_contexts.txt").write_text(store_ctx,encoding="utf-8")
 (out/"06_target_call_contexts.txt").write_text(call_ctx,encoding="utf-8")
 (out/"07_notes.txt").write_text("\n".join([
  "GA113 STATIC READ-ONLY NOTES",
  "Scope: method owners 19440-19660, direct E8 callers of generator lifecycle/generation methods, plus direct callers of special parents 0x82F740 and 0x17A6F30.",
  "Object-flow aliases start from Windows x64 argument registers RCX/RDX/R8/R9. Copies and simple LEA/add/sub are propagated; volatile aliases are cleared at calls.",
  "The alias model is a bounded static heuristic. It can distinguish argument-origin field access but does not prove class identity, lifetime, virtual dispatch targets, or runtime values.",
  "Direct calls are resolved by E8 scan and Capstone validation. Indirect calls, virtual dispatch, interface calls, callbacks and data-driven targets may not appear in the call graph.",
  "Offsets with the same displacement on different base objects must not be assumed to be the same structure.",
  "No process memory is read or written; game/UAB files are not modified."
 ])+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== FOCUS CALLERS =====",flush=True)
 for x in call_rows:print(",".join([x["call_tier"],x["target_rva"],x["caller_rva"],x["caller_methods"],x["call_site_rva"]]),flush=True)
 print("===== CORE FIELD WRITES =====",flush=True)
 for x in write_rows:print(",".join([x["function_rva"],x["methods"],x["site_rva"],x["base_register"],x["base_origin"],x["field_offset"],x["instruction"]]),flush=True)
 print("===== ARGUMENT ORIGIN WRITES =====",flush=True)
 for x in write_rows:
  if x["base_origin"]:print(",".join([x["function_rva"],x["site_rva"],x["base_origin"],x["effective_arg_offset"],x["instruction"]]),flush=True)
 m.close();f.close()

if __name__=="__main__":main()
