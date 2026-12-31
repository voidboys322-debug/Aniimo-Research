#!/usr/bin/env python3
import argparse,csv
from pathlib import Path
import GA90 as g
from capstone.x86_const import (
 X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,
 X86_INS_CALL,X86_INS_JMP
)

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
SLOTS=(0xD0,0xD8,0xE0,0xE8)
GEN={
 0x17a7250:"spatial/grid processor",
 0x17a7a00:"generator initializer",
 0x17a7da0:"position-list helper",
 0x17a80b0:"generation dispatcher",
 0x17a8260:"generation callback",
 0x17a82e0:"mode-1 position builder",
 0x17a8750:"spatial sampler",
 0x17a8c10:"position-count gate",
 0x17a8e70:"generated-position helper",
 0x17a9120:"GrowDensity route A",
 0x17a93a0:"GrowDensity route B",
 0x17a8b90:"mode-dependent scale accessor A",
 0x17a8bb0:"mode-dependent scale accessor B"
}
GEN_START=19530
GEN_END=19590
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}
REGS={"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"}
MOVS={"mov","movzx","movsx","movsxd","movss","movsd","movups","movaps","movdqa","movdqu","movq","movd","movntps","movntdq"}
READS={"cmp","test","comiss","ucomiss","bt","push","prefetcht0","prefetchnta","prefetcht1","prefetcht2"}
RMWS={"inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"}

def hx(x):
 try:return int(str(x),0) if str(x).lower().startswith("0x") else int(str(x))
 except:return None

def csv_write(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
  w.writeheader()
  w.writerows(rows)

def canon(n):
 m={"eax":"rax","ax":"rax","al":"rax","ah":"rax","ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
 "ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx","edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx",
 "esi":"rsi","si":"rsi","sil":"rsi","edi":"rdi","di":"rdi","dil":"rdi",
 "ebp":"rbp","bp":"rbp","bpl":"rbp","esp":"rsp","sp":"rsp","spl":"rsp","eip":"rip","ip":"rip"}
 for i in range(8,16):
  m[f"r{i}d"]=f"r{i}";m[f"r{i}w"]=f"r{i}";m[f"r{i}b"]=f"r{i}"
 return m.get(n,n)

def mem_access(ins,idx):
 mn=ins.mnemonic.lower()
 if mn=="lea":return "ADDRESS"
 if mn in MOVS:return "W" if idx==0 else "R"
 if mn in READS:return "R"
 if mn in RMWS:return "RW"
 return "?"

def typ(ins,op):
 mn=ins.mnemonic.lower()
 if mn in ("movss","addss","subss","mulss","divss","comiss","ucomiss","sqrtss","minss","maxss"):return "FLOAT32"
 if mn in ("movsd","addsd","subsd","mulsd","divsd","comisd","ucomisd","sqrtsd","minsd","maxsd"):return "FLOAT64"
 if mn in ("movups","movaps","movdqa","movdqu","movntps","movntdq"):return "XMM128"
 return {1:"BYTE",2:"WORD",4:"DWORD32",8:"QWORD64",16:"XMM128"}.get(getattr(op,"size",0),"SIZE_"+str(getattr(op,"size",0)))

def alias_src(ins,op,aliases):
 if op.type==X86_OP_REG:
  return aliases.get(canon(ins.reg_name(op.reg)),"")
 if op.type==X86_OP_MEM:
  b=canon(ins.reg_name(op.mem.base)) if op.mem.base else ""
  src=aliases.get(b,"")
  if not src:return ""
  return src+("->ADDR" if ins.mnemonic.lower()=="lea" else "->DEREF")+("+"+hex(op.mem.disp) if op.mem.disp else "")
 return ""

def source_meta(ins):
 if len(ins.operands)<2:return ("","")
 op=ins.operands[1]
 if op.type==X86_OP_REG:return ("REG",ins.reg_name(op.reg))
 if op.type==X86_OP_IMM:return ("IMM",hex(op.imm))
 if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
  va=ins.address+ins.size+op.mem.disp
  return ("RIP_MEM",hex(va-BASE))
 return ("","")

def scan_function(md,m,funcs,st,methods):
 if st not in funcs:return [],[],[]
 en,fo=funcs[st]
 aliases={"rcx":"ARG1","rdx":"ARG2","r8":"ARG3","r9":"ARG4"}
 accesses=[];writers=[];indirect=[]
 for ins in md.disasm(m[fo:fo+en-st],BASE+st):
  ops=ins.operands
  # Capture slot reads/writes through ARG1 or a pointer derived from ARG1.
  for oi,op in enumerate(ops):
   if op.type!=X86_OP_MEM:continue
   me=op.mem
   if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index:continue
   br=canon(ins.reg_name(me.base))
   origin=aliases.get(br,"")
   if not origin.startswith("ARG1"):continue
   if me.disp not in SLOTS:continue
   ac=mem_access(ins,oi)
   source_kind,source_value=source_meta(ins) if oi==0 else ("","")
   value_origin=""
   if oi==0 and len(ops)>1:value_origin=alias_src(ins,ops[1],aliases)
   row={"function_rva":hex(st),"method_indices":",".join(map(str,methods.get(st,[]))),
    "site_rva":hex(ins.address-BASE),"base_register":br,"base_origin":origin,
    "offset":hex(me.disp),"access":ac,"operand_type":typ(ins,op),
    "operand_size":str(getattr(op,"size",0)),"source_kind":source_kind,
    "source_value":source_value,"source_origin":value_origin,
    "instruction":ins.mnemonic+" "+ins.op_str}
   accesses.append(row)
   if ac in ("W","RW"):
    writers.append(row)
  # Capture indirect calls/jumps whose target came from the receiver's class/dispatch structure.
  if ins.id in (X86_INS_CALL,X86_INS_JMP) and ops:
   op=ops[0]
   target_origin=""
   if op.type==X86_OP_REG:
    target_origin=aliases.get(canon(ins.reg_name(op.reg)),"")
   elif op.type==X86_OP_MEM:
    target_origin=alias_src(ins,op,aliases)
   if target_origin.startswith("ARG1") and ("0xd0" in target_origin or "0xe0" in target_origin):
    indirect.append({"function_rva":hex(st),"method_indices":",".join(map(str,methods.get(st,[]))),
     "site_rva":hex(ins.address-BASE),"branch":ins.mnemonic,
     "target_origin":target_origin,"instruction":ins.mnemonic+" "+ins.op_str})
  if ins.id==X86_INS_CALL:
   for r in VOLATILE:aliases.pop(r,None)
   continue
  if not ops or ops[0].type!=X86_OP_REG:continue
  dest=canon(ins.reg_name(ops[0].reg))
  if dest not in REGS:continue
  src=""
  if len(ops)>1 and ins.mnemonic.lower() in MOVS|{"lea"}:
   src=alias_src(ins,ops[1],aliases)
  if src:aliases[dest]=src
  else:aliases.pop(dest,None)
 return accesses,writers,indirect

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 md=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);md.detail=True
 all_access=[];all_writers=[];all_indirect=[];func_counts={}
 for n,st in enumerate(starts,1):
  rr,ww,ii=scan_function(md,m,funcs,st,lookup)
  if rr or ii:
   all_access.extend(rr);all_writers.extend(ww);all_indirect.extend(ii)
   func_counts[st]={"access":len(rr),"writes":len(ww),"indirect":len(ii)}
  if n%20000==0:print("SCANNED_PDATA_FUNCTIONS="+str(n),flush=True)
 writer_starts={hx(x["function_rva"]) for x in all_writers}
 writer_starts.discard(None)
 # One additional full PDATA pass collects direct CALL and JMP xrefs to discovered writers.
 targets=writer_starts|set(GEN)
 calls=[];jmp_rows=[]
 for n,st in enumerate(starts,1):
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if ins.id not in (X86_INS_CALL,X86_INS_JMP) or not ins.operands or ins.operands[0].type!=X86_OP_IMM:continue
   tr=ins.operands[0].imm-BASE
   if tr not in targets:continue
   row={"target_rva":hex(tr),"caller_rva":hex(st),"site_rva":hex(ins.address-BASE),
    "method_indices":",".join(map(str,lookup.get(st,[])))}
   if ins.id==X86_INS_CALL:
    row["call_site_rva"]=row["site_rva"];row["caller_size"]=str(funcs[st][0]-st);calls.append(row)
   else:jmp_rows.append(row)
  if n%50000==0:print("SCANNED_PDATA_BRANCHES="+str(n),flush=True)
 call_rows=[{"target_rva":x["target_rva"],"caller_rva":x["caller_rva"],
  "call_site_rva":x["call_site_rva"],"caller_size":x["caller_size"],
  "target_role":GEN.get(hx(x["target_rva"]),"slot-writer candidate")} for x in calls]
 by_target={}
 for r in all_access:
  by_target.setdefault((r["function_rva"],r["offset"]),0)
  by_target[(r["function_rva"],r["offset"])]+=1
 function_rows=[]
 for st,c in func_counts.items():
  function_rows.append({"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
   "slot_accesses":c["access"],"slot_writes":c["writes"],"indirect_dispatches":c["indirect"],
   "role":"generator" if st in GEN else ("slot writer" if c["writes"] else "slot reader/caller")})
 function_rows.sort(key=lambda x:(int(x["slot_writes"]),int(x["indirect_dispatches"]),int(x["slot_accesses"])),reverse=True)
 family=[]
 for ix in range(GEN_START,GEN_END+1):
  if ix in byidx:
   st=byidx[ix]
   family.append({"method_index":str(ix),"method_token":hex(0x06000000|(ix+1)),
    "function_rva":hex(st),"function_size":str(funcs[st][0]-st),
    "is_generator_seed":str(st in GEN).lower()})
 # Keep all writers and high-value dispatchers in the disassembly; cap unrelated noise.
 focus=set(GEN)|writer_starts
 focus.update(hx(x["caller_rva"]) for x in call_rows if hx(x["target_rva"]) in GEN)
 focus.update(hx(x["caller_rva"]) for x in jmp_rows if hx(x["target_rva"]) in GEN)
 focus={x for x in focus if x in funcs}
 ranked=sorted(writer_starts,key=lambda x:(sum(1 for r in all_writers if hx(r["function_rva"])==x and r["base_origin"].startswith("ARG1->DEREF")),
  sum(1 for r in all_writers if hx(r["function_rva"])==x)),reverse=True)
 focus=set(GEN)|set(ranked[:100])|{x for x in focus if x in GEN}
 focus_text=[]
 for st in sorted(focus):
  en,fo=funcs[st]
  focus_text.append("\n"+"="*88+"\nGA105_FOCUS_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   focus_text.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 # Summaries separate receiver writes from writes through the receiver's first pointer.
 deref_writes=[r for r in all_writers if r["base_origin"].startswith("ARG1->DEREF")]
 slot_writers=[r for r in all_writers if r["offset"] in ("0xd0","0xe0")]
 indirect_slot=[r for r in all_indirect if ("+0xd0" in r["target_origin"] or "+0xe0" in r["target_origin"])]
 summary=[
 "ANIIMO GA105 FULL-PDATA VIRTUAL DISPATCH SLOT WRITER / INDIRECT TARGET TRACE (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
 "UNIQUE_SCRIPT_METHOD_OWNERS="+str(len(lookup)),
 "ALL_PDATA_FUNCTIONS_SCANNED_FOR_SLOT_ACCESS="+str(len(funcs)),
 "FUNCTIONS_WITH_SLOT_ACCESS_OR_INDIRECT_DISPATCH="+str(len(func_counts)),
 "SLOT_OFFSETS="+",".join(hex(x) for x in SLOTS),
 "SLOT_ACCESS_ROWS="+str(len(all_access)),"SLOT_WRITE_ROWS="+str(len(all_writers)),
 "WRITES_THROUGH_ARG1_DEREF="+str(len(deref_writes)),
 "FUNCTIONS_WRITING_THROUGH_ARG1_DEREF="+str(len({hx(x["function_rva"]) for x in deref_writes})),
 "FUNCTIONS_WRITING_D0_OR_E0="+str(len({hx(x["function_rva"]) for x in slot_writers})),
 "INDIRECT_CALL_OR_JMP_ROWS="+str(len(all_indirect)),
 "INDIRECT_CALL_OR_JMP_THROUGH_D0_OR_E0="+str(len(indirect_slot)),
 "GENERATOR_INDIRECT_DISPATCH_ROWS="+str(sum(1 for x in all_indirect if hx(x["function_rva"]) in GEN)),
 "GENERATOR_DIRECT_CALL_XREFS="+str(sum(1 for x in calls if hx(x["target_rva"]) in GEN)),
 "GENERATOR_DIRECT_JMP_XREFS="+str(sum(1 for x in jmp_rows if hx(x["target_rva"]) in GEN)),
 "SLOT_WRITER_DIRECT_CALL_XREFS="+str(sum(1 for x in calls if hx(x["target_rva"]) in writer_starts)),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 access_fields=["function_rva","method_indices","site_rva","base_register","base_origin","offset","access","operand_type","operand_size","source_kind","source_value","source_origin","instruction"]
 csv_write(out/"01_slot_access_all.csv",access_fields,all_access)
 csv_write(out/"02_slot_writers.csv",access_fields,all_writers)
 csv_write(out/"03_indirect_dispatch_calls.csv",["function_rva","method_indices","site_rva","branch","target_origin","instruction"],all_indirect)
 csv_write(out/"04_function_slot_summary.csv",["function_rva","method_indices","slot_accesses","slot_writes","indirect_dispatches","role"],function_rows)
 csv_write(out/"05_direct_callers.csv",["target_rva","caller_rva","call_site_rva","caller_size","target_role"],call_rows)
 csv_write(out/"06_direct_jmp_xrefs.csv",["target_rva","caller_rva","site_rva","method_indices"],jmp_rows)
 csv_write(out/"07_generator_method_lineage.csv",["method_index","method_token","function_rva","function_size","is_generator_seed"],family)
 (out/"08_focus_disasm.txt").write_text("\n".join(focus_text)+"\n",encoding="utf-8")
 notes=[
 "GA105 scans every PDATA function, not only Scripts method owners, for accesses to +0xD0/+0xD8/+0xE0/+0xE8 through ARG1 and pointer chains derived from ARG1.",
 "Writes through ARG1->DEREF are stronger candidates for initializing the dispatch structure read by the generation dispatcher. Direct field writes through ARG1 alone may belong to an unrelated receiver and must not be conflated.",
 "The dispatcher loads object->[0] and then reads +0xD0/+0xD8 or +0xE0/+0xE8 from that pointed-to structure. The indirect-call alias report records the dataflow chain when it remains visible across register moves.",
 "A slot access is not proof that a slot is an IL2CPP virtual method entry. Confirm the stored pointer, paired metadata pointer, object/class identity, and call path before assigning a semantic role.",
 "Direct CALL/JMP xrefs are supplemental. Indirect dispatch and runtime-populated metadata can have no direct xref to their final target.",
 "No process memory is accessed or modified. Original GameAssembly.dll, metadata and UAB bundles remain read-only."
 ]
 (out/"09_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("REPORT_FILES="+str(len(list(out.iterdir()))),flush=True)
if __name__=="__main__":main()
