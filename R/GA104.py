#!/usr/bin/env python3
import argparse,csv,hashlib
from pathlib import Path
import GA90 as g
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_INS_CALL,X86_INS_JMP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
GEN={
 0x17a7a00:"generator initializer",
 0x17a7250:"spatial/grid processor",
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
WATCH=(0x18,0x20,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x58,0x5c,0x60,0x64,0x68)
VTABLE=(0xc0,0xc8,0xd0,0xd8,0xe0,0xe8,0xf0,0xf8)
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}
MOVS={"mov","movzx","movsx","movsxd","movss","movsd","movups","movaps","movdqa","movdqu","movq","movd","movntps","movntdq"}
READS={"cmp","test","comiss","ucomiss","bt","push","prefetcht0","prefetchnta","prefetcht1","prefetcht2"}
RMWS={"inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"}
REGS={"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"}

def hx(x):
 try:return int(str(x),0) if str(x).lower().startswith("0x") else int(str(x))
 except:return None
def csv_write(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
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
 if op.type==X86_OP_REG:return aliases.get(canon(ins.reg_name(op.reg)),"")
 if op.type==X86_OP_MEM:
  b=canon(ins.reg_name(op.mem.base)) if op.mem.base else ""
  src=aliases.get(b,"")
  if not src:return ""
  return src+("->ADDR" if ins.mnemonic.lower()=="lea" else "->DEREF")+("+"+hex(op.mem.disp) if op.mem.disp else "")
 return ""
def scan_one(md,m,funcs,st,lookup):
 if st not in funcs:return [],[],[]
 en,fo=funcs[st]
 aliases={"rcx":"ARG1","rdx":"ARG2","r8":"ARG3","r9":"ARG4"}
 fields=[];writes=[];vrows=[]
 for ins in md.disasm(m[fo:fo+en-st],BASE+st):
  for oi,op in enumerate(ins.operands):
   if op.type!=X86_OP_MEM:continue
   me=op.mem
   if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index:continue
   br=canon(ins.reg_name(me.base));origin=aliases.get(br,"UNKNOWN")
   ac=mem_access(ins,oi);kind=typ(ins,op);disp=me.disp
   if disp in WATCH and origin=="ARG1":
    row={"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
     "site_rva":hex(ins.address-BASE),"base_register":br,"offset":hex(disp),"access":ac,
     "operand_type":kind,"operand_size":str(getattr(op,"size",0)),"base_origin":origin,
     "instruction":ins.mnemonic+" "+ins.op_str}
    fields.append(row)
    if ac in ("W","RW"):writes.append(row)
   if disp in VTABLE and origin.startswith("ARG1"):
    vrows.append({"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
     "site_rva":hex(ins.address-BASE),"offset":hex(disp),"access":ac,
     "base_origin":origin,"instruction":ins.mnemonic+" "+ins.op_str})
  if ins.id==X86_INS_CALL:
   for r in VOLATILE:aliases.pop(r,None)
   continue
  if not ins.operands or ins.operands[0].type!=X86_OP_REG:continue
  dest=canon(ins.reg_name(ins.operands[0].reg))
  if dest not in REGS:continue
  src=""
  if len(ins.operands)>1 and ins.mnemonic.lower() in MOVS|{"lea"}:
   src=alias_src(ins,ins.operands[1],aliases)
  if src:aliases[dest]=src
  else:aliases.pop(dest,None)
 return fields,writes,vrows

def build_candidate(st,lookup,rows):
 byoff={}
 for r in rows:
  if r["access"] not in ("W","RW"):continue
  off=hx(r["offset"])
  byoff.setdefault(off,{}).setdefault(r["operand_type"],0)
  byoff[off][r["operand_type"]]+=1
 def has(off,t):return byoff.get(off,{}).get(t,0)>0
 score=0
 if has(0x30,"DWORD32"):score+=5
 if has(0x34,"DWORD32"):score+=5
 if has(0x38,"FLOAT32"):score+=6
 if has(0x40,"QWORD64") or has(0x40,"XMM128"):score+=1
 if has(0x50,"QWORD64") or has(0x50,"XMM128"):score+=1
 if has(0x60,"QWORD64"):score+=1
 if has(0x64,"FLOAT32") or has(0x64,"DWORD32"):score+=1
 if has(0x68,"QWORD64"):score+=1
 if has(0x3c,"FLOAT32") or has(0x3c,"DWORD32"):score+=1
 if has(0x48,"FLOAT32"):score+=1
 if has(0x5c,"FLOAT32"):score+=1
 exact=has(0x30,"DWORD32") and has(0x34,"DWORD32") and has(0x38,"FLOAT32")
 alltypes={}
 for off,ts in byoff.items():alltypes[hex(off)]="|".join(sorted(ts))
 return {"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
  "score":score,"typed_30_34_38_match":str(exact).lower(),
  "w30":str(sum(byoff.get(0x30,{}).values())),"w34":str(sum(byoff.get(0x34,{}).values())),
  "w38":str(sum(byoff.get(0x38,{}).values())),"w40":str(sum(byoff.get(0x40,{}).values())),
  "w50":str(sum(byoff.get(0x50,{}).values())),
  "types30":"|".join(sorted(byoff.get(0x30,{}))),"types34":"|".join(sorted(byoff.get(0x34,{}))),
  "types38":"|".join(sorted(byoff.get(0x38,{}))),"types40":"|".join(sorted(byoff.get(0x40,{}))),
  "types50":"|".join(sorted(byoff.get(0x50,{}))),
  "all_written_offsets":";".join(k+":"+v for k,v in sorted(alltypes.items()))}

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 md=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);md.detail=True
 method_starts=sorted(lookup)
 all_fields=[];all_writes=[];all_vtable=[];per_func={}
 for n,st in enumerate(method_starts,1):
  rr,ww,vv=scan_one(md,m,funcs,st,lookup)
  per_func[st]=ww
  all_fields.extend(rr);all_writes.extend(ww);all_vtable.extend(vv)
  if n%5000==0:print("SCANNED_METHOD_OWNERS="+str(n),flush=True)
 cand=[]
 for st,rows in per_func.items():
  if rows:
   q=build_candidate(st,lookup,rows)
   if int(q["score"])>=5:cand.append(q)
 cand.sort(key=lambda x:(x["typed_30_34_38_match"]=="true",int(x["score"]),int(x["w30"])+int(x["w34"])+int(x["w38"])),reverse=True)
 top={hx(x["function_rva"]) for x in cand[:100]}
 exact={hx(x["function_rva"]) for x in cand if x["typed_30_34_38_match"]=="true"}
 family={}
 for ix,st in byidx.items():
  if GEN_START<=ix<=GEN_END:family.setdefault(st,[]).append(ix)
 family_starts=sorted(family)
 gen_targets=set(GEN)|family_starts
 call_targets=set(GEN)|top
 calls=g.direct_calls(m,secs,off,funcs,starts,call_targets)
 jmp_rows=[]
 for st in sorted(funcs):
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if ins.id==X86_INS_JMP and ins.operands and ins.operands[0].type==X86_OP_REG:continue
   if ins.id==X86_INS_JMP and ins.operands and ins.operands[0].type==X86_OP_MEM:continue
   if ins.id==X86_INS_JMP and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr in call_targets:
     jmp_rows.append({"target_rva":hex(tr),"caller_rva":hex(st),"site_rva":hex(ins.address-BASE),
      "method_indices":",".join(map(str,lookup.get(st,[])))})
 # Exact receiver-field access in the generator's own method-index neighborhood.
 gen_fields=[];gen_writes=[]
 for st in family_starts:
  rr,ww,_=scan_one(md,m,funcs,st,{st:family[st]})
  gen_fields.extend(rr);gen_writes.extend(ww)
 family_rows=[{"method_index":str(ix),"method_token":hex(0x06000000|(ix+1)),
   "function_rva":hex(byidx[ix]),"function_size":str(funcs[byidx[ix]][0]-byidx[ix]),
   "is_generator_seed":str(byidx[ix] in GEN).lower()}
  for ix in range(GEN_START,GEN_END+1) if ix in byidx]
 # Keep a focused instruction report: generator neighborhood + top candidates + direct callers.
 focus_starts=set(family_starts)|set(GEN)|top
 focus_starts.update(hx(x["caller_rva"]) for x in calls if hx(x["target_rva"]) in GEN)
 focus_starts.update(hx(x["caller_rva"]) for x in jmp_rows if hx(x["target_rva"]) in GEN)
 focus_starts={x for x in focus_starts if x in funcs}
 focus=[]
 for st in sorted(focus_starts):
  en,fo=funcs[st]
  focus.append("\n"+"="*88+"\nGA104_FOCUS_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   focus.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 # Candidate xrefs summarize generator direct links and top candidate direct links.
 call_rows=[{"target_rva":x["target_rva"],"caller_rva":x["caller_rva"],"call_site_rva":x["call_site_rva"],
  "caller_size":str(x.get("caller_size","")),"target_role":GEN.get(hx(x["target_rva"]),"field-writer candidate")} for x in calls]
 # Only output detailed field rows on relevant offsets and candidate/family methods.
 cand_starts=top|set(family_starts)
 selected_writes=[x for x in all_writes if hx(x["function_rva"]) in cand_starts]
 selected_vt=[x for x in all_vtable if hx(x["function_rva"]) in cand_starts or hx(x["function_rva"]) in top]
 summary=[
 "ANIIMO GA104 CORRECTED GENERATOR RECEIVER-WRITER / METHOD LINEAGE (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
 "UNIQUE_SCRIPT_METHOD_OWNERS_SCANNED="+str(len(method_starts)),
 "ARG1_FIELD_ACCESS_ROWS="+str(len(all_fields)),"ARG1_FIELD_WRITE_ROWS="+str(len(all_writes)),
 "CANDIDATES_SCORE_GE_5="+str(len(cand)),"EXACT_TYPED_30_DWORD_34_DWORD_38_FLOAT32="+str(len(exact)),
 "GENERATOR_METHOD_INDEX_RANGE="+str(GEN_START)+"-"+str(GEN_END),
 "GENERATOR_FAMILY_METHODS_FOUND="+str(len(family_rows)),
 "GENERATOR_FAMILY_FUNCTIONS="+str(len(family_starts)),
 "GENERATOR_FAMILY_FIELD_ACCESS_ROWS="+str(len(gen_fields)),
 "GENERATOR_FAMILY_FIELD_WRITE_ROWS="+str(len(gen_writes)),
 "GENERATOR_DIRECT_CALL_XREFS="+str(sum(1 for x in calls if hx(x["target_rva"]) in GEN)),
 "GENERATOR_DIRECT_JMP_XREFS="+str(sum(1 for x in jmp_rows if hx(x["target_rva"]) in GEN)),
 "ARG1_VTABLE_SLOT_ACCESS_ROWS="+str(len(all_vtable)),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE",
 "UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csv_write(out/"01_writer_candidates.csv",["function_rva","method_indices","score","typed_30_34_38_match","w30","w34","w38","w40","w50","types30","types34","types38","types40","types50","all_written_offsets"],cand)
 csv_write(out/"02_all_arg1_field_writes.csv",["function_rva","method_indices","site_rva","base_register","offset","access","operand_type","operand_size","base_origin","instruction"],all_writes)
 csv_write(out/"03_generator_family_fields.csv",["function_rva","method_indices","site_rva","base_register","offset","access","operand_type","operand_size","base_origin","instruction"],gen_fields)
 csv_write(out/"04_generator_family_methods.csv",["method_index","method_token","function_rva","function_size","is_generator_seed"],family_rows)
 csv_write(out/"05_direct_callers.csv",["target_rva","caller_rva","call_site_rva","caller_size","target_role"],call_rows)
 csv_write(out/"06_direct_jmp_xrefs.csv",["target_rva","caller_rva","site_rva","method_indices"],jmp_rows)
 csv_write(out/"07_arg1_virtual_slot_access.csv",["function_rva","method_indices","site_rva","offset","access","base_origin","instruction"],selected_vt)
 (out/"08_focus_disasm.txt").write_text("\n".join(focus)+"\n",encoding="utf-8")
 notes=[
 "GA104 re-runs the receiver-field writer scan across every unique Scripts method owner using corrected MOV-family operand direction; it does not reuse GA102 candidate ranking.",
 "A generator receiver candidate requires a typed ARG1 write signature at +0x30 DWORD32, +0x34 DWORD32 and +0x38 FLOAT32. Extra fields +0x3C/+0x40/+0x50/+0x60/+0x64/+0x68 help rank candidates but are not mandatory.",
 "The generator family is selected from native method indices 19530-19590, including known dispatcher, callback, sampler and initializer owners. Neighbors are context, not assumed type members.",
 "Virtual slot memory accesses are reported separately. They identify possible vtable dispatch patterns but do not prove the target method without object/type lineage.",
 "No process memory is accessed or modified. Original GameAssembly.dll, metadata and UAB bundles remain read-only."
 ]
 (out/"09_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("REPORT_FILES="+str(len(list(out.iterdir()))),flush=True)
if __name__=="__main__":main()
