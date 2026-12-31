#!/usr/bin/env python3
import argparse,csv,struct,hashlib
from pathlib import Path
import GA90 as g
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_INS_CALL,X86_INS_JMP,X86_REG_RIP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
GA102_WRITERS_SHA="80dc7308ca18785f26326b4b34c7002bd9e7788f"
GA102_COMMIT="3eacd74b52fcf70fd91b414daca130ca12f719db"
WRITER_BRANCH="ga102c-261231_193204"

GEN={
 0x17a7a00:"generator initializer candidate",
 0x17a7da0:"generator collection helper",
 0x17a80b0:"generation dispatcher",
 0x17a8260:"generation callback",
 0x17a82e0:"mode-1 position builder",
 0x17a8750:"spatial sampler",
 0x17a8c10:"generated-position count gate",
 0x17a8e70:"generated-position helper",
 0x17a9120:"GrowDensity route A",
 0x17a93a0:"GrowDensity route B"
}
PROBE={
 0xab6c30:"partial mode/budget/scale setter candidate",
 0xab7330:"setter active-path tail target",
 0xab7490:"setter inactive-path cleanup target",
 0xb64120:"float-state/interpolation false-positive candidate",
 0xb5e770:"float-state false-positive candidate",
 0xa39250:"vector/record copy false-positive candidate",
 0x17f9270:"GA101 top-score typed false positive",
 0x17b2e00:"GA100 unreferenced initializer candidate",
 0x17b6710:"GA100 unreferenced initializer candidate",
 0x17ac900:"neighboring timer/progress state method"
}
FIELDS=(0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x58,0x60,0x64,0x68)
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}
MOVS={"mov","movzx","movsx","movsxd","movss","movsd","movups","movaps","movdqa","movdqu","movq","movd","movntps","movntdq"}
READS={"cmp","test","comiss","ucomiss","bt","push","prefetcht0","prefetchnta","prefetcht1","prefetcht2"}
RMWS={"inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"}
REGS={"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"}

def csv_read(p):
 with p.open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def csv_write(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def blob_sha1(p):
 b=p.read_bytes()
 return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def hx(x):
 try:return int(str(x),0) if str(x).lower().startswith("0x") else int(str(x))
 except:return None
def indexes(x):
 out=[]
 for v in str(x or "").split(","):
  try:out.append(int(v.strip()))
  except:pass
 return out
def canon(n):
 m={"eax":"rax","ax":"rax","al":"rax","ah":"rax","ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
 "ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx","edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx",
 "esi":"rsi","si":"rsi","sil":"rsi","edi":"rdi","di":"rdi","dil":"rdi",
 "ebp":"rbp","bp":"rbp","bpl":"rbp","esp":"rsp","sp":"rsp","spl":"rsp","eip":"rip","ip":"rip"}
 for i in range(8,16):
  m[f"r{i}d"]=f"r{i}";m[f"r{i}w"]=f"r{i}";m[f"r{i}b"]=f"r{i}"
 return m.get(n,n)
def mem_access(ins,idx,op):
 mn=ins.mnemonic.lower()
 if mn=="lea":return "ADDRESS"
 if mn in MOVS:return "W" if idx==0 else "R"
 if mn in READS:return "R"
 if mn in RMWS:return "RW"
 a=getattr(op,"access",0)
 if a==1:return "R"
 if a==2:return "W"
 if a==3:return "RW"
 return "?"
def operand_type(ins,op):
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
  disp=op.mem.disp
  return src+("->ADDR" if ins.mnemonic.lower()=="lea" else "->DEREF")+("+"+hex(disp) if disp else "")
 return ""
def analyze_func(md,m,funcs,st,lookup):
 if st not in funcs:return [],[]
 en,fo=funcs[st];aliases={"rcx":"ARG1","rdx":"ARG2","r8":"ARG3","r9":"ARG4"}
 rows=[];stores=[]
 for ins in md.disasm(m[fo:fo+en-st],BASE+st):
  for oi,op in enumerate(ins.operands):
   if op.type!=X86_OP_MEM:continue
   me=op.mem
   if me.base in (0,X86_REG_RIP,g.X86_REG_RSP,g.X86_REG_RBP) or me.index or me.disp not in FIELDS:continue
   br=canon(ins.reg_name(me.base));origin=aliases.get(br,"UNKNOWN");ac=mem_access(ins,oi,op);kind=operand_type(ins,op)
   row={"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
    "site_rva":hex(ins.address-BASE),"base_register":br,"offset":hex(me.disp),"access":ac,
    "operand_type":kind,"operand_size":str(getattr(op,"size",0)),"base_origin":origin,
    "instruction":ins.mnemonic+" "+ins.op_str}
   rows.append(row)
   if ac in ("W","RW") and origin.startswith("ARG1"):stores.append(row)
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
 return rows,stores
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--writers",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);wp=Path(a.writers);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta);ws=blob_sha1(wp)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 if ws!=GA102_WRITERS_SHA:raise SystemExit("GA102_WRITERS_BLOB_MISMATCH="+ws)
 wr=csv_read(wp)
 strong=[x for x in wr if int(x.get("arg1_layout_score",0) or 0)>=2]
 if len(strong)!=19:raise SystemExit("GA102_STRONG_WRITER_COUNT_MISMATCH="+str(len(strong)))
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 rev={}
 for ix,st in byidx.items():rev.setdefault(st,[]).append(ix)
 writer_targets={hx(x["function_rva"]) for x in strong if hx(x.get("function_rva")) is not None}
 targets=set(GEN)|set(PROBE)|writer_targets
 targets={x for x in targets if x in funcs}
 primary={0xab6c30,0xab7330,0xab7490,0x17a7a00,0x17a80b0,0x17a8260,0x17a82e0,0x17a8750}
 primary={x for x in primary if x in funcs}
 # Exact aligned function pointers in .data/.rdata.
 ptr_rows=[];cells=set();ptr_windows=[]
 byva={BASE+x:x for x in targets}
 for s in secs:
  if s["name"] not in (".data",".rdata"):continue
  p0=((s["raw"]+7)//8)*8;end=min(len(m),s["raw"]+s["rs"])
  for p in range(p0,end-7,8):
   v=g.u64(m,p);tr=byva.get(v)
   if tr is None:continue
   cell=s["va"]+p-s["raw"];cells.add(cell)
   ptr_rows.append({"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(tr),
    "method_indices":",".join(map(str,rev.get(tr,[]))),"target_role":GEN.get(tr,PROBE.get(tr,"GA102 receiver writer"))})
   for q in range(max(s["raw"],p-0x20),min(end,p+0x28),8):
    value=g.u64(m,q);rv=value-BASE if BASE<=value<BASE+0x80000000 else -1
    if rv>=0 and rv in funcs:
     ptr_windows.append({"section":s["name"],"near_cell_rva":hex(cell),
      "cell_rva":hex(s["va"]+q-s["raw"]),"target_rva":hex(rv),
      "method_indices":",".join(map(str,rev.get(rv,[]))),"is_probe_target":str(rv in targets).lower()})
 # Direct CALL references (validated by Capstone in GA90 helper).
 calls=g.direct_calls(m,secs,off,funcs,starts,targets)
 # Include direct JMP/tail-call xrefs and direct code references to static pointer cells in one method scan.
 md=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);md.detail=True
 branch_rows=[];code_rows=[]
 ref_by_cell={c:[] for c in cells}
 for st in sorted(funcs):
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if ins.id==X86_INS_JMP and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr in targets:
     branch_rows.append({"target_rva":hex(tr),"caller_rva":hex(st),"site_rva":hex(ins.address-BASE),
      "branch_kind":"JMP_TAIL_OR_BRANCH","method_indices":",".join(map(str,lookup.get(st,[])))})
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    cell=ins.address+ins.size+op.mem.disp-BASE
    if cell not in cells:continue
    co=off(cell);v=g.u64(m,co) if co is not None and co+8<=len(m) else 0
    tr=v-BASE if BASE<=v<BASE+0x80000000 else -1
    row={"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
     "site_rva":hex(ins.address-BASE),"cell_rva":hex(cell),"target_rva":hex(tr) if tr>=0 else "",
     "instruction":ins.mnemonic+" "+ins.op_str}
    code_rows.append(row);ref_by_cell[cell].append(st)
 # Focus on setter/helper lineage, generator core, writer methods and actual callers/referencers.
 primary_calls={hx(x["caller_rva"]) for x in calls if hx(x["target_rva"]) in primary}
 primary_branches={hx(x["caller_rva"]) for x in branch_rows if hx(x["target_rva"]) in primary}
 primary_refs={st for cell,sts in ref_by_cell.items() for st in sts
  if any(hx(x["cell_rva"])==cell and hx(x["target_rva"]) in primary for x in ptr_rows)}
 selected=set(primary)|primary_calls|primary_branches|primary_refs
 # Method-index neighborhoods are context only, not assumed to share one class.
 seed_indexes=set()
 for rv in list(primary)+list(writer_targets):
  seed_indexes.update(rev.get(rv,[]))
 for ix in list(seed_indexes):
  for j in range(max(0,ix-3),ix+4):
   q=byidx.get(j)
   if q is not None:selected.add(q)
 field_rows=[];arg_rows=[]
 for st in sorted(selected):
  rr,aw=analyze_func(md,m,funcs,st,lookup)
  field_rows.extend(rr);arg_rows.extend(aw)
 # Direct callees for focus functions, with explicit direct-call / tail target labels.
 callees=[];focus=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  focus.append("\n"+"="*88+"\nGA103_FOCUS_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   focus.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
   if ins.id in (X86_INS_CALL,X86_INS_JMP) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr>=0:
     ow=g.owner(ins.address-BASE,funcs,starts)
     callees.append({"caller_rva":hex(st),"site_rva":hex(ins.address-BASE),
      "instruction":ins.mnemonic,"target_rva":hex(tr),"target_owner_rva":hex(ow) if ow is not None else "",
      "target_role":GEN.get(tr,PROBE.get(tr,"unclassified"))})
 # Writer candidates ordered by full-layout score; display target roles and corrected memory store type.
 writer_out=[]
 for x in sorted(strong,key=lambda z:(int(z.get("arg1_layout_score",0)),int(z.get("w30",0))+int(z.get("w34",0))+int(z.get("w38",0))),reverse=True):
  rv=hx(x["function_rva"])
  writer_out.append({**x,"target_role":GEN.get(rv,PROBE.get(rv,"ARG1 field writer")),
   "direct_call_refs":sum(1 for q in calls if hx(q["target_rva"])==rv),
   "direct_jmp_refs":sum(1 for q in branch_rows if hx(q["target_rva"])==rv)})
 # Primary target metadata.
 targets_out=[]
 for rv in sorted(targets):
  targets_out.append({"target_rva":hex(rv),"method_indices":",".join(map(str,rev.get(rv,[]))),
   "function_size":funcs[rv][0]-rv,"target_role":GEN.get(rv,PROBE.get(rv,"GA102 writer candidate")),
   "direct_calls":sum(1 for q in calls if hx(q["target_rva"])==rv),
   "direct_jmps":sum(1 for q in branch_rows if hx(q["target_rva"])==rv),
   "static_pointer_cells":sum(1 for q in ptr_rows if hx(q["target_rva"])==rv)})
 ab=next((x for x in targets_out if x["target_rva"]=="0xab6c30"),{})
 summary=[
 "ANIIMO GA103 INDIRECT CONFIG / GENERATOR LINEAGE AND SIMD STORE CORRECTION (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"GA102_WRITERS_GIT_BLOB_SHA1="+ws,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
 "GA102_STRONG_ARG1_WRITERS_REUSED="+str(len(strong)),
 "TARGET_FUNCTIONS="+str(len(targets)),"TARGETS_WITH_STATIC_POINTER_CELLS="+str(len(set(hx(x["target_rva"]) for x in ptr_rows))),
 "EXACT_STATIC_POINTER_CELLS="+str(len(ptr_rows)),
 "DIRECT_CALL_XREFS="+str(len(calls)),"DIRECT_JMP_TAIL_XREFS="+str(len(branch_rows)),
 "CODE_REFERENCES_TO_STATIC_POINTER_CELLS="+str(len(code_rows)),
 "ALL_PDATA_FUNCTIONS_SCANNED_FOR_JMP_AND_POINTER_REFS="+str(len(funcs)),
 "UNIQUE_CODE_REFERENCER_FUNCTIONS="+str(len(set(hx(x["function_rva"]) for x in code_rows))),
 "FOCUS_FUNCTIONS="+str(len(selected)),"FOCUS_FIELD_ACCESS_ROWS_CORRECTED="+str(len(field_rows)),
 "ARG1_FIELD_WRITES_CORRECTED="+str(len(arg_rows)),
 "AB6C30_METHOD_INDEX="+",".join(map(str,rev.get(0xab6c30,[]))),
 "AB6C30_DIRECT_CALLS="+str(sum(1 for x in calls if hx(x["target_rva"])==0xab6c30)),
 "AB6C30_DIRECT_JMPS="+str(sum(1 for x in branch_rows if hx(x["target_rva"])==0xab6c30)),
 "AB7330_DIRECT_JMPS="+str(sum(1 for x in branch_rows if hx(x["target_rva"])==0xab7330)),
 "AB7490_DIRECT_CALLS="+str(sum(1 for x in calls if hx(x["target_rva"])==0xab7490)),
 "MOVUPS_STORE_CLASSIFICATION=MEMORY_DESTINATION_IS_WRITE",
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"
 ]
 notes=[
 "GA103 reuses the 19 strongest GA102 Arg1 writer rows and does not repeat the global field-layout scan.",
 "The GA102 Capstone access metadata marked MOVUPS memory destinations as reads in at least the generator initializer; GA103 overrides direction for MOV/MOVSS/MOVSD/MOVUPS/MOVAPS/MOVDQA/MOVDQU and related move instructions based on operand position.",
 "0xAB6C30 writes a BYTE at +0x30, DWORD32 at +0x34, FLOAT32 at +0x38 and DWORD32 at +0x3C. This resembles the generator's mode/budget/scale layout but is not a confirmed type match: the generator reads a DWORD at +0x30.",
 "0xAB6C30 tail-jumps to 0xAB7330 when its byte flag is true and its +0x34 input is positive; otherwise it calls 0xAB7490 and clears additional fields. Trace these targets before assigning a role.",
 "A BYTE write at +0x30 could yield a 0/1 DWORD read only if the upper bytes are known zero from allocation/initialization; GA103 checks method pointers and nearby references but cannot prove runtime object identity.",
 "Zero direct E8 callers do not rule out virtual, delegate, reflection or function-pointer invocation. Static pointer cells and RIP-relative references are checked separately.",
 "The generator's observed +0x30 mode, +0x34 sampling budget and +0x38 FLOAT32 remain the comparison layout. The sampler's input budget is not yet proven to equal final rendered blade count.",
 "No process memory is accessed and original game files remain read-only."
 ]
 names=["00.txt","01_target_functions.csv","02_writer_candidates.csv","03_static_pointer_hits.csv","04_pointer_windows.csv",
 "05_code_pointer_refs.csv","06_direct_callers.csv","07_direct_jmp_xrefs.csv","08_corrected_field_access.csv",
 "09_focus_disasm.txt","10_direct_callees.csv","11_notes.txt"]
 csv_write(out/names[1],["target_rva","method_indices","function_size","target_role","direct_calls","direct_jmps","static_pointer_cells"],targets_out)
 csv_write(out/names[2],["function_rva","method_indices","base_register","base_origin","w30","w34","w38","w40","w50","types30","types34","types38","types40","types50","arg1_layout_score","typed_generator_layout","target_role","direct_call_refs","direct_jmp_refs"],writer_out)
 csv_write(out/names[3],["section","cell_rva","target_rva","method_indices","target_role"],ptr_rows)
 csv_write(out/names[4],["section","near_cell_rva","cell_rva","target_rva","method_indices","is_probe_target"],ptr_windows)
 csv_write(out/names[5],["function_rva","method_indices","site_rva","cell_rva","target_rva","instruction"],code_rows)
 csv_write(out/names[6],["target_rva","caller_rva","call_site_rva","caller_size"],calls)
 csv_write(out/names[7],["target_rva","caller_rva","site_rva","branch_kind","method_indices"],branch_rows)
 csv_write(out/names[8],["function_rva","method_indices","site_rva","base_register","offset","access","operand_type","operand_size","base_origin","instruction"],field_rows)
 (out/names[0]).write_text("\n".join(summary)+"\n",encoding="utf-8-sig")
 (out/names[9]).write_text("\n".join(focus)+"\n",encoding="utf-8")
 csv_write(out/names[10],["caller_rva","site_rva","instruction","target_rva","target_owner_rva","target_role"],callees)
 (out/names[11]).write_text("\n".join(["GA103 NOTES"]+notes)+"\n",encoding="utf-8")
 for n in names:
  p=out/n
  if not p.is_file():raise SystemExit("REPORT_MISSING="+n)
  if p.stat().st_size>100000000:raise SystemExit("FILE_OVER_100MB="+n)
 if len([p for p in out.iterdir() if p.is_file()])!=len(names):raise SystemExit("REPORT_COUNT_MISMATCH")
 if g.sha(dll)!=ds:raise SystemExit("DLL_CHANGED_DURING_SCAN")
 if g.sha(meta)!=ms:raise SystemExit("META_CHANGED_DURING_SCAN")
 print("\n".join(summary))
 print("REPORT_FILES="+str(len(names)))
 print("REPORT_BYTES="+str(sum((out/n).stat().st_size for n in names)))
 print("AB6C30_TARGETS="+",".join(x["target_rva"] for x in targets_out if int(x["direct_calls"])+int(x["direct_jmps"])+int(x["static_pointer_cells"])>0))
 return 0
if __name__=="__main__":raise SystemExit(main())
