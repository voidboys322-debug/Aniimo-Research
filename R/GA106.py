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
GEN_START=19530
GEN_END=19590
GEN={
 0x17a6710:"generator-family virtual capacity helper",
 0x17a6860:"generator-family storage growth",
 0x17a7020:"generator-family virtual dispatch wrapper",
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
 0x17a93a0:"GrowDensity route B"
}
FIXED={
 0xab6c30:"boolean/count/scale setter candidate",
 0xab7330:"active route from setter candidate",
 0xab7490:"inactive cleanup from setter candidate",
 0xaa faf0:"candidate caller context A",
 0xab6a20:"candidate caller context B",
 0xab692f:"candidate caller context C",
 0xb5e770:"typed field-writer candidate",
 0xea8f50:"typed geometry/bounds writer candidate A",
 0xea91d0:"typed geometry/bounds writer candidate B"
}
FIXED.pop(0xaa faf0,None)
WATCH=(0x20,0x28,0x30,0x34,0x38,0x3c,0x40,0x44,0x48,0x50,0x58,0x5c,0x60,0x64,0x68)
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}
XMM_VOLATILE={f"xmm{i}" for i in range(6)}
REGS={"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"}
MOVS={"mov","movzx","movsx","movsxd","movss","movsd","movups","movaps","movdqa","movdqu","movq","movd","movntps","movntdq","movbe"}
READS={"cmp","test","comiss","ucomiss","bt","push","prefetcht0","prefetchnta","prefetcht1","prefetcht2","comisd","ucomisd"}
RMWS={"inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"}
CMOVS={f"cmov{c}" for c in ("a","ae","b","be","c","e","g","ge","l","le","na","nae","nb","nbe","nc","ne","ng","nge","nl","nle","no","np","ns","nz","o","p","pe","po","s","z")}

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
 if mn in READS or mn in CMOVS:return "R"
 if mn in ("xchg","xadd"):
  return "RW" if idx==0 else "R"
 if mn in RMWS:
  return "RW" if idx==0 else "R"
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

def init_aliases():
 a={"rcx":"ARG1","rdx":"ARG2","r8":"ARG3","r9":"ARG4"}
 for i in range(16):a[f"xmm{i}"]=f"XMM{i}_ARG"
 return a

def update_aliases(ins,aliases):
 ops=ins.operands
 if not ops or ops[0].type!=X86_OP_REG:return
 dest=canon(ins.reg_name(ops[0].reg))
 if dest not in REGS and not dest.startswith("xmm"):return
 src=""
 if len(ops)>1 and ins.mnemonic.lower() in MOVS|{"lea"}:
  src=alias_src(ins,ops[1],aliases)
 if src:aliases[dest]=src
 else:aliases.pop(dest,None)

def field_scan(md,m,funcs,st,lookup):
 if st not in funcs:return [],[]
 en,fo=funcs[st];aliases=init_aliases();accesses=[];writes=[]
 for ins in md.disasm(m[fo:fo+en-st],BASE+st):
  for oi,op in enumerate(ins.operands):
   if op.type!=X86_OP_MEM:continue
   me=op.mem
   if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index:continue
   br=canon(ins.reg_name(me.base));origin=aliases.get(br,"")
   if not origin.startswith("ARG1"):continue
   if me.disp not in WATCH:continue
   ac=mem_access(ins,oi);row={
    "function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
    "site_rva":hex(ins.address-BASE),"base_register":br,"base_origin":origin,
    "offset":hex(me.disp),"access":ac,"operand_type":typ(ins,op),
    "operand_size":str(getattr(op,"size",0)),"instruction":ins.mnemonic+" "+ins.op_str}
   accesses.append(row)
   if ac in ("W","RW"):writes.append(row)
  if ins.id==X86_INS_CALL:
   for r in VOLATILE|XMM_VOLATILE:aliases.pop(r,None)
   continue
  update_aliases(ins,aliases)
 return accesses,writes

def summarize_writer(st,lookup,rows):
 by={}
 for r in rows:
  if r["access"] not in ("W","RW"):continue
  off=hx(r["offset"])
  by.setdefault(off,{})
  by[off][r["operand_type"]]=by[off].get(r["operand_type"],0)+1
 def has(off,*types):return any(by.get(off,{}).get(t,0)>0 for t in types)
 b30=has(0x30,"BYTE","DWORD32")
 b34=has(0x34,"DWORD32")
 b38=has(0x38,"FLOAT32")
 score=5*int(b30)+5*int(b34)+6*int(b38)
 if has(0x3c,"DWORD32","FLOAT32"):score+=1
 if has(0x40,"QWORD64","FLOAT32"):score+=1
 if has(0x48,"QWORD64","FLOAT32"):score+=1
 if has(0x5c,"FLOAT32"):score+=1
 types={hex(o):"|".join(sorted(v)) for o,v in by.items()}
 return {"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
  "score":score,"has_30_bool_or_dword":str(b30).lower(),"has_34_dword":str(b34).lower(),
  "has_38_float":str(b38).lower(),"config_signature_30_34_38":str(b30 and b34 and b38).lower(),
  "w30":sum(by.get(0x30,{}).values()),"w34":sum(by.get(0x34,{}).values()),
  "w38":sum(by.get(0x38,{}).values()),"types30":"|".join(sorted(by.get(0x30,{}))),
  "types34":"|".join(sorted(by.get(0x34,{}))),"types38":"|".join(sorted(by.get(0x38,{}))),
  "all_written_offsets":";".join(k+":"+v for k,v in sorted(types.items()))}

def scan_branches(md,m,funcs,starts,lookup,targets):
 calls=[];jmps=[]
 for n,st in enumerate(starts,1):
  en,fo=funcs[st];aliases=init_aliases()
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if ins.id in (X86_INS_CALL,X86_INS_JMP) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr in targets:
     row={"target_rva":hex(tr),"caller_rva":hex(st),"site_rva":hex(ins.address-BASE),
      "method_indices":",".join(map(str,lookup.get(st,[]))),
      "rcx_origin":aliases.get("rcx",""),"rdx_origin":aliases.get("rdx",""),
      "r8_origin":aliases.get("r8",""),"r9_origin":aliases.get("r9",""),
      "xmm2_origin":aliases.get("xmm2",""),"xmm3_origin":aliases.get("xmm3",""),
      "target_role":TARGET_ROLES.get(tr,"field-config candidate")}
     if ins.id==X86_INS_CALL:calls.append(row)
     else:jmps.append(row)
   if ins.id==X86_INS_CALL:
    for r in VOLATILE|XMM_VOLATILE:aliases.pop(r,None)
    continue
   update_aliases(ins,aliases)
  if n%50000==0:print("GA106_BRANCH_SCAN="+str(n),flush=True)
 return calls,jmps

TARGET_ROLES={}
for addr,name in GEN.items():TARGET_ROLES[addr]=name
for addr,name in FIXED.items():TARGET_ROLES[addr]=name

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
 all_access=[];all_writes=[];per_func={}
 for n,st in enumerate(starts,1):
  rr,ww=field_scan(md,m,funcs,st,lookup)
  if rr:all_access.extend(rr)
  if ww:
   all_writes.extend(ww);per_func[st]=ww
  if n%20000==0:print("GA106_FIELD_SCAN="+str(n),flush=True)
 candidates=[summarize_writer(st,lookup,rows) for st,rows in per_func.items()]
 candidates=[x for x in candidates if int(x["score"])>=5]
 candidates.sort(key=lambda x:(x["config_signature_30_34_38"]=="true",int(x["score"]),int(x["w30"])+int(x["w34"])+int(x["w38"])),reverse=True)
 top_starts={hx(x["function_rva"]) for x in candidates[:160]}
 targets=set(GEN)|set(FIXED)|top_starts
 calls,jmps=scan_branches(md,m,funcs,starts,lookup,targets)
 call_rows=[dict(x,caller_size=str(funcs[hx(x["caller_rva"])][0]-hx(x["caller_rva"]))) for x in calls]
 jmp_rows=jmps
 caller_focus={hx(x["caller_rva"]) for x in calls+jmps
  if hx(x["target_rva"]) in (set(GEN)|set(FIXED))}
 caller_focus={x for x in caller_focus if x in funcs}
 # Include Script method neighborhoods around the generator and the strongest field-writer candidate.
 method_windows=[(19520,19621),(39350,39411),(41200,41251),(51950,52001)]
 window_rows=[]
 window_starts=set()
 for lo,hi in method_windows:
  for ix in range(lo,hi):
   if ix in byidx:
    st=byidx[ix];window_starts.add(st)
    window_rows.append({"window_start":str(lo),"window_end":str(hi),"method_index":str(ix),
     "method_token":hex(0x06000000|(ix+1)),"function_rva":hex(st),
     "function_size":str(funcs[st][0]-st),"is_known_generator":str(st in GEN).lower()})
 # Include all candidate owners in selected index neighborhoods, plus the explicitly suspicious tuple setter.
 selected_candidate={hx(x["function_rva"]) for x in candidates[:70]}
 focus=set(GEN)|set(FIXED)|selected_candidate|caller_focus|window_starts
 focus={x for x in focus if x in funcs}
 # Limit window-only disassembly to methods in selected windows; caller/candidate disassembly remains complete.
 focus_text=[]
 for st in sorted(focus):
  en,fo=funcs[st]
  focus_text.append("\n"+"="*88+"\nGA106_FOCUS_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   focus_text.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 # Separate the potential flag/count/scale setter from geometry and lifecycle candidates.
 exact=[x for x in candidates if x["config_signature_30_34_38"]=="true"]
 focus_targets=set(GEN)|set(FIXED)
 high_calls=[x for x in calls+jmps if hx(x["target_rva"]) in focus_targets]
 ab_writes=[x for x in all_writes if hx(x["function_rva"])==0xab6c30]
 gen_field=[x for x in all_access if hx(x["function_rva"]) in GEN]
 rmw_source_reads=[x for x in all_access if x["access"]=="R" and x["instruction"].split(" ",1)[0].lower() in RMWS]
 summary=[
 "ANIIMO GA106 VEGETATION CONFIG OBJECT / FIELD WRITER LINEAGE (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
 "UNIQUE_SCRIPT_METHOD_OWNERS="+str(len(lookup)),
 "ALL_PDATA_FUNCTIONS_FIELD_SCANNED="+str(len(funcs)),
 "ARG1_FIELD_ACCESS_ROWS="+str(len(all_access)),
 "CORRECTED_ARG1_FIELD_WRITE_ROWS="+str(len(all_writes)),
 "RMW_SOURCE_MEMORY_READS_NOT_COUNTED_AS_WRITES="+str(len(rmw_source_reads)),
 "FIELD_WRITER_CANDIDATES_SCORE_GE_5="+str(len(candidates)),
 "TYPED_OR_BOOL_30_DWORD34_FLOAT38_CANDIDATES="+str(len(exact)),
 "AB6C30_CONFIG_SIGNATURE_WRITES="+str(len(ab_writes)),
 "AB6C30_30_TYPE="+("|".join(sorted({x["operand_type"] for x in ab_writes if x["offset"]=="0x30"}))),
 "AB6C30_34_TYPE="+("|".join(sorted({x["operand_type"] for x in ab_writes if x["offset"]=="0x34"}))),
 "AB6C30_38_TYPE="+("|".join(sorted({x["operand_type"] for x in ab_writes if x["offset"]=="0x38"}))),
 "GENERATOR_FAMILY_METHOD_INDEX_RANGE="+str(GEN_START)+"-"+str(GEN_END),
 "GENERATOR_FAMILY_METHODS_FOUND="+str(sum(1 for x in window_rows if int(x["method_index"])>=GEN_START and int(x["method_index"])<=GEN_END)),
 "GENERATOR_FAMILY_DIRECT_CALLS="+str(sum(1 for x in calls if hx(x["target_rva"]) in GEN)),
 "GENERATOR_FAMILY_DIRECT_JMPS="+str(sum(1 for x in jmps if hx(x["target_rva"]) in GEN)),
 "AB6C30_ACTIVE_ROUTE_DIRECT_JMPS="+str(sum(1 for x in jmps if hx(x["target_rva"])==0xab7330)),
 "AB6C30_CLEANUP_DIRECT_CALLS="+str(sum(1 for x in calls if hx(x["target_rva"])==0xab7490)),
 "DIRECT_CALL_OR_JMP_XREF_ROWS_TO_FOCUS_TARGETS="+str(len(high_calls)),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 access_fields=["function_rva","method_indices","site_rva","base_register","base_origin","offset","access","operand_type","operand_size","instruction"]
 csv_write(out/"01_arg1_field_access.csv",access_fields,all_access)
 csv_write(out/"02_arg1_field_writes.csv",access_fields,all_writes)
 csv_write(out/"03_config_writer_candidates.csv",["function_rva","method_indices","score","has_30_bool_or_dword","has_34_dword","has_38_float","config_signature_30_34_38","w30","w34","w38","types30","types34","types38","all_written_offsets"],candidates)
 csv_write(out/"04_candidate_callers.csv",["target_rva","caller_rva","site_rva","method_indices","rcx_origin","rdx_origin","r8_origin","r9_origin","xmm2_origin","xmm3_origin","target_role","caller_size"],call_rows)
 csv_write(out/"05_candidate_tail_xrefs.csv",["target_rva","caller_rva","site_rva","method_indices","rcx_origin","rdx_origin","r8_origin","r9_origin","xmm2_origin","xmm3_origin","target_role"],jmp_rows)
 csv_write(out/"06_method_windows.csv",["window_start","window_end","method_index","method_token","function_rva","function_size","is_known_generator"],window_rows)
 csv_write(out/"07_generator_family_field_access.csv",access_fields,gen_field)
 csv_write(out/"08_focus_target_summary.csv",["function_rva","method_indices","score","has_30_bool_or_dword","has_34_dword","has_38_float","config_signature_30_34_38","w30","w34","w38","types30","types34","types38","all_written_offsets"],[x for x in candidates if hx(x["function_rva"]) in selected_candidate or hx(x["function_rva"]) in set(FIXED)])
 (out/"09_focus_disasm.txt").write_text("\n".join(focus_text)+"\n",encoding="utf-8")
 notes=[
 "The generator object fields are read by dispatcher RVA 0x17A80B0: +0x30 mode, +0x34 integer passed to the sampler, and +0x38 float passed in XMM2. The builder path also receives +0x40.",
 "The generator initializer at 0x17A7A00 writes +0x38=0.5, +0x3C=1, +0x40/+0x50 vectors, +0x64=2.0 and +0x68 pointer; it does not write +0x30 or +0x34.",
 "Candidate 0xAB6C30 writes BYTE +0x30, DWORD +0x34 and FLOAT32 +0x38, then branches to 0xAB7330 or calls 0xAB7490. This signature resemblance is not proof of shared object identity or vegetation ownership.",
 "Candidates 0xEA8F50 and 0xEA91D0 also write DWORD +0x30, DWORD +0x34 and FLOAT32 +0x38, but their disassembly uses these values as coordinate/bounds data. Treat them as likely geometric false positives unless lineage proves otherwise.",
 "The GA106 memory direction classifier treats the source memory operand of arithmetic/logical instructions as READ; only a memory destination is counted as a write. This corrects GA105's false RW classification for instructions such as sub reg,[mem].",
 "Direct CALL/JMP lineage is incomplete for virtual dispatch. A caller may reach a virtual implementation through runtime-built class vtables and therefore have no direct native xref.",
 "Method-index windows are contextual only; adjacency is not proof of common type ownership.",
 "No process memory is accessed or modified. Original GameAssembly.dll, metadata and UAB bundles remain read-only."
 ]
 (out/"10_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("REPORT_FILES="+str(len(list(out.iterdir()))),flush=True)
if __name__=="__main__":main()
