#!/usr/bin/env python3
import argparse,csv,hashlib,struct
from pathlib import Path
import GA90 as g
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_INS_CALL

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
CLUSTER_SHA="12b7949a87e635a88aefa31dd6b43fcf245dddbf"
CLUSTER_COMMIT="4493490508d45c5ab6223a41e8d107d92a1930c0"
GEN_WINDOW=(0x6ed0700,0x6ed0850)
FIELDS=(0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68)
GEN_CORE={
 0x17a7a00:"generator-area initializer candidate",
 0x17a7aa0:"generator-area helper",
 0x17a7ce0:"generator-area helper",
 0x17a7da0:"collection helper",
 0x17a7e30:"generator-area helper",
 0x17a7f00:"generator-area helper",
 0x17a80b0:"generation dispatcher",
 0x17a81b0:"dispatcher-neighbor helper",
 0x17a8200:"dispatcher-neighbor helper",
 0x17a8260:"generation callback",
 0x17a82e0:"mode-1 position builder",
 0x17a8750:"spatial sampler",
 0x17a8b90:"sampler-neighbor helper",
 0x17a8bb0:"sampler-neighbor helper",
 0x17a8c10:"generated-position count gate",
 0x17a8d70:"generation-neighbor helper",
 0x17a8e70:"generated-position helper",
 0x17a9050:"generation-neighbor helper",
 0x17a9120:"GrowDensity route A",
 0x17a93a0:"GrowDensity route B",
 0x17a9560:"GrowDensity-neighbor helper",
 0x17a97a0:"GrowDensity-neighbor helper"
}
EXPECTED={0x30:"DWORD32",0x34:"DWORD32",0x38:"FLOAT32",0x40:"QWORD64_OR_XMM128",0x50:"QWORD64_OR_XMM128"}
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}

def read_csv(p):
 with p.open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))

def write_csv(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def git_blob_sha1(p):
 b=p.read_bytes()
 return hashlib.sha1(b"blob "+str(len(b)).encode("ascii")+b"\0"+b).hexdigest()

def parse_int(x):
 try:return int(str(x),0) if str(x).lower().startswith("0x") else int(str(x))
 except:return None

def parse_indices(s):
 out=[]
 for x in str(s or "").split(","):
  try:out.append(int(x.strip()))
  except:pass
 return out

def canon(name):
 m={"eax":"rax","ax":"rax","al":"rax","ah":"rax","ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
 "ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx","edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx",
 "esi":"rsi","si":"rsi","sil":"rsi","edi":"rdi","di":"rdi","dil":"rdi",
 "ebp":"rbp","bp":"rbp","bpl":"rbp","esp":"rsp","sp":"rsp","spl":"rsp",
 "eip":"rip","ip":"rip"}
 for n in range(8,16):
  m[f"r{n}d"]=f"r{n}";m[f"r{n}w"]=f"r{n}";m[f"r{n}b"]=f"r{n}"
 return m.get(name,name)

def op_type(ins,op):
 mn=ins.mnemonic.lower()
 if mn=="lea":return "ADDRESS"
 if mn in ("movss","addss","subss","mulss","divss","comiss","ucomiss","sqrtss","minss","maxss"):return "FLOAT32"
 if mn in ("movsd","addsd","subsd","mulsd","divsd","comisd","ucomisd","sqrtsd","minsd","maxsd"):return "FLOAT64"
 sz=getattr(op,"size",0)
 return {1:"BYTE",2:"WORD",4:"DWORD32",8:"QWORD64",16:"XMM128"}.get(sz,"SIZE_"+str(sz))

def alias_source(ins,op,aliases):
 if op.type==X86_OP_REG:
  return aliases.get(canon(ins.reg_name(op.reg)),"")
 if op.type==X86_OP_MEM:
  b=canon(ins.reg_name(op.mem.base)) if op.mem.base else ""
  src=aliases.get(b,"")
  if not src:return ""
  disp=op.mem.disp
  return src+("->DEREF" if ins.mnemonic.lower()!="lea" else "->ADDR")+("+"+hex(disp) if disp else "")
 return ""

def analyze_one(md,m,funcs,st,lookup,collect_all):
 if st not in funcs:return [],[]
 en,fo=funcs[st];aliases={"rcx":"ARG1","rdx":"ARG2","r8":"ARG3","r9":"ARG4"}
 rows=[];argw=[]
 for ins in md.disasm(m[fo:fo+en-st],BASE+st):
  for op in ins.operands:
   if op.type!=X86_OP_MEM:continue
   me=op.mem
   if me.base in (0,g.X86_REG_RIP,g.X86_REG_RSP,g.X86_REG_RBP) or me.index or me.disp not in FIELDS:continue
   br=canon(ins.reg_name(me.base));origin=aliases.get(br,"UNKNOWN")
   ac=g.access(op,ins);kind=op_type(ins,op)
   row={"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
    "site_rva":hex(ins.address-BASE),"base_register":br,"offset":hex(me.disp),
    "access":ac,"operand_type":kind,"operand_size":str(getattr(op,"size",0)),
    "base_origin":origin,"instruction":ins.mnemonic+" "+ins.op_str}
   if collect_all:rows.append(row)
   if origin.startswith("ARG1") and me.disp in EXPECTED and ac in ("W","RW"):
    argw.append(row)
  if ins.id==X86_INS_CALL:
   for r in VOLATILE:aliases.pop(r,None)
   continue
  if not ins.operands or ins.operands[0].type!=X86_OP_REG:continue
  dest=canon(ins.reg_name(ins.operands[0].reg))
  if dest not in ("rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"):continue
  mn=ins.mnemonic.lower()
  src=""
  if len(ins.operands)>1 and mn in ("mov","movzx","movsx","movsxd","lea","cmovz","cmovne","cmova","cmovb","cmovg","cmovl"):
   src=alias_source(ins,ins.operands[1],aliases)
  if src:aliases[dest]=src
  else:aliases.pop(dest,None)
 return rows,argw

def type_matches(off,types):
 want=EXPECTED.get(off)
 if want is None:return False
 if want=="QWORD64_OR_XMM128":return any(x in ("QWORD64","XMM128") for x in types)
 return want in types

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--clusters",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);cp=Path(a.clusters);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta);cs=git_blob_sha1(cp)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 if cs!=CLUSTER_SHA:raise SystemExit("GA90_CLUSTER_BLOB_MISMATCH="+cs)
 prior=read_csv(cp)
 candidates=[]
 for r in prior:
  if str(r.get("generation_signature","")).lower()!="true":continue
  if any(int(r.get(k,0) or 0)<=0 for k in ("w30","w34","w38")):continue
  score=sum(int(r.get(k,0) or 0) for k in ("w30","w34","w38","w3c","w40","w50","w64","w68"))
  candidates.append({"function_rva":r.get("function_rva",""),"method_indices":r.get("scripts_method_indices",""),
   "base_register":r.get("base_register",""),"offsets":r.get("offsets",""),"score":score,
   **{k:r.get(k,"0") for k in ("w30","w34","w38","w3c","w40","w50","w64","w68","r30","r34","r38")}})
 if len(candidates)<40:raise SystemExit("GLOBAL_SIGNATURE_INPUT_TOO_SMALL="+str(len(candidates)))
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,method_rows=g.method_map(m,sm,funcs,starts)
 rev={}
 for ix,st in byidx.items():rev.setdefault(st,[]).append(ix)
 # Map every function pointer in the small .data window around the known generator core.
 cluster=[]
 lo,hi=GEN_WINDOW
 for s in secs:
  if s["name"]!=".data":continue
  cell_start=max(lo,s["va"]);cell_end=min(hi+1,s["va"]+s["rs"])
  if cell_start>=cell_end:continue
  p0=s["raw"]+(cell_start-s["va"]);p0=((p0+7)//8)*8
  pend=s["raw"]+(cell_end-s["va"])
  for p in range(p0,min(len(m),pend)-7,8):
   cell=s["va"]+(p-s["raw"])
   v=g.u64(m,p);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv<0 or rv not in funcs:continue
   cluster.append({"cell_rva":hex(cell),"target_rva":hex(rv),"method_indices":",".join(map(str,rev.get(rv,[]))),
    "target_role":GEN_CORE.get(rv,"same .data method-pointer window"),"function_size":funcs[rv][0]-rv})
 cluster.sort(key=lambda x:parse_int(x["cell_rva"]))
 cluster_targets={parse_int(x["target_rva"]) for x in cluster}
 core_targets=set(GEN_CORE)|cluster_targets
 candidate_targets={parse_int(x["function_rva"]) for x in candidates if parse_int(x["function_rva"]) in funcs}
 initial_targets=core_targets|candidate_targets
 initial_calls=g.direct_calls(m,secs,off,funcs,starts,initial_targets)
 direct_callers={parse_int(x["caller_rva"]) for x in initial_calls}
 # Analyze all 57,961 managed-script method owners once, with RCX/ARG1 provenance.
 md=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);md.detail=True
 selected=set(initial_targets)|direct_callers
 for x in candidates:
  for ix in parse_indices(x["method_indices"]):
   for j in (ix-2,ix-1,ix,ix+1,ix+2):
    q=byidx.get(j)
    if q is not None:selected.add(q)
 for x in cluster:
  for ix in parse_indices(x["method_indices"]):
   for j in (ix-2,ix-1,ix,ix+1,ix+2):
    q=byidx.get(j)
    if q is not None:selected.add(q)
 field_rows=[];arg1_rows=[];arg_groups={}
 unique_methods=sorted(lookup)
 for st in unique_methods:
  all_rows,aw=analyze_one(md,m,funcs,st,lookup,st in selected)
  if all_rows:field_rows.extend(all_rows)
  if aw:
   arg1_rows.extend(aw)
   for z in aw:
    key=(st,z["base_register"],z["base_origin"])
    q=arg_groups.setdefault(key,{"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
     "base_register":z["base_register"],"base_origin":z["base_origin"],"w30":0,"w34":0,"w38":0,"w40":0,"w50":0,"types30":"","types34":"","types38":"","types40":"","types50":""})
    k="w"+z["offset"][2:]
    if k in q:q[k]+=1
    t="types"+z["offset"][2:]
    old=set(filter(None,q.get(t,"").split("|")));old.add(z["operand_type"]);q[t]="|".join(sorted(old))
 # Receiver-like setter candidates: +30/+34 writes on Arg1-derived object, and typed float at +38 or pointer-like slot.
 strong=[]
 for q in arg_groups.values():
  types={o:set(filter(None,q["types"+format(o,"x")].split("|"))) for o in EXPECTED}
  core=(q["w30"]>0 and q["w34"]>0)
  typed=(types[0x38] and "FLOAT32" in types[0x38])
  pointer=(types[0x40] and any(t in types[0x40] for t in ("QWORD64","XMM128"))) or (types[0x50] and any(t in types[0x50] for t in ("QWORD64","XMM128")))
  q["arg1_layout_score"]=int(core)+int(bool(typed))+int(bool(pointer))
  q["typed_generator_layout"]=str(bool(core and typed and pointer)).lower()
  if q["arg1_layout_score"]>=2:strong.append(q)
 strong.sort(key=lambda x:(int(x["arg1_layout_score"]),int(x["w30"])+int(x["w34"])+int(x["w38"])),reverse=True)
 receiver_rows=sorted(arg_groups.values(),key=lambda x:(int(x["arg1_layout_score"]),int(x["w30"])+int(x["w34"])+int(x["w38"])),reverse=True)
 strong_targets={parse_int(x["function_rva"]) for x in strong}
 selected|=strong_targets
 # Re-run direct xref scan only if newly found writer targets extend the first target set.
 all_targets=initial_targets|strong_targets
 calls=g.direct_calls(m,secs,off,funcs,starts,all_targets)
 callers={parse_int(x["caller_rva"]) for x in calls}
 selected|=callers
 # Rebuild complete field-access set for newly selected functions, plus keep all initial selected access rows.
 already={(x["function_rva"],x["site_rva"],x["base_register"],x["offset"]) for x in field_rows}
 for st in sorted(selected):
  if st not in funcs:continue
  rr,_=analyze_one(md,m,funcs,st,lookup,True)
  for z in rr:
   k=(z["function_rva"],z["site_rva"],z["base_register"],z["offset"])
   if k not in already:field_rows.append(z);already.add(k)
 # Evaluate each GA90 candidate against actual typed operations and the base-register alias recorded in that method.
 ctyped=[]
 for c in candidates:
  st=parse_int(c["function_rva"]);br=str(c["base_register"])
  rr=[x for x in field_rows if x["function_rva"]==hex(st) and x["base_register"]==br]
  types_by={o:set(x["operand_type"] for x in rr if parse_int(x["offset"])==o and x["access"] in ("W","RW")) for o in EXPECTED}
  origin=sorted(set(x["base_origin"] for x in rr))
  matches={o:type_matches(o,types_by[o]) for o in EXPECTED}
  ctyped.append({**c,"receiver_origins":"|".join(origin),"typed_w30": "|".join(sorted(types_by[0x30])),
   "typed_w34":"|".join(sorted(types_by[0x34])),"typed_w38":"|".join(sorted(types_by[0x38])),
   "typed_w40":"|".join(sorted(types_by[0x40])),"typed_w50":"|".join(sorted(types_by[0x50])),
   "match_w30":str(matches[0x30]).lower(),"match_w34":str(matches[0x34]).lower(),
   "match_w38":str(matches[0x38]).lower(),"match_w40":str(matches[0x40]).lower(),
   "match_w50":str(matches[0x50]).lower(),
   "typed_layout_score":sum(matches.values()),
   "typed_generator_layout":str(all(matches.values()) and any(o.startswith("ARG1") for o in origin)).lower()})
 # Direct callees and focus disassembly.
 callee_rows=[];focus_text=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  focus_text.append("\n"+"="*88+"\nGA102_FOCUS_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   focus_text.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
   if ins.id==X86_INS_CALL and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr>=0:
     ow=g.owner(ins.address-BASE,funcs,starts)
     callee_rows.append({"caller_rva":hex(st),"call_site_rva":hex(ins.address-BASE),
      "target_rva":hex(tr),"target_owner_rva":hex(ow) if ow is not None else "",
      "target_role":GEN_CORE.get(tr,"candidate / unclassified")})
 # Store contexts for generator core, candidates and strongest Arg1 writer matches.
 context_functions=initial_targets|strong_targets
 store_text,store_count=g.store_contexts(m,funcs,lookup,context_functions)
 # Summaries
 typed_matches=[x for x in ctyped if x["typed_generator_layout"]=="true"]
 strong_direct=[x for x in strong if x["typed_generator_layout"]=="true"]
 summary=[
 "ANIIMO GA102 GENERATOR RECEIVER TYPE / METHOD-POINTER LINEAGE (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"GA90_CLUSTERS_GIT_BLOB_SHA1="+cs,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
 "GLOBAL_FIELD_CLUSTERS_REUSED="+str(len(prior)),
 "GLOBAL_GENERATION_WRITE_SIGNATURES="+str(len(candidates)),
 "GENERATOR_POINTER_WINDOW="+hex(lo)+"-"+hex(hi),
 "GENERATOR_POINTER_CELLS="+str(len(cluster)),
 "GENERATOR_POINTER_TARGET_FUNCTIONS="+str(len(cluster_targets)),
 "ALL_METHOD_OWNERS_SCANNED_FOR_ARG1_WRITES="+str(len(unique_methods)),
 "ARG1_CORE_FIELD_WRITE_ROWS="+str(len(arg1_rows)),
 "ARG1_WRITER_GROUPS="+str(len(arg_groups)),
 "ARG1_STRONG_RECEIVER_LAYOUT_GROUPS="+str(len(strong)),
 "ARG1_TYPED_GENERATOR_LAYOUT_MATCHES="+str(len(strong_direct)),
 "GA90_CANDIDATES_TYPED_MATCHES="+str(len(typed_matches)),
 "DIRECT_CALL_XREFS="+str(len(calls)),
 "UNIQUE_DIRECT_CALLER_FUNCTIONS="+str(len(callers)),
 "SELECTED_FOCUS_FUNCTIONS="+str(len(selected)),
 "SELECTED_FIELD_ACCESS_ROWS="+str(len(field_rows)),
 "DIRECT_CALLEE_ROWS="+str(len(callee_rows)),
 "GLOBAL_FIELD_SCAN_REPEATED=FALSE",
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"
 ]
 notes=[
 "GA102 reuses GA90's global field-cluster CSV; it does not repeat the broad field cluster pass.",
 "This phase checks operand width / scalar type and simple register provenance from the first Windows x64 argument (RCX), rather than ranking offsets alone.",
 "The generator dispatcher's observed receiver layout is +0x30 mode DWORD, +0x34 sampling-budget DWORD, +0x38 FLOAT32 spacing/scale, with pointer-like or inline-zero slots at +0x40 and +0x50.",
 "The nearby initializer at 0x17A7A00 writes +0x38=0.5f, +0x3C=1, zeroes 16-byte blocks at +0x40 and +0x50, writes +0x64=2.0f, and stores a pointer at +0x68. Its association with the generator receiver is plausible from the same .data method-pointer cluster, not yet proven by a direct constructor call.",
 "The GA101 top scorer 0x17F9270 is a typed false positive: +0x38 is written as QWORD pointer and +0x40 as BYTE, not the generator's FLOAT32 / pointer layout.",
 "Other high-scoring candidates include per-record geometry/state, float interpolation, config initialization, or a nested +0x20 receiver; offsets alone do not imply same object.",
 "A candidate Arg1 typed layout match is still static evidence only; it does not prove the value controls grass count or final rendered blade count.",
 "No game process memory is accessed. Original GameAssembly.dll, global-metadata.dat and UAB assets remain read-only."
 ]
 names=["00.txt","01_all_candidate_types.csv","02_generator_pointer_cluster.csv","03_selected_field_access.csv",
 "04_arg1_receiver_writers.csv","05_direct_callers.csv","06_direct_callees.csv","07_focus_disasm.txt","08_store_contexts.txt","09_notes.txt"]
 write_csv(out/names[1],list(ctyped[0].keys()) if ctyped else [],ctyped)
 write_csv(out/names[2],["cell_rva","target_rva","method_indices","target_role","function_size"],cluster)
 write_csv(out/names[3],["function_rva","method_indices","site_rva","base_register","offset","access","operand_type","operand_size","base_origin","instruction"],field_rows)
 write_csv(out/names[4],["function_rva","method_indices","base_register","base_origin","w30","w34","w38","w40","w50","types30","types34","types38","types40","types50","arg1_layout_score","typed_generator_layout"],receiver_rows)
 write_csv(out/names[5],["target_rva","caller_rva","call_site_rva","caller_size"],calls)
 write_csv(out/names[6],["caller_rva","call_site_rva","target_rva","target_owner_rva","target_role"],callee_rows)
 (out/names[0]).write_text("\n".join(summary)+"\n",encoding="utf-8-sig")
 (out/names[7]).write_text("\n".join(focus_text)+"\n",encoding="utf-8")
 (out/names[8]).write_text(store_text,encoding="utf-8")
 (out/names[9]).write_text("\n".join(["GA102 NOTES"]+notes)+"\n",encoding="utf-8")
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
 print("TYPED_MATCHES_TOP="+",".join(x["function_rva"] for x in typed_matches[:12]))
 return 0

if __name__=="__main__":
 raise SystemExit(main())
