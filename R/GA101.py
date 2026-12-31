#!/usr/bin/env python3
import argparse,csv,hashlib,struct
from pathlib import Path
import GA90 as g

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
CLUSTER_SHA="12b7949a87e635a88aefa31dd6b43fcf245dddbf"
CORE={
 0x17a7a00:"generator-area initializer candidate",
 0x17a80b0:"generation dispatcher",
 0x17a8260:"generation callback",
 0x17a82e0:"mode-1 position builder",
 0x17a8750:"spatial sampler",
 0x17a8c10:"generated-position count gate",
 0x17a9120:"GrowDensity route A",
 0x17a93a0:"GrowDensity route B",
 0x17b2e00:"GA99 candidate initializer",
 0x17b6710:"GA99 candidate initializer"
}
FIELDS=(0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68)

def parse_int(x):
 try:return int(str(x),16)
 except:return None

def parse_indices(s):
 out=[]
 for x in str(s or "").split(","):
  try:out.append(int(x.strip()))
  except:pass
 return out

def read_csv(p):
 with p.open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))

def write_csv(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
  w.writeheader();w.writerows(rows)

def field_access(m,funcs,selected,lookup):
 md=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);md.detail=True
 rows=[];writers=set()
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];inds=",".join(map(str,lookup.get(st,[])))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=g.X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,g.X86_REG_RIP,g.X86_REG_RSP,g.X86_REG_RBP) or me.index or me.disp not in FIELDS:continue
    ac=g.access(op,ins)
    rows.append({"function_rva":hex(st),"methods":inds,"site_rva":hex(ins.address-BASE),
      "base_register":ins.reg_name(me.base),"offset":hex(me.disp),"access":ac,
      "instruction":ins.mnemonic+" "+ins.op_str})
    if ac in ("W","RW"):writers.add(st)
 return rows,writers

def static_targets(m,secs,targets):
 wanted={BASE+x for x in targets};hits=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0]
   if v in wanted:
    rv=s["va"]+p-s["raw"];hits.append((s,p,rv,v-BASE))
 cells={x[2] for x in hits}
 hit_rows=[{"section":s["name"],"cell_rva":hex(rv),"target_rva":hex(tr)} for s,p,rv,tr in hits]
 windows=[]
 for s,p,rv,tr in hits:
  for q in range(max(s["raw"],p-0x20),min(len(m),s["raw"]+s["rs"],p+0x28),8):
   v=struct.unpack_from("<Q",m,q)[0];pr=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if pr>=0 and (pr in targets or pr in funcs_placeholder):
    windows.append({"section":s["name"],"cell_rva":hex(s["va"]+q-s["raw"]),
     "value":hex(v),"target_rva":hex(pr),"near_focus_cell":hex(rv)})
 return hit_rows,windows,cells

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--clusters",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);clusters_path=Path(a.clusters);out=Path(a.out)
 out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta);cs=g.sha(clusters_path)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 if cs!=CLUSTER_SHA:raise SystemExit("GA90_CLUSTER_BLOB_MISMATCH="+cs)

 prior=read_csv(clusters_path)
 eligible=[]
 for r in prior:
  if str(r.get("generation_signature","")).lower()!="true":continue
  if any(int(r.get(k,0) or 0)<=0 for k in ("w30","w34","w38")):continue
  score=sum(int(r.get(k,0) or 0) for k in ("w30","w34","w38","w3c","w40","w50","w64","w68"))
  ids=parse_indices(r.get("scripts_method_indices",""))
  eligible.append({"function_rva":r.get("function_rva",""),"method_indices":",".join(map(str,ids)),
   "base_register":r.get("base_register",""),"offsets":r.get("offsets",""),
   "w30":r.get("w30","0"),"w34":r.get("w34","0"),"w38":r.get("w38","0"),
   "w3c":r.get("w3c","0"),"w40":r.get("w40","0"),"w50":r.get("w50","0"),
   "w64":r.get("w64","0"),"w68":r.get("w68","0"),
   "r30":r.get("r30","0"),"r34":r.get("r34","0"),"r38":r.get("r38","0"),
   "score":score})
 eligible.sort(key=lambda x:(x["score"],sum(int(x[k]) for k in ("r30","r34","r38"))),reverse=True)
 # Select top global signatures, then deduplicate by function and base register.
 top=[];seen=set()
 for r in eligible:
  k=(r["function_rva"],r["base_register"])
  if k in seen:continue
  seen.add(k);top.append(r)
  if len(top)>=16:break
 if len(top)<8:raise SystemExit("GLOBAL_CANDIDATE_SET_TOO_SMALL="+str(len(top)))

 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,all_method_rows=g.method_map(m,sm,funcs,starts)
 candidate_targets={}
 candidate_indices=set()
 for r in top:
  rv=parse_int(r["function_rva"])
  if rv is not None and rv in funcs:candidate_targets[rv]="global signature score "+str(r["score"])
  for idx in parse_indices(r["method_indices"]):
   candidate_indices.add(idx)
   st=byidx.get(idx)
   if st is not None and st in funcs:candidate_targets.setdefault(st,"method index "+str(idx))
 targets=set(CORE)|set(candidate_targets)
 missing=[hex(x) for x in targets if x not in funcs]
 targets-=set(missing)
 if len(targets)<18:raise SystemExit("TARGET_SET_TOO_SMALL="+str(len(targets)))

 # Exact direct-call xrefs over all executable sections; add direct caller bodies.
 calls=g.direct_calls(m,secs,off,funcs,starts,tuple(sorted(targets)))
 caller_funcs={parse_int(r["caller_rva"]) for r in calls}
 caller_funcs.discard(None)

 # Resolve method indices from the full codegen map and inspect a small neighborhood.
 index_seeds=set(candidate_indices)
 for i in list(candidate_indices):
  for j in range(max(0,i-3),min(sm["count"],i+4)):index_seeds.add(j)
 method_funcs={byidx[i] for i in index_seeds if i in byidx and byidx[i] in funcs}
 selected=set(targets)|method_funcs|caller_funcs
 selected={x for x in selected if x in funcs}
 if len(selected)>240:raise SystemExit("FOCUS_FUNCTION_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>26000000:raise SystemExit("FOCUS_CODE_BYTES_LIMIT="+str(codebytes))

 # Static .rdata/.data references to function pointers, then all Script-method RIP refs to those cells.
 pointer_rows=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0];tr=v-BASE
   if tr in targets:
    pointer_rows.append({"section":s["name"],"cell_rva":hex(s["va"]+p-s["raw"]),
      "target_rva":hex(tr),"target_role":CORE.get(tr,candidate_targets.get(tr,"candidate"))})
 cells={int(r["cell_rva"],16) for r in pointer_rows}
 pointer_windows=[]
 for r in pointer_rows:
  cell=int(r["cell_rva"],16);s=next((x for x in secs if x["name"]==r["section"] and x["va"]<=cell<x["va"]+max(x["vs"],x["rs"])),None)
  if not s:continue
  p=s["raw"]+cell-s["va"]
  for q in range(max(s["raw"],p-0x20),min(len(m),s["raw"]+s["rs"],p+0x28),8):
   v=struct.unpack_from("<Q",m,q)[0];pr=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if pr>=0 and pr in funcs:
    pointer_windows.append({"section":s["name"],"cell_rva":hex(s["va"]+q-s["raw"]),
      "value":hex(v),"target_rva":hex(pr),"near_focus_cell":hex(cell)})
 code_refs=g.code_ptr_refs(m,funcs,lookup,cells,off)

 accesses,writers=field_access(m,funcs,selected,lookup)
 store_funcs=writers|targets|caller_funcs
 store_text,store_count=g.store_contexts(m,funcs,lookup,store_funcs)
 dis_text=g.disassemble(m,funcs,selected,lookup,"GA101_FOCUS")

 # Candidate plus neighboring method table indices, preserving exact MethodDef token mapping.
 ids=sorted(index_seeds|{i for i,st in byidx.items() if st in targets})
 method_rows=[]
 for i in ids:
  st=byidx.get(i)
  method_rows.append({"method_index":i,"method_token":hex(0x06000000|(i+1)),
   "owner_rva":hex(st) if st is not None else "",
   "pointer_rva":hex(st) if st is not None else "",
   "exact_function_start":str(st in funcs if st is not None else False).lower(),
   "is_candidate_seed":str(i in candidate_indices).lower()})

 # Direct callees extracted from selected functions for one-step call graph.
 mdx=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);mdx.detail=True
 callee_rows=[]
 for st in sorted(targets):
  en,fo=funcs[st]
  for ins in mdx.disasm(m[fo:fo+en-st],BASE+st):
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==g.X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr>=0:
     ow=g.owner(ins.address-BASE,funcs,starts)
     callee_rows.append({"caller_rva":hex(st),"call_site_rva":hex(ins.address-BASE),
      "target_rva":hex(tr),"target_owner_rva":hex(ow) if ow is not None else "",
      "target_role":CORE.get(tr,candidate_targets.get(tr,"unclassified"))})

 summary=[
  "ANIIMO GA101 GLOBAL FIELD-LAYOUT CANDIDATES AND GENERATOR CROSS-CHECK (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"GA90_CLUSTERS_SHA256="+cs,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "GLOBAL_FIELD_CLUSTERS_REUSED="+str(len(prior)),
  "GLOBAL_GENERATION_WRITE_SIGNATURES="+str(len(eligible)),
  "TOP_GLOBAL_CANDIDATE_LAYOUTS="+str(len(top)),
  "UNIQUE_CANDIDATE_TARGET_FUNCTIONS="+str(len(candidate_targets)),
  "CORE_GENERATOR_TARGETS="+str(len(CORE)),
  "TOTAL_DIRECT_CALL_TARGETS="+str(len(targets)),
  "DIRECT_CALL_XREFS="+str(len(calls)),
  "UNIQUE_DIRECT_CALLER_FUNCTIONS="+str(len(caller_funcs)),
  "STATIC_POINTER_HITS="+str(len(pointer_rows)),
  "UNIQUE_STATIC_POINTER_CELLS="+str(len(cells)),
  "SCRIPT_CODE_REFERENCES_TO_POINTER_CELLS="+str(len(code_refs)),
  "POINTER_WINDOW_ROWS="+str(len(pointer_windows)),
  "METHOD_NEIGHBORHOOD_INDEXES="+str(len(index_seeds)),
  "FOCUS_FUNCTIONS="+str(len(selected)),
  "FOCUS_CODE_BYTES="+str(codebytes),
  "FOCUS_FIELD_ACCESS_ROWS="+str(len(accesses)),
  "FOCUS_FIELD_WRITER_FUNCTIONS="+str(len(writers)),
  "STORE_CONTEXT_FUNCTIONS="+str(store_count),
  "DIRECT_CALLEE_ROWS="+str(len(callee_rows)),
  "GLOBAL_FIELD_SCAN_REPEATED=FALSE",
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"
 ]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 write_csv(out/"01_global_candidates.csv",
  ["function_rva","method_indices","base_register","offsets","w30","w34","w38","w3c","w40","w50","w64","w68","r30","r34","r38","score"],top)
 write_csv(out/"02_method_neighborhood.csv",
  ["method_index","method_token","owner_rva","pointer_rva","exact_function_start","is_candidate_seed"],method_rows)
 write_csv(out/"03_static_pointer_hits.csv",
  ["section","cell_rva","target_rva","target_role"],pointer_rows)
 write_csv(out/"04_pointer_windows.csv",
  ["section","cell_rva","value","target_rva","near_focus_cell"],pointer_windows)
 write_csv(out/"05_code_pointer_refs.csv",
  ["function_rva","scripts_method_indices","site_rva","cell_rva","cell_qword","target_rva","instruction"],code_refs)
 write_csv(out/"06_direct_callers.csv",
  ["target_rva","caller_rva","call_site_rva","caller_size"],calls)
 write_csv(out/"07_direct_callees.csv",
  ["caller_rva","call_site_rva","target_rva","target_owner_rva","target_role"],callee_rows)
 write_csv(out/"08_field_access.csv",
  ["function_rva","methods","site_rva","base_register","offset","access","instruction"],accesses)
 (out/"09_focus_disasm.txt").write_text(dis_text,encoding="utf-8")
 (out/"10_store_contexts.txt").write_text(store_text,encoding="utf-8")
 notes=[
  "GA101 NOTES",
  "This phase reuses GA90's complete field-cluster scan and does not repeat the global field scan.",
  "Candidates are selected by writes to +0x30, +0x34 and +0x38 on one base register, then ranked by additional writes to +0x3c/+0x40/+0x50/+0x64/+0x68.",
  "Method index 31710 / RVA 0x80BE90 is one candidate, but its writes use RDX while the known generator dispatcher receiver is RCX. This is not evidence that they are the same object.",
  "Offsets are not types. A field-layout match alone does not prove shared receiver identity, vegetation semantics, or control over blade generation.",
  "Direct E8 callers, direct callees, code references to static method-pointer cells, and nearby method-index functions are recorded separately. Indirect virtual, delegate, reflection and generic calls may remain unresolved.",
  "The GA100 candidates 0x17B2E00 and 0x17B6710 remain in the comparison set and are not presumed to be generator constructors.",
  "The generator's +0x34 remains an apparent spatial-sampling budget and +0x38 an apparent spacing/scale. Collection Count is a generated-position count, not a proven visible-blade count.",
  "No game process memory is accessed. GameAssembly.dll, global-metadata.dat and the prior CSV are read-only."
 ]
 (out/"11_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 names=["00.txt","01_global_candidates.csv","02_method_neighborhood.csv","03_static_pointer_hits.csv",
  "04_pointer_windows.csv","05_code_pointer_refs.csv","06_direct_callers.csv","07_direct_callees.csv",
  "08_field_access.csv","09_focus_disasm.txt","10_store_contexts.txt","11_notes.txt"]
 if len([p for p in out.iterdir() if p.is_file()])!=len(names):raise SystemExit("REPORT_COUNT_MISMATCH")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 if g.sha(dll)!=ds:raise SystemExit("DLL_CHANGED_DURING_SCAN")
 if g.sha(meta)!=ms:raise SystemExit("META_CHANGED_DURING_SCAN")
 print("\n".join(summary))
 print("REPORT_FILES="+str(len(names)))
 print("GA101_SCAN_COMPLETE=True",flush=True)
 m.close();f.close()

if __name__=="__main__":main()
