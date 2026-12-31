#!/usr/bin/env python3
import argparse,csv
from pathlib import Path
import GA90 as g

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
IDX_LO=19635
IDX_HI=19730
FIELDS=(0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68)
CORE={
 0x17a7a00:"GA97 generator-area initializer",
 0x17a80b0:"generation dispatcher",
 0x17a8260:"generation callback",
 0x17a8750:"spatial position sampler",
 0x17a8c10:"collection count gate",
 0x17a9120:"GrowDensity route A",
 0x17a93a0:"GrowDensity route B",
 0x17b0430:"adjacent method index 19640",
 0x17b2e00:"candidate initializer writes +34/+38",
 0x17b6710:"candidate initializer writes +30/+34=5"
}
CALL_TARGETS=tuple(CORE)
def readcsv(p):
 with p.open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def writecsv(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def idxs(s):
 out=[]
 for x in (s or "").split(","):
  try:out.append(int(x.strip()))
  except:pass
 return out
def disasm_focus(m,funcs,selected,lookup):
 md=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);md.detail=False
 out=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  out.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   out.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 return "\n".join(out)+"\n"
def field_access(m,funcs,selected,lookup):
 md=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);md.detail=True
 rows=[];writers=set()
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];inds=",".join(map(str,lookup.get(st,[])))
  inslist=list(md.disasm(m[fo:fo+en-st],BASE+st))
  for ix,ins in enumerate(inslist):
   for op in ins.operands:
    if op.type!=g.X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,g.X86_REG_RIP,g.X86_REG_RSP,g.X86_REG_RBP) or me.index or me.disp not in FIELDS:continue
    ac=g.access(op,ins)
    row={"function_rva":hex(st),"methods":inds,"site_rva":hex(ins.address-BASE),
         "base_register":ins.reg_name(me.base),"offset":hex(me.disp),"access":ac,
         "instruction":ins.mnemonic+" "+ins.op_str}
    rows.append(row)
    if ac in ("W","RW"):writers.add(st)
 return rows,writers
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--prior-writes",required=True);ap.add_argument("--prior-clusters",required=True)
 ap.add_argument("--prior-windows",required=True);ap.add_argument("--prior-ga98",required=True)
 ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 pw=Path(a.prior_writes);pc=Path(a.prior_clusters);pwin=Path(a.prior_windows);p98=Path(a.prior_ga98)
 for p in (pw,pc,pwin):
  if not p.is_file():raise SystemExit("PRIOR_REPORT_FILE_MISSING="+str(p))
 if not p98.is_dir():raise SystemExit("PRIOR_REPORT_DIR_MISSING="+str(p98))
 if not (p98/"01_writer_candidates.csv").is_file():
  raise SystemExit("PRIOR_REPORT_FILE_MISSING="+str(p98/"01_writer_candidates.csv"))
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,method_rows=g.method_map(m,sm,funcs,starts)
 prior_writes=readcsv(pw);prior_clusters=readcsv(pc);prior_windows=readcsv(pwin)
 ga98_candidates=readcsv(p98/"01_writer_candidates.csv")
 range_methods={i:st for i,st in byidx.items() if IDX_LO<=i<=IDX_HI}
 selected=set(range_methods.values())|set(CORE)
 missing=[hex(x) for x in selected if x not in funcs]
 selected-=set(missing)
 # Narrow direct-call scan for a small set of constructors/dispatch functions.
 call_rows=g.direct_calls(m,secs,off,funcs,starts,CALL_TARGETS)
 callers={int(r["caller_rva"],16) for r in call_rows if r.get("caller_rva")}
 selected|={x for x in callers if x in funcs}
 if len(selected)>180:raise SystemExit("FOCUS_FUNCTION_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>24000000:raise SystemExit("FOCUS_CODE_BYTES_LIMIT="+str(codebytes))
 focus_hex={hex(x) for x in selected}
 # Pull prior global writes and clusters in/near the candidate method band.
 cand_writes=[r for r in prior_writes if any(IDX_LO<=i<=IDX_HI for i in idxs(r.get("scripts_method_indices",""))) and r.get("field_offset","").lower() in tuple(hex(x) for x in FIELDS)]
 cand_clusters=[r for r in prior_clusters if r.get("function_rva","").lower() in focus_hex]
 cand_windows=[r for r in prior_windows if r.get("target_rva","").lower() in {hex(x) for x in CORE}]
 method_rows2=[r for r in method_rows if IDX_LO<=int(r["method_index"])<=IDX_HI]
 access_rows,writer_funcs=field_access(m,funcs,selected,lookup)
 store_funcs=writer_funcs|{0x17b2e00,0x17b6710,0x17b0430,0x17a7a00}
 # Use the established GA90 local store-window renderer for concrete context.
 stores,store_count=g.store_contexts(m,funcs,lookup,store_funcs)
 dis=disasm_focus(m,funcs,selected,lookup)
 writecsv(out/"01_candidate_field_writes.csv",
  ["function_rva","scripts_method_indices","call_site_rva","field_offset","base_register","access","instruction"],
  cand_writes)
 writecsv(out/"02_candidate_field_access.csv",
  ["function_rva","methods","site_rva","base_register","offset","access","instruction"],access_rows)
 writecsv(out/"03_narrow_direct_callers.csv",
  ["target_rva","caller_rva","call_site_rva","caller_size"],call_rows)
 writecsv(out/"04_static_pointer_windows.csv",
  ["section","cell_rva","value","target_rva","is_focus_method","near_focus_cell"],cand_windows)
 writecsv(out/"05_method_indices.csv",
  ["method_index","method_token","owner_rva","pointer_rva","exact_function_start"],method_rows2)
 (out/"06_focus_disasm.txt").write_text(dis,encoding="utf-8")
 (out/"07_candidate_store_contexts.txt").write_text(stores,encoding="utf-8")
 writecsv(out/"08_ga98_candidate_comparison.csv",
  ["function_rva","scripts_method_indices","site_rva","field_offset","base_register","access","instruction"],ga98_candidates)
 summary=[
  "ANIIMO GA99 GENERATOR OBJECT INPUT, MODE AND BUDGET SETTER LINEAGE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "METHOD_INDEX_RANGE="+str(IDX_LO)+".."+str(IDX_HI),
  "METHOD_RANGE_FUNCTIONS="+str(len(range_methods)),
  "FOCUS_FUNCTIONS_DISASSEMBLED="+str(len(selected)),
  "FOCUS_CODE_BYTES="+str(codebytes),
  "GLOBAL_FIELD_WRITES_REUSED="+str(len(prior_writes)),
  "GLOBAL_FIELD_CLUSTERS_REUSED="+str(len(prior_clusters)),
  "CANDIDATE_FIELD_WRITES_IN_RANGE="+str(len(cand_writes)),
  "CANDIDATE_FIELD_CLUSTERS="+str(len(cand_clusters)),
  "FOCUS_FIELD_ACCESS_ROWS="+str(len(access_rows)),
  "FOCUS_FIELD_WRITER_FUNCTIONS="+str(len(writer_funcs)),
  "NARROW_CALL_TARGETS="+",".join(hex(x) for x in CALL_TARGETS),
  "NARROW_DIRECT_CALL_XREFS="+str(len(call_rows)),
  "NARROW_DIRECT_CALLER_FUNCTIONS="+str(len(callers)),
  "STATIC_POINTER_WINDOWS_TO_CORE="+str(len(cand_windows)),
  "GA98_CANDIDATES_REUSED="+str(len(ga98_candidates)),
  "STORE_CONTEXT_FUNCTIONS="+str(store_count),
  "GLOBAL_FIELD_SCAN_REPEATED=FALSE","GLOBAL_PAIR_SCAN_REPEATED=FALSE",
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"
 ]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 notes=[
  "GA99 NOTES",
  "This phase expands beyond GA98's 19480..19640 writer filter and inspects script methods 19635..19730.",
  "Priority candidates are 0x17B2E00 (method index 19659: writes +0x34=1.0, +0x38=1.0, +0x3c=35.0, +0x40=1.0, +0x50=1.0) and 0x17B6710 (method index 19710: writes +0x30=5 and +0x34=5). These are candidates only; receiver lineage must be proven.",
  "The known generation dispatcher reads [this+0x30] as mode, [this+0x34] as the integer sampler budget, and [this+0x38] as spatial scale only on its non-mode-1 path. Do not assume every method writing the same offset addresses this receiver type.",
  "The GA97 collection count is a generated-position count, not proven final blade count. GrowDensity consumes that count and writes a scaled float to a nested object field +0x30.",
  "Narrow direct-call xrefs were scanned only for the selected core/candidate targets; the global method or field scans were not repeated.",
  "No process memory is accessed. No game or UAB file is modified. Inputs are static and SHA-256 checked."
 ]
 (out/"09_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 names=[p for p in out.iterdir() if p.is_file()]
 if len(names)!=10:raise SystemExit("REPORT_COUNT_MISMATCH="+str(len(names)))
 for p in names:
  if p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("P_DATA_FUNCTIONS="+str(len(funcs)))
 print("METHOD_RANGE_FUNCTIONS="+str(len(range_methods)))
 print("FOCUS_FUNCTIONS="+str(len(selected)))
 print("FOCUS_CODE_BYTES="+str(codebytes))
 print("CANDIDATE_FIELD_WRITES="+str(len(cand_writes)))
 print("FOCUS_FIELD_ACCESS_ROWS="+str(len(access_rows)))
 print("NARROW_DIRECT_CALL_XREFS="+str(len(call_rows)))
 print("GA99_SCAN_COMPLETE=True",flush=True)
if __name__=="__main__":main()
