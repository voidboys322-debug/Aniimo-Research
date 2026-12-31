#!/usr/bin/env python3
import argparse,csv
from pathlib import Path
import GA90 as g

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
CORE={
 0x17a31c0:"candidate +34 writer method 19500",
 0x17a33d0:"candidate +34 writer method 19506",
 0x17a5de0:"candidate +38 writer method 19517",
 0x17a5f90:"candidate +38 writer method 19520",
 0x17a7a00:"candidate initializer writes +38=0.5",
 0x17a80b0:"generation dispatcher reads +34/+38",
 0x17a8260:"generation callback reads +34/+38",
 0x17a8750:"spatial sampler consumes +34/+38",
 0x17ac5f0:"nearby +34=10 writer method 19598",
 0x17ac7a0:"nearby +34 flag writer method 19599",
 0x17ac900:"nearby +34 flag writer method 19600",
 0x17af510:"nearby +34 qword writer method 19630"
}
def readcsv(p):
 with p.open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def writecsv(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mi(s):
 out=[]
 for x in (s or "").split(","):
  try:out.append(int(x))
  except:pass
 return out
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--prior-writes",required=True);ap.add_argument("--prior-clusters",required=True)
 ap.add_argument("--prior-windows",required=True);ap.add_argument("--prior-sample",required=True)
 ap.add_argument("--prior-edges",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 prior={k:Path(getattr(a,k.replace("-","_"))) for k in []}
 pw=Path(a.prior_writes);pc=Path(a.prior_clusters);pwin=Path(a.prior_windows)
 psample=Path(a.prior_sample);pedge=Path(a.prior_edges)
 for p in (pw,pc,pwin,psample,pedge):
  if not p.is_file():raise SystemExit("PRIOR_REPORT_MISSING="+str(p))
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,method_rows=g.method_map(m,sm,funcs,starts)
 prior_writes=readcsv(pw);prior_clusters=readcsv(pc);prior_windows=readcsv(pwin)
 prior_sample=readcsv(psample);prior_edges=readcsv(pedge)
 # Reuse GA90's complete field-write inventory; isolate writes to offsets used by
 # the live generation dispatcher and its surrounding metadata-method range.
 cand=[]
 for row in prior_writes:
  if row.get("field_offset","").lower() not in ("0x34","0x38"):continue
  inds=mi(row.get("scripts_method_indices",""))
  if not any(19480<=x<=19640 for x in inds):continue
  cand.append(dict(row))
 cand_funcs={int(r["function_rva"],16) for r in cand}
 selected=set(cand_funcs)|set(CORE)
 missing=sorted(x for x in selected if x not in funcs)
 selected-=set(missing)
 if len(selected)>120:raise SystemExit("FOCUS_FUNCTION_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>12000000:raise SystemExit("FOCUS_CODE_LIMIT="+str(codebytes))
 selected_hex={hex(x) for x in selected}
 clusters=[r for r in prior_clusters if r.get("function_rva","").lower() in selected_hex]
 # Existing GA90 pointer-window report is used only to relate candidate writer
 # functions to the known generation-method pointer neighborhood.
 windows=[]
 for r in prior_windows:
  tr=r.get("target_rva","").lower()
  if tr in selected_hex:windows.append(r)
 method_rows2=[r for r in method_rows if 19470<=int(r["method_index"])<=19650]
 dis=g.disassemble(m,funcs,selected,lookup,"FOCUS")
 ctx,ctx_count=g.store_contexts(m,funcs,lookup,selected)
 writecsv(out/"01_writer_candidates.csv",
  ["function_rva","scripts_method_indices","site_rva","field_offset","base_register","access","instruction"],cand)
 writecsv(out/"02_writer_clusters.csv",
  ["function_rva","scripts_method_indices","base_register","offsets","w30","w34","w38","w3c","w40","w50","w64","w68","r30","r34","r38","r3c","layout_signature","generation_signature","candidate"],clusters)
 writecsv(out/"03_static_pointer_windows.csv",
  ["section","cell_rva","value","target_rva","is_focus_method","near_focus_cell"],windows)
 (out/"04_focus_disasm.txt").write_text(dis,encoding="utf-8")
 (out/"05_store_contexts.txt").write_text(ctx,encoding="utf-8")
 writecsv(out/"06_ga97_sampler_inputs.csv",["site_rva","role_candidate","instruction"],prior_sample)
 writecsv(out/"07_ga97_control_edges.csv",
  ["caller_rva","caller_methods","site_rva","edge_type","target_rva","target_owner_rva","target_role"],prior_edges)
 writecsv(out/"08_method_indices.csv",
  ["method_index","method_token","owner_rva","pointer_rva","exact_function_start"],method_rows2)
 summary=[
  "ANIIMO GA98 SAMPLER INPUT SETTERS AND RECEIVER-LINEAGE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "GA90_PRIOR_GLOBAL_FIELD_WRITES_REUSED="+str(len(prior_writes)),
  "GA90_PRIOR_GLOBAL_FIELD_CLUSTERS_REUSED="+str(len(prior_clusters)),
  "CANDIDATE_WRITES_34_38_METHOD_RANGE="+str(len(cand)),
  "CANDIDATE_WRITER_FUNCTIONS="+str(len(cand_funcs)),
  "FOCUS_FUNCTIONS_DISASSEMBLED="+str(len(selected)),
  "FOCUS_CODE_BYTES="+str(codebytes),
  "CANDIDATE_FIELD_CLUSTERS="+str(len(clusters)),
  "STATIC_POINTER_WINDOWS_TO_FOCUS="+str(len(windows)),
  "STORE_CONTEXT_FUNCTIONS="+str(ctx_count),
  "GA97_SAMPLER_INPUT_ROWS_REUSED="+str(len(prior_sample)),
  "GA97_CONTROL_EDGE_ROWS_REUSED="+str(len(prior_edges)),
  "GLOBAL_CALL_SCAN_REPEATED=FALSE","GLOBAL_FIELD_SCAN_REPEATED=FALSE",
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"
 ]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 notes=[
  "GA98 NOTES",
  "This phase reuses GA90's complete global field-write and field-cluster reports. It does not repeat the global call-xref scan, global field scan, or paired-pointer scan.",
  "The focused candidates are writes to +0x34 and +0x38 among script method indices 19480..19640, plus explicitly relevant generation methods.",
  "A matching offset alone does not establish matching receiver type. Use instruction context, object-base register provenance, method tokens, and pointer-window membership before assigning a field meaning.",
  "The generation dispatcher reads +0x34 into EDX and +0x38 into XMM2 for the spatial sampler when mode != 1. It uses the builder path when mode == 1.",
  "The sampler's +0x34 value is treated as a target sample budget; +0x38 is a spatial scale/spacing input. These are not yet proven to equal final visible blade count.",
  "No process memory is accessed. No game or UAB file is modified. All inputs are static and hash-checked."
 ]
 (out/"09_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 names=[p for p in out.iterdir() if p.is_file()]
 if len(names)!=10:raise SystemExit("REPORT_COUNT_MISMATCH="+str(len(names)))
 for p in names:
  if p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("P_DATA_FUNCTIONS="+str(len(funcs)))
 print("CANDIDATE_WRITES_34_38="+str(len(cand)))
 print("CANDIDATE_WRITER_FUNCTIONS="+str(len(cand_funcs)))
 print("FOCUS_FUNCTIONS="+str(len(selected)))
 print("FOCUS_CODE_BYTES="+str(codebytes))
 print("STATIC_POINTER_WINDOWS="+str(len(windows)))
 print("STORE_CONTEXT_FUNCTIONS="+str(ctx_count))
 print("GA98_SCAN_COMPLETE=True",flush=True)
if __name__=="__main__":main()
