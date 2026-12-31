#!/usr/bin/env python3
import argparse,csv,hashlib,struct
from pathlib import Path
import GA90 as g

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
IDX_LO=19530
IDX_HI=19745
FIELDS=(0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68)
FOCUS={
 0x17a7a00:"generator-area candidate initializer",
 0x17a80b0:"generation dispatcher",
 0x17a8260:"generation callback",
 0x17a8750:"spatial sampler",
 0x17a8c10:"generated-position count gate",
 0x17a9120:"GrowDensity route A",
 0x17a93a0:"GrowDensity route B",
 0x17b0430:"adjacent parameter-application candidate",
 0x17b05c0:"adjacent helper",
 0x17b2e00:"candidate initializer 19659",
 0x17b6710:"candidate initializer 19710",
 0x17b7630:"adjacent initializer 19724"
}

def readcsv(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
  w.writeheader();w.writerows(rows)

def parse_int(x):
 try:return int(str(x),16)
 except:return None

def field_access(m,funcs,selected,lookup):
 md=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);md.detail=True
 rows=[];writers=set()
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  inds=",".join(map(str,lookup.get(st,[])))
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
 lookup,byidx,method_rows=g.method_map(m,sm,funcs,starts)
 missing=[hex(x) for x in FOCUS if x not in funcs]
 if missing:raise SystemExit("FOCUS_FUNCTIONS_MISSING="+",".join(missing))

 # Link candidate native functions to their static Script method-pointer cells.
 ptr_rows,ptr_windows,all_cells,local_count=g.static_ptrs(m,secs,byidx,funcs)
 focus_cells=set()
 focus_hits=[]
 for r in ptr_rows:
  tr=parse_int(r.get("target_rva"))
  if tr in FOCUS:
   focus_hits.append(r)
   cell=parse_int(r.get("cell_rva"))
   if cell is not None:focus_cells.add(cell)
 focus_windows=[r for r in ptr_windows if parse_int(r.get("near_focus_cell")) in focus_cells]

 # Find Script methods that reference the exact static pointer cells using RIP-relative operands.
 code_refs=g.code_ptr_refs(m,funcs,lookup,focus_cells,off)
 direct_calls=g.direct_calls(m,secs,off,funcs,starts,tuple(FOCUS))
 ref_functions={parse_int(r.get("function_rva")) for r in code_refs}
 call_functions={parse_int(r.get("caller_rva")) for r in direct_calls}
 ref_functions.discard(None);call_functions.discard(None)
 method_functions={st for idx,st in byidx.items() if IDX_LO<=idx<=IDX_HI}
 selected=set(FOCUS)|method_functions|ref_functions|call_functions
 selected={x for x in selected if x in funcs}
 if len(selected)>260:raise SystemExit("FOCUS_FUNCTION_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>18000000:raise SystemExit("FOCUS_CODE_BYTES_LIMIT="+str(codebytes))

 accesses,writers=field_access(m,funcs,selected,lookup)
 store_functions=writers|set(FOCUS)|ref_functions|call_functions
 store_text,store_count=g.store_contexts(m,funcs,lookup,store_functions)
 dis_text=g.disassemble(m,funcs,selected,lookup,"GA100_FOCUS")

 # Keep method-index/token correspondence around the candidates and all known generator endpoints.
 selected_method_rows=[r for r in method_rows if IDX_LO<=int(r["method_index"])<=IDX_HI]
 selected_method_rows.sort(key=lambda x:int(x["method_index"]))

 # Raw token probe: diagnostic only. A miss is not evidence that the metadata token is absent.
 mdbytes=meta.read_bytes()
 dbytes=None
 token_rows=[]
 probe_tokens=[0x06004CCC,0x06004CFF]
 probe_values=probe_tokens+[19659,19710,0x4CCC,0x4CFF]
 for label,blob in (("METADATA",mdbytes),("GAMEASSEMBLY",m)):
  for value in probe_values:
   width=4 if value>0xffff else 2
   pattern=struct.pack("<I" if width==4 else "<H",value)
   hits=[];pos=0
   while len(hits)<100:
    at=blob.find(pattern,pos)
    if at<0:break
    hits.append(at);pos=at+1
   token_rows.append({"source":label,"value":hex(value),"width":width,"hits":len(hits),
      "offsets":";".join(hex(x) for x in hits[:40])})
 header=[]
 for o in range(0,min(0x100,len(mdbytes)-3),4):
  header.append("META+0x%03X=0x%08X"%(o,struct.unpack_from("<I",mdbytes,o)[0]))

 summary=[
  "ANIIMO GA100 CANDIDATE CONSTRUCTOR / STATIC POINTER / INDIRECT CALL LINEAGE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "METHOD_INDEX_RANGE="+str(IDX_LO)+".."+str(IDX_HI),
  "METHOD_RANGE_FUNCTIONS="+str(len(method_functions)),
  "FOCUS_FUNCTIONS="+str(len(FOCUS)),
  "FOCUS_FUNCTIONS_PLUS_REFS="+str(len(selected)),
  "FOCUS_CODE_BYTES="+str(codebytes),
  "STATIC_SCRIPT_METHOD_POINTER_HITS_TO_FOCUS="+str(len(focus_hits)),
  "UNIQUE_FOCUS_POINTER_CELLS="+str(len(focus_cells)),
  "POINTER_WINDOW_ROWS="+str(len(focus_windows)),
  "SCRIPT_CODE_REFERENCES_TO_FOCUS_CELLS="+str(len(code_refs)),
  "DIRECT_CALL_XREFS_TO_FOCUS="+str(len(direct_calls)),
  "UNIQUE_CODE_REF_FUNCTIONS="+str(len(ref_functions)),
  "UNIQUE_DIRECT_CALLER_FUNCTIONS="+str(len(call_functions)),
  "FIELD_ACCESS_ROWS="+str(len(accesses)),
  "FIELD_WRITER_FUNCTIONS="+str(len(writers)),
  "STORE_CONTEXT_FUNCTIONS="+str(store_count),
  "GLOBAL_METHOD_CALL_SCAN=REUSED_GA90_PDATA_MAP_AND_NARROW_TARGET_SCAN",
  "GLOBAL_FIELD_SCAN_REPEATED=FALSE",
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"
 ]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 readcsv(out/"01_method_map.csv",
  ["method_index","method_token","pointer_rva","owner_rva","exact_function_start"],selected_method_rows)
 readcsv(out/"02_static_pointer_hits.csv",
  ["section","cell_rva","target_rva","target_method_indices"],focus_hits)
 readcsv(out/"03_pointer_windows.csv",
  ["section","cell_rva","value","target_rva","is_focus_method","near_focus_cell"],focus_windows)
 readcsv(out/"04_code_pointer_refs.csv",
  ["function_rva","scripts_method_indices","site_rva","cell_rva","cell_qword","target_rva","instruction"],code_refs)
 readcsv(out/"05_direct_callers.csv",
  ["target_rva","caller_rva","call_site_rva","caller_size"],direct_calls)
 readcsv(out/"06_field_access.csv",
  ["function_rva","methods","site_rva","base_register","offset","access","instruction"],accesses)
 (out/"07_focus_disasm.txt").write_text(dis_text,encoding="utf-8")
 (out/"08_store_contexts.txt").write_text(store_text,encoding="utf-8")
 readcsv(out/"09_token_probe.csv",["source","value","width","hits","offsets"],token_rows)
 (out/"10_metadata_header.txt").write_text(
  "METADATA_HEADER_RAW_DWORDS_DIAGNOSTIC_ONLY\n"+
  "METADATA_SIZE="+str(len(mdbytes))+"\nMETADATA_SHA256="+ms+"\n"+
  "\n".join(header)+"\n",encoding="utf-8")
 notes=[
  "GA100 NOTES",
  "The method tokens are generated from the Scripts codegen method-pointer indices. 0x17B2E00 maps to method index 19659 / token 0x06004CCC; 0x17B6710 maps to method index 19710 / token 0x06004CFF.",
  "This phase locates static pointer cells that contain exact function pointers to the selected methods, then looks for Script functions with RIP-relative references to those cells. It separately records direct E8 callers. Calls through vtables, generic sharing, reflection or runtime-built delegates may not produce direct caller rows.",
  "A pointer cell that contains a function address is not automatically a vtable entry or a direct invocation path. Use the pointer-window and code-reference reports together; require a dataflow chain before assigning constructor/receiver identity.",
  "Field offsets are grouped by base register within each native function. Equal offsets across functions do not prove that the receiver objects share a type.",
  "The raw metadata-token scan is diagnostic only. The current global-metadata.dat has a nonstandard/protected header; token-byte misses do not disprove the MethodDef tokens.",
  "The generator sampler's +0x34 remains an apparent sampling budget and +0x38 an apparent spacing/scale. The resulting collection Count is a generated-position count, not a proven final blade count.",
  "No game process memory is accessed. GameAssembly.dll and global-metadata.dat are opened read-only. No UAB or game file is modified."
 ]
 (out/"11_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 names=["00.txt","01_method_map.csv","02_static_pointer_hits.csv","03_pointer_windows.csv","04_code_pointer_refs.csv",
  "05_direct_callers.csv","06_field_access.csv","07_focus_disasm.txt","08_store_contexts.txt",
  "09_token_probe.csv","10_metadata_header.txt","11_notes.txt"]
 if len([p for p in out.iterdir() if p.is_file()])!=len(names):raise SystemExit("REPORT_COUNT_MISMATCH")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 if g.sha(dll)!=ds:raise SystemExit("DLL_CHANGED_DURING_SCAN")
 if g.sha(meta)!=ms:raise SystemExit("META_CHANGED_DURING_SCAN")
 print("\n".join(summary))
 print("REPORT_FILES="+str(len(names)))
 print("GA100_SCAN_COMPLETE=True",flush=True)
 m.close();f.close()

if __name__=="__main__":main()
