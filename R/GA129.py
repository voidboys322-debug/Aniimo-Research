#!/usr/bin/env python3
"""GA129: typed collection-pointer lineage and two-hop caller trace for 0x39508C1."""
import argparse,csv,hashlib,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
PRIMARY={
 0x3950890:"resource_consumer_entry",
 0x39508c1:"resource_consumer_body",
 0x394f958:"consumer_caller_A",
 0x395340c:"consumer_caller_B",
 0x3957890:"consumer_caller_C",
 0x17a8c10:"generation_gate",
 0x17a9050:"generation_resource_helper",
 0x17a9120:"GrowDensity_route",
 0x17a93a0:"Blossom_route",
 0x1edac00:"VegetationMultiDraw_Init",
 0x1ed7180:"CaptureMultiDrawIndirectVegetation",
 0x1ed3660:"VegetationCullingJob"
}
# Only compare like-typed fields: consumer +30/+3C are 32-bit values,
# consumer +140/+148 are 64-bit collection references.
WATCH={0x30:4,0x3c:4,0x140:8,0x148:8}
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mids(lookup,st):return ",".join(map(str,lookup.get(st,[])))
def field_scan_part(args):
 m,part,lookup=args
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 rows=[];groups=[]
 for st,en,fo in part:
  methods=mids(lookup,st);local={}
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in WATCH:continue
    if op.size!=WATCH[me.disp]:continue
    br=ins.reg_name(me.base);a=g.access(op,ins)
    row={"function_rva":hex(st),"methods":methods,"site_rva":hex(ins.address-BASE),
     "base_register":br,"offset":hex(me.disp),"size":op.size,"access":a,
     "instruction":ins.mnemonic+" "+ins.op_str}
    rows.append(row);local.setdefault(br,{}).setdefault(me.disp,[]).append(row)
  for br,ofs in local.items():
   def cnt(off,kind):
    return sum(1 for x in ofs.get(off,[]) if x["access"] in (kind,"RW"))
   r30=cnt(0x30,"R");w30=cnt(0x30,"W")
   r3c=cnt(0x3c,"R");w3c=cnt(0x3c,"W")
   r140=cnt(0x140,"R");w140=cnt(0x140,"W")
   r148=cnt(0x148,"R");w148=cnt(0x148,"W")
   groups.append({"function_rva":hex(st),"methods":methods,"base_register":br,
    "offsets":",".join(hex(x) for x in sorted(ofs)),
    "r30":r30,"w30":w30,"r3c":r3c,"w3c":w3c,
    "r140_qword":r140,"w140_qword":w140,"r148_qword":r148,"w148_qword":w148,
    "pair_read":str(r140>0 and r148>0).lower(),
    "pair_write":str(w140>0 and w148>0).lower(),
    "amount_pair":str(r30+r3c+w30+w3c>0 and 0x30 in ofs and 0x3c in ofs).lower(),
    "score":(8 if w140 and w148 else 0)+(4 if r140 and r148 else 0)+(2 if 0x30 in ofs and 0x3c in ofs else 0)})
 return rows,groups
def direct_edges(m,secs,off,funcs,starts,targets):
 if not targets:return []
 return g.direct_calls(m,secs,off,funcs,starts,targets)
def disasm(m,funcs,selected,lookup,budget_bytes,max_functions):
 md=Cs(CS_ARCH_X86,CS_MODE_64);out=[];chosen=[];used=0
 for st in selected:
  if st not in funcs or st in chosen or len(chosen)>=max_functions:continue
  en,fo=funcs[st];size=en-st
  if size>budget_bytes-used:continue
  chosen.append(st);used+=size
  out.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(size))
  for z in md.disasm(m[fo:fo+size],BASE+st):
   out.append("%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return "\n".join(out)+"\n",chosen,used
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=7)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 missing=[hex(x) for x in PRIMARY if x not in funcs]
 if missing:raise SystemExit("PRIMARY_TARGETS_NOT_PDATA="+",".join(missing))
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"]),flush=True)
 t=time.monotonic()
 primary_edges=direct_edges(m,secs,off,funcs,starts,set(PRIMARY))
 callers1=sorted({int(x["caller_rva"],16) for x in primary_edges})
 print("PHASE=PRIMARY_CALLERS EDGES="+str(len(primary_edges))+" CALLER_FUNCTIONS="+str(len(callers1)),flush=True)
 # Second hop: who calls the functions that reach the consumer / generator / render targets?
 second_targets=set(callers1)
 second_edges=direct_edges(m,secs,off,funcs,starts,second_targets)
 callers2=sorted({int(x["caller_rva"],16) for x in second_edges})
 print("PHASE=SECOND_HOP EDGES="+str(len(second_edges))+" CALLER_FUNCTIONS="+str(len(callers2)),flush=True)
 # Type-constrained full-code field pass. This avoids classifying Vector3 floats as collection pointers.
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 n=max(1,a.workers*2);chunk=(len(entries)+n-1)//n
 parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 access_rows=[];group_rows=[]
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  fut=[ex.submit(field_scan_part,(m,p,lookup)) for p in parts]
  for done,fu in enumerate(as_completed(fut),1):
   x,y=fu.result();access_rows.extend(x);group_rows.extend(y)
   print("PHASE=TYPED_FIELDS "+str(done)+"/"+str(len(fut))+" ACCESSES="+str(len(access_rows))+" GROUPS="+str(len(group_rows)),flush=True)
 def uniq(rows,keys):
  d={}
  for x in rows:d[tuple(x[k] for k in keys)]=x
  return sorted(d.values(),key=lambda x:(int(x["function_rva"],16),int(x.get("site_rva","0"),16)))
 access_rows=uniq(access_rows,["function_rva","site_rva","base_register","offset"])
 group_rows=uniq(group_rows,["function_rva","base_register"])
 pair_writers=[x for x in group_rows if x["pair_write"]=="true"]
 pair_readers=[x for x in group_rows if x["pair_read"]=="true"]
 pair_writers.sort(key=lambda x:(-int(x["score"]),-int(x["w140_qword"])-int(x["w148_qword"]),int(x["function_rva"],16)))
 pair_readers.sort(key=lambda x:(-int(x["score"]),int(x["function_rva"],16)))
 writer_targets=sorted({int(x["function_rva"],16) for x in pair_writers[:100]})
 writer_inbound=direct_edges(m,secs,off,funcs,starts,set(writer_targets))
 print("PHASE=PAIR_WRITER_INBOUND WRITERS="+str(len(writer_targets))+" CALL_EDGES="+str(len(writer_inbound)),flush=True)
 # Static direct function pointers to the consumer, its callers and typed pair-writer candidates.
 ptr_targets=set(PRIMARY)|set(writer_targets);ptrmap={}
 for s in secs:
  if s["name"] not in (".data",".rdata"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0]
   if BASE<=v<BASE+0x80000000 and (v-BASE) in ptr_targets:
    rv=v-BASE;cell=s["va"]+p-s["raw"]
    ptrmap[(s["name"],cell,rv)]={"section":s["name"],"cell_rva":hex(cell),
      "target_rva":hex(rv),"target_role":PRIMARY.get(rv,"typed_pair_writer")}
 pointer_rows=sorted(ptrmap.values(),key=lambda x:(x["section"],int(x["cell_rva"],16)))
 # Prioritize consumer, its first- and second-hop callers, collection-pair writers, and render/generator methods.
 priority=[]
 priority.extend(sorted(PRIMARY))
 priority.extend(callers1)
 priority.extend(callers2)
 priority.extend(writer_targets[:60])
 priority.extend(int(x["caller_rva"],16) for x in writer_inbound)
 # Include Script methods neighbouring the known generator family and every typed writer owner.
 priority.extend(byidx[idx] for idx in sorted(byidx) if 19530<=idx<=19620)
 seen=set();priority=[x for x in priority if not (x in seen or seen.add(x))]
 dis_text,chosen,used=disasm(m,funcs,priority,lookup,14_000_000,220)
 # Method/pointer mapping for the functions selected or referenced in the call graph.
 wanted=set(chosen)|set(callers1)|set(callers2)|set(writer_targets)
 method_rows=[]
 for idx,rv in sorted(byidx.items()):
  if rv in wanted or 19530<=idx<=19620:
   method_rows.append({"method_index":idx,"method_token":hex(0x06000000|(idx+1)),
    "function_rva":hex(rv),"pointer_cell_rva":hex(sm["array_rva"]+idx*8)})
 summary=[
  "ANIIMO GA129 TYPED COLLECTION POINTER WRITER / CONSUMER CALLER LINEAGE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "PRIMARY_TARGETS="+str(len(PRIMARY)),"PRIMARY_DIRECT_CALL_EDGES="+str(len(primary_edges)),
  "PRIMARY_CALLER_FUNCTIONS="+str(len(callers1)),"SECOND_HOP_DIRECT_CALL_EDGES="+str(len(second_edges)),
  "SECOND_HOP_CALLER_FUNCTIONS="+str(len(callers2)),
  "TYPED_FIELD_ACCESS_ROWS="+str(len(access_rows)),"TYPED_FIELD_BASE_GROUPS="+str(len(group_rows)),
  "QWORD_PAIR_WRITER_GROUPS="+str(len(pair_writers)),"QWORD_PAIR_READER_GROUPS="+str(len(pair_readers)),
  "PAIR_WRITER_TARGETS_SCANNED_FOR_INBOUND_CALLS="+str(len(writer_targets)),
  "PAIR_WRITER_INBOUND_DIRECT_EDGES="+str(len(writer_inbound)),
  "STATIC_POINTER_CELLS_TO_TARGETS="+str(len(pointer_rows)),
  "SELECTED_FUNCTIONS_DISASSEMBLED="+str(len(chosen)),"DISASSEMBLY_BYTES="+str(used),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=11","GA129_TRACE_COMPLETE=True"]
 csvout(out/"01_primary_edges.csv",["target_rva","caller_rva","call_site_rva","caller_size"],primary_edges)
 csvout(out/"02_second_hop_edges.csv",["target_rva","caller_rva","call_site_rva","caller_size"],second_edges)
 csvout(out/"03_typed_field_accesses.csv",["function_rva","methods","site_rva","base_register","offset","size","access","instruction"],access_rows)
 csvout(out/"04_typed_field_groups.csv",["function_rva","methods","base_register","offsets","r30","w30","r3c","w3c","r140_qword","w140_qword","r148_qword","w148_qword","pair_read","pair_write","amount_pair","score"],group_rows)
 csvout(out/"05_pair_writer_candidates.csv",["function_rva","methods","base_register","offsets","r30","w30","r3c","w3c","r140_qword","w140_qword","r148_qword","w148_qword","pair_read","pair_write","amount_pair","score"],pair_writers)
 csvout(out/"06_writer_inbound_edges.csv",["target_rva","caller_rva","call_site_rva","caller_size"],writer_inbound)
 (out/"07_selected_disasm.txt").write_text(dis_text,encoding="utf-8")
 csvout(out/"08_data_pointer_cells.csv",["section","cell_rva","target_rva","target_role"],pointer_rows)
 csvout(out/"09_method_map.csv",["method_index","method_token","function_rva","pointer_cell_rva"],method_rows)
 (out/"10_notes.txt").write_text("\n".join([
  "GA129 STATIC ANALYSIS NOTES",
  "The consumer body 0x39508C1 accesses +0x140 and +0x148 as 8-byte references and +0x30/+0x3C as 4-byte values.",
  "This pass only treats +0x140/+0x148 as collection-reference candidates when Capstone reports an 8-byte memory operand. Four-byte fields at the same offsets are deliberately excluded.",
  "QWORD_PAIR_WRITER groups require writes to both +0x140 and +0x148 on the same function/base-register grouping. They remain candidates until caller/constructor evidence establishes object identity.",
  "Primary caller graph traces direct E8 call instructions to the consumer entry/body, their known callers, generator routes and render entry points. Indirect/runtime dispatch may not appear.",
  "All direct callers are statically discovered from executable sections. Absence of a direct edge does not prove runtime absence.",
  "This scan performs no process-memory access and does not modify GameAssembly, metadata, game files or UAB bundles."
 ])+"\n",encoding="utf-8")
 (out/"00_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 expected={"00_summary.txt","01_primary_edges.csv","02_second_hop_edges.csv","03_typed_field_accesses.csv","04_typed_field_groups.csv","05_pair_writer_candidates.csv","06_writer_inbound_edges.csv","07_selected_disasm.txt","08_data_pointer_cells.csv","09_method_map.csv","10_notes.txt"}
 actual={p.name for p in out.iterdir() if p.is_file()}
 if actual!=expected:raise SystemExit("REPORT_SET_MISMATCH")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== PRIMARY EDGES =====",flush=True)
 for x in primary_edges:print(",".join([x["target_rva"],x["caller_rva"],x["call_site_rva"],str(x["caller_size"])]),flush=True)
 print("===== SECOND HOP EDGES =====",flush=True)
 for x in second_edges[:200]:print(",".join([x["target_rva"],x["caller_rva"],x["call_site_rva"],str(x["caller_size"])]),flush=True)
 print("===== QWORD PAIR WRITERS TOP 100 =====",flush=True)
 for x in pair_writers[:100]:print(",".join([x["function_rva"],x["methods"],x["base_register"],x["offsets"],str(x["w140_qword"]),str(x["w148_qword"]),str(x["score"])]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
