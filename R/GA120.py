#!/usr/bin/env python3
"""GA120: corrected RVA sink tracing and Unity vegetation indirect-draw string cross-references."""
import argparse,csv,hashlib,re,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
FOCUS={
 0x17a7a00:"generation_object_initializer",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",
 0x17a8e70:"generated_position_helper",0x17a9120:"GrowDensity_route_A",
 0x17a93a0:"Blossom_route_B",
 0x22d45b0:"property_value_sink_RVA_corrected",
 0x22d6e70:"resource_property_accessor_RVA_corrected",
 0x2d5b30:"property_resolver_RVA_corrected",
 0x6594e0:"numeric_conversion_RVA_corrected"
}
CORE={0x17a7a00,0x17a80b0,0x17a8260,0x17a82e0,0x17a8750,0x17a8c10,0x17a8e70,0x17a9120,0x17a93a0}
API={0x22d45b0,0x22d6e70,0x2d5b30,0x6594e0}
TERMS=("VegetationMultiDraw","Internal_CaptureMultiDrawIndirectVegetation",
 "ScheduleVegetationCullingJob","ComputeShader::SetFloat","ComputeShader::SetInt",
 "ComputeShader::Internal_SetBuffer","ComputeShader::Internal_SetGraphicsBuffer",
 "ComputeShader::Internal_DispatchIndirect","ComputeShader::Internal_DispatchIndirectGraphicsBuffer",
 "GraphicsBuffer::InitBuffer","GraphicsBuffer::CopyBuffer","CommandBuffer2::",
 "softVegetation","drawTreesAndFoliage","RenderMeshIndirect","DrawProceduralIndirect",
 "DrawMeshInstancedIndirect","ComputeShader::Dispatch")
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mids(lookup,st):return ",".join(map(str,lookup.get(st,[])))
def owner_ids(lookup,byidx,rv):return ",".join(str(i) for i,st in byidx.items() if st==rv)
def direct_rows(m,secs,off,funcs,starts,targets,lookup,tier):
 raw=g.direct_calls(m,secs,off,funcs,starts,set(targets));out=[]
 for x in raw:
  y=x.copy();tr=int(y["target_rva"],16);cr=int(y["caller_rva"],16)
  y["tier"]=tier;y["target_role"]=FOCUS.get(tr,"");y["caller_methods"]=mids(lookup,cr)
  out.append(y)
 return out
def ascii_inventory(m,secs):
 rows=[];byaddr={}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  blob=bytes(m[s["raw"]:min(len(m),s["raw"]+s["rs"])])
  for mt in re.finditer(rb"[\x20-\x7e]{5,320}\x00",blob):
   raw=mt.group()[:-1]
   if not any(t.encode("ascii") in raw for t in TERMS):continue
   rv=s["va"]+mt.start();st=raw.decode("ascii","replace")
   row={"section":s["name"],"string_rva":hex(rv),"string":st}
   rows.append(row);byaddr[rv]=st
 return rows,byaddr
def pointer_cells(m,secs,string_addrs):
 rows=[];cells={}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0];rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in string_addrs:
    cell=s["va"]+p-s["raw"];cells[cell]=rv
    rows.append({"section":s["name"],"cell_rva":hex(cell),"string_rva":hex(rv),"string":string_addrs[rv]})
 return rows,cells
def scan_xrefs_chunk(args):
 m,part,string_addrs,cells,lookup=args;md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[]
 direct=set(string_addrs);ptr=set(cells)
 for st,en,fo in part:
  methods=mids(lookup,st)
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    target=ins.address+ins.size+op.mem.disp-BASE
    if target in direct:
     out.append({"function_rva":hex(st),"methods":methods,"site_rva":hex(ins.address-BASE),
      "target_rva":hex(target),"target_string":string_addrs[target],"xref_kind":"DIRECT_STRING",
      "instruction":ins.mnemonic+" "+ins.op_str})
    elif target in ptr:
     sr=cells[target]
     out.append({"function_rva":hex(st),"methods":methods,"site_rva":hex(ins.address-BASE),
      "target_rva":hex(target),"target_string":string_addrs[sr],"xref_kind":"STRING_POINTER_CELL",
      "instruction":ins.mnemonic+" "+ins.op_str})
 return out
def disasm_selected(m,funcs,selected,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[];inds=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  out.append("\n"+"="*84+"\nFUNCTION="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(en-st))
  for i,z in enumerate(ins):
   out.append("%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
   if z.group(CS_GRP_CALL) and z.operands and z.operands[0].type!=X86_OP_IMM:
    inds.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(z.address-BASE),
     "operand":z.op_str,"kind":"INDIRECT_CALL"})
   elif z.group(CS_GRP_JUMP) and z.operands and z.operands[0].type==X86_OP_MEM:
    inds.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(z.address-BASE),
     "operand":z.op_str,"kind":"INDIRECT_JUMP"})
 return "\n".join(out)+"\n",inds
def call_contexts(m,funcs,selected,lookup,calls):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;bycaller={}
 for x in calls:bycaller.setdefault(int(x["caller_rva"],16),{}).setdefault(int(x["call_site_rva"],16),[]).append(x)
 out=[]
 for st in sorted(selected):
  if st not in funcs or st not in bycaller:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));ix={z.address:i for i,z in enumerate(ins)}
  for site,xs in bycaller[st].items():
   i=ix.get(BASE+site)
   if i is None:continue
   out.append("\nCALLER="+hex(st)+" METHODS="+mids(lookup,st)+" SITE="+hex(site)+
    " TARGETS="+",".join(sorted({x["target_role"] for x in xs})))
   for j in range(max(0,i-10),min(len(ins),i+7)):
    z=ins[j];out.append((">>" if j==i else "  ")+" %08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return "\n".join(out)+"\n"
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=7);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" SCRIPT_OWNERS="+str(len(lookup)),flush=True)
 missing=sorted(CORE-set(funcs))
 if missing:raise SystemExit("CORE_METHOD_MISSING="+",".join(hex(x) for x in missing))
 # Corrected RVAs: prior GA118 accidentally supplied four absolute VAs to an RVA-based scanner.
 direct=direct_rows(m,secs,off,funcs,starts,FOCUS,lookup,"DIRECT_INBOUND")
 callers={int(x["caller_rva"],16) for x in direct}
 upstream=direct_rows(m,secs,off,funcs,starts,callers,lookup,"UPSTREAM_CALLER") if len(callers)<=500 else []
 upowners={int(x["caller_rva"],16) for x in upstream}
 selected=set(CORE)|{g.owner(x,funcs,starts) for x in API}
 selected|=callers|upowners
 selected={x for x in selected if x is not None}
 if len(selected)>1100:raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>100_000_000:raise SystemExit("SELECTED_CODE_LIMIT="+str(codebytes))
 # Locate actual Unity engine API signature strings and their code references.
 strings,string_addrs=ascii_inventory(m,secs)
 cells,cell_map=pointer_cells(m,secs,string_addrs)
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 chunk=(len(entries)+a.workers-1)//a.workers
 parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 t=time.monotonic()
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  futures=[ex.submit(scan_xrefs_chunk,(m,p,string_addrs,cell_map,lookup)) for p in parts]
  xref_parts=[]
  for done,fut in enumerate(as_completed(futures),1):
   xref_parts.append(fut.result())
   print("PHASE=STRING_XREFS_PROGRESS "+str(done)+"/"+str(len(futures)),flush=True)
 xrefs=[x for part in xref_parts for x in part]
 print("PHASE=STRING_XREFS STRINGS="+str(len(strings))+" POINTER_CELLS="+str(len(cells))+" CODE_XREFS="+str(len(xrefs))+" ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)
 dis,ind=disasm_selected(m,funcs,selected,lookup)
 ctx=call_contexts(m,funcs,selected,lookup,direct+upstream)
 targetrows=[]
 for rv,role in FOCUS.items():
  ow=g.owner(rv,funcs,starts)
  targetrows.append({"target_rva":hex(rv),"role":role,"owner_rva":hex(ow) if ow is not None else "",
   "methods":mids(lookup,ow) if ow is not None else "",
   "exact_pdata_start":str(rv in funcs).lower(),
   "direct_inbound":sum(1 for x in direct if int(x["target_rva"],16)==rv)})
 # Identify call paths that reach both API sinks and generator methods through the same direct caller.
 by={}
 for x in direct:by.setdefault(x["caller_rva"],set()).add(x["target_role"])
 shared=[{"caller_rva":k,"methods":mids(lookup,int(k,16)),"target_roles":";".join(sorted(v))}
  for k,v in by.items() if len(v)>1]
 # Keep xref summary human-readable and highlight vegetation draw/culling method names.
 key_xrefs=[x for x in xrefs if any(t.lower() in x["target_string"].lower() for t in
  ("VegetationMultiDraw","Internal_CaptureMultiDrawIndirectVegetation","ScheduleVegetationCullingJob",
   "ComputeShader::Internal_DispatchIndirect","ComputeShader::Internal_SetBuffer","ComputeShader::SetFloat"))]
 key_xrefs.sort(key=lambda x:(x["target_string"],x["function_rva"],x["site_rva"]))
 # Durable checkpoints: retain the long xref scan if a later stage fails.
 csvout(out/"06_all_code_string_xrefs.csv",["function_rva","methods","site_rva","target_rva","target_string","xref_kind","instruction"],xrefs)
 csvout(out/"07_key_vegetation_gpu_xrefs.csv",["function_rva","methods","site_rva","target_rva","target_string","xref_kind","instruction"],key_xrefs)
 summary=[
 "ANIIMO GA120 CORRECTED RVA SINKS AND UNITY VEGETATION DRAW CROSS REFERENCES (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
 "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
 "FOCUS_TARGETS="+str(len(FOCUS)),"DIRECT_INBOUND_ROWS="+str(len(direct)),
 "DIRECT_CALLER_OWNERS="+str(len(callers)),"UPSTREAM_CALL_ROWS="+str(len(upstream)),
 "UPSTREAM_CALLER_OWNERS="+str(len(upowners)),"MULTI_TARGET_CALLERS="+str(len(shared)),
 "SELECTED_OWNERS="+str(len(selected)),"SELECTED_CODE_BYTES="+str(codebytes),
 "ENGINE_SIGNATURE_STRINGS="+str(len(strings)),"STRING_POINTER_CELLS="+str(len(cells)),
 "ALL_CODE_STRING_XREFS="+str(len(xrefs)),"KEY_VEGETATION_GPU_XREFS="+str(len(key_xrefs)),
 "INDIRECT_CALL_OR_JUMP_SITES="+str(len(ind)),
 "CORRECTED_API_TARGETS_RVA="+",".join(hex(x) for x in sorted(API)),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
 "REPORT_FILES=11","GA120_TRACE_COMPLETE=True"]
 csvout(out/"00_focus_targets.csv",["target_rva","role","owner_rva","methods","exact_pdata_start","direct_inbound"],targetrows)
 csvout(out/"01_direct_inbound.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],direct)
 csvout(out/"02_upstream_callers.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],upstream)
 csvout(out/"03_shared_callers.csv",["caller_rva","methods","target_roles"],shared)
 csvout(out/"04_engine_signature_strings.csv",["section","string_rva","string"],strings)
 csvout(out/"05_engine_string_pointer_cells.csv",["section","cell_rva","string_rva","string"],cells)
 csvout(out/"06_all_code_string_xrefs.csv",["function_rva","methods","site_rva","target_rva","target_string","xref_kind","instruction"],xrefs)
 csvout(out/"07_key_vegetation_gpu_xrefs.csv",["function_rva","methods","site_rva","target_rva","target_string","xref_kind","instruction"],key_xrefs)
 csvout(out/"08_indirect_calls_jumps.csv",["function_rva","methods","site_rva","operand","kind"],ind)
 (out/"09_selected_disasm_and_contexts.txt").write_text(dis+"\n===== CALL CONTEXTS =====\n"+ctx,encoding="utf-8")
 (out/"10_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 # Ten report files enumerated below.
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== CORRECTED API INBOUND =====",flush=True)
 for x in direct:
  if int(x["target_rva"],16) in API:print(",".join([x["target_rva"],x["caller_rva"],x["caller_methods"],x["call_site_rva"]]),flush=True)
 print("===== KEY VEGETATION/GPU XREFS =====",flush=True)
 for x in key_xrefs[:160]:print(",".join([x["function_rva"],x["methods"],x["site_rva"],x["target_rva"],x["xref_kind"],x["target_string"]]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
