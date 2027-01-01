#!/usr/bin/env python3
"""GA117: generation entrypoints, constructor lineage, and indirect pointer references."""
import argparse,csv,hashlib,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_OP_REG

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
FOCUS={
 0x17a780:"near_writer_adapter",
 0x1b00250:"method1579_pair_writer",
 0x17a7a00:"method19540_initializer",
 0x17a7aa0:"method19541_registry_wrapper",
 0x17a7da0:"position_list_helper",
 0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",
 0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",
 0x17a8c10:"generation_gate",
 0x17a8e70:"generated_position_helper",
 0x17a9120:"GrowDensity_route_A",
 0x17a93a0:"Blossom_route_B",
 0x17b6710:"method19710_mode_values_writer",
 0x17f9270:"method20596_writer_candidate"
}
GEN={x:r for x,r in FOCUS.items() if x not in (0x1b00250,0x17b6710,0x17f9270)}
FIELDS={0x0,0x8,0x10,0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x58,0x5c,0x60,0x64,0x68,0x70,0x78,0x80}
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
def rows_for(m,secs,off,funcs,starts,targets,lookup,tier):
 raw=g.direct_calls(m,secs,off,funcs,starts,set(targets));out=[]
 for x in raw:
  y=x.copy();tr=int(y["target_rva"],16);cr=int(y["caller_rva"],16)
  y["tier"]=tier;y["target_role"]=FOCUS.get(tr,"");y["caller_methods"]=mids(lookup,cr)
  out.append(y)
 return out
def ptr_scan(m,secs):
 rows=[];cells=set();bycell={}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0];rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in FOCUS:
    cell=s["va"]+p-s["raw"];cells.add(cell);bycell[cell]=(s,p,rv)
    rows.append({"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(rv),"target_role":FOCUS[rv]})
 windows=[]
 for cell,(s,p,rv) in bycell.items():
  for q in range(max(s["raw"],p-0x40),min(len(m),s["raw"]+s["rs"],p+0x48),8):
   if q==p:continue
   v=struct.unpack_from("<Q",m,q)[0];tr=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if tr>=0:
    windows.append({"anchor_rva":hex(cell),"target_rva":hex(rv),"cell_rva":hex(s["va"]+q-s["raw"]),
     "value":hex(v),"neighbor_owner":hex(tr) if tr in FOCUS else ""})
 return rows,cells,windows
def code_refs_worker(args):
 m,part,cells=args;md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[]
 for st,en,fo,methods in part:
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in cells:out.append({"function_rva":hex(st),"methods":methods,"site_rva":hex(ins.address-BASE),
      "cell_rva":hex(cell),"instruction":ins.mnemonic+" "+ins.op_str})
 return out
def scan_code_refs(m,funcs,lookup,cells,workers=7):
 if not cells:return []
 entries=[(st,en,fo,mids(lookup,st)) for st,(en,fo) in funcs.items()]
 size=(len(entries)+workers-1)//workers
 parts=[entries[i:i+size] for i in range(0,len(entries),size)]
 with ThreadPoolExecutor(max_workers=workers) as ex:
  res=list(ex.map(code_refs_worker,[(m,p,cells) for p in parts]))
 return [x for r in res for x in r]
def analyze(m,funcs,selected,lookup,callrows,cells):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 field=[];dis=[];ctx=[];indirect=[]
 callmap={}
 for x in callrows:
  st=int(x["caller_rva"],16);site=int(x["call_site_rva"],16)
  callmap.setdefault(st,{}).setdefault(site,[]).append(x)
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  dis.append("\n"+"="*84+"\nFUNCTION="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(en-st))
  for ix,z in enumerate(ins):
   dis.append("%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
   for op in z.operands:
    if op.type==X86_OP_MEM:
     me=op.mem;br=z.reg_name(me.base).lower() if me.base else ""
     if me.base not in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) and not me.index and me.disp in FIELDS:
      ac=g.access(op,z)
      if ac in ("R","W","RW"):
       field.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(z.address-BASE),
        "base_register":br,"field_offset":hex(me.disp),"access":ac,"size":op.size,
        "instruction":z.mnemonic+" "+z.op_str})
    if z.group(CS_GRP_CALL) and z.operands:
     op=z.operands[0]
     if op.type!=X86_OP_IMM:
      indirect.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(z.address-BASE),
       "operand":z.op_str,"kind":"REGISTER" if op.type==X86_OP_REG else "MEMORY" if op.type==X86_OP_MEM else str(op.type)})
  if st in callmap:
   byaddr={z.address:ix for ix,z in enumerate(ins)}
   for site,xs in sorted(callmap[st].items()):
    ix=byaddr.get(BASE+site)
    if ix is None:continue
    rcxdef="unknown"
    for j in range(ix-1,max(-1,ix-21),-1):
     z=ins[j]
     if z.operands and z.operands[0].type==X86_OP_REG and z.reg_name(z.operands[0].reg).lower() in ("rcx","ecx"):
      rcxdef="%08X %s %s"%(z.address-BASE,z.mnemonic,z.op_str);break
    ctx.append("\nCALLER="+hex(st)+" METHODS="+mids(lookup,st)+" SITE="+hex(site)+
     " TARGETS="+",".join(sorted(set(x["target_role"] for x in xs)))+" RCX_LAST_DEF="+rcxdef)
    for j in range(max(0,ix-14),min(len(ins),ix+7)):
     z=ins[j];ctx.append((">>" if j==ix else "  ")+" %08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return field,"\n".join(dis)+"\n","\n".join(ctx)+"\n",indirect
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=7);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 missing=sorted(set(FOCUS)-set(funcs))
 if missing:raise SystemExit("FOCUS_FUNCTIONS_MISSING="+",".join(hex(x) for x in missing))
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" SCRIPT_OWNERS="+str(len(lookup)),flush=True)
 t0=time.monotonic()
 direct=rows_for(m,secs,off,funcs,starts,FOCUS,lookup,"DIRECT_INBOUND")
 callers={int(x["caller_rva"],16) for x in direct}
 print("PHASE=DIRECT_XREF TARGETS="+str(len(FOCUS))+" ROWS="+str(len(direct))+" CALLER_OWNERS="+str(len(callers))+" ELAPSED_S="+str(round(time.monotonic()-t0,1)),flush=True)
 upstream=rows_for(m,secs,off,funcs,starts,{x:"upstream_of_generation_entry" for x in callers},lookup,"UPSTREAM_CALLER")
 upowners={int(x["caller_rva"],16) for x in upstream}
 selected=set(FOCUS)|callers|upowners
 if len(selected)>650:raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>70_000_000:raise SystemExit("SELECTED_CODE_LIMIT="+str(codebytes))
 ptrs,cells,windows=ptr_scan(m,secs)
 print("PHASE=POINTERS CELLS="+str(len(ptrs))+" WINDOWS="+str(len(windows)),flush=True)
 t1=time.monotonic()
 refs=scan_code_refs(m,funcs,lookup,cells,a.workers)
 print("PHASE=ALL_CODE_POINTER_REFS ROWS="+str(len(refs))+" WORKERS="+str(a.workers)+" ELAPSED_S="+str(round(time.monotonic()-t1,1)),flush=True)
 allcalls=direct+upstream
 fields,dis,ctx,indirect=analyze(m,funcs,selected,lookup,allcalls,cells)
 # Same caller can connect more than one focus routine; preserve exact target roles.
 bycaller={}
 for x in direct:bycaller.setdefault(x["caller_rva"],set()).add(x["target_role"])
 common=[{"caller_rva":k,"caller_methods":mids(lookup,int(k,16)),"target_roles":";".join(sorted(v))}
  for k,v in bycaller.items() if len(v)>1]
 targetrows=[{"target_rva":hex(rv),"role":role,"script_methods":owner_ids(lookup,byidx,rv),
  "direct_callers":sum(1 for x in direct if int(x["target_rva"],16)==rv)} for rv,role in FOCUS.items()]
 # Field-offset fingerprints distinguish the candidate pair-writer from the generation receiver.
 fingerprints=[]
 for rv,role in FOCUS.items():
  rows=[x for x in fields if int(x["function_rva"],16)==rv]
  for reg in sorted(set(x["base_register"] for x in rows)):
   fr=[x for x in rows if x["base_register"]==reg]
   ofs=sorted(set(int(x["field_offset"],16) for x in fr))
   fingerprints.append({"function_rva":hex(rv),"role":role,"base_register":reg,
    "read_offsets":",".join(sorted({x["field_offset"] for x in fr if x["access"] in ("R","RW")})),
    "write_offsets":",".join(sorted({x["field_offset"] for x in fr if x["access"] in ("W","RW")})),
    "distinct_offsets":len(ofs)})
 summary=[
  "ANIIMO GA117 GENERATION ENTRYPOINT AND OBJECT LINEAGE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
  "FOCUS_TARGETS="+str(len(FOCUS)),"DIRECT_INBOUND_ROWS="+str(len(direct)),
  "DIRECT_CALLER_OWNERS="+str(len(callers)),"UPSTREAM_CALL_ROWS="+str(len(upstream)),
  "UPSTREAM_CALLER_OWNERS="+str(len(upowners)),"MULTI_TARGET_CALLERS="+str(len(common)),
  "SELECTED_OWNERS="+str(len(selected)),"SELECTED_CODE_BYTES="+str(codebytes),
  "FIELD_ACCESS_ROWS="+str(len(fields)),"INDIRECT_CALL_SITES_SELECTED="+str(len(indirect)),
  "STATIC_FOCUS_POINTER_CELLS="+str(len(ptrs)),"POINTER_WINDOW_ROWS="+str(len(windows)),
  "ALL_CODE_RIP_POINTER_REFS="+str(len(refs)),"PROCESS_MEMORY_ACCESSED=FALSE",
  "PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE",
  "READ_ONLY=True","REPORT_FILES=13","GA117_ENTRYPOINT_TRACE_COMPLETE=True"]
 csvout(out/"00_focus_targets.csv",["target_rva","role","script_methods","direct_callers"],targetrows)
 csvout(out/"01_direct_inbound.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],direct)
 csvout(out/"02_upstream_callers.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],upstream)
 csvout(out/"03_multi_target_callers.csv",["caller_rva","caller_methods","target_roles"],common)
 csvout(out/"04_field_access.csv",["function_rva","methods","site_rva","base_register","field_offset","access","size","instruction"],fields)
 csvout(out/"05_field_fingerprints.csv",["function_rva","role","base_register","read_offsets","write_offsets","distinct_offsets"],fingerprints)
 (out/"06_selected_disasm.txt").write_text(dis,encoding="utf-8")
 (out/"07_call_contexts.txt").write_text(ctx,encoding="utf-8")
 csvout(out/"08_indirect_calls.csv",["function_rva","methods","site_rva","operand","kind"],indirect)
 csvout(out/"09_static_pointer_cells.csv",["section","cell_rva","target_rva","target_role"],ptrs)
 csvout(out/"10_pointer_windows.csv",["anchor_rva","target_rva","cell_rva","value","neighbor_owner"],windows)
 csvout(out/"11_all_code_pointer_refs.csv",["function_rva","methods","site_rva","cell_rva","instruction"],refs)
 (out/"12_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 # Replace CSV count in report declaration: the twelve non-summary reports are explicitly enumerated above.
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== DIRECT INBOUND (HIGH SIGNAL) =====",flush=True)
 for x in direct:print(",".join([x["target_rva"],x["target_role"],x["caller_rva"],x["caller_methods"],x["call_site_rva"]]),flush=True)
 print("===== MULTI TARGET CALLERS =====",flush=True)
 for x in common:print(",".join([x["caller_rva"],x["caller_methods"],x["target_roles"]]),flush=True)
 print("===== FIELD FINGERPRINTS =====",flush=True)
 for x in fingerprints:print(",".join([x["function_rva"],x["role"],x["base_register"],x["read_offsets"],x["write_offsets"]]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
