#!/usr/bin/env python3
"""GA116: caller lineage for GA115 writer candidates and vegetation dispatch."""
import argparse,csv,hashlib,struct,time
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_OP_REG

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
CANDIDATES={
 0x17f9270:"method20596_candidate",0x17b6710:"method19710_mode_values",
 0xb5e770:"method41222_float_fields",0xea8f50:"method51975_grid_fields",
 0x1a0dc80:"method25733_struct_writer",0xa74ed0:"method38352_counter",
 0xa76af0:"method38374_counter",0x1b00250:"method1579_pair_writer",
 0xd45c10:"method46205_copy",0xc15dc0:"method43037_copy",0xc1a850:"method43116_copy"
}
GENERATION={
 0x17a7a00:"method19540_initializer",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",
 0x17a9120:"GrowDensity_route_A",0x17a93a0:"Blossom_route_B"
}
FOCUS={**CANDIDATES,**GENERATION}
FIELDS={0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68,0x70,0x78,0x80}

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def mids(lookup,owner):
 return ",".join(map(str,lookup.get(owner,[])))

def owner_ids(lookup,byidx,rv):
 found=[]
 for i,st in byidx.items():
  if st==rv:found.append(i)
 return ",".join(map(str,found))

def direct_rows(m,secs,off,funcs,starts,targets,lookup,tier):
 raw=g.direct_calls(m,secs,off,funcs,starts,set(targets))
 rows=[]
 for x in raw:
  y=x.copy();tr=int(y["target_rva"],16);cr=int(y["caller_rva"],16)
  y["tier"]=tier;y["target_role"]=FOCUS.get(tr,"")
  y["caller_methods"]=mids(lookup,cr)
  rows.append(y)
 return rows

def static_ptrs(m,secs):
 rows=[];cells=set()
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0]
   rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in FOCUS:
    cell=s["va"]+p-s["raw"];cells.add(cell)
    rows.append({"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(rv),"target_role":FOCUS[rv]})
 return rows,cells

def reg_name(ins,reg):
 try:return ins.reg_name(reg).lower()
 except Exception:return ""

def analyze_selected(m,funcs,selected,lookup,all_calls,ptr_cells):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 field_rows=[];disasm=[];callctx=[];ptrrefs=[]
 selected=set(selected)
 call_map={}
 for x in all_calls:
  st=int(x["caller_rva"],16);site=int(x["call_site_rva"],16)
  call_map.setdefault(st,{}).setdefault(site,[]).append(x)
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
  disasm.append("\n"+"="*84+"\nFUNCTION="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(en-st))
  for ix,ins in enumerate(insns):
   disasm.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
   for op in ins.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem;br=reg_name(ins,me.base);idx=reg_name(ins,me.index)
    if me.base==X86_REG_RIP:
     cell=ins.address+ins.size+me.disp-BASE
     if cell in ptr_cells:
      ptrrefs.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(ins.address-BASE),
       "cell_rva":hex(cell),"instruction":ins.mnemonic+" "+ins.op_str})
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or idx or me.disp not in FIELDS:continue
    ac=g.access(op,ins)
    if ac not in ("R","W","RW"):continue
    field_rows.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(ins.address-BASE),
     "base_register":br,"field_offset":hex(me.disp),"access":ac,"size":op.size,
     "instruction":ins.mnemonic+" "+ins.op_str})
  if st in call_map:
   byaddr={z.address:ix for ix,z in enumerate(insns)}
   for site,xs in sorted(call_map[st].items()):
    ix=byaddr.get(BASE+site)
    if ix is None:continue
    rcxdef=""
    for j in range(ix-1,max(-1,ix-16),-1):
     z=insns[j]
     if z.operands and z.operands[0].type==X86_OP_REG and reg_name(z,z.operands[0].reg) in ("rcx","ecx"):
      rcxdef="%08X %s %s"%(z.address-BASE,z.mnemonic,z.op_str);break
    roles=";".join(sorted(set(v["target_role"] for v in xs)))
    callctx.append("\nCALLER="+hex(st)+" METHODS="+mids(lookup,st)+" SITE="+hex(site)+
     " TARGETS="+roles+" RCX_LAST_DEF="+(rcxdef or "unknown"))
    for j in range(max(0,ix-12),min(len(insns),ix+6)):
     z=insns[j]
     callctx.append((">>" if j==ix else "  ")+" %08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return field_rows,"\n".join(disasm)+"\n","\n".join(callctx)+"\n",ptrrefs

def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 missing=sorted(set(FOCUS)-set(funcs))
 if missing:raise SystemExit("FOCUS_FUNCTIONS_MISSING="+",".join(hex(x) for x in missing))
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_OWNERS="+str(len(lookup)),flush=True)
 t0=time.monotonic()
 tier1=direct_rows(m,secs,off,funcs,starts,CANDIDATES,lookup,"CANDIDATE_CALLERS")
 gen=direct_rows(m,secs,off,funcs,starts,GENERATION,lookup,"GENERATION_CALLERS")
 print("PHASE=DIRECT_CALL_SCAN CANDIDATE_ROWS="+str(len(tier1))+" GENERATION_ROWS="+str(len(gen))+" ELAPSED_S="+str(round(time.monotonic()-t0,1)),flush=True)
 cand_callers={int(x["caller_rva"],16) for x in tier1}
 gen_callers={int(x["caller_rva"],16) for x in gen}
 common=sorted(cand_callers&gen_callers)
 tier2=[];tier2_targets=sorted(cand_callers)
 if tier2_targets and len(tier2_targets)<=220:
  tier2=direct_rows(m,secs,off,funcs,starts,{x:"upstream_of_candidate_caller" for x in tier2_targets},lookup,"UPSTREAM_CALLERS")
 else:
  print("PHASE=TIER2_SKIPPED TARGETS="+str(len(tier2_targets))+" LIMIT=220",flush=True)
 selected=set(FOCUS)|cand_callers|gen_callers|{int(x["caller_rva"],16) for x in tier2}
 if len(selected)>450:raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected)
 if codebytes>60_000_000:raise SystemExit("SELECTED_CODE_LIMIT="+str(codebytes))
 print("PHASE=SELECTED OWNERS="+str(len(selected))+" CODE_BYTES="+str(codebytes),flush=True)
 ptrs,cells=static_ptrs(m,secs)
 allcalls=tier1+gen+tier2
 fields,disasm,callctx,ptrrefs=analyze_selected(m,funcs,selected,lookup,allcalls,cells)
 frows=[]
 for rv,role in FOCUS.items():
  frows.append({"target_rva":hex(rv),"role":role,"script_methods":owner_ids(lookup,byidx,rv),
   "candidate":str(rv in CANDIDATES).lower(),"generation":str(rv in GENERATION).lower()})
 # Candidate caller and generation caller intersections.
 joint=[]
 for x in tier1:
  cr=int(x["caller_rva"],16)
  if cr in gen_callers:
   for y in gen:
    if int(y["caller_rva"],16)==cr:
     joint.append({"caller_rva":hex(cr),"caller_methods":mids(lookup,cr),
      "candidate_target_rva":x["target_rva"],"candidate_target_role":x["target_role"],
      "generation_target_rva":y["target_rva"],"generation_target_role":y["target_role"],
      "candidate_call_site":x["call_site_rva"],"generation_call_site":y["call_site_rva"]})
 summary=[
  "ANIIMO GA116 CANDIDATE CALLER LINEAGE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
  "CANDIDATE_TARGETS="+str(len(CANDIDATES)),"CANDIDATE_DIRECT_CALL_ROWS="+str(len(tier1)),
  "CANDIDATE_CALLER_OWNERS="+str(len(cand_callers)),"GENERATION_DIRECT_CALL_ROWS="+str(len(gen)),
  "GENERATION_CALLER_OWNERS="+str(len(gen_callers)),"COMMON_CALLER_OWNERS="+str(len(common)),
  "UPSTREAM_CALL_ROWS="+str(len(tier2)),"SELECTED_OWNERS="+str(len(selected)),
  "SELECTED_FIELD_ACCESS_ROWS="+str(len(fields)),"STATIC_FOCUS_POINTER_CELLS="+str(len(ptrs)),
  "SELECTED_CODE_POINTER_REFS="+str(len(ptrrefs)),"SELECTED_CODE_BYTES="+str(codebytes),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=11","GA116_CALLER_LINEAGE_COMPLETE=True"]
 csvout(out/"00_focus_methods.csv",["target_rva","role","script_methods","candidate","generation"],frows)
 csvout(out/"01_direct_callers.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],tier1+gen)
 csvout(out/"02_upstream_callers.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],tier2)
 csvout(out/"03_joint_callers.csv",["caller_rva","caller_methods","candidate_target_rva","candidate_target_role","generation_target_rva","generation_target_role","candidate_call_site","generation_call_site"],joint)
 csvout(out/"04_field_access.csv",["function_rva","methods","site_rva","base_register","field_offset","access","size","instruction"],fields)
 (out/"05_focus_disasm.txt").write_text(disasm,encoding="utf-8")
 (out/"06_call_contexts.txt").write_text(callctx,encoding="utf-8")
 csvout(out/"07_pointer_cells.csv",["section","cell_rva","target_rva","target_role"],ptrs)
 csvout(out/"08_code_pointer_refs.csv",["function_rva","methods","site_rva","cell_rva","instruction"],ptrrefs)
 (out/"09_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"10_notes.txt").write_text("\n".join([
  "GA116 STATIC READ-ONLY NOTES",
  "This scan traces direct E8 callers of GA115 writer candidates and generation routines, then direct callers of candidate callers where the tier remains within the configured limit.",
  "A common caller that directly invokes both a candidate writer and a generation routine is stronger object-flow evidence, but RCX provenance and object identity still require inspection.",
  "RCX_LAST_DEF is a local instruction hint, not a complete reaching-definitions analysis.",
  "Direct-call absence does not exclude virtual/interface/delegate/table-driven calls.",
  "Field offsets are grouped per register in disassembly; identical offsets across unrelated object instances are not treated as equivalent.",
  "No process memory is accessed. No game/UAB files are modified."
 ])+"\n",encoding="utf-8")
 files=list(out.iterdir())
 for p in files:
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== FOCUS METHODS =====",flush=True)
 for x in frows:print(",".join([x["target_rva"],x["role"],x["script_methods"]]),flush=True)
 print("===== CANDIDATE CALLERS =====",flush=True)
 for x in tier1:print(",".join([x["target_rva"],x["caller_rva"],x["caller_methods"],x["call_site_rva"]]),flush=True)
 print("===== COMMON CALLERS =====",flush=True)
 for x in joint:print(",".join([x["caller_rva"],x["caller_methods"],x["candidate_target_rva"],x["generation_target_rva"],x["candidate_call_site"],x["generation_call_site"]]),flush=True)
 m.close();f.close()

if __name__=="__main__":main()
