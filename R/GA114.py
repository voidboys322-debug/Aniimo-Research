#!/usr/bin/env python3
"""GA114: batched caller, argument-origin, writer and static pointer analysis."""
import argparse,csv,hashlib,struct,time
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
IDX_LO,IDX_HI=19440,19660
FIELDS={0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68,0x70,0x78,0x80}
CORE={0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68}
TARGETS={
 0x17a0820:"method19452_config_writer",0x17a15e0:"method19463",0x17a18f0:"method19464",
 0x17a31c0:"method19500_grid_writer",0x17a33d0:"method19506_grid_writer",
 0x17a37c0:"method19511",0x17a5de0:"method19517",0x17a5f90:"method19520",
 0x17a63e0:"method19525",0x17a6710:"method19530",0x17a6860:"method19531",
 0x17a7020:"method19535_callback",0x17a7120:"method19536_callback",0x17a71b0:"method19537",
 0x17a7250:"method19538_spatial_grid",0x17a7a00:"method19540_initializer",
 0x17a80b0:"generation_dispatcher",0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",0x17a8d70:"generation_fallback",
 0x17a8e70:"generated_position_helper",0x17a9120:"GrowDensity_route_A",0x17a93a0:"Blossom_route_B",
 0x17a97a0:"method19576",0x17a98f0:"method19581",0x17aa360:"method19582",
 0x17ac5f0:"method19598",0x17ac7a0:"method19599",0x17ac900:"method19600",
 0x17acd10:"method19607",0x17ad6b0:"method19612",0x17af510:"method19630",
 0x17b2e00:"method19659",0x82f740:"external_method32152_parent",0x82ff00:"external_callback_parent"
}
SECOND_TIER={0x17a0820,0x17a15e0,0x17a18f0,0x17a31c0,0x17a33d0,0x17a37c0,0x17a5de0,0x17a5f90,0x17a63e0,0x17a7a00,0x17a7020,0x17a7120,0x17a80b0,0x17a8260,0x17a8c10,0x17a9120,0x17a93a0,0x82f740,0x82ff00}

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def method_ids(lookup,owner):return ",".join(map(str,lookup.get(owner,[])))
def regname(ins,reg):
 try:return ins.reg_name(reg).lower()
 except Exception:return ""

def analyze_selected(m,funcs,selected,lookup,band):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 accesses=[];writes=[];store_ctx=[];call_ctx=[];disasm=[]
 volatile=("rax","rcx","rdx","r8","r9","r10","r11","eax","ecx","edx","r8d","r9d","r10d","r11d")
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];insns=list(md.disasm(m[fo:fo+en-st],BASE+st));meth=method_ids(lookup,st)
  aliases={"rcx":("arg0_rcx",0),"rdx":("arg1_rdx",0),"r8":("arg2_r8",0),"r9":("arg3_r9",0)}
  write_sites=[]
  for ix,ins in enumerate(insns):
   for op in ins.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem;base=regname(ins,me.base);idx=regname(ins,me.index)
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or idx or me.disp not in FIELDS:continue
    ac=g.access(op,ins);origin,baseoff=aliases.get(base,("",0));eff=baseoff+me.disp
    row={"function_rva":hex(st),"methods":meth,"site_rva":hex(ins.address-BASE),
     "base_register":base,"base_origin":origin,"base_origin_offset":hex(baseoff),
     "field_offset":hex(me.disp),"effective_arg_offset":hex(eff) if origin else "",
     "access":ac,"instruction":ins.mnemonic+" "+ins.op_str}
    accesses.append(row)
    if ac in ("W","RW") and me.disp in CORE:writes.append(row.copy());write_sites.append(ix)
   ops=ins.operands
   if len(ops)>=2 and ops[0].type==X86_OP_REG:
    dst=regname(ins,ops[0].reg);src=ops[1]
    if ins.mnemonic.lower() in ("mov","movabs") and src.type==X86_OP_REG:
     sr=regname(ins,src.reg)
     if sr in aliases:aliases[dst]=aliases[sr]
     else:aliases.pop(dst,None)
    elif ins.mnemonic.lower()=="lea" and src.type==X86_OP_MEM:
     sr=regname(ins,src.mem.base);ixr=regname(ins,src.mem.index)
     if sr in aliases and not ixr:
      a,o=aliases[sr];aliases[dst]=(a,o+src.mem.disp)
     else:aliases.pop(dst,None)
    elif ins.mnemonic.lower() in ("add","sub") and src.type==X86_OP_IMM and dst in aliases:
     a,o=aliases[dst];aliases[dst]=(a,o+(src.imm if ins.mnemonic.lower()=="add" else -src.imm))
    elif dst in aliases and ins.mnemonic.lower() not in ("cmp","test"):aliases.pop(dst,None)
   if ins.group(CS_GRP_CALL):
    for r in volatile:aliases.pop(r,None)
  if st in TARGETS or st not in band:
   disasm.append("\n"+"="*84+"\nFUNCTION="+hex(st)+" METHODS="+meth+" SIZE="+str(en-st))
   for ins in insns:disasm.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
  last=-99
  for ix in write_sites:
   if ix-last<4:continue
   ins=insns[ix];store_ctx.append("\nSTORE_FUNCTION="+hex(st)+" METHODS="+meth+" SITE="+hex(ins.address-BASE))
   for j in range(max(0,ix-7),min(len(insns),ix+6)):
    x=insns[j];store_ctx.append((">>" if ix==j else "  ")+" %08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
   last=ix
  for ix,ins in enumerate(insns):
   if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-BASE
    if dest in TARGETS:
     call_ctx.append("\nCALLER="+hex(st)+" METHODS="+meth+" SITE="+hex(ins.address-BASE)+" TARGET="+hex(dest)+" ROLE="+TARGETS[dest])
     for j in range(max(0,ix-9),min(len(insns),ix+8)):
      x=insns[j];call_ctx.append((">>" if ix==j else "  ")+" %08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
 return accesses,writes,"\n".join(store_ctx)+"\n","\n".join(call_ctx)+"\n","\n".join(disasm)+"\n"

def pointer_map(m,secs,targets):
 rows=[];clusters=[];cells=set();groups={}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0];rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in targets:
    cell=s["va"]+p-s["raw"];cells.add(cell);rows.append({"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(rv),"target_role":targets[rv]})
    groups.setdefault((s["name"],p//0x1000),[]).append((p,rv,cell))
 for (sec,page),items in groups.items():
  for p,rv,cell in sorted(items):
   near=[(q,t,c) for q,t,c in items if abs(q-p)<=0x40]
   clusters.append({"section":sec,"cell_rva":hex(cell),"target_rva":hex(rv),
    "near_target_cells":",".join(hex(c) for q,t,c in near if c!=cell),
    "near_target_rvas":",".join(hex(t) for q,t,c in near if c!=cell)})
 return rows,clusters,cells

def code_refs(m,funcs,owners,cells,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;rows=[]
 for st in sorted(owners):
  if st not in funcs:continue
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in cells:rows.append({"function_rva":hex(st),"methods":method_ids(lookup,st),"site_rva":hex(ins.address-BASE),"cell_rva":hex(cell),"instruction":ins.mnemonic+" "+ins.op_str})
 return rows

def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,imagebase=g.parse_pe(dll)
 if imagebase!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_OWNERS="+str(len(lookup)),flush=True)
 t0=time.monotonic();tier1=g.direct_calls(m,secs,off,funcs,starts,set(TARGETS))
 print("PHASE=CALL_GRAPH_TIER1 ROWS="+str(len(tier1))+" ELAPSED_S="+str(round(time.monotonic()-t0,1)),flush=True)
 tier1_owners={int(x["caller_rva"],16) for x in tier1}
 t1=time.monotonic();tier2=g.direct_calls(m,secs,off,funcs,starts,SECOND_TIER)
 print("PHASE=CALL_GRAPH_TIER2 ROWS="+str(len(tier2))+" ELAPSED_S="+str(round(time.monotonic()-t1,1)),flush=True)
 tier2_owners={int(x["caller_rva"],16) for x in tier2}
 band={v for idx,v in byidx.items() if IDX_LO<=idx<=IDX_HI};explicit={x for x in TARGETS if x in funcs}
 selected=(band|tier1_owners|tier2_owners|explicit)&set(funcs)
 if len(selected)>650:raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(selected)))
 print("PHASE=SELECTED BAND="+str(len(band))+" TIER1_OWNERS="+str(len(tier1_owners))+" TIER2_OWNERS="+str(len(tier2_owners))+" TOTAL="+str(len(selected)),flush=True)
 accesses,writes,store_ctx,call_ctx,disasm=analyze_selected(m,funcs,selected,lookup,band)
 ptrs,ptr_clusters,cells=pointer_map(m,secs,TARGETS);rip_refs=code_refs(m,funcs,selected,cells,lookup)
 owner_rows=[]
 for st in sorted(selected):
  en,fo=funcs[st];owner_rows.append({"owner_rva":hex(st),"size":en-st,"scripts_methods":method_ids(lookup,st),"neighbor_band":str(st in band).lower(),"tier1_caller":str(st in tier1_owners).lower(),"tier2_caller":str(st in tier2_owners).lower(),"target_role":TARGETS.get(st,"")})
 call_rows=[]
 for tier,items in (("TIER1_TARGET_CALLERS",tier1),("TIER2_UPSTREAM_CALLERS",tier2)):
  for x in items:
   y=x.copy();y["tier"]=tier;y["caller_methods"]=method_ids(lookup,int(y["caller_rva"],16));call_rows.append(y)
 summary=[
  "ANIIMO GA114 BATCHED CALLER / OBJECT FLOW / WRITER TRACE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
  "METHOD_NEIGHBOR_RANGE="+str(IDX_LO)+"-"+str(IDX_HI),"NEIGHBOR_METHOD_OWNERS="+str(len(band)),
  "TARGET_ROUTINES="+str(len(TARGETS)),"TIER1_CALL_ROWS="+str(len(tier1)),
  "TIER1_CALLER_OWNERS="+str(len(tier1_owners)),"TIER2_CALL_ROWS="+str(len(tier2)),
  "TIER2_CALLER_OWNERS="+str(len(tier2_owners)),"SELECTED_OWNERS="+str(len(selected)),
  "FIELD_ACCESS_ROWS="+str(len(accesses)),"FIELD_WRITE_ROWS="+str(len(writes)),
  "STATIC_TARGET_POINTER_CELLS="+str(len(ptrs)),"POINTER_CLUSTER_ROWS="+str(len(ptr_clusters)),
  "CODE_RIP_REFERENCES_TO_TARGET_POINTERS="+str(len(rip_refs)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE",
  "UAB_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=11","GA114_BATCHED_TRACE_COMPLETE=True"]
 csvout(out/"00_owners.csv",["owner_rva","size","scripts_methods","neighbor_band","tier1_caller","tier2_caller","target_role"],owner_rows)
 csvout(out/"01_call_graph.csv",["tier","target_rva","caller_rva","caller_methods","call_site_rva","caller_size"],call_rows)
 csvout(out/"02_field_access.csv",["function_rva","methods","site_rva","base_register","base_origin","base_origin_offset","field_offset","effective_arg_offset","access","instruction"],accesses)
 csvout(out/"03_field_writes.csv",["function_rva","methods","site_rva","base_register","base_origin","base_origin_offset","field_offset","effective_arg_offset","access","instruction"],writes)
 (out/"04_key_disasm.txt").write_text(disasm,encoding="utf-8")
 (out/"05_store_contexts.txt").write_text(store_ctx,encoding="utf-8")
 (out/"06_call_contexts.txt").write_text(call_ctx,encoding="utf-8")
 csvout(out/"07_static_pointers.csv",["section","cell_rva","target_rva","target_role"],ptrs)
 csvout(out/"08_pointer_clusters.csv",["section","cell_rva","target_rva","near_target_cells","near_target_rvas"],ptr_clusters)
 csvout(out/"09_pointer_code_refs.csv",["function_rva","methods","site_rva","cell_rva","instruction"],rip_refs)
 (out/"10_notes.txt").write_text("\n".join([
  "GA114 STATIC READ-ONLY NOTES",
  "This batch combines direct-call graph expansion, neighboring Script method field scans, argument-origin writer tracing, key routine disassembly, call-site contexts and static target-pointer grouping.",
  "GA113 methods 19500/19506 write +0x30/+0x34 on their own incoming objects, but the observed +0x30 is a floating-point step and +0x34 is a grid count/limit. Matching offsets do not prove identity with the dispatcher object whose +0x30 is an integer mode.",
  "Argument origins are a bounded Windows x64 register heuristic. RCX/RDX/R8/R9 begin as incoming argument roots; MOV/LEA/add/sub propagate simple aliases. Volatile aliases are cleared at calls.",
  "Direct-call graph covers validated E8 calls only; virtual/interface/indirect/callback and data-driven paths may remain unresolved.",
  "Static pointer clusters indicate adjacency only; they do not prove vtable identity or runtime use.",
  "No process memory is accessed. No game/UAB files are modified."
 ])+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== DIRECT CALL GRAPH =====",flush=True)
 for x in call_rows:print(",".join([x["tier"],x["target_rva"],x["caller_rva"],x["caller_methods"],x["call_site_rva"]]),flush=True)
 print("===== ARGUMENT-ORIGIN FIELD WRITES =====",flush=True)
 for x in writes:
  if x["base_origin"]:print(",".join([x["function_rva"],x["methods"],x["site_rva"],x["base_origin"],x["effective_arg_offset"],x["instruction"]]),flush=True)
 print("===== STATIC POINTER TARGET CELLS =====",flush=True)
 for x in ptrs:print(",".join([x["section"],x["cell_rva"],x["target_rva"],x["target_role"]]),flush=True)
 m.close();f.close()

if __name__=="__main__":main()
