#!/usr/bin/env python3
"""GA128: targeted object lineage, collection writers, virtual slot and render cross-check."""
import argparse,csv,hashlib,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
TARGETS={
 0x3950890:"resource_consumer_entry_candidate",0x39508c1:"resource_consumer_body_candidate",
 0x17a7a00:"generation_initializer",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",
 0x17a8d70:"generation_data_cleanup",0x17a8e70:"generated_position_helper",
 0x17a9050:"generation_resource_helper",0x17a9120:"GrowDensity_route",
 0x17a93a0:"Blossom_route",0x1edac00:"VegetationMultiDraw_Init_native",
 0x1ed7180:"CaptureMultiDrawIndirectVegetation_A",0x4486890:"CaptureMultiDrawIndirectVegetation_B",
 0x44879f0:"CaptureMultiDrawIndirectVegetation_C",0x1ed3660:"VegetationCullingJob_A",
 0x4511360:"VegetationCullingJob_D",0x4511700:"VegetationCullingJob_E",
 0x445a2a0:"ComputeShader_InternalSetBuffer_A",0x445a5a0:"ComputeShader_DispatchIndirect_A",
 0x445a620:"ComputeShader_DispatchIndirectGraphicsBuffer_A",0x445b740:"ComputeShader_InternalSetBuffer_B",
 0x445b9f0:"ComputeShader_DispatchIndirect_B",0x445bb70:"ComputeShader_DispatchIndirect_C",
 0x445bce0:"ComputeShader_DispatchIndirectGraphicsBuffer_B",0x445be60:"ComputeShader_DispatchIndirectGraphicsBuffer_C"
}
RENDER=set(x for x,n in TARGETS.items() if n.startswith(("VegetationMultiDraw","CaptureMultiDraw","VegetationCulling","ComputeShader_")))
WATCH_FIELDS={0x30,0x38,0x3c,0x40,0x140,0x148,0x150,0x158}
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mids(lookup,st):return ",".join(map(str,lookup.get(st,[])))
def acc(op,ins):
 a=getattr(op,"access",0)
 if a==1:return "R"
 if a==2:return "W"
 if a==3:return "RW"
 mn=ins.mnemonic.lower()
 if mn in ("cmp","test","lea","push","bt"):return "R"
 if mn.startswith(("mov","stos")):return "W"
 if mn in ("inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"):return "RW"
 return "?"
def ptr_rva(v,secs,secname):
 if BASE<=v<BASE+0x80000000:
  rv=v-BASE
  if secname(rv):return rv
 return -1
def flow_scan_part(args):
 m,part,lookup,funcs=args
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 edges=[];fields=[];slots=[];flows=[];groups={}
 for st,en,fo in part:
  ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  if not ins:continue
  methods=mids(lookup,st)
  regs={"rcx":"arg0","rdx":"arg1","r8":"arg2","r9":"arg3"}
  if st==0x39508c1:regs["rdi"]="arg0_from_3950890"
  per={}
  for i,z in enumerate(ins):
   mn=z.mnemonic.lower()
   # Direct call/jump relationships and conservative register-origin at call site.
   if (z.group(CS_GRP_CALL) or z.group(CS_GRP_JUMP)) and z.operands and z.operands[0].type==X86_OP_IMM:
    tr=z.operands[0].imm-BASE
    if tr in TARGETS:
     edges.append({"caller_rva":hex(st),"methods":methods,"site_rva":hex(z.address-BASE),
      "target_rva":hex(tr),"target_role":TARGETS[tr],"kind":"call" if z.group(CS_GRP_CALL) else "jump",
      "arg0_origin":regs.get("rcx","?"),"arg1_origin":regs.get("rdx","?"),
      "arg2_origin":regs.get("r8","?"),"arg3_origin":regs.get("r9","?"),
      "instruction":mn+" "+z.op_str})
   # Field accesses on candidate object layouts.
   for op in z.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in WATCH_FIELDS:continue
    br=z.reg_name(me.base);origin=regs.get(br,"?")
    a=acc(op,z)
    row={"function_rva":hex(st),"methods":methods,"site_rva":hex(z.address-BASE),
     "base_register":br,"base_origin":origin,"offset":hex(me.disp),"operand_size":op.size,
     "access":a,"instruction":mn+" "+z.op_str}
    fields.append(row);per.setdefault(br,{}).setdefault(me.disp,[]).append(row)
   # Virtual/interface dispatch through vtable slot +0x100.
   if mn=="mov" and len(z.operands)>=2 and z.operands[0].type==X86_OP_REG and z.operands[1].type==X86_OP_MEM:
    dst,src=z.operands[0],z.operands[1]
    if src.mem.disp==0x100 and src.mem.index==0:
     reg=z.reg_name(dst.reg)
     for q in ins[i+1:min(i+8,len(ins))]:
      if q.mnemonic.lower() not in ("call","jmp") or not q.operands:continue
      if q.operands[0].type==X86_OP_REG and q.reg_name(q.operands[0].reg)==reg:
       slots.append({"function_rva":hex(st),"methods":methods,"load_site_rva":hex(z.address-BASE),
        "dispatch_site_rva":hex(q.address-BASE),"slot":"0x100","register":reg,
        "vtable_base_register":z.reg_name(src.mem.base) if src.mem.base else "",
        "vtable_base_origin":regs.get(z.reg_name(src.mem.base),"?") if src.mem.base else "?",
        "dispatch_kind":q.mnemonic.lower(),"context":" | ".join("%08X %s %s"%(v.address-BASE,v.mnemonic,v.op_str) for v in ins[max(0,i-4):min(len(ins),i+5)])})
       break
   # Update origin aliases after the current instruction; conservative linear tracking only.
   if z.group(CS_GRP_CALL):
    for r in VOLATILE:regs.pop(r,None)
    regs["rax"]="return@"+hex(z.address-BASE)
   elif z.operands and z.operands[0].type==X86_OP_REG:
    dst=z.reg_name(z.operands[0].reg);origin=None
    if mn=="mov" and len(z.operands)>1:
     src=z.operands[1]
     if src.type==X86_OP_REG:origin=regs.get(z.reg_name(src.reg),"reg:"+z.reg_name(src.reg))
     elif src.type==X86_OP_MEM:
      b=z.reg_name(src.mem.base) if src.mem.base else "?"
      origin="load("+regs.get(b,"?")+","+hex(src.mem.disp)+")"
     elif src.type==X86_OP_IMM:origin="imm:"+hex(src.imm & 0xffffffffffffffff)
    elif mn=="lea" and len(z.operands)>1 and z.operands[1].type==X86_OP_MEM:
     src=z.operands[1];b=z.reg_name(src.mem.base) if src.mem.base else "?"
     origin="addr("+regs.get(b,"?")+","+hex(src.mem.disp)+")"
    elif mn=="xor" and len(z.operands)>1 and z.operands[1].type==X86_OP_REG and z.operands[1].reg==z.operands[0].reg:
     origin="zero"
    if origin is not None:regs[dst]=origin
    else:regs.pop(dst,None)
  # Summarize per-function/base-register object-field clusters.
  for br,gm in per.items():
   ofs=set(gm)
   wc={o:sum(1 for x in gm.get(o,[]) if x["access"] in ("W","RW")) for o in WATCH_FIELDS}
   rc={o:sum(1 for x in gm.get(o,[]) if x["access"] in ("R","RW")) for o in WATCH_FIELDS}
   has_col=0x140 in ofs and 0x148 in ofs
   has_amount=0x30 in ofs and 0x3c in ofs
   score=(3 if has_col else 0)+(2 if wc[0x140]+wc[0x148]>0 else 0)+(2 if has_amount else 0)+(1 if 0x158 in ofs else 0)+(1 if 0x150 in ofs else 0)
   groups[(st,br)]={"function_rva":hex(st),"methods":methods,"base_register":br,
    "base_origin":gm[next(iter(gm))][0]["base_origin"] if gm else "?",
    "offsets":",".join(hex(x) for x in sorted(ofs)),
    "r30":rc[0x30],"w30":wc[0x30],"r3c":rc[0x3c],"w3c":wc[0x3c],
    "r140":rc[0x140],"w140":wc[0x140],"r148":rc[0x148],"w148":wc[0x148],
    "r150":rc[0x150],"w150":wc[0x150],"r158":rc[0x158],"w158":wc[0x158],
    "collection_pair":str(has_col).lower(),"amount_pair":str(has_amount).lower(),"score":score}
  # Flow-origin tracking for direct edges that involve target functions.
  regs={"rcx":"arg0","rdx":"arg1","r8":"arg2","r9":"arg3"}
  if st==0x39508c1:regs["rdi"]="arg0_from_3950890"
  for z in ins:
   mn=z.mnemonic.lower()
   if (z.group(CS_GRP_CALL) or z.group(CS_GRP_JUMP)) and z.operands and z.operands[0].type==X86_OP_IMM:
    tr=z.operands[0].imm-BASE
    if tr in (0x3950890,0x39508c1,0x17a8c10,0x17a9050,0x17a9120,0x17a93a0,0x1edac00,0x1ed7180,0x1ed3660):
     flows.append({"function_rva":hex(st),"site_rva":hex(z.address-BASE),"target_rva":hex(tr),
      "target_role":TARGETS[tr],"arg0_origin":regs.get("rcx","?"),"arg1_origin":regs.get("rdx","?"),
      "arg2_origin":regs.get("r8","?"),"arg3_origin":regs.get("r9","?")})
   # Update a lightweight, linear register-origin map.
   if z.group(CS_GRP_CALL):
    for r in VOLATILE:regs.pop(r,None)
    regs["rax"]="return@"+hex(z.address-BASE)
    continue
   if not z.operands or z.operands[0].type!=X86_OP_REG:continue
   dst=z.reg_name(z.operands[0].reg)
   origin=None
   if mn=="mov" and len(z.operands)>1:
    src=z.operands[1]
    if src.type==X86_OP_REG:origin=regs.get(z.reg_name(src.reg),"reg:"+z.reg_name(src.reg))
    elif src.type==X86_OP_MEM:
     b=z.reg_name(src.mem.base) if src.mem.base else "?"
     origin="load("+regs.get(b,"?")+","+hex(src.mem.disp)+")"
    elif src.type==X86_OP_IMM:origin="imm:"+hex(src.imm & 0xffffffffffffffff)
   elif mn=="lea" and len(z.operands)>1 and z.operands[1].type==X86_OP_MEM:
    src=z.operands[1];b=z.reg_name(src.mem.base) if src.mem.base else "?"
    origin="addr("+regs.get(b,"?")+","+hex(src.mem.disp)+")"
   elif mn=="xor" and len(z.operands)>1 and z.operands[1].type==X86_OP_REG and z.operands[1].reg==z.operands[0].reg:
    origin="zero"
   if origin is not None:regs[dst]=origin
   else:regs.pop(dst,None)
 return edges,fields,slots,list(groups.values()),flows
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=7)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 missing=[hex(x) for x in TARGETS if x not in funcs]
 if missing:raise SystemExit("TARGETS_NOT_PDATA_STARTS="+",".join(missing))
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"]),flush=True)
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 n=max(1,a.workers*2);chunk=(len(entries)+n-1)//n
 parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 edges=[];fields=[];slots=[];groups=[];flows=[];t=time.monotonic()
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  fut=[ex.submit(flow_scan_part,(m,p,lookup,funcs)) for p in parts]
  for done,fu in enumerate(as_completed(fut),1):
   e,x,s,gr,fl=fu.result();edges.extend(e);fields.extend(x);slots.extend(s);groups.extend(gr);flows.extend(fl)
   print("PHASE=TARGET_FLOW "+str(done)+"/"+str(len(fut))+" EDGES="+str(len(edges))+" FIELDS="+str(len(fields))+" SLOT100="+str(len(slots)),flush=True)
 print("PHASE=FULL_CODE_FLOW_COMPLETE ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)
 def uniq(rows,keys):
  d={}
  for x in rows:d[tuple(x[k] for k in keys)]=x
  return sorted(d.values(),key=lambda x:(int(x.get("function_rva","0"),16),int(x.get("site_rva",x.get("load_site_rva","0")),16)))
 edges=uniq(edges,["caller_rva","site_rva","target_rva"])
 fields=uniq(fields,["function_rva","site_rva","base_register","offset"])
 slots=uniq(slots,["function_rva","dispatch_site_rva","slot"])
 groups=uniq(groups,["function_rva","base_register"])
 flows=uniq(flows,["function_rva","site_rva","target_rva"])
 # Candidate groups are object layouts that combine both collection fields, writes, or the amount fields.
 candidates=[]
 for x in groups:
  if x["collection_pair"]=="true" or (int(x["w140"])+int(x["w148"])>0) or (x["amount_pair"]=="true" and (int(x["r140"])+int(x["r148"])+int(x["w140"])+int(x["w148"])>0)):
   candidates.append(x)
 candidates.sort(key=lambda x:(-int(x["score"]),-int(x["w140"])-int(x["w148"]),int(x["function_rva"],16)))
 # Static .data/.rdata vtable candidates: slot +0x100 is a code pointer and neighboring entries resemble 16-byte VirtualInvokeData pairs.
 code_sections={s["name"] for s in secs if s["flags"]&0x20000000}
 def method_info(v):
  rv=ptr_rva(v,secs,secname)
  return rv if rv>=0 and secname(rv).lower() in (".data",".rdata",".bss","il2cpp") else -1
 vt=[];vt_seen=set()
 for s in secs:
  if s["name"] not in (".data",".rdata"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-0x108
  for p in range(lo+0x100,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0];rv=ptr_rva(v,secs,secname)
   if rv<0 or g.owner(rv,funcs,starts) is None:continue
   mi=struct.unpack_from("<Q",m,p+8)[0];mir=method_info(mi)
   if mir<0:continue
   startp=p-0x100;start_rva=s["va"]+(startp-s["raw"])
   key=(s["name"],start_rva)
   if key in vt_seen:continue
   score=0;neighbors=[]
   for ix in range(6,22):
    q=startp+ix*16
    if q<lo or q+16>min(len(m),s["raw"]+s["rs"]):continue
    fv=struct.unpack_from("<Q",m,q)[0];mv=struct.unpack_from("<Q",m,q+8)[0]
    fr=ptr_rva(fv,secs,secname);mr=method_info(mv)
    if fr>=0 and g.owner(fr,funcs,starts) is not None and mr>=0:
     score+=1;neighbors.append((ix,fr,mr))
   if score<5:continue
   vt_seen.add(key)
   vt.append({"section":s["name"],"table_start_rva":hex(start_rva),"slot_index":16,
    "slot_function_rva":hex(rv),"slot_methodinfo_rva":hex(mir),"neighbor_valid_pairs":score,
    "slot_method_indices":mids(lookup,g.owner(rv,funcs,starts)),
    "neighbor_targets":";".join(str(ix)+":"+hex(fr) for ix,fr,mr in neighbors)})
 # Find static pointer cells referencing any candidate table start.
 table_va={BASE+int(x["table_start_rva"],16):x for x in vt}
 vrefs=[]
 for s in secs:
  if s["name"] not in (".data",".rdata"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   val=struct.unpack_from("<Q",m,p)[0]
   if val in table_va:
    vrefs.append({"section":s["name"],"ref_cell_rva":hex(s["va"]+p-s["raw"]),
      "table_start_rva":table_va[val]["table_start_rva"],"slot_function_rva":table_va[val]["slot_function_rva"]})
 # Disassemble high-score candidate functions; cap by count and byte budget.
 chosen={x for x in TARGETS if x in funcs}
 for x in candidates:
  if len(chosen)>=140:break
  st=int(x["function_rva"],16)
  if st in funcs:chosen.add(st)
 budget=9_000_000;dis=[];disn=0
 md=Cs(CS_ARCH_X86,CS_MODE_64)
 for st in sorted(chosen,key=lambda x:(0 if x in TARGETS else 1,x)):
  en,fo=funcs[st];size=en-st
  if size>budget:continue
  dis.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(size))
  for z in md.disasm(m[fo:fo+size],BASE+st):dis.append("%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
  budget-=size;disn+=1
 # Method map around generator and candidate owners; retain useful local neighborhood.
 wanted=set(TARGETS)
 wanted|={int(x["function_rva"],16) for x in candidates[:140]}
 mrows=[]
 for idx,rv in sorted(byidx.items()):
  if 19480<=idx<=19640 or rv in wanted:
   mrows.append({"method_index":idx,"method_token":hex(0x06000000|(idx+1)),
    "function_rva":hex(rv),"target_role":TARGETS.get(rv,""),"pointer_cell_rva":hex(sm["array_rva"]+idx*8)})
 render_edges=[x for x in edges if int(x["target_rva"],16) in RENDER]
 summary=[
  "ANIIMO GA128 TARGETED OBJECT LINEAGE / VIRTUAL SLOT / VEGETATION RENDER CROSS-CHECK",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "ALL_CODE_TARGET_DIRECT_EDGES="+str(len(edges)),"FIELD_ACCESS_ROWS="+str(len(fields)),
  "FIELD_BASE_GROUPS="+str(len(groups)),"OBJECT_LAYOUT_CANDIDATE_GROUPS="+str(len(candidates)),
  "VIRTUAL_SLOT_100_CALL_SITES="+str(len(slots)),"STATIC_SLOT100_VTABLE_CANDIDATES="+str(len(vt)),
  "STATIC_REFERENCES_TO_VTABLE_STARTS="+str(len(vrefs)),"RENDER_TARGET_DIRECT_EDGES="+str(len(render_edges)),
  "CANDIDATE_FUNCTIONS_DISASSEMBLED="+str(disn),"METHOD_MAP_ROWS="+str(len(mrows)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=13","GA128_TRACE_COMPLETE=True"]
 (out/"00_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01_direct_edges.csv",["caller_rva","methods","site_rva","target_rva","target_role","kind","arg0_origin","arg1_origin","arg2_origin","arg3_origin","instruction"],edges)
 csvout(out/"02_field_accesses.csv",["function_rva","methods","site_rva","base_register","base_origin","offset","operand_size","access","instruction"],fields)
 csvout(out/"03_field_groups.csv",["function_rva","methods","base_register","base_origin","offsets","r30","w30","r3c","w3c","r140","w140","r148","w148","r150","w150","r158","w158","collection_pair","amount_pair","score"],groups)
 csvout(out/"04_object_candidates.csv",["function_rva","methods","base_register","base_origin","offsets","r30","w30","r3c","w3c","r140","w140","r148","w148","r150","w150","r158","w158","collection_pair","amount_pair","score"],candidates)
 (out/"05_candidate_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 csvout(out/"06_slot100_calls.csv",["function_rva","methods","load_site_rva","dispatch_site_rva","slot","register","vtable_base_register","vtable_base_origin","dispatch_kind","context"],slots)
 csvout(out/"07_slot100_vtables.csv",["section","table_start_rva","slot_index","slot_function_rva","slot_methodinfo_rva","neighbor_valid_pairs","slot_method_indices","neighbor_targets"],vt)
 csvout(out/"08_vtable_refs.csv",["section","ref_cell_rva","table_start_rva","slot_function_rva"],vrefs)
 csvout(out/"09_render_edges.csv",["caller_rva","methods","site_rva","target_rva","target_role","kind","arg0_origin","arg1_origin","arg2_origin","arg3_origin","instruction"],render_edges)
 csvout(out/"10_method_map.csv",["method_index","method_token","function_rva","target_role","pointer_cell_rva"],mrows)
 csvout(out/"11_register_flow.csv",["function_rva","site_rva","target_rva","target_role","arg0_origin","arg1_origin","arg2_origin","arg3_origin"],flows)
 (out/"12_notes.txt").write_text("\n".join([
  "GA128 STATIC ANALYSIS NOTES",
  "The consumer at 0x39508C1 reads +0x30, writes +0x3C, iterates a collection at +0x148 and later another at +0x140, and calls each first-collection element through vtable slot +0x100.",
  "0x3950890 is a short entry block that conditionally jumps into 0x39508C1. The register-origin trace is linear and conservative; it is not full SSA or a proof of object identity across all branches.",
  "Field clusters group accesses by function and machine register. A matching offset set is only a candidate layout until constructor/caller dataflow establishes the same object.",
  "Static vtable candidates require executable method pointers and adjacent MethodInfo-like data pointers. Runtime-generated vtables or heap-only Il2CppClass structures will not appear in file-backed .data/.rdata.",
  "A missing static vtable candidate does not prove the virtual slot is unused. A slot implementation match alone does not prove vegetation relevance.",
  "Render direct edges are separate from collection/object candidates. No generation-to-render relationship is asserted unless a direct or register-flow edge supports it.",
  "All analysis is offline and read-only. Process memory is not accessed; no game, metadata, or UAB file is modified."
 ])+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 expected={"00_summary.txt","01_direct_edges.csv","02_field_accesses.csv","03_field_groups.csv","04_object_candidates.csv","05_candidate_disasm.txt","06_slot100_calls.csv","07_slot100_vtables.csv","08_vtable_refs.csv","09_render_edges.csv","10_method_map.csv","11_register_flow.csv","12_notes.txt"}
 actual={p.name for p in out.iterdir() if p.is_file()}
 if actual!=expected:raise SystemExit("REPORT_SET_MISMATCH missing="+",".join(sorted(expected-actual))+" extra="+",".join(sorted(actual-expected)))
 print("\n".join(summary),flush=True)
 print("===== OBJECT LAYOUT CANDIDATES TOP 80 =====",flush=True)
 for x in candidates[:80]:print(",".join([x["function_rva"],x["methods"],x["base_register"],x["offsets"],str(x["score"]),str(x["w140"]),str(x["w148"]),str(x["w30"]),str(x["w3c"])]),flush=True)
 print("===== SLOT 0x100 CALL SITES =====",flush=True)
 for x in slots:print(",".join([x["function_rva"],x["methods"],x["load_site_rva"],x["dispatch_site_rva"],x["vtable_base_origin"],x["dispatch_kind"]]),flush=True)
 print("===== STATIC SLOT 0x100 VTABLE CANDIDATES =====",flush=True)
 for x in vt[:200]:print(",".join([x["table_start_rva"],x["slot_function_rva"],x["slot_methodinfo_rva"],str(x["neighbor_valid_pairs"]),x["slot_method_indices"]]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
