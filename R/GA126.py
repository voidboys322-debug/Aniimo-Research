#!/usr/bin/env python3
"""GA126: integrated generation-to-render candidate and object-lineage trace; static read-only."""
import argparse,csv,hashlib,json,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
IDX_LO,IDX_HI=19520,19620
OFFSETS={0x30,0x148}
SLOTS={0xc0,0xd0,0xe0,0xf0,0x100,0x110,0x120,0x130}
CORE={
 0x17a7a00:"generation_initializer",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",
 0x17a8e70:"generated_position_helper",0x17a9050:"generation_resource_helper",
 0x17a9120:"GrowDensity_route",0x17a93a0:"Blossom_route"
}
RENDER={
 0x1edac00:"VegetationMultiDraw_Init_native",0x1ed7180:"CaptureMultiDrawIndirectVegetation_A",
 0x4486890:"CaptureMultiDrawIndirectVegetation_B",0x44879f0:"CaptureMultiDrawIndirectVegetation_C",
 0x1ed3660:"VegetationCullingJob_A",0x4511360:"VegetationCullingJob_D",0x4511700:"VegetationCullingJob_E",
 0x445a5a0:"ComputeShader_DispatchIndirect_A",0x445a620:"ComputeShader_DispatchIndirectGraphicsBuffer_A",
 0x445b9f0:"ComputeShader_DispatchIndirect_B",0x445bb70:"ComputeShader_DispatchIndirect_C",
 0x445bce0:"ComputeShader_DispatchIndirectGraphicsBuffer_B",0x445be60:"ComputeShader_DispatchIndirectGraphicsBuffer_C",
 0x445a2a0:"ComputeShader_InternalSetBuffer_A",0x445b740:"ComputeShader_InternalSetBuffer_B",
 0x4459da0:"ComputeShader_SetFloat_C",0x445ad50:"ComputeShader_SetFloat_D",
 0x443c120:"VegetationMultiDraw_Init_B",0x443c210:"VegetationMultiDraw_SetMeshIndexList",
 0x443c280:"VegetationMultiDraw_SetSubMeshIndexList",0x443c2f0:"VegetationMultiDraw_SetMaterialIndexList",
 0x443c360:"VegetationMultiDraw_SetBoundsList"
}
KNOWN={**CORE,**RENDER}
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mids(lookup,st):return ",".join(map(str,lookup.get(st,[])))
def access(op,ins):
 if ins.mnemonic.lower()=="lea":return "ADDR"
 return g.access(op,ins)
def scan_part(args):
 m,part,lookup,window,known=args
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 fieldrows=[];typed30={};candidates=[];outgoing=[];virtual=[]
 for st,en,fo in part:
  ids=lookup.get(st,[]);in_window=st in window
  byreg={};events=[];calls=[];inslist=[]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   inslist.append(ins)
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in OFFSETS:continue
    reg=ins.reg_name(me.base);disp=me.disp;ac=access(op,ins);sz=op.size
    d=byreg.setdefault(reg,{})
    k=(disp,sz,ac);d[k]=d.get(k,0)+1
    events.append({"function_rva":hex(st),"methods":mids(lookup,st),
      "site_rva":hex(ins.address-BASE),"base_register":reg,"field_offset":hex(disp),
      "operand_size":sz,"access":ac,"mnemonic":ins.mnemonic,
      "instruction":ins.mnemonic+" "+ins.op_str})
   if in_window and (ins.group(CS_GRP_CALL) or ins.mnemonic.lower()=="jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if 0<=tr<0x80000000:
     calls.append({"caller_rva":hex(st),"caller_methods":mids(lookup,st),
       "site_rva":hex(ins.address-BASE),"target_rva":hex(tr),
       "target_methods":mids(lookup,tr),"target_role":known.get(tr,""),
       "kind":"call" if ins.group(CS_GRP_CALL) else "jump",
       "instruction":ins.mnemonic+" "+ins.op_str})
  regs30={r for r,d in byreg.items() if any(k[0]==0x30 for k in d)}
  regs148={r for r,d in byreg.items() if any(k[0]==0x148 for k in d)}
  same=regs30&regs148
  if events and (in_window or same):
   fieldrows.extend(events)
  if any(k[0]==0x30 and k[1]==4 and k[2] in ("R","W","RW") for d in byreg.values() for k in d):
   r4=w4=0
   for d in byreg.values():
    for (off,sz,ac),n in d.items():
     if off==0x30 and sz==4:
      if ac in ("R","RW"):r4+=n
      if ac in ("W","RW"):w4+=n
   typed30[st]={"function_rva":hex(st),"methods":mids(lookup,st),
     "read4_count":r4,"write4_count":w4,"same_base_148":str(bool(same)).lower()}
  if same:
   def n(disp,sz,ac):
    return sum(v for d in byreg.values() for (o,z,a),v in d.items() if o==disp and z==sz and a==ac)
   candidates.append({"function_rva":hex(st),"methods":mids(lookup,st),"size":en-st,
    "shared_base_registers":",".join(sorted(same)),
    "field30_read4":n(0x30,4,"R")+n(0x30,4,"RW"),
    "field30_write4":n(0x30,4,"W")+n(0x30,4,"RW"),
    "field30_read8":n(0x30,8,"R")+n(0x30,8,"RW"),
    "field30_write8":n(0x30,8,"W")+n(0x30,8,"RW"),
    "field148_read8":n(0x148,8,"R")+n(0x148,8,"RW"),
    "field148_write8":n(0x148,8,"W")+n(0x148,8,"RW")})
  if in_window:
   outgoing.extend(calls)
   for i,ins in enumerate(inslist):
    if ins.mnemonic.lower()!="mov" or len(ins.operands)<2:continue
    dst,src=ins.operands[0],ins.operands[1]
    if dst.type!=1 or src.type!=X86_OP_MEM or src.mem.disp not in SLOTS or src.mem.index:continue
    reg=ins.reg_name(dst.reg);slot=src.mem.disp
    for j in range(i+1,min(i+5,len(inslist))):
     q=inslist[j]
     if q.mnemonic.lower() not in ("call","jmp") or not q.operands:continue
     if q.operands[0].type==1 and ins.reg_name(q.operands[0].reg)==reg:
      virtual.append({"function_rva":hex(st),"methods":mids(lookup,st),
       "load_site_rva":hex(ins.address-BASE),"dispatch_site_rva":hex(q.address-BASE),
       "slot":hex(slot),"register":reg,"load_instruction":ins.mnemonic+" "+ins.op_str,
       "dispatch_instruction":q.mnemonic+" "+q.op_str})
      break
 return fieldrows,typed30,candidates,outgoing,virtual
def inbound_part(args):
 m,part,targets,lookup,known,window=args
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 rows=[]
 for st,en,fo in part:
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if ins.mnemonic.lower() not in ("call","jmp") or not ins.operands or ins.operands[0].type!=X86_OP_IMM:continue
   tr=ins.operands[0].imm-BASE
   if tr not in targets:continue
   rows.append({"caller_rva":hex(st),"caller_methods":mids(lookup,st),
    "site_rva":hex(ins.address-BASE),"target_rva":hex(tr),
    "target_methods":mids(lookup,tr),"target_role":known.get(tr,"method_window_or_samebase"),
    "kind":ins.mnemonic.lower(),"instruction":ins.mnemonic+" "+ins.op_str,
    "caller_is_method_window":str(st in window).lower()})
 return rows

ALIASES={"eax":"rax","ax":"rax","al":"rax","ah":"rax",
 "ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
 "ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx",
 "edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx",
 "esi":"rsi","si":"rsi","sil":"rsi","edi":"rdi","di":"rdi","dil":"rdi",
 "ebp":"rbp","bp":"rbp","bpl":"rbp","esp":"rsp","sp":"rsp","spl":"rsp"}
for _n in range(8,16):
 ALIASES["r"+str(_n)+"d"]="r"+str(_n)
 ALIASES["r"+str(_n)+"w"]="r"+str(_n)
 ALIASES["r"+str(_n)+"b"]="r"+str(_n)
def canonreg(name):
 return ALIASES.get(name,name)
def lineage_scan(m,funcs,selected,lookup,known,window,same_by):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 fieldrows=[];callrows=[];byfunc={}
 watch={0x30,0x148,0x50,0x48,0x38,0x3c,0x34,0x40,0x64,0x68}
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  regs={"rcx":"ARG0_THIS","rdx":"ARG1","r8":"ARG2","r9":"ARG3",
        "rsp":"STACK","rbp":"FRAME"}
  f30=[];f148=[];resource_calls=[];calls_known=set();paths=set()
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   # Capture memory accesses before updating destination-register provenance.
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.disp not in watch:continue
    br=canonreg(ins.reg_name(me.base)) if me.base else ""
    origin=regs.get(br,"UNRESOLVED("+br+")")
    idx=canonreg(ins.reg_name(me.index)) if me.index else ""
    idx_origin=regs.get(idx,"") if idx else ""
    ac=access(op,ins)
    value_origin=""
    if oi==0 and len(ins.operands)>1 and ins.operands[1].type==X86_OP_REG:
     value_origin=regs.get(canonreg(ins.reg_name(ins.operands[1].reg)),"UNRESOLVED")
    row={"function_rva":hex(st),"methods":mids(lookup,st),
      "site_rva":hex(ins.address-BASE),"base_register":br,"base_origin":origin,
      "field_offset":hex(me.disp),"operand_size":op.size,"access":ac,
      "index_register":idx,"index_origin":idx_origin,
      "value_origin":value_origin,"instruction":ins.mnemonic+" "+ins.op_str}
    fieldrows.append(row)
    paths.add(origin)
    if me.disp==0x30 and ("+0x50" in origin or "[0x50]" in origin):f30.append(row)
    if me.disp==0x148 and ("+0x50" in origin or "[0x50]" in origin):f148.append(row)
   # Direct calls and tail calls: snapshot Windows x64 argument registers.
   mn=ins.mnemonic.lower()
   if mn=="call" or (mn=="jmp" and ins.operands and ins.operands[0].type==X86_OP_IMM
                     and not (st<=ins.operands[0].imm-BASE<en)):
    target_rva="";target_role="";kind="indirect"
    if ins.operands:
     op0=ins.operands[0]
     if op0.type==X86_OP_IMM:
      tr=op0.imm-BASE;target_rva=hex(tr);target_role=known.get(tr,"");kind="call" if mn=="call" else "tail_jump"
     elif op0.type==X86_OP_REG:
      target_role="indirect_"+canonreg(ins.reg_name(op0.reg))
    args={r:regs.get(r,"UNRESOLVED") for r in ("rcx","rdx","r8","r9","rdi","rsi")}
    has_resource=any(("+0x50" in v or "[0x50]" in v or "+0x148" in v or "[0x148]" in v) for v in args.values())
    if target_role or has_resource or st in window or st in same_by:
     callrows.append({"caller_rva":hex(st),"caller_methods":mids(lookup,st),
       "site_rva":hex(ins.address-BASE),"target_rva":target_rva,"target_role":target_role,
       "kind":kind,"arg_rcx":args["rcx"],"arg_rdx":args["rdx"],
       "arg_r8":args["r8"],"arg_r9":args["r9"],"arg_rdi":args["rdi"],
       "arg_rsi":args["rsi"],"resource_pointer_argument":str(has_resource).lower(),
       "instruction":ins.mnemonic+" "+ins.op_str})
    if target_role:calls_known.add(target_role)
    if has_resource:resource_calls.append(target_role or kind)
    # Caller-saved registers are undefined after a call; preserve nonvolatile aliases.
    for r in ("rax","rcx","rdx","r8","r9","r10","r11"):
     regs.pop(r,None)
    regs["rax"]="RETURN@"+hex(ins.address-BASE)
    continue
   # Track simple register copies, pointer loads and address calculations.
   if not ins.operands or ins.operands[0].type!=X86_OP_REG:continue
   dst=canonreg(ins.reg_name(ins.operands[0].reg))
   if mn in ("cmp","test","bt"):continue
   src=ins.operands[1] if len(ins.operands)>1 else None
   if mn in ("xor","pxor","vpxor") and src is not None and src.type==X86_OP_REG and canonreg(ins.reg_name(src.reg))==dst:
    regs[dst]="CONST(0)"
   elif src is not None and src.type==X86_OP_REG:
    sr=canonreg(ins.reg_name(src.reg));p=regs.get(sr,"UNRESOLVED("+sr+")")
    if mn.startswith("mov"):regs[dst]=p
    elif mn in ("add","sub","and","or","xor"):regs[dst]="DERIVED("+regs.get(dst,"UNRESOLVED("+dst+")")+";"+p+")"
    else:regs[dst]="DERIVED("+p+")"
   elif src is not None and src.type==X86_OP_MEM:
    me=src.mem;br=canonreg(ins.reg_name(me.base)) if me.base else ""
    bp=regs.get(br,"UNRESOLVED("+br+")")
    ix=canonreg(ins.reg_name(me.index)) if me.index else ""
    ip=regs.get(ix,"") if ix else ""
    off=("+" if me.disp>=0 else "-")+hex(abs(me.disp))
    path=bp+"["+off+"]"
    if ix:path+="*"+ip
    if mn=="lea":regs[dst]="ADDR("+path+")"
    elif mn.startswith("mov"):regs[dst]=path
    else:regs[dst]="DERIVED("+regs.get(dst,"UNRESOLVED("+dst+")")+";"+path+")"
   elif src is not None and src.type==X86_OP_IMM:
    if mn.startswith("mov"):regs[dst]="CONST("+hex(src.imm & ((1<<64)-1))+")"
    elif mn in ("add","sub"):regs[dst]="ARITH("+regs.get(dst,"UNRESOLVED("+dst+")")+","+hex(src.imm & ((1<<64)-1))+")"
    else:regs[dst]="DERIVED_UNKNOWN"
   else:
    regs[dst]="DERIVED_UNKNOWN"
  resource_origin=sorted(paths)
  score=0
  if f30:score+=10
  if f148:score+=8
  if f30 and f148:score+=18
  if resource_calls:score+=12
  if any(x in calls_known for x in ("VegetationMultiDraw_Init_native","VegetationMultiDraw_Init_B",
       "CaptureMultiDrawIndirectVegetation_A","CaptureMultiDrawIndirectVegetation_B",
       "CaptureMultiDrawIndirectVegetation_C","ComputeShader_DispatchIndirect_A",
       "ComputeShader_DispatchIndirect_B","ComputeShader_DispatchIndirect_C")):score+=25
  if st in window:score+=5
  if score or f30 or f148 or resource_calls:
   byfunc[st]={"function_rva":hex(st),"methods":mids(lookup,st),
    "is_generation_window":str(st in window).lower(),
    "is_samebase_30_148":str(st in same_by).lower(),
    "resource_path_field30_events":len(f30),"resource_path_field148_events":len(f148),
    "resource_pointer_call_count":len(resource_calls),
    "known_render_or_compute_targets":";".join(sorted(calls_known)),
    "origin_paths":";".join(resource_origin[:30]),"heuristic_score":score,
    "classification":"RESOURCE_30_AND_148" if f30 and f148 else
      "RESOURCE_30" if f30 else "RESOURCE_148" if f148 else
      "PASSES_RESOURCE_DERIVED_POINTER" if resource_calls else "REVIEW"}
 ranked=sorted(byfunc.values(),key=lambda x:(-int(x["heuristic_score"]),int(x["function_rva"],16)))
 return fieldrows,callrows,ranked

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
 window={byidx[i] for i in range(IDX_LO,IDX_HI+1) if i in byidx}
 if len(window)<40:raise SystemExit("METHOD_WINDOW_TOO_SMALL="+str(len(window)))
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 chunk=(len(entries)+a.workers-1)//a.workers
 parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" WINDOW_METHODS="+str(len(window))+" WINDOW="+str(IDX_LO)+"-"+str(IDX_HI),flush=True)
 t=time.monotonic();all_fields=[];typed={};same=[];outgoing=[];virtual=[]
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  fut=[ex.submit(scan_part,(m,p,lookup,window,KNOWN)) for p in parts]
  for done,fu in enumerate(as_completed(fut),1):
   x,y,z,c,v=fu.result();all_fields.extend(x);typed.update(y);same.extend(z);outgoing.extend(c);virtual.extend(v)
   print("PHASE=FIELD_AND_METHOD_SCAN "+str(done)+"/"+str(len(fut))+" SAMEBASE="+str(len(same))+" TYPED30="+str(len(typed)),flush=True)
 print("PHASE=FIELD_AND_METHOD_COMPLETE ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)
 same_by={int(x["function_rva"],16):x for x in same}
 targets=set(window)|set(same_by)|set(RENDER)
 known={**KNOWN,**{k:"same_base_30_148_candidate" for k in same_by}}
 t2=time.monotonic();inbound=[]
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  fut=[ex.submit(inbound_part,(m,p,targets,lookup,known,window)) for p in parts]
  for done,fu in enumerate(as_completed(fut),1):
   inbound.extend(fu.result())
   print("PHASE=INBOUND_SCAN "+str(done)+"/"+str(len(fut))+" EDGES="+str(len(inbound)),flush=True)
 print("PHASE=INBOUND_COMPLETE ELAPSED_S="+str(round(time.monotonic()-t2,1)),flush=True)
 def uniq(rows,keys):
  d={tuple(x[k] for k in keys):x for x in rows}
  return sorted(d.values(),key=lambda x:(int(x.get("caller_rva",x.get("function_rva","0")),16),int(x.get("site_rva",x.get("load_site_rva","0")),16)))
 all_fields=uniq(all_fields,["function_rva","site_rva","field_offset","base_register"])
 outgoing=uniq(outgoing,["caller_rva","site_rva","target_rva"])
 inbound=uniq(inbound,["caller_rva","site_rva","target_rva"])
 virtual=uniq(virtual,["function_rva","dispatch_site_rva","slot"])
 same=sorted(same_by.values(),key=lambda x:(-int(x["field30_read4"])-int(x["field30_write4"]),int(x["function_rva"],16)))
 # Window map and exact codegen pointer cells.
 method_rows=[]
 for idx in range(IDX_LO,IDX_HI+1):
  if idx not in byidx:continue
  own=byidx[idx];v=struct.unpack_from("<Q",m,sm["array_off"]+idx*8)[0]
  rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
  method_rows.append({"method_index":idx,"method_token":"0x%08x"%(0x06000000|(idx+1)),
   "function_rva":hex(own),"pointer_cell_rva":hex(sm["array_rva"]+idx*8),
   "pointer_rva":hex(rv) if rv>=0 else "","pointer_matches_function":str(rv==own).lower(),
   "role":KNOWN.get(own,"")})
 # Choose disassembly from generator window, all same-base candidates with scalar +30, and direct callers to either set.
 caller_targets={int(x["caller_rva"],16) for x in inbound}
 priority=list(window)+[int(x["function_rva"],16) for x in same if int(x["field30_read4"])+int(x["field30_write4"])>0]+sorted(caller_targets)
 selected=[];seen=set();budget=10_000_000
 for rv in priority:
  if rv in seen or rv not in funcs:continue
  size=funcs[rv][0]-rv
  if size>budget:continue
  selected.append(rv);seen.add(rv);budget-=size
 dis=g.disassemble(m,funcs,set(selected),lookup,"FUNCTION")
 data_fields,data_calls,lineage_candidates=lineage_scan(m,funcs,set(selected),lookup,known,window,same_by)
 summary=[
  "ANIIMO GA126 INTEGRATED GENERATION-TO-RENDER OBJECT LINEAGE TRACE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "METHOD_WINDOW="+str(IDX_LO)+"-"+str(IDX_HI),"METHOD_WINDOW_FUNCTIONS="+str(len(window)),
  "METHOD_WINDOW_MAP_ROWS="+str(len(method_rows)),
  "FIELD30_TYPED_FUNCTIONS="+str(len(typed)),
  "SAME_BASE_FIELD30_AND_148_FUNCTIONS="+str(len(same)),
  "FIELD_ACCESS_ROWS_WINDOW_OR_SAMEBASE="+str(len(all_fields)),
  "WINDOW_DIRECT_CALL_EDGES="+str(len(outgoing)),
  "WINDOW_VIRTUAL_DISPATCH_SITES="+str(len(virtual)),
  "INBOUND_DIRECT_EDGES_TO_WINDOW_SAMEBASE_OR_RENDER="+str(len(inbound)),
  "INBOUND_CALLER_FUNCTIONS="+str(len(caller_targets)),
  "SELECTED_DISASSEMBLY_FUNCTIONS="+str(len(selected)),
  "DATAFLOW_FUNCTIONS="+str(len(selected)),
  "OBJECT_LINEAGE_CANDIDATES="+str(sum(1 for x in lineage_candidates if int(x["heuristic_score"])>0)),
  "RENDER_TARGETS_SCANNED="+str(len(RENDER)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=13","GA126_TRACE_COMPLETE=True"]
 reports=[
  ("00_method_window.csv",["method_index","method_token","function_rva","pointer_cell_rva","pointer_rva","pointer_matches_function","role"],method_rows),
  ("01_typed_field30.csv",["function_rva","methods","read4_count","write4_count","same_base_148"],[typed[k] for k in sorted(typed)]),
  ("02_field_accesses.csv",["function_rva","methods","site_rva","base_register","field_offset","operand_size","access","mnemonic","instruction"],all_fields),
  ("03_samebase_candidates.csv",["function_rva","methods","size","shared_base_registers","field30_read4","field30_write4","field30_read8","field30_write8","field148_read8","field148_write8"],same),
  ("04_window_outgoing_calls.csv",["caller_rva","caller_methods","site_rva","target_rva","target_methods","target_role","kind","instruction"],outgoing),
  ("05_inbound_edges.csv",["caller_rva","caller_methods","site_rva","target_rva","target_methods","target_role","kind","instruction","caller_is_method_window"],inbound),
  ("06_virtual_dispatch.csv",["function_rva","methods","load_site_rva","dispatch_site_rva","slot","register","load_instruction","dispatch_instruction"],virtual)]
 for n,fields,rows in reports:csvout(out/n,fields,rows)
 (out/"07_selected_disassembly.txt").write_text(dis,encoding="utf-8")
 csvout(out/"09_object_field_lineage.csv",["function_rva","methods","site_rva","base_register","base_origin","field_offset","operand_size","access","index_register","index_origin","value_origin","instruction"],data_fields)
 csvout(out/"10_call_argument_lineage.csv",["caller_rva","caller_methods","site_rva","target_rva","target_role","kind","arg_rcx","arg_rdx","arg_r8","arg_r9","arg_rdi","arg_rsi","resource_pointer_argument","instruction"],data_calls)
 csvout(out/"11_lineage_candidates.csv",["function_rva","methods","is_generation_window","is_samebase_30_148","resource_path_field30_events","resource_path_field148_events","resource_pointer_call_count","known_render_or_compute_targets","origin_paths","heuristic_score","classification"],lineage_candidates)
 (out/"12_ga126_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"08_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== TOP OBJECT-LINEAGE CANDIDATES (HEURISTIC; NOT PROOF) =====",flush=True)
 for x in lineage_candidates[:100]:
  print(",".join([x["function_rva"],x["methods"],x["classification"],str(x["heuristic_score"]),str(x["resource_path_field30_events"]),str(x["resource_path_field148_events"]),x["known_render_or_compute_targets"]]),flush=True)
 print("===== GENERATION WINDOW METHODS =====",flush=True)
 for x in method_rows:print(str(x["method_index"])+","+x["function_rva"]+","+x["role"])
 print("===== SAME-BASE CONSUMERS WITH 32-BIT +0x30 =====",flush=True)
 for x in same:
  if int(x["field30_read4"])+int(x["field30_write4"])>0:print(x["function_rva"]+","+x["methods"]+","+x["shared_base_registers"]+","+str(x["field30_read4"])+","+str(x["field30_write4"]))
 print("===== INBOUND EDGES TO GENERATION WINDOW / SAME-BASE =====",flush=True)
 for x in inbound:print(x["caller_rva"]+","+x["site_rva"]+","+x["target_rva"]+","+x["target_role"]+","+x["kind"])
 m.close();f.close()
if __name__=="__main__":main()
