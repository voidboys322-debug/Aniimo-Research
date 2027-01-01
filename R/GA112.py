#!/usr/bin/env python3
"""GA112: static field-origin and resource-output trace for Aniimo vegetation generation."""
import argparse, csv, hashlib, struct
from pathlib import Path
import GA90 as g
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
MAX_FILE=100_000_000
IDX_LO,IDX_HI=19520,19621
FOCUS_METHODS=set(range(19530,19542))
FOCUS_RVAS={
 0x17a6710:"generator method19530",
 0x17a6860:"generator method19531",
 0x17a7020:"generator-related method19535",
 0x17a7250:"generator-related method19538",
 0x17a7a00:"generator initializer method19540",
 0x17a7aa0:"Foliage registry wrapper method19541",
 0x17a7ad5:"FoliageVoxel property registration fragment",
 0x17a80b0:"generation dispatcher",
 0x17a8260:"generation callback",
 0x17a82e0:"mode-1 voxel builder",
 0x17a8750:"spatial sampler",
 0x17a8c10:"generation count gate",
 0x17a9120:"GrowDensity route A",
 0x17a93a0:"Blossom route B",
}
HELPERS={
 0x22d45b0:"property update/queue helper",
 0x22d6e70:"property lookup",
 0x22d34b0:"property validity check",
 0x2d5b30:"resource/property resolver",
 0x329fda0:"downstream property application",
 0x1c0a70:"resource update continuation",
 0x32e24d0:"material property application",
 0x22d7750:"material/property update",
 0x22d8810:"vector record update",
 0x22d85f0:"vector/scalar record update",
 0x32e5af0:"vector notification/application",
 0x22d7cd0:"vector descriptor preparation",
 0xc55060:"vector append overflow path",
}
PROPERTY_CELLS={
 0x6ff2520:"_Blossom_GrowRange",
 0x6ff2558:"_Blossom_GrowGroupCount",
 0x6ff2570:"_GrowGroupCount",
 0x6ff2578:"_GrowDensity",
 0x6ff2580:"_GrowRange",
 0x6ff2588:"_FoliageVoxel_GrassParticlesPerVoxel",
 0x6ff2590:"_FoliageVoxel_FlowerParticlesPerVoxel",
 0x6ff2610:"_FoliageVoxel_VoxelCount",
}
FIELD_OFFSETS={0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68}
APP_TARGETS={0x22d45b0,0x329fda0,0x1c0a70,0x32e24d0,0x32e5af0,0x22d7750,0x22d8810,0x22d85f0}
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11","eax","ecx","edx","r8d","r9d","r10d","r11d"}

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def method_ids(lookup,owner):
 return ",".join(map(str,lookup.get(owner,[])))

def regname(ins,reg):
 try:return ins.reg_name(reg).lower()
 except Exception:return ""

def alias_trace(insns,owner,methods,mode):
 # RCX is treated as the incoming instance pointer; copied/offset aliases are tracked.
 aliases={"rcx":0}
 accesses=[];writes=[];events=[]
 for ins in insns:
  ops=ins.operands
  for op in ops:
   if op.type!=X86_OP_MEM:continue
   mn=ins.mnemonic.lower()
   base=regname(ins,op.mem.base);idx=regname(ins,op.mem.index)
   if base not in aliases or idx or op.mem.base==X86_REG_RIP:continue
   ofs=aliases[base]+op.mem.disp
   if ofs not in FIELD_OFFSETS and not (0<=ofs<=0x80):continue
   ac=g.access(op,ins)
   row={"function_rva":hex(owner),"methods":methods,"site_rva":hex(ins.address-BASE),
        "base_register":base,"base_origin":"arg0(rcx)+"+hex(aliases[base]),
        "field_offset":hex(ofs),"access":ac,"instruction":ins.mnemonic+" "+ins.op_str,
        "trace_mode":mode}
   accesses.append(row)
   if ac in ("W","RW"):
    writes.append(row.copy())
    events.append(row.copy())
  # Propagate aliases through simple register copies and LEA.
  if len(ops)>=2 and ops[0].type==X86_OP_REG:
   dst=regname(ins,ops[0].reg);srcop=ops[1]
   if ins.mnemonic.lower() in ("mov","movabs") and srcop.type==X86_OP_REG:
    src=regname(ins,srcop.reg)
    if src in aliases:aliases[dst]=aliases[src]
    else:aliases.pop(dst,None)
   elif ins.mnemonic.lower()=="lea" and srcop.type==X86_OP_MEM:
    src=regname(ins,srcop.mem.base);idx=regname(ins,srcop.mem.index)
    if src in aliases and not idx:aliases[dst]=aliases[src]+srcop.mem.disp
    else:aliases.pop(dst,None)
   elif ins.mnemonic.lower() in ("add","sub") and srcop.type==X86_OP_IMM and dst in aliases:
    aliases[dst]+=srcop.imm if ins.mnemonic.lower()=="add" else -srcop.imm
   elif dst in aliases and ins.mnemonic.lower() not in ("cmp","test"):
    aliases.pop(dst,None)
  if ins.group(CS_GRP_CALL):
   for r in VOLATILE:aliases.pop(r,None)
 return accesses,writes,events

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,imagebase=g.parse_pe(dll)
 if imagebase!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True

 # Exact owner mapping for the focused method band and explicit native routines.
 method_rows=[];band_owners=set()
 for idx in range(IDX_LO,IDX_HI+1):
  owner=byidx.get(idx)
  if owner is not None:band_owners.add(owner)
  method_rows.append({"method_index":idx,"method_token":hex(0x06000000|(idx+1)),
   "owner_rva":hex(owner) if owner is not None else "",
   "owner_size":funcs[owner][0]-owner if owner is not None else 0,
   "focus_method":str(idx in FOCUS_METHODS).lower()})
 focus_owners={g.owner(rv,funcs,starts) for rv in FOCUS_RVAS}
 focus_owners|={x for x in band_owners if any(i in FOCUS_METHODS for i in lookup.get(x,[]))}
 focus_owners.discard(None)
 if not focus_owners:raise SystemExit("FOCUS_OWNERS_EMPTY")

 # RCX-origin field tracing over all Script methods in the relevant neighborhood.
 field_rows=[];write_rows=[];focus_disasm=[]
 indirect_rows=[];field30_rows=[]
 for owner in sorted(band_owners|focus_owners):
  if owner not in funcs:continue
  en,fo=funcs[owner];insns=list(md.disasm(m[fo:fo+en-owner],BASE+owner))
  meth=method_ids(lookup,owner)
  accesses,writes,_=alias_trace(insns,owner,meth,"RCX_OBJECT_ALIAS")
  field_rows.extend(accesses);write_rows.extend(writes)
  if owner in focus_owners:
   focus_disasm.append("\n"+"="*88+"\nFUNCTION="+hex(owner)+" METHODS="+meth+" SIZE="+str(en-owner))
   for ins in insns:
    focus_disasm.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
    for op in ins.operands:
     if op.type==X86_OP_MEM and op.mem.disp==0x30 and op.mem.base!=X86_REG_RIP:
      field30_rows.append({"function_rva":hex(owner),"methods":meth,"site_rva":hex(ins.address-BASE),
       "base_register":regname(ins,op.mem.base),"access":g.access(op,ins),
       "instruction":ins.mnemonic+" "+ins.op_str,"source":"FOCUS_OR_METHOD_BAND"})
    if (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)) and (not ins.operands or ins.operands[0].type!=X86_OP_IMM):
     indirect_rows.append({"function_rva":hex(owner),"methods":meth,"site_rva":hex(ins.address-BASE),
      "kind":ins.mnemonic.lower(),"instruction":ins.mnemonic+" "+ins.op_str})

 # Full PDATA scan for direct call/jump xrefs, property-cell RIP reads, and callers to apply helpers.
 tracked={**FOCUS_RVAS,**HELPERS};tracked_rvas=set(tracked)
 target_xrefs=[];prop_xrefs=[];callers_by_target={x:set() for x in tracked_rvas}
 total_ins=0
 import time
 scan_start=time.monotonic()
 for n,(st,(en,fo)) in enumerate(sorted(funcs.items()),1):
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   total_ins+=1
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in PROPERTY_CELLS:
      prop_xrefs.append({"function_rva":hex(st),"methods":method_ids(lookup,st),
       "site_rva":hex(ins.address-BASE),"cell_rva":hex(cell),
       "property_name":PROPERTY_CELLS[cell],"instruction":ins.mnemonic+" "+ins.op_str})
    if op.type==X86_OP_IMM and (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)):
     dest=op.imm-BASE
     if dest in tracked_rvas:
      callers_by_target.setdefault(dest,set()).add(st)
      target_xrefs.append({"target_rva":hex(dest),"target_role":tracked[dest],
       "caller_rva":hex(st),"caller_methods":method_ids(lookup,st),
       "site_rva":hex(ins.address-BASE),"kind":ins.mnemonic.lower(),
       "instruction":ins.mnemonic+" "+ins.op_str})
  if n%10000==0:print("GA112_PROGRESS_FUNCTIONS="+str(n)+"/"+str(len(funcs))+" INSTRUCTIONS="+str(total_ins)+" ELAPSED_S="+str(round(time.monotonic()-scan_start,1)),flush=True)
 scan_elapsed=round(time.monotonic()-scan_start,1)

 # Trace +0x30 and surrounding resource fields in direct callers of property-application helpers.
 candidate_owners=set(focus_owners)
 for t in APP_TARGETS:candidate_owners|=callers_by_target.get(t,set())
 candidate_owners|=callers_by_target.get(0x17a9120,set())
 candidate_owners|=callers_by_target.get(0x17a93a0,set())
 if len(candidate_owners)>1500:raise SystemExit("RESOURCE_CANDIDATE_OWNER_LIMIT="+str(len(candidate_owners)))
 for owner in sorted(candidate_owners-focus_owners):
  if owner not in funcs:continue
  en,fo=funcs[owner];meth=method_ids(lookup,owner)
  for ins in md.disasm(m[fo:fo+en-owner],BASE+owner):
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base not in (0,X86_REG_RIP) and not op.mem.index and op.mem.disp in (0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c):
     field30_rows.append({"function_rva":hex(owner),"methods":meth,"site_rva":hex(ins.address-BASE),
      "base_register":regname(ins,op.mem.base),"access":g.access(op,ins),
      "instruction":ins.mnemonic+" "+ins.op_str,"source":"DIRECT_CALLER_OF_PROPERTY_OR_GENERATOR_HELPER"})

 # Function-pointer cells for focus routines; nearby code RIP refs are proximity evidence only.
 ptr_rows=[];ptr_cells=set()
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])
  for p in range(lo,hi-7,8):
   v=struct.unpack_from("<Q",m,p)[0];rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in tracked_rvas:
    cell=s["va"]+p-s["raw"];ptr_cells.add(cell)
    ptr_rows.append({"section":s["name"],"cell_rva":hex(cell),"value":hex(v),
     "target_rva":hex(rv),"target_role":tracked[rv]})
 pointer_rip=[]
 pointer_scan_owners=sorted((band_owners|focus_owners|candidate_owners) & set(funcs))
 if ptr_cells:
  for st in pointer_scan_owners:
   en,fo=funcs[st]
   for ins in md.disasm(m[fo:fo+en-st],BASE+st):
    for op in ins.operands:
     if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
      cell=ins.address+ins.size+op.mem.disp-BASE
      if cell in ptr_cells:pointer_rip.append({"function_rva":hex(st),"methods":method_ids(lookup,st),
       "site_rva":hex(ins.address-BASE),"cell_rva":hex(cell),"instruction":ins.mnemonic+" "+ins.op_str})

 # Compact call contexts for helpers from selected native generator/initialization routines.
 call_contexts=[]
 context_targets=APP_TARGETS|{0x17a9120,0x17a93a0,0x17a80b0,0x17a8260,0x17a82e0,0x17a8750}
 for owner in sorted(focus_owners):
  if owner not in funcs:continue
  en,fo=funcs[owner];insns=list(md.disasm(m[fo:fo+en-owner],BASE+owner))
  for i,ins in enumerate(insns):
   if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-BASE
    if dest in context_targets:
     call_contexts.append("\nCALLER="+hex(owner)+" SITE="+hex(ins.address-BASE)+" TARGET="+hex(dest))
     for j in range(max(0,i-6),min(len(insns),i+5)):
      x=insns[j];call_contexts.append((">>" if i==j else "  ")+" %08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))

 selected_bytes=sum(funcs[x][0]-x for x in focus_owners)
 summary=[
 "ANIIMO GA112 FIELD ORIGIN / GENERATION RESOURCE OUTPUT TRACE (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"ALL_PDATA_FUNCTIONS_SCANNED="+str(len(funcs)),
 "TOTAL_DECODED_INSTRUCTIONS="+str(total_ins),
 "MAIN_SCAN_ELAPSED_SECONDS="+str(scan_elapsed),
 "POINTER_RIP_SCAN_OWNERS="+str(len(pointer_scan_owners)),
 "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
 "METHOD_BAND="+str(IDX_LO)+"-"+str(IDX_HI),
 "FOCUS_METHODS="+",".join(map(str,sorted(FOCUS_METHODS))),
 "METHOD_BAND_OWNERS="+str(len(band_owners)),
 "FOCUS_FUNCTION_OWNERS_DECODED="+str(len(focus_owners)),
 "FOCUS_DISASM_BYTES="+str(selected_bytes),
 "RCX_ALIAS_FIELD_ACCESS_ROWS="+str(len(field_rows)),
 "RCX_ALIAS_FIELD_WRITE_ROWS="+str(len(write_rows)),
 "DIRECT_TARGET_CALL_OR_JUMP_XREFS="+str(len(target_xrefs)),
 "PROPERTY_CELL_XREF_ROWS="+str(len(prop_xrefs)),
 "INDIRECT_CALL_OR_JUMP_ROWS="+str(len(indirect_rows)),
 "RESOURCE_AND_FIELD30_OWNER_CANDIDATES="+str(len(candidate_owners)),
 "RESOURCE_FIELD_ACCESS_ROWS="+str(len(field30_rows)),
 "STATIC_TARGET_POINTER_CELLS="+str(len(ptr_rows)),
 "CODE_RIP_REFERENCES_TO_POINTER_CELLS="+str(len(pointer_rip)),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
 "REPORT_FILES=11"]
 csvout(out/"00_methods.csv",["method_index","method_token","owner_rva","owner_size","focus_method"],method_rows)
 csvout(out/"01_rcx_field_access.csv",["function_rva","methods","site_rva","base_register","base_origin","field_offset","access","instruction","trace_mode"],field_rows)
 csvout(out/"02_rcx_field_writes.csv",["function_rva","methods","site_rva","base_register","base_origin","field_offset","access","instruction","trace_mode"],write_rows)
 (out/"03_focus_disasm.txt").write_text("\n".join(focus_disasm)+"\n",encoding="utf-8")
 csvout(out/"04_direct_xrefs.csv",["target_rva","target_role","caller_rva","caller_methods","site_rva","kind","instruction"],target_xrefs)
 csvout(out/"05_property_cell_xrefs.csv",["function_rva","methods","site_rva","cell_rva","property_name","instruction"],prop_xrefs)
 csvout(out/"06_indirect_dispatch.csv",["function_rva","methods","site_rva","kind","instruction"],indirect_rows)
 csvout(out/"07_resource_field_access.csv",["function_rva","methods","site_rva","base_register","access","instruction","source"],field30_rows)
 (out/"08_call_contexts.txt").write_text("\n".join(call_contexts)+"\n",encoding="utf-8")
 csvout(out/"09_static_pointer_map.csv",["section","cell_rva","value","target_rva","target_role"],ptr_rows)
 csvout(out/"10_pointer_rip_refs.csv",["function_rva","methods","site_rva","cell_rva","instruction"],pointer_rip)
 (out/"11_notes.txt").write_text("\n".join([
 "GA112 STATIC READ-ONLY NOTES",
 "Purpose: trace writes to the generator object fields through RCX-origin aliases across Scripts method owners 19520-19621, with priority on methods 19530-19541.",
 "RCX alias tracking is a bounded static heuristic. A method's RCX is treated as an incoming instance pointer; register copies and simple LEA/add/sub offsets are propagated. Calls clear volatile aliases. This does not prove class identity where a method is static or has a different calling convention.",
 "The resource field scan collects offsets 0x30/0x34/0x38/0x3c/0x40/0x48/0x50/0x5c in native callers of property/application helpers and generator routines. Same displacement across unrelated base objects is not proof of object identity.",
 "Direct E8 call/jump xrefs are complete for decoded PDATA owners; virtual, indirect, interface, callback, and data-driven paths are separately listed when they occur in focused owners.",
 "The +0x30 output written by GrowDensity route A must be followed to its consumers before it is equated with blade count or visible density.",
 "The FoliageVoxel identifiers are metadata keys; their presence in registry code is not evidence that numeric values have been consumed.",
 "No process memory is accessed. DLL and metadata are opened read-only and their SHA-256 hashes are checked before and after the scan by the runner.",
 "No game files or UAB assets are modified."
 ])+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=MAX_FILE:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== FOCUS METHOD OWNERS =====",flush=True)
 for r in method_rows:
  if int(r["method_index"]) in FOCUS_METHODS:print(",".join([r["method_index"],r["owner_rva"],r["owner_size"]]),flush=True)
 print("===== RCX FIELD WRITES =====",flush=True)
 for r in write_rows:print(",".join([r["function_rva"],r["methods"],r["site_rva"],r["field_offset"],r["instruction"]]),flush=True)
 print("===== RESOURCE +0x30 / RELATED FIELD ACCESSES =====",flush=True)
 for r in field30_rows:
  if r["access"] in ("W","RW") or r["source"]=="FOCUS_OR_METHOD_BAND":
   print(",".join([r["function_rva"],r["site_rva"],r["base_register"],r["access"],r["instruction"]]),flush=True)
 m.close();f.close()

if __name__=="__main__":main()
