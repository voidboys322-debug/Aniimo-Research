#!/usr/bin/env python3
"""GA135: trace generation object fields, sampler cap, and same-class field writers."""
import argparse,csv,re
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
LO=19460;HI=19620
WATCH={0x30:4,0x34:4,0x38:4,0x3c:4,0x40:8,0x48:4,0x50:8,0x58:8,0x5c:4,0x60:8,0x64:4,0x68:8}
LABELS={
 19531:"property_update_neighbor",19540:"generation_object_initializer",
 19557:"position_list_getter",19560:"generation_dispatcher",
 19563:"generation_callback",19564:"voxel_builder",19565:"spatial_sampler",
 19569:"generation_gate",19570:"resource_reset",19571:"position_helper",
 19572:"resource_lookup",19573:"GrowDensity",19574:"Blossom",
 19576:"parameter_initializer_candidate"
}
VOL=("rax","rcx","rdx","r8","r9","r10","r11")
ALIAS={"eax":"rax","ax":"rax","al":"rax","ah":"rax","ecx":"rcx","cx":"rcx","cl":"rcx",
 "edx":"rdx","dx":"rdx","dl":"rdx","ebx":"rbx","bx":"rbx","bl":"rbx",
 "esi":"rsi","si":"rsi","edi":"rdi","di":"rdi","ebp":"rbp","bp":"rbp",
 "esp":"rsp","sp":"rsp","r8d":"r8","r8w":"r8","r8b":"r8","r9d":"r9","r9w":"r9","r9b":"r9",
 "r10d":"r10","r10w":"r10","r10b":"r10","r11d":"r11","r11w":"r11","r11b":"r11",
 "r12d":"r12","r12w":"r12","r12b":"r12","r13d":"r13","r13w":"r13","r13b":"r13",
 "r14d":"r14","r14w":"r14","r14b":"r14","r15d":"r15","r15w":"r15","r15b":"r15"}
def canon(x):return ALIAS.get(x,x)
def reg_update(z,regs):
 if not z.operands or z.operands[0].type!=X86_OP_REG:return
 dst=canon(z.reg_name(z.operands[0].reg));origin=None;mn=z.mnemonic.lower()
 if mn.startswith("mov") and len(z.operands)>1:
  q=z.operands[1]
  if q.type==X86_OP_REG:
   sr=canon(z.reg_name(q.reg));origin=regs.get(sr,"reg:"+sr)
  elif q.type==X86_OP_MEM:
   if q.mem.base==X86_REG_RIP:origin="static@"+hex(z.address+z.size+q.mem.disp-BASE)
   else:
    bb=canon(z.reg_name(q.mem.base)) if q.mem.base else "?"
    origin="load("+regs.get(bb,"reg:"+bb)+","+hex(q.mem.disp)+")"
  elif q.type==X86_OP_IMM:origin="imm:"+hex(q.imm & 0xffffffffffffffff)
 elif mn=="lea" and len(z.operands)>1 and z.operands[1].type==X86_OP_MEM:
  q=z.operands[1];bb=canon(z.reg_name(q.mem.base)) if q.mem.base else "?"
  origin="addr("+regs.get(bb,"reg:"+bb)+","+hex(q.mem.disp)+")"
 elif mn=="xor" and len(z.operands)>1 and z.operands[1].type==X86_OP_REG and z.operands[1].reg==z.operands[0].reg:origin="zero"
 if origin is not None:regs[dst]=origin
 else:regs.pop(dst,None)
def xmm_update(z,regs,xmms):
 if not z.operands or z.operands[0].type!=X86_OP_REG:return
 dst=z.reg_name(z.operands[0].reg)
 if not dst.startswith("xmm"):return
 mn=z.mnemonic.lower();src=""
 if len(z.operands)>1:
  q=z.operands[1]
  if q.type==X86_OP_REG:src=xmms.get(z.reg_name(q.reg),"reg:"+z.reg_name(q.reg))
  elif q.type==X86_OP_MEM:
   me=q.mem
   if me.base==X86_REG_RIP:src="static@"+hex(z.address+z.size+me.disp-BASE)
   else:
    br=canon(z.reg_name(me.base)) if me.base else "?"
    src="load("+regs.get(br,"reg:"+br)+","+hex(me.disp)+")"
  elif q.type==X86_OP_IMM:src="imm:"+hex(q.imm & 0xffffffffffffffff)
 if mn in ("xorps","pxor","xorpd") and len(z.operands)>1 and z.operands[1].type==X86_OP_REG and z.operands[1].reg==z.operands[0].reg:
  xmms[dst]="zero";return
 if mn in ("mulss","mulsd","addss","addsd","subss","subsd","divss","divsd","maxss","minss"):
  xmms[dst]=mn+"("+xmms.get(dst,"old:"+dst)+","+src+")";return
 if mn in ("cvtdq2ps","cvtsi2ss","cvtsi2sd","cvtsd2ss","cvtss2sd"):
  xmms[dst]=mn+"("+src+")";return
 if mn.startswith(("mov","unpck","shuf","insert","extract")) and src:
  xmms[dst]=src;return
 xmms.pop(dst,None)
def origin_for_mem(op,z,regs):
 me=op.mem;br=canon(z.reg_name(me.base)) if me.base else "?"
 return br,regs.get(br,"reg:"+br)
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=g.sha(dll),g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 band={i:rv for i,rv in byidx.items() if LO<=i<=HI}
 selected=sorted(set(band.values()))
 method_rows=[]
 for idx,rv in sorted(band.items()):
  method_rows.append({"method_index":idx,"function_rva":hex(rv),"role":LABELS.get(idx,"same_module_neighbor"),"function_size":funcs[rv][0]-rv})
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" BAND_METHODS="+str(len(band))+" UNIQUE_FUNCTIONS="+str(len(selected)),flush=True)
 total_bytes=sum(funcs[x][0]-x for x in selected)
 if total_bytes>25000000:raise SystemExit("BAND_CODE_BYTES_LIMIT="+str(total_bytes))
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dis=[];field_rows=[];write_rows=[];call_rows=[];ctx=[]
 for st in selected:
  en,fo=funcs[st];mi=lookup.get(st,[])
  ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  role=",".join(LABELS.get(i,"neighbor") for i in mi if i in LABELS) or "same_module_neighbor"
  dis.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" METHODS="+",".join(map(str,mi))+" ROLE="+role+" SIZE="+str(en-st))
  regs={"rcx":"arg0_this","rdx":"arg1","r8":"arg2","r9":"arg3"};xmms={}
  for j,z in enumerate(ins):
   addr=z.address-BASE
   dis.append("%08X %-8s %s"%(addr,z.mnemonic,z.op_str))
   for oi,op in enumerate(z.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in WATCH:continue
    if op.size!=WATCH[me.disp] and not (me.disp in (0x40,0x50) and op.size==16):continue
    br,bor=origin_for_mem(op,z,regs);ac=g.access(op,z);src=""
    if ac in ("W","RW"):
     other=next((q for k,q in enumerate(z.operands) if k!=oi and q.type==X86_OP_REG),None)
     if other is not None:
      sr=canon(z.reg_name(other.reg));src=xmms.get(z.reg_name(other.reg),regs.get(sr,"reg:"+sr))
     elif len(z.operands)>1 and z.operands[1].type==X86_OP_IMM:src="imm:"+hex(z.operands[1].imm & 0xffffffffffffffff)
    row={"function_rva":hex(st),"methods":",".join(map(str,mi)),"role":role,"site_rva":hex(addr),
     "base_register":br,"base_origin":bor,"offset":hex(me.disp),"size":op.size,"access":ac,
     "source_origin":src,"instruction":z.mnemonic+" "+z.op_str}
    field_rows.append(row)
    if ac in ("W","RW"):write_rows.append(row.copy())
   if z.group(CS_GRP_CALL):
    op=z.operands[0] if z.operands else None
    tr=(op.imm-BASE) if op is not None and op.type==X86_OP_IMM and BASE<=op.imm<BASE+0x80000000 else -1
    target=hex(tr) if tr>=0 else ("indirect:"+z.op_str)
    rec={"caller_rva":hex(st),"methods":",".join(map(str,mi)),"role":role,"call_site_rva":hex(addr),
     "target_rva":hex(tr) if tr>=0 else "","target":target,
     "arg0":regs.get("rcx","?"),"arg1":regs.get("rdx","?"),"arg2":regs.get("r8","?"),"arg3":regs.get("r9","?"),
     "xmm0":xmms.get("xmm0","?"),"xmm1":xmms.get("xmm1","?"),"xmm2":xmms.get("xmm2","?"),"xmm3":xmms.get("xmm3","?")}
    call_rows.append(rec)
    if st in set(band.values()) and any(x in rec["methods"].split(",") for x in ("19540","19560","19563","19564","19565","19569","19573","19574","19576")):
     ctx.append("CALLER="+hex(st)+" METHODS="+rec["methods"]+" SITE="+hex(addr)+" TARGET="+target+
      "\n"+"\n".join("%08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str) for x in ins[max(0,j-7):min(len(ins),j+5)]))
    for rr in VOL:regs.pop(rr,None)
    regs["rax"]="return@"+hex(addr)
    for rr in ("xmm0","xmm1","xmm2","xmm3"):xmms.pop(rr,None)
    continue
   if z.operands and z.operands[0].type==X86_OP_REG:reg_update(z,regs)
   xmm_update(z,regs,xmms)
  if st in set(band.values()):pass
  print("PHASE=METHODS DISASSEMBLED="+str(len(dis))+" FIELD_ROWS="+str(len(field_rows))+" FIELD_WRITES="+str(len(write_rows))+" CALLS="+str(len(call_rows)),flush=True)
 # Inbound direct edges to this generation module's methods; callers are not assumed to share the same receiver.
 inbound=g.direct_calls(m,secs,off,funcs,starts,set(selected))
 inbound_rows=[]
 for e in inbound:
  caller=int(e["caller_rva"],16)
  inbound_rows.append({**e,"caller_methods":",".join(map(str,lookup.get(caller,[]))),"target_methods":",".join(map(str,lookup.get(int(e["target_rva"],16),[])))})
 # Compact per-offset summary of same-module field access and writes.
 stats=[]
 for ofs in sorted(WATCH):
  rows=[x for x in field_rows if int(x["offset"],16)==ofs]
  wr=[x for x in rows if x["access"] in ("W","RW")]
  bymethod={}
  for x in wr:bymethod.setdefault(x["methods"],[]).append(x)
  stats.append({"offset":hex(ofs),"size":WATCH[ofs],"access_rows":len(rows),"write_rows":len(wr),
   "writer_methods":";".join(k or "unmapped" for k in sorted(bymethod)),
   "writer_functions":";".join(sorted({x["function_rva"] for x in wr}))})
 summary=[
  "ANIIMO GA135 - GENERATION CLASS FIELD WRITERS / SAMPLER LIMIT / INPUT LINEAGE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPT_METHODS="+str(sm["count"]),
  "SCRIPT_OWNER_FUNCTIONS="+str(len(lookup)),
  "METHOD_INDEX_RANGE="+str(LO)+"-"+str(HI),
  "BAND_METHOD_ROWS="+str(len(band)),"BAND_UNIQUE_FUNCTIONS="+str(len(selected)),
  "BAND_DISASSEMBLY_BYTES="+str(total_bytes),
  "FIELD_ACCESS_ROWS="+str(len(field_rows)),"FIELD_WRITE_ROWS="+str(len(write_rows)),
  "CALL_ROWS="+str(len(call_rows)),"INBOUND_DIRECT_CALL_ROWS="+str(len(inbound_rows)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=10","GA135_TRACE_COMPLETE=True"
 ]
 g.csvout(out/"01_module_methods.csv",["method_index","function_rva","role","function_size"],method_rows)
 g.csvout(out/"02_field_accesses.csv",["function_rva","methods","role","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],field_rows)
 g.csvout(out/"03_field_writes.csv",["function_rva","methods","role","site_rva","base_register","base_origin","offset","size","access","source_origin","instruction"],write_rows)
 g.csvout(out/"04_calls_from_module.csv",["caller_rva","methods","role","call_site_rva","target_rva","target","arg0","arg1","arg2","arg3","xmm0","xmm1","xmm2","xmm3"],call_rows)
 g.csvout(out/"05_inbound_direct_calls.csv",["target_rva","caller_rva","call_site_rva","caller_size","caller_methods","target_methods"],inbound_rows)
 g.csvout(out/"06_field_offset_summary.csv",["offset","size","access_rows","write_rows","writer_methods","writer_functions"],stats)
 (out/"07_module_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 (out/"08_call_contexts.txt").write_text("\n\n".join(ctx)+"\n",encoding="utf-8")
 (out/"09_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"10_notes.txt").write_text("\n".join([
  "GA135 STATIC READ-ONLY NOTES",
  "Generation dispatcher 19560 passes this+0x34 as EDX and this+0x38 as XMM2 to spatial sampler 19565.",
  "Spatial sampler stores EDX as a count limit and checks position-list count against it before further insertion. XMM2 is retained as a spacing-like input.",
  "Voxel builder 19564 is a separate mode and consumes the collection passed in RDX; this scan does not assume its input is a vegetation asset or identify its runtime type.",
  "Field offsets are grouped by Scripts method owner range. Equal offsets across different objects do not prove object identity; use base_origin and call lineage.",
  "Initializer 19540 sets +0x38=0.5 and +0x3C=1.0. Parameter initializer candidate 19576 sets +0x3C=10.0 and +0x48=10.0; whether it shares the dispatcher receiver remains to be established.",
  "No process memory was accessed or modified. GameAssembly.dll, global-metadata.dat, and UAB assets are read-only inputs."
 ])+"\n",encoding="utf-8")
 expected={"01_module_methods.csv","02_field_accesses.csv","03_field_writes.csv","04_calls_from_module.csv","05_inbound_direct_calls.csv","06_field_offset_summary.csv","07_module_disasm.txt","08_call_contexts.txt","09_summary.txt","10_notes.txt"}
 if {p.name for p in out.iterdir() if p.is_file()}!=expected:raise SystemExit("REPORT_SET_MISMATCH")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== GENERATION FIELD WRITES =====",flush=True)
 for x in write_rows:
  if x["offset"] in ("0x30","0x34","0x38","0x3c","0x40","0x48","0x50","0x58","0x5c","0x60","0x64","0x68"):
   print(",".join(str(x[k]) for k in ("function_rva","methods","offset","base_origin","source_origin","instruction")),flush=True)
 print("===== GENERATION CALL ARGUMENTS =====",flush=True)
 for x in call_rows:
  if re.search(r"19540|19560|19563|19564|19565|19569|19573|19574|19576",x["methods"]):
   print(",".join(str(x[k]) for k in ("caller_rva","methods","call_site_rva","target","arg0","arg1","arg2","arg3","xmm2")),flush=True)
 f.close();m.close()
if __name__=="__main__":main()
