#!/usr/bin/env python3
"""GA94: focused helper-return and generation-field lineage. Static read only."""
import argparse,csv,hashlib,mmap,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_MEM,X86_OP_REG,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP
import GA90 as g

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
HELPER=0x17a7da0
TARGETS={
 0x17a7a00:"candidate initializer",
 0x17a7da0:"generation child/result helper",
 0x17a80b0:"generation dispatcher",
 0x17a8260:"generation callback",
 0x17a82e0:"mode-1 voxel builder",
 0x17a8750:"spatial sampler",
 0x17a8bb0:"mode-dependent value accessor",
 0x17a8c10:"generation data helper",
 0x17a8d70:"generation data helper",
 0x17a8e70:"generation child consumer",
 0x17a9050:"generation child consumer",
 0x17a9120:"GrowDensity route",
 0x17a93a0:"GrowDensity route",
 0x17acc40:"related mode/state method",
 0x17ad2e0:"related data method",
 0x17adee0:"related data method",
 0x17ae2b0:"related data method",
 0x17a6710:"virtual-pair caller",
 0x17a6860:"virtual-pair caller",
 0x17a7020:"virtual-pair caller",
 0x17a7ce0:"virtual-pair caller"
}
FIELDS=(0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68)
ALIASES={}
for fam,vals in {
 "rax":"rax eax ax al ah","rbx":"rbx ebx bx bl bh","rcx":"rcx ecx cx cl ch",
 "rdx":"rdx edx dx dl dh","rsi":"rsi esi si sil","rdi":"rdi edi di dil",
 "rbp":"rbp ebp bp bpl","rsp":"rsp esp sp spl",
 "r8":"r8 r8d r8w r8b","r9":"r9 r9d r9w r9b","r10":"r10 r10d r10w r10b",
 "r11":"r11 r11d r11w r11b","r12":"r12 r12d r12w r12b","r13":"r13 r13d r13w r13b",
 "r14":"r14 r14d r14w r14b","r15":"r15 r15d r15w r15b"
}.items():
 for v in vals.split(): ALIASES[v]=fam

def fam(name): return ALIASES.get(name.lower(),name.lower())
def write_csv(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def read_csv(path):
 with path.open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def direct_target(i):
 if i.mnemonic!="call" or not i.operands or i.operands[0].type!=X86_OP_IMM:return None
 x=i.operands[0].imm-BASE
 return x if 0<=x<0x80000000 else None
def methods_for(start,lookup):return ",".join(map(str,lookup.get(start,[])))
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--prior-xrefs",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);prior=Path(a.prior_xrefs);out=Path(a.out)
 out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname)
 lookup,byidx,method_rows=g.method_map(m,sm,funcs,starts)
 # Reuse GA93's published global xref table; no second global call scan.
 prior_rows=read_csv(prior)
 helper_xrefs=[x for x in prior_rows if int(x["target_rva"],16)==HELPER]
 target_xrefs=[x for x in prior_rows if int(x["target_rva"],16) in TARGETS]
 selected=set(TARGETS)
 for x in helper_xrefs:
  selected.add(int(x["caller_function_rva"],16))
 selected={x for x in selected if x in funcs}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dis=[];helper_flow=[];field_rows=[]
 for x in target_xrefs: pass
 for st in sorted(selected):
  en,fo=funcs[st]
  insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
  dis.append("\n"+"="*84+"\nFUNCTION_RVA="+hex(st)+" METHODS="+methods_for(st,lookup)+" ROLE="+TARGETS.get(st,"direct caller of helper")+" SIZE="+str(en-st))
  dis.extend("%08X %-8s %s"%(i.address-BASE,i.mnemonic,i.op_str) for i in insns)
  # Focused field accesses: only already-selected functions, not a global scan.
  for i in insns:
   for op in i.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in FIELDS:continue
    field_rows.append({"function_rva":hex(st),"methods":methods_for(st,lookup),"site_rva":hex(i.address-BASE),
      "base":i.reg_name(me.base),"offset":hex(me.disp),"access":g.access(op,i),
      "instruction":i.mnemonic+" "+i.op_str})
  # Trace the returned RAX object from direct helper calls until the next call.
  for k,i in enumerate(insns):
   if direct_target(i)!=HELPER:continue
   aliases={"rax"};events=[]
   for j in range(k+1,min(len(insns),k+42)):
    z=insns[j]
    if z.mnemonic=="call":break
    copied=None
    if z.mnemonic.startswith("mov") and len(z.operands)>=2 and z.operands[0].type==X86_OP_REG and z.operands[1].type==X86_OP_REG:
     dst=fam(z.reg_name(z.operands[0].reg));src=fam(z.reg_name(z.operands[1].reg))
     if src in aliases:copied=dst
    for op in z.operands:
     if op.type==X86_OP_MEM:
      bn=fam(z.reg_name(op.mem.base)) if op.mem.base else ""
      if bn in aliases:
       events.append({"site":hex(z.address-BASE),"base":bn,"disp":hex(op.mem.disp),
         "access":g.access(op,z),"instruction":z.mnemonic+" "+z.op_str})
    try:
     _,wr=z.regs_access()
     written={fam(z.reg_name(q)) for q in wr}
    except Exception:written=set()
    aliases-=written
    if copied:aliases.add(copied)
    if not aliases:break
   helper_flow.append({"caller_function_rva":hex(st),"caller_methods":methods_for(st,lookup),
     "call_site_rva":hex(i.address-BASE),"post_call_alias_uses":len(events),
     "uses_18":sum(1 for e in events if e["disp"]=="0x18"),
     "use_sites":" | ".join(e["site"]+":"+e["instruction"] for e in events[:12])})
 # Static data references to only the focus methods; inspect nearby qwords.
 wanted={BASE+x for x in TARGETS};static_refs=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=g.u64(m,p)
   if v not in wanted:continue
   cell=s["va"]+p-s["raw"]
   near=[]
   for q in range(max(s["raw"],p-0x20),min(len(m),s["raw"]+s["rs"],p+0x28),8):
    z=g.u64(m,q);rv=z-BASE if BASE<=z<BASE+0x80000000 else -1
    near.append("%s=%s"%(hex(s["va"]+q-s["raw"]),hex(rv) if rv>=0 else hex(z)))
   static_refs.append({"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(v-BASE),
     "target_role":TARGETS[v-BASE],"neighbor_qwords":" | ".join(near)})
 summary=[
  "ANIIMO GA94 HELPER RETURN AND GENERATION FIELD FLOW (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "PRIOR_GA93_DIRECT_XREF_ROWS_REUSED="+str(len(prior_rows)),
  "DIRECT_CALLERS_OF_HELPER_0x17A7DA0="+str(len(helper_xrefs)),
  "FOCUS_FUNCTIONS_DISASSEMBLED="+str(len(selected)),
  "HELPER_RETURN_CALLS_ANALYZED="+str(len(helper_flow)),
  "HELPER_RETURN_USES_AT_PLUS_0x18="+str(sum(x["uses_18"] for x in helper_flow)),
  "FOCUS_FIELD_ACCESS_ROWS="+str(len(field_rows)),
  "STATIC_TARGET_POINTER_REFS="+str(len(static_refs)),
  "GA92_GLOBAL_PAIR_SCAN_REPEATED=FALSE","GA93_GLOBAL_CALL_XREF_SCAN_REPEATED=FALSE",
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "GA94_HELPER_RETURN_FLOW_COMPLETE=True"
 ]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"01_focus_disasm.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 write_csv(out/"02_helper_return_flow.csv",["caller_function_rva","caller_methods","call_site_rva","post_call_alias_uses","uses_18","use_sites"],helper_flow)
 write_csv(out/"03_focus_field_access.csv",["function_rva","methods","site_rva","base","offset","access","instruction"],field_rows)
 write_csv(out/"04_relevant_call_xrefs.csv",["caller_function_rva","caller_methods","call_site_rva","target_rva","arg_rcx_definition","arg_rdx_definition","arg_r8_definition","arg_r9_definition","context"],target_xrefs)
 write_csv(out/"05_static_target_refs.csv",["section","cell_rva","target_rva","target_role","neighbor_qwords"],static_refs)
 (out/"06_notes.txt").write_text("\n".join([
  "GA94 NOTES",
  "This phase reuses GA93's published direct-call xref table and does not repeat its global direct-call scan.",
  "The helper-return tracker begins with RAX immediately after a direct call to 0x17A7DA0 and follows register copies until the next call or loss of the alias.",
  "A read at [returned_object+0x18] is an observed field use. Its semantic meaning (count, length, capacity, or other value) is not assigned without further corroboration.",
  "Field accesses are limited to the focused generation methods and the 13 GA93 helper callers.",
  "Static target references are raw pointer matches in .rdata/.data with neighboring qwords; they do not prove runtime class ownership or vtable identity.",
  "Method indices are codegen table indices/tokens from the validated Scripts module; this phase does not invent method names from indices.",
  "All input hashes are checked. Files are memory-mapped read-only. No process memory, game files, or UAB files are modified."
 ])+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== HELPER RETURN FLOW =====",flush=True)
 for x in helper_flow:print(x,flush=True)
 print("===== FOCUS FIELD ACCESS HITS: +0x18 / +0x30 / +0x34 / +0x38 =====",flush=True)
 for x in field_rows:
  if x["offset"] in ("0x18","0x30","0x34","0x38"):print(x,flush=True)
 print("===== STATIC POINTER REFERENCES =====",flush=True)
 for x in static_refs:print(x,flush=True)
 m.close();f.close()
if __name__=="__main__":main()
