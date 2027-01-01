#!/usr/bin/env python3
import argparse,csv,struct,re
from pathlib import Path
import GA90 as g
from capstone.x86_const import (
 X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,
 X86_INS_CALL,X86_INS_JMP
)

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"

GEN={
 0x17a6710:"generator-family helper 19530",
 0x17a6860:"generator-family helper 19531",
 0x17a7020:"generator-family virtual wrapper 19535",
 0x17a7250:"spatial/grid processor 19538",
 0x17a7a00:"generator initializer candidate 19540",
 0x17a7da0:"position-list helper 19557",
 0x17a80b0:"generation dispatcher 19560",
 0x17a8260:"generation callback 19563",
 0x17a82e0:"mode-1 position builder 19564",
 0x17a8750:"spatial sampler 19565",
 0x17a8c10:"position-count gate 19569",
 0x17a8e70:"generated-position helper 19571",
 0x17a9120:"GrowDensity route A 19573",
 0x17a93a0:"GrowDensity route B 19574"
}
AB={
 0xaafaf0:"parent config-to-buffer route",
 0xab6c30:"byte/count/scale setter candidate",
 0xab7330:"candidate active route",
 0xab7490:"candidate inactive route",
 0xab6a20:"candidate cleanup/setup method",
 0xab692f:"candidate active caller",
 0xab6600:"candidate setup method A",
 0xab67b0:"candidate setup method B"
}
AB={k:v for k,v in AB.items() if isinstance(k,int)}
GEOM={
 0x3612d30:"AABB accumulator candidate",
 0x36136c0:"AABB accumulator helper",
 0x20f5570:"AABB accumulator candidate shifted layout",
 0x20f6080:"AABB accumulator helper shifted layout",
 0xea8f50:"coordinate/bounds builder",
 0xea91d0:"coordinate/bounds builder"
}
B5={0xb5e5a0:"configuration/preset initializer candidate",0xb5e770:"state/timer update candidate"}
SETFLOAT={
 0x22d45b0:"shader/material float setter candidate",
 0x22d34b0:"shader/material property operation candidate",
 0x22d6e70:"shader/material property lookup candidate",
 0x22d7a20:"shader/material property check candidate",
 0x22d7750:"shader/material operation candidate",
 0x22d8810:"shader/material vector/count operation candidate",
 0x22d85f0:"shader/material vector/count operation candidate",
 0x6594e0:"scalar helper used by GrowDensity route B",
 0x65e500:"scalar helper used by generator-family wrapper"
}
ROLES={**GEN,**AB,**GEOM,**B5,**SETFLOAT}
# Remove source typo defensively, while preserving explicit candidate addresses.
WATCH=(0x20,0x28,0x30,0x34,0x38,0x3c,0x40,0x44,0x48,0x50,0x58,0x5c,0x60,0x64,0x68,0xb8,0xbc,0xc0,0xc4,0xc8,0xd0,0xd8)
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}
XMM_VOLATILE={f"xmm{i}" for i in range(6)}
REGS={"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"}
MOVS={"mov","movzx","movsx","movsxd","movss","movsd","movups","movaps","movdqa","movdqu","movq","movd","movntps","movntdq","movbe"}
READS={"cmp","test","comiss","ucomiss","bt","push","prefetcht0","prefetchnta","prefetcht1","prefetcht2","comisd","ucomisd"}
RMWS={"inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"}
CMOVS={f"cmov{c}" for c in ("a","ae","b","be","c","e","g","ge","l","le","na","nae","nb","nbe","nc","ne","ng","nge","nl","nle","no","np","ns","nz","o","p","pe","po","s","z")}

def hx(x):
 try:return int(str(x),0) if str(x).lower().startswith("0x") else int(str(x))
 except:return None

def csv_write(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def canon(n):
 m={"eax":"rax","ax":"rax","al":"rax","ah":"rax","ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
 "ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx","edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx",
 "esi":"rsi","si":"rsi","sil":"rsi","edi":"rdi","di":"rdi","dil":"rdi",
 "ebp":"rbp","bp":"rbp","bpl":"rbp","esp":"rsp","sp":"rsp","spl":"rsp"}
 for i in range(8,16):m.update({f"r{i}d":f"r{i}",f"r{i}w":f"r{i}",f"r{i}b":f"r{i}"})
 return m.get(n,n)

def mem_access(ins,idx):
 mn=ins.mnemonic.lower()
 if mn=="lea":return "ADDRESS"
 if mn in MOVS:return "W" if idx==0 else "R"
 if mn in READS or mn in CMOVS:return "R"
 if mn in ("xchg","xadd"):return "RW" if idx==0 else "R"
 if mn in RMWS:return "RW" if idx==0 else "R"
 return "?"

def typ(ins,op):
 mn=ins.mnemonic.lower()
 if mn in ("movss","addss","subss","mulss","divss","comiss","ucomiss","sqrtss","minss","maxss"):return "FLOAT32"
 if mn in ("movsd","addsd","subsd","mulsd","divsd","comisd","ucomisd","sqrtsd","minsd","maxsd"):return "FLOAT64"
 if mn in ("movups","movaps","movdqa","movdqu","movntps","movntdq"):return "XMM128"
 return {1:"BYTE",2:"WORD",4:"DWORD32",8:"QWORD64",16:"XMM128"}.get(getattr(op,"size",0),"SIZE_"+str(getattr(op,"size",0)))

def alias_src(ins,op,aliases):
 if op.type==X86_OP_REG:return aliases.get(canon(ins.reg_name(op.reg)),"")
 if op.type==X86_OP_MEM:
  b=canon(ins.reg_name(op.mem.base)) if op.mem.base else ""
  src=aliases.get(b,"")
  if not src:return ""
  return src+("->ADDR" if ins.mnemonic.lower()=="lea" else "->DEREF")+("+"+hex(op.mem.disp) if op.mem.disp else "")
 return ""

def init_aliases():
 a={"rcx":"ARG1","rdx":"ARG2","r8":"ARG3","r9":"ARG4"}
 for i in range(16):a[f"xmm{i}"]=f"XMM{i}_ARG"
 return a

def update_aliases(ins,aliases):
 ops=ins.operands
 if not ops or ops[0].type!=X86_OP_REG:return
 dest=canon(ins.reg_name(ops[0].reg))
 if dest not in REGS and not dest.startswith("xmm"):return
 src=""
 if len(ops)>1 and ins.mnemonic.lower() in MOVS|{"lea"}:src=alias_src(ins,ops[1],aliases)
 if src:aliases[dest]=src
 else:aliases.pop(dest,None)

def read_cstr(m,off,maxlen=240):
 if off is None or off<0 or off>=len(m):return ""
 end=min(len(m),off+maxlen);b=bytes(m[off:end]).split(b"\0",1)[0]
 if not b:return ""
 if all(32<=x<127 or x in (9,10,13) for x in b):return b.decode("ascii","replace")
 return ""

def section_rva_for_offset(secs,fileoff):
 for s in secs:
  if s["raw"]<=fileoff<s["raw"]+s["rs"]:
   return s["va"]+fileoff-s["raw"],s["name"]
 return None,""

def raw_function(m,secs,off,base,md,start,end):
 so=off(start);eo=off(end-1)
 if so is None or eo is None or eo<so:return ""
 out=[]
 for ins in md.disasm(m[so:eo+1],base+start):
  out.append("%08X %-8s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
 return "\n".join(out)

def scan_all(md,m,funcs,starts,lookup):
 accesses=[];writes=[];indirect=[];direct=[];rips=[];per_func={}
 focus_targets=set(ROLES)
 key_rip_functions=set(GEN)|set(AB)|set(B5)|set(SETFLOAT)
 for n,st in enumerate(starts,1):
  en,fo=funcs[st];aliases=init_aliases();fa=fw=fi=fd=0
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if st in key_rip_functions:
    for oi,op in enumerate(ins.operands):
     if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
      rv=ins.address+ins.size+op.mem.disp-BASE
      if rv>=0:
       rips.append({"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
        "site_rva":hex(ins.address-BASE),"target_rva":hex(rv),
        "instruction":ins.mnemonic+" "+ins.op_str})
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index:continue
    br=canon(ins.reg_name(me.base));origin=aliases.get(br,"")
    if not origin.startswith("ARG1") or me.disp not in WATCH:continue
    ac=mem_access(ins,oi)
    row={"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
     "site_rva":hex(ins.address-BASE),"base_register":br,"base_origin":origin,
     "offset":hex(me.disp),"access":ac,"operand_type":typ(ins,op),
     "operand_size":str(getattr(op,"size",0)),"instruction":ins.mnemonic+" "+ins.op_str}
    accesses.append(row);fa+=1
    if ac in ("W","RW"):writes.append(row);fw+=1
   if ins.id in (X86_INS_CALL,X86_INS_JMP) and ins.operands:
    op=ins.operands[0]
    if op.type==X86_OP_IMM:
     tr=op.imm-BASE
     if tr in focus_targets:
      row={"target_rva":hex(tr),"caller_rva":hex(st),"site_rva":hex(ins.address-BASE),
       "method_indices":",".join(map(str,lookup.get(st,[]))),
       "rcx_origin":aliases.get("rcx",""),"rdx_origin":aliases.get("rdx",""),
       "r8_origin":aliases.get("r8",""),"r9_origin":aliases.get("r9",""),
       "xmm2_origin":aliases.get("xmm2",""),"xmm3_origin":aliases.get("xmm3",""),
       "target_role":ROLES.get(tr,"focus target"),"branch":ins.mnemonic}
      (direct if ins.id==X86_INS_CALL else direct).append(row);fd+=1
    else:
     target_origin=""
     if op.type==X86_OP_REG:target_origin=aliases.get(canon(ins.reg_name(op.reg)),"")
     elif op.type==X86_OP_MEM:target_origin=alias_src(ins,op,aliases)
     if target_origin and ("+0xd0" in target_origin or "+0xe0" in target_origin or "+0xc0" in target_origin):
      indirect.append({"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
       "site_rva":hex(ins.address-BASE),"branch":ins.mnemonic,
       "target_origin":target_origin,"rcx_origin":aliases.get("rcx",""),
       "rdx_origin":aliases.get("rdx",""),"instruction":ins.mnemonic+" "+ins.op_str})
      fi+=1
   if ins.id==X86_INS_CALL:
    for r in VOLATILE|XMM_VOLATILE:aliases.pop(r,None)
    continue
   update_aliases(ins,aliases)
  if fa or fi or fd:per_func[st]={"access":fa,"writes":fw,"indirect":fi,"direct":fd}
  if n%30000==0:print("GA107_SCANNED_PDATA="+str(n),flush=True)
 return accesses,writes,indirect,direct,rips,per_func

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=g.sha(dll);ms=g.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off)
 sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 md=g.Cs(g.CS_ARCH_X86,g.CS_MODE_64);md.detail=True
 accesses,writes,indirect,direct,rips,per_func=scan_all(md,m,funcs,starts,lookup)

 # All direct calls/jumps to selected routines, plus static registration cells.
 focus=set(GEN)|set(AB)|set(GEOM)|set(B5)|set(SETFLOAT)
 calls=g.direct_calls(m,secs,off,funcs,starts,focus)
 branch_rows=direct
 jmp_rows=[]
 for n,st in enumerate(starts,1):
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if ins.id==X86_INS_JMP and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr in focus:
     jmp_rows.append({"target_rva":hex(tr),"caller_rva":hex(st),"site_rva":hex(ins.address-BASE),
      "method_indices":",".join(map(str,lookup.get(st,[]))),"target_role":ROLES.get(tr,"focus target")})
  if n%60000==0:print("GA107_JMP_SCAN="+str(n),flush=True)
 static_rows,static_windows,cells,local_count=g.static_ptrs(m,secs,byidx,funcs)
 ptr_refs=g.code_ptr_refs(m,funcs,lookup,cells,off)
 # Direct code calls can be resolved independently by the helper; add caller sizes.
 call_rows=[dict(x,target_role=ROLES.get(hx(x["target_rva"]),"focus target")) for x in calls]
 # Focus functions: target routines, all direct callers of key generator/AB/shader targets,
 # plus the exact PDATA owners around the discovered Scripts method neighborhoods.
 call_focus={hx(x["caller_rva"]) for x in call_rows+branch_rows+jmp_rows
  if hx(x["target_rva"]) in (set(GEN)|set(AB)|set(SETFLOAT))}
 index_windows=[(19520,19610),(39270,39405),(41205,41240),(32145,32160),(33055,33075),(38420,38440)]
 window_rows=[];window_starts=set()
 for lo,hi in index_windows:
  for ix in range(lo,hi):
   if ix in byidx:
    st=byidx[ix];window_starts.add(st)
    window_rows.append({"window_start":str(lo),"window_end":str(hi),"method_index":str(ix),
     "method_token":hex(0x06000000|(ix+1)),"function_rva":hex(st),
     "function_size":str(funcs[st][0]-st),"role":GEN.get(st,AB.get(st,B5.get(st,"context")) )})
 focus={x for x in (set(GEN)|set(AB)|set(GEOM)|set(B5)|set(SETFLOAT)|call_focus|window_starts) if x in funcs}
 # Limit generic method-window-only bodies; keep all known target/caller bodies.
 focus_text=[]
 for st in sorted(focus):
  if st not in funcs:continue
  en,fo=funcs[st]
  focus_text.append("\n"+"="*88+"\nGA107_FOCUS_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   focus_text.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 # Recover split/cold blocks that PDATA assigns outside the short AB helper extents.
 ext_windows=[
  (0xab7330,0xab75d0,"AB_ACTIVE_AND_CLEANUP_EXTENT"),
  (0xab6600,0xab6ca0,"AB_SETUP_CLUSTER_EXTENT"),
  (0x17a9120,0x17a93a0,"GROWDENSITY_A_RAW_EXTENT"),
  (0x17a93a0,0x17a9560,"GROWDENSITY_B_RAW_EXTENT")
 ]
 ext=[]
 for lo,hi,label in ext_windows:
  body=raw_function(m,secs,off,BASE,md,lo,hi)
  ext.append("\n"+"="*88+"\n"+label+" RVA="+hex(lo)+".."+hex(hi)+"\n"+body)
 # RIP-relative references in the critical functions: attach nearby decoded strings and QWORD pointer values.
 key_funcs=set(GEN)|set(AB)|set(B5)|set(SETFLOAT)
 rip_rows=[]
 for r in rips:
  if hx(r["function_rva"]) not in key_funcs:continue
  rv=hx(r["target_rva"]);fo=off(rv) if rv is not None else None
  string=read_cstr(m,fo)
  val=""
  if fo is not None and fo+8<=len(m):
   q=struct.unpack_from("<Q",m,fo)[0];val=hex(q)
   if BASE<=q<BASE+0x80000000:
    pointed=off(q-BASE)
    if pointed is not None:
     pstr=read_cstr(m,pointed)
     if pstr:string="PTR->"+pstr
  rip_rows.append(dict(r,string=string,value_qword=val,section=secname(rv) if rv is not None else ""))
 # Search relevant literal strings in .rdata/.data, include string RVA and a bounded list.
 string_rows=[]
 terms=("vegetation","foliage","grass","density","growdensity","grow_density","slope","toe","shoulder","blackclip","whiteclip","render")
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  b=bytes(m[s["raw"]:min(len(m),s["raw"]+s["rs"])])
  # ASCII strings and UTF-16LE strings, with minimum useful length.
  for mt in re.finditer(rb"[\x20-\x7e]{5,180}\x00",b):
   v=mt.group()[:-1].decode("ascii","replace")
   low=v.lower()
   if any(t in low for t in terms):
    string_rows.append({"section":s["name"],"rva":hex(s["va"]+mt.start()),"encoding":"ASCII","value":v})
  for mt in re.finditer(rb"(?:[\x20-\x7e]\x00){5,120}\x00\x00",b):
   try:v=mt.group()[:-2].decode("utf-16le","replace")
   except:continue
   low=v.lower()
   if any(t in low for t in terms):
    string_rows.append({"section":s["name"],"rva":hex(s["va"]+mt.start()),"encoding":"UTF16LE","value":v})
 # Focus caller/callsite details and field writes are kept separate from interpretations.
 target_summary=[]
 for st in sorted(per_func):
  c=per_func[st]
  if st in focus or c["indirect"] or c["direct"]:
   target_summary.append({"function_rva":hex(st),"method_indices":",".join(map(str,lookup.get(st,[]))),
    "field_accesses":c["access"],"field_writes":c["writes"],"indirect_calls":c["indirect"],
    "direct_focus_branches":c["direct"],"role":ROLES.get(st,"caller/context")})
 family_fields=[r for r in accesses if hx(r["function_rva"]) in GEN]
 family_writes=[r for r in writes if hx(r["function_rva"]) in GEN]
 ab_fields=[r for r in accesses if hx(r["function_rva"]) in AB]
 ab_writes=[r for r in writes if hx(r["function_rva"]) in AB]
 shader_calls=[r for r in call_rows if hx(r["target_rva"]) in SETFLOAT]
 gen_calls=[r for r in call_rows if hx(r["target_rva"]) in GEN]
 ab_calls=[r for r in call_rows if hx(r["target_rva"]) in AB]
 summary=[
 "ANIIMO GA107 GENERATOR INPUT / GROWDENSITY / SPLIT-CODE LINEAGE (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
 "UNIQUE_SCRIPT_METHOD_OWNERS="+str(len(lookup)),
 "ALL_PDATA_FUNCTIONS_SCANNED="+str(len(funcs)),
 "ARG1_FIELD_ACCESS_ROWS="+str(len(accesses)),
 "CORRECTED_ARG1_FIELD_WRITE_ROWS="+str(len(writes)),
 "GENERATOR_FAMILY_FIELD_ACCESS_ROWS="+str(len(family_fields)),
 "GENERATOR_FAMILY_FIELD_WRITE_ROWS="+str(len(family_writes)),
 "GENERATOR_FAMILY_WRITES_30_34_38="+str(sum(1 for x in family_writes if x["offset"] in ("0x30","0x34","0x38"))),
 "GENERATOR_FAMILY_WRITES_30_34_38_LIST="+",".join(x["function_rva"]+"@"+x["offset"]+":"+x["instruction"] for x in family_writes if x["offset"] in ("0x30","0x34","0x38")),
 "AB_CLUSTER_FIELD_ACCESS_ROWS="+str(len(ab_fields)),
 "AB_CLUSTER_FIELD_WRITE_ROWS="+str(len(ab_writes)),
 "AB_CLUSTER_CONFIG_WRITES_30_34_38="+str(sum(1 for x in ab_writes if x["offset"] in ("0x30","0x34","0x38"))),
 "DIRECT_CALLS_TO_GENERATOR_TARGETS="+str(len(gen_calls)),
 "DIRECT_CALLS_TO_AB_CLUSTER="+str(len(ab_calls)),
 "DIRECT_CALLS_TO_SHADER_HELPERS="+str(len(shader_calls)),
 "GENERATOR_INDIRECT_DISPATCH_ROWS="+str(sum(1 for x in indirect if hx(x["function_rva"]) in GEN)),
 "STATIC_METHOD_POINTER_ROWS="+str(len(static_rows)),
 "CODE_REFERENCES_TO_STATIC_METHOD_CELLS="+str(len(ptr_refs)),
 "RIP_REFERENCE_ROWS_IN_KEY_FUNCTIONS="+str(len(rip_rows)),
 "RELEVANT_STATIC_STRING_ROWS="+str(len(string_rows)),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 acc_fields=["function_rva","method_indices","site_rva","base_register","base_origin","offset","access","operand_type","operand_size","instruction"]
 csv_write(out/"01_generator_family_fields.csv",acc_fields,family_fields)
 csv_write(out/"02_generator_family_writes.csv",acc_fields,family_writes)
 csv_write(out/"03_ab_cluster_fields.csv",acc_fields,ab_fields)
 csv_write(out/"04_ab_cluster_writes.csv",acc_fields,ab_writes)
 branch_fields=["target_rva","caller_rva","site_rva","method_indices","rcx_origin","rdx_origin","r8_origin","r9_origin","xmm2_origin","xmm3_origin","target_role","branch"]
 csv_write(out/"05_direct_focus_branches.csv",branch_fields,branch_rows)
 csv_write(out/"06_direct_calls_helper.csv",["target_rva","caller_rva","call_site_rva","caller_size","target_role"],call_rows)
 csv_write(out/"07_indirect_dispatches.csv",["function_rva","method_indices","site_rva","branch","target_origin","rcx_origin","rdx_origin","instruction"],indirect)
 csv_write(out/"08_static_method_pointer_cells.csv",["section","cell_rva","target_rva","target_method_indices"],static_rows)
 csv_write(out/"09_static_pointer_windows.csv",["section","cell_rva","value","target_rva","is_focus_method","near_focus_cell"],static_windows)
 csv_write(out/"10_code_refs_to_static_cells.csv",["function_rva","scripts_method_indices","site_rva","cell_rva","cell_qword","target_rva","instruction"],ptr_refs)
 csv_write(out/"11_key_function_rip_refs.csv",["function_rva","method_indices","site_rva","target_rva","instruction","string","value_qword","section"],rip_rows)
 csv_write(out/"12_relevant_static_strings.csv",["section","rva","encoding","value"],string_rows)
 csv_write(out/"13_method_windows.csv",["window_start","window_end","method_index","method_token","function_rva","function_size","role"],window_rows)
 csv_write(out/"14_key_function_summary.csv",["function_rva","method_indices","field_accesses","field_writes","indirect_calls","direct_focus_branches","role"],target_summary)
 (out/"15_key_disasm.txt").write_text("\n".join(focus_text)+"\n",encoding="utf-8")
 (out/"16_extended_code_blocks.txt").write_text("\n".join(ext)+"\n",encoding="utf-8")
 notes=[
 "GA106 confirms that the generator-family method range contains only one write to +0x30/+0x34/+0x38: the initializer 0x17A7A00 writes +0x38=0.5. No method in that family writes +0x30 or +0x34.",
 "The dispatcher 0x17A80B0 reads mode +0x30, integer +0x34 and float +0x38 from its receiver, and passes them to either the position builder or spatial sampler. The upstream writer/object initializer is still not identified.",
 "0xAB6C30 and its AB7330/AB7490 methods form a self-contained byte/count/scale subsystem. This is a layout resemblance only; the AB receiver checks +0x40 as a BYTE flag while the generator uses +0x40 as a pointer/vector field.",
 "The parent method 0xAAFAF0 copies fields +0xBC/+0xC0/+0xC4/+0xC8 into a separate object at +0x30/+0x34/+0x3C/+0x38, then calls 0xAB7330/0xAB7490. This establishes a real AB config route but not a relation to the generator.",
 "0x3612D30, 0x36136C0, 0x20F5570 and 0x20F6080 iterate point arrays and calculate min/max X/Y bounds. Treat them as geometric AABB utilities, not density controls.",
 "0xEA8F50 and 0xEA91D0 build coordinate/bounds records. 0xB5E770 is a time/state update path that decrements a float timer and loads multiple preset values. None has established object identity with the generator.",
 "The raw AB code window recovers hot/cold or split blocks beyond short PDATA extents. Do not assume every PDATA range includes all branch destinations.",
 "The raw GrowDensity windows and helper caller xrefs expose parameter names, values and call paths around VA 0x1822D45B0 (RVA 0x22D45B0) and adjacent shader/material helpers. A helper name is provisional until corroborated by decoded string/property data.",
 "The static string list is evidence of literal presence only; a string does not identify a property unless a code reference or registration relationship is established.",
 "No process memory is accessed or modified. Original GameAssembly.dll, metadata and UAB bundles remain read-only."
 ]
 (out/"17_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("REPORT_FILES="+str(len(list(out.iterdir()))),flush=True)
if __name__=="__main__":main()
