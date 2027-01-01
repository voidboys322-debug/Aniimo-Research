#!/usr/bin/env python3
"""GA115: all-Scripts-owner object-layout writer map for vegetation generation."""
import argparse,csv,hashlib,os,struct,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
FIELD_OFFSETS={0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68,0x70,0x78,0x80}
CORE={0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x64,0x68}
GEN_TARGETS={
 0x17a7020:"method19535_callback",0x17a7120:"method19536_callback",0x17a71b0:"method19537",
 0x17a7250:"method19538_spatial_grid",0x17a7a00:"method19540_initializer",
 0x17a80b0:"generation_dispatcher",0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",0x17a8d70:"generation_fallback",
 0x17a8e70:"generated_position_helper",0x17a9120:"GrowDensity_route_A",0x17a93a0:"Blossom_route_B",
 0x17a98f0:"method19581",0x17aa360:"method19582"
}
TARGETS={
 0x17a0820:"method19452_config_writer",0x17a15e0:"method19463",0x17a18f0:"method19464",
 0x17a31c0:"method19500_grid_writer",0x17a33d0:"method19506_grid_writer",
 0x17a37c0:"method19511",0x17a5de0:"method19517",0x17a5f90:"method19520",
 0x17a63e0:"method19525",0x17a6710:"method19530",0x17a6860:"method19531",
 **GEN_TARGETS
}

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

def field_kind(ins,op):
 m=ins.mnemonic.lower()
 if m.startswith(("movss","movsd","addss","subss","mulss","divss","minss","maxss")):return "float"
 if m=="mov" and op.size==4 and len(ins.operands)>1 and ins.operands[1].type==X86_OP_IMM:
  value=ins.operands[1].imm & 0xffffffff
  if 0x3e000000<=value<=0x4b800000:return "float_constant_bits"
 if op.size==16:return "vector16"
 if op.size==8:return "qword"
 if op.size==4:return "dword"
 if op.size==1:return "byte"
 return "size"+str(op.size)

def score_profile(profile,origin):
 fs=profile["fields"];score=0.0
 def n(off,kind):
  d=fs.get(off,{})
  return d.get(kind,0)
 # Prioritize the observed dispatcher layout: DWORD mode, DWORD budget,
 # FLOAT spacing, POINTER handles at +0x40/+0x50.
 score+=n(0x30,"W_int")*5.0+n(0x30,"W_float")*0.5
 score+=n(0x34,"W_int")*5.0+n(0x34,"W_float")*0.6
 score+=n(0x38,"W_float")*3.0+n(0x38,"W_int")*0.8
 score+=n(0x40,"W_qword")*2.0+n(0x40,"W_vector16")*0.7
 score+=n(0x50,"W_qword")*2.0+n(0x50,"W_vector16")*0.7
 score+=n(0x48,"W_float")*1.0+n(0x5c,"W_float")*1.0
 score+=min(n(0x30,"R"),3)*0.7+min(n(0x34,"R"),3)*0.7+min(n(0x38,"R"),3)*0.5
 if n(0x30,"W_int") and n(0x34,"W_int"):score+=12
 if n(0x30,"W_int") and n(0x34,"W_int") and n(0x38,"W_float"):score+=8
 if origin=="arg0_rcx":score+=1.5
 return round(score,2)

def pointer_map(m,secs):
 rows=[];clusters=[];cells=set();groups={}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=(s["raw"]+7)&~7;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=struct.unpack_from("<Q",m,p)[0];rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in TARGETS:
    cell=s["va"]+p-s["raw"];cells.add(cell)
    rows.append({"section":s["name"],"cell_rva":hex(cell),"target_rva":hex(rv),"target_role":TARGETS[rv]})
    groups.setdefault((s["name"],p//0x1000),[]).append((p,rv,cell))
 for (sec,page),items in groups.items():
  for p,rv,cell in sorted(items):
   near=[(q,t,c) for q,t,c in items if abs(q-p)<=0x40]
   clusters.append({"section":sec,"cell_rva":hex(cell),"target_rva":hex(rv),
    "near_target_cells":",".join(hex(c) for q,t,c in near if c!=cell),
    "near_target_rvas":",".join(hex(t) for q,t,c in near if c!=cell)})
 return rows,clusters,cells

def scan_chunk(args):
 chunk,m,funcs,lookup,cells,chunk_id=args
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 volatile=("rax","rcx","rdx","r8","r9","r10","r11","eax","ecx","edx","r8d","r9d","r10d","r11d")
 profiles=[];sites=[];contexts=[];riprefs=[]
 for st in chunk:
  pair=funcs.get(st)
  if not pair:continue
  en,fo=pair
  insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
  aliases={"rcx":("arg0_rcx",0),"rdx":("arg1_rdx",0),"r8":("arg2_r8",0),"r9":("arg3_r9",0)}
  prof={}
  for ix,ins in enumerate(insns):
   for op in ins.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem;base=regname(ins,me.base);idx=regname(ins,me.index)
    if me.base==X86_REG_RIP:
     addr=ins.address+ins.size+me.disp-BASE
     if cells:
      near=min(cells,key=lambda c:abs(c-addr))
      delta=addr-near
      if abs(delta)<=0x80:
       riprefs.append({"function_rva":hex(st),"methods":method_ids(lookup,st),"site_rva":hex(ins.address-BASE),
        "target_rva":hex(addr),"nearest_cell_rva":hex(near),"delta":hex(delta),
        "instruction":ins.mnemonic+" "+ins.op_str})
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or idx or me.disp not in FIELD_OFFSETS:continue
    origin,baseoff=aliases.get(base,("",0))
    if not origin:continue
    off=baseoff+me.disp
    if off not in FIELD_OFFSETS:continue
    ac=g.access(op,ins)
    if ac not in ("R","W","RW"):continue
    kind=field_kind(ins,op)
    pf=prof.setdefault(origin,{"fields":{},"writes":[]})
    fd=pf["fields"].setdefault(off,{"R":0,"W":0,"RW":0,"sizes":set(),"kinds":set(),"W_int":0,"W_float":0,"W_qword":0,"W_vector16":0})
    fd[ac]+=1;fd["sizes"].add(op.size);fd["kinds"].add(kind)
    if ac in ("W","RW"):
     k="W_"+("float" if kind=="float_constant_bits" else "int" if ins.mnemonic.lower()=="mov" and op.size==4 else kind)
     if k in fd:fd[k]+=1
     row={"function_rva":hex(st),"methods":method_ids(lookup,st),"origin":origin,
      "field_offset":hex(off),"site_rva":hex(ins.address-BASE),"access":ac,
      "operand_size":op.size,"kind":kind,"instruction":ins.mnemonic+" "+ins.op_str}
     pf["writes"].append(row);sites.append(row)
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
  for origin,pf in prof.items():
   fs={}
   for off,d in pf["fields"].items():
    fs[off]=dict(R=d["R"],W=d["W"],RW=d["RW"],sizes=";".join(map(str,sorted(d["sizes"]))),
     kinds=";".join(sorted(d["kinds"])),W_int=d["W_int"],W_float=d["W_float"],W_qword=d["W_qword"],W_vector16=d["W_vector16"])
   profile={"function_rva":hex(st),"methods":method_ids(lookup,st),"origin":origin,"fields":fs,"writes":pf["writes"]}
   score=score_profile(profile,origin)
   rd=lambda x:fs.get(x,{})
   profiles.append({"function_rva":hex(st),"methods":method_ids(lookup,st),"origin":origin,"score":score,
    "read_offsets":",".join(hex(x) for x in sorted(fs) if rd(x).get("R",0)+rd(x).get("RW",0)),
    "write_offsets":",".join(hex(x) for x in sorted(fs) if rd(x).get("W",0)+rd(x).get("RW",0)),
    "field_signature":";".join(hex(x)+":R"+str(rd(x).get("R",0))+"/W"+str(rd(x).get("W",0)+rd(x).get("RW",0))+"/K="+rd(x).get("kinds","") for x in sorted(fs)),
    "arg0_rcx":str(origin=="arg0_rcx").lower()})
   # Keep instruction neighborhoods only for functions that actually write candidate fields.
   candidate_writes=[w for w in pf["writes"] if int(w["field_offset"],16) in (0x30,0x34,0x38,0x40,0x50)]
   if candidate_writes:
    for w in candidate_writes[:12]:
     site=int(w["site_rva"],16)+BASE
     ix=next((j for j,z in enumerate(insns) if z.address==site),None)
     if ix is None:continue
     contexts.append("\nOWNER="+hex(st)+" METHODS="+method_ids(lookup,st)+" ORIGIN="+origin+
      " SCORE="+str(score)+" FIELD="+w["field_offset"]+" SITE="+w["site_rva"])
     for j in range(max(0,ix-5),min(len(insns),ix+6)):
      z=insns[j];contexts.append((">>" if j==ix else "  ")+" %08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return profiles,sites,contexts,riprefs

def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=7);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,imagebase=g.parse_pe(dll)
 if imagebase!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 owners=sorted(set(lookup)&set(funcs))
 ptrs,clusters,cells=pointer_map(m,secs)
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" SCRIPT_OWNERS="+str(len(owners))+" POINTER_CELLS="+str(len(ptrs)),flush=True)
 t0=time.monotonic();direct=g.direct_calls(m,secs,off,funcs,starts,set(GEN_TARGETS))
 print("PHASE=GENERATION_DIRECT_CALLS ROWS="+str(len(direct))+" ELAPSED_S="+str(round(time.monotonic()-t0,1)),flush=True)
 workers=max(1,min(a.workers,len(owners),os.cpu_count() or 1))
 chunks=[owners[i::workers] for i in range(workers)]
 results=[];done=0
 print("PHASE=ALL_SCRIPT_OWNER_SCAN OWNERS="+str(len(owners))+" WORKERS="+str(workers),flush=True)
 with ThreadPoolExecutor(max_workers=workers) as ex:
  futs=[ex.submit(scan_chunk,(chunk,m,funcs,lookup,cells,i+1)) for i,chunk in enumerate(chunks)]
  for fu in as_completed(futs):
   res=fu.result();results.append(res);done+=1
   print("PHASE=SCAN_CHUNK_DONE "+str(done)+"/"+str(workers),flush=True)
 profiles=[r for x in results for r in x[0]]
 sites=[r for x in results for r in x[1]]
 contexts=[r for x in results for r in x[2]]
 riprefs=[r for x in results for r in x[3]]
 profiles.sort(key=lambda x:(-x["score"],x["function_rva"],x["origin"]))
 sites.sort(key=lambda x:(x["function_rva"],x["site_rva"]))
 # Candidate writer subset: any object profile touching the dispatcher-relevant fields.
 candidates=[p.copy() for p in profiles if p["score"]>0 and (p["write_offsets"] or p["read_offsets"])]
 candidates.sort(key=lambda x:(-x["score"],x["function_rva"],x["origin"]))
 # Top contexts are kept bounded; all writer rows remain in CSV.
 context_owner_keys={(p["function_rva"],p["origin"]) for p in candidates[:120]}
 context_lines=[];ctx_seen=set()
 for c in contexts:
  if c.startswith("\nOWNER="):
   m0=__import__("re").search(r"OWNER=(0x[0-9a-f]+).* ORIGIN=([^ ]+)",c)
   key=(m0.group(1),m0.group(2)) if m0 else None
   keep=key in context_owner_keys and key not in ctx_seen
   if keep:ctx_seen.add(key)
  if context_lines or c.startswith("\nOWNER="):
   if keep:context_lines.append(c)
 # Direct call rows with method owner labels.
 for x in direct:
  x["caller_methods"]=method_ids(lookup,int(x["caller_rva"],16))
 defcsv=lambda x:csvout(out/x[0],x[1],x[2])
 defcsv(("00_object_profiles.csv",["function_rva","methods","origin","score","read_offsets","write_offsets","field_signature","arg0_rcx"],profiles))
 defcsv(("01_writer_candidates.csv",["function_rva","methods","origin","score","read_offsets","write_offsets","field_signature","arg0_rcx"],candidates[:3000]))
 defcsv(("02_writer_sites.csv",["function_rva","methods","origin","field_offset","site_rva","access","operand_size","kind","instruction"],sites))
 defcsv(("03_generation_callers.csv",["target_rva","caller_rva","caller_methods","call_site_rva","caller_size"],direct))
 defcsv(("04_static_pointers.csv",["section","cell_rva","target_rva","target_role"],ptrs))
 defcsv(("05_pointer_clusters.csv",["section","cell_rva","target_rva","near_target_cells","near_target_rvas"],clusters))
 defcsv(("06_pointer_refs.csv",["function_rva","methods","site_rva","target_rva","nearest_cell_rva","delta","instruction"],riprefs))
 (out/"07_candidate_contexts.txt").write_text("\n".join(context_lines)+"\n",encoding="utf-8")
 top=candidates[:40]
 summary=[
 "ANIIMO GA115 ALL-SCRIPTS CONFIG / GENERATION OBJECT WRITER MAP (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
 "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(owners)),
 "SCRIPT_OWNER_PROFILES="+str(len(profiles)),"WRITER_CANDIDATE_PROFILES="+str(len(candidates)),
 "ARGUMENT_ROOT_WRITE_SITES="+str(len(sites)),"GENERATION_DIRECT_CALL_ROWS="+str(len(direct)),
 "STATIC_TARGET_POINTER_CELLS="+str(len(ptrs)),"SCRIPT_CODE_REFERENCES_NEAR_POINTER_CELLS="+str(len(riprefs)),
 "WORKERS="+str(workers),"PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
 "REPORT_FILES=10","GA115_ALL_SCRIPTS_SCAN_COMPLETE=True"
 ]
 (out/"08_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"09_notes.txt").write_text("\n".join([
 "GA115 STATIC READ-ONLY NOTES",
 "This batch scans all method owners identified in the IL2CPP Scripts module, not only the previously examined 19440-19660 neighborhood.",
 "Register-origin propagation is a bounded Windows x64 heuristic for RCX/RDX/R8/R9 and simple MOV/LEA/add/sub aliases. It does not prove runtime object identity.",
 "Writer scoring prioritizes a possible object layout with DWORD +0x30 mode, DWORD +0x34 budget, FLOAT +0x38 spacing, and pointer-like +0x40/+0x50 fields. Scores rank candidates; they are not proof.",
 "FLOAT stores to +0x30/+0x34 and fields on different incoming objects are intentionally distinguished from integer writes to the generation dispatcher layout.",
 "Direct calls are validated E8 call sites. Virtual/interface/indirect/callback paths may still be unresolved.",
 "Pointer references are RIP-relative code references within +/-0x80 of the known target-pointer cells, not proof of table use.",
 "No process memory is accessed. No game/UAB files are modified."
 ])+"\n",encoding="utf-8")
 files=list(out.iterdir())
 for p in files:
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== TOP WRITER CANDIDATES =====",flush=True)
 for x in top:print(",".join([x["function_rva"],x["methods"],x["origin"],str(x["score"]),x["read_offsets"],x["write_offsets"],x["field_signature"]]),flush=True)
 print("===== GENERATION CALLERS =====",flush=True)
 for x in direct:print(",".join([str(x["target_rva"]),x["caller_rva"],method_ids(lookup,int(x["caller_rva"],16)),x["call_site_rva"]]),flush=True)
 m.close();f.close()

if __name__=="__main__":main()
