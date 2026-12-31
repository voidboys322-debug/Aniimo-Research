#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,re,struct
from pathlib import Path
from bisect import bisect_right
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_INS_CALL

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
IDX_START=19380
IDX_END=19780
NEAR_START=19520
NEAR_END=19621
FIELDS=(0x18,0x20,0x24,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68)
TARGETS={
 0x17a7250:"voxel/grid processing reads +38/+3c/+64",
 0x17a7a00:"candidate object initializer writes +38/+3c/+40/+50/+64/+68",
 0x17a7da0:"generation helper",
 0x17a80b0:"generation dispatcher reads +30/+34/+38/+40/+50",
 0x17a8260:"generation callback repeats +30/+34/+38/+40 dispatch",
 0x17a82e0:"mode-1 voxel builder",
 0x17a8750:"spatial sampler consumes integer +34 and float +38",
 0x17a8bb0:"mode-dependent value accessor",
 0x17a8c10:"generation data helper",
 0x17a8d70:"generation data helper",
 0x17a9120:"GrowDensity/property route",
 0x17a93a0:"GrowDensity/property route"
}
DLL_RE=re.compile(rb"[\x20-\x7e]{3,160}?\.dll\x00",re.I)

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def parse_pe(path):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 if m[:2]!=b"MZ":raise RuntimeError("BAD_MZ")
 pe=u32(m,0x3c)
 if m[pe:pe+4]!=b"PE\0\0" or u16(m,pe+4)!=0x8664:raise RuntimeError("BAD_PE_X64")
 opt=pe+24
 if u16(m,opt)!=0x20b:raise RuntimeError("NOT_PE32_PLUS")
 base=u64(m,opt+24);n=u16(m,pe+6);osz=u16(m,pe+20);secs=[]
 for i in range(n):
  o=opt+osz+i*40
  secs.append({"name":bytes(m[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),"va":u32(m,o+12),"vs":u32(m,o+8),"rs":u32(m,o+16),"raw":u32(m,o+20),"flags":u32(m,o+36)})
 def off(rv):
  for s in secs:
   if s["va"]<=rv<s["va"]+max(s["vs"],s["rs"]):
    d=rv-s["va"]
    if d<s["rs"] and s["raw"]+d<len(m):return s["raw"]+d
  return None
 def secname(rv):
  for s in secs:
   if s["va"]<=rv<s["va"]+max(s["vs"],s["rs"]):return s["name"]
  return ""
 return f,m,secs,off,secname,base
def pdata_functions(m,secs,off):
 pd=next((s for s in secs if s["name"].lower()==".pdata"),None)
 if pd is None:raise RuntimeError("PDATA_MISSING")
 funcs={};limit=min(len(m),pd["raw"]+pd["rs"]);execs=[s for s in secs if s["flags"]&0x20000000]
 for p in range(pd["raw"],limit-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(s["va"]<=st and en<=s["va"]+max(s["vs"],s["rs"]) for s in execs):continue
  fo=off(st)
  if fo is not None and off(en-1) is not None:funcs[st]=(en,fo)
 starts=sorted(funcs);return funcs,starts
def owner(rv,funcs,starts):
 i=bisect_right(starts,rv)-1
 if i<0:return None
 st=starts[i]
 return st if st<=rv<funcs[st][0] else None
def scripts_module(m,secs,off,secname):
 names={}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  b=bytes(m[s["raw"]:min(len(m),s["raw"]+s["rs"])])
  for mt in DLL_RE.finditer(b):names[BASE+s["va"]+mt.start()]=mt.group()[:-1].decode("ascii","replace")
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   if names.get(u64(m,p))!="FunPlus.WorldX.Scripts.dll":continue
   dr=s["va"]+(p-s["raw"]);dp=off(dr)
   if dp is None or dp+0x28>len(m):continue
   cnt=u64(m,dp+8);ptr=u64(m,dp+0x10);pr=ptr-BASE if BASE<=ptr<BASE+0x80000000 else -1;po=off(pr) if pr>=0 else None
   if po is None or not (0<cnt<1000000):continue
   good=total=0
   for j in list(range(min(16,cnt)))+list(range(max(0,cnt-16),cnt)):
    v=u64(m,po+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
    if rv>=0 and secname(rv) in ("il2cpp",".text"):good+=1
    total+=1
   if total and good>=total*.70:return {"count":cnt,"array_off":po,"array_rva":pr}
 raise RuntimeError("SCRIPTS_CODEGEN_MODULE_NOT_VALIDATED")
def method_map(m,sm,funcs,starts):
 lookup={};rows=[];byidx={}
 for j in range(sm["count"]):
  v=u64(m,sm["array_off"]+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1;own=owner(rv,funcs,starts) if rv>=0 else None
  if own is not None:
   lookup.setdefault(own,[]).append(j);byidx[j]=own
  if IDX_START<=j<IDX_END:
   rows.append({"method_index":j,"method_token":hex(0x06000000|(j+1)),"pointer_rva":hex(rv) if rv>=0 else "","owner_rva":hex(own) if own is not None else "","exact_function_start":str(rv==own).lower() if own is not None else "false"})
 return lookup,byidx,rows
def access(op,ins):
 a=getattr(op,"access",0)
 if a==1:return "R"
 if a==2:return "W"
 if a==3:return "RW"
 mn=ins.mnemonic.lower()
 if mn in ("cmp","test","lea","push","bt"):return "R"
 if mn.startswith(("mov","stos")):return "W"
 if mn in ("inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"):return "RW"
 return "?"
def scan_script_fields(m,funcs,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 rows=[];clusters=[];writes=[]
 for st in sorted(lookup):
  if st not in funcs:continue
  en,fo=funcs[st];groups={}
  inds=",".join(map(str,lookup[st]))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in FIELDS:continue
    br=ins.reg_name(me.base);ac=access(op,ins)
    x={"function_rva":hex(st),"scripts_method_indices":inds,"site_rva":hex(ins.address-BASE),"field_offset":hex(me.disp),"base_register":br,"access":ac,"instruction":ins.mnemonic+" "+ins.op_str}
    rows.append(x);groups.setdefault(br,{}).setdefault(me.disp,[]).append(x)
    if ac in ("W","RW") and me.disp in (0x30,0x34,0x38,0x3c,0x40,0x50,0x60,0x64,0x68):writes.append(x)
  for br,gm in groups.items():
   ofs=set(gm)
   wc={o:sum(1 for z in gm.get(o,[]) if z["access"] in ("W","RW")) for o in FIELDS}
   rc={o:sum(1 for z in gm.get(o,[]) if z["access"] in ("R","RW")) for o in FIELDS}
   layout=bool(0x38 in ofs and 0x64 in ofs and (0x40 in ofs or 0x50 in ofs) and (0x68 in ofs or 0x60 in ofs))
   generation=bool(0x30 in ofs and 0x34 in ofs and 0x38 in ofs and (0x40 in ofs or 0x50 in ofs))
   write_core=bool(wc[0x30] or wc[0x34] or wc[0x38])
   candidate=layout or generation or (write_core and (0x40 in ofs or 0x50 in ofs or 0x64 in ofs or 0x68 in ofs))
   if not candidate and not any(wc.values()):continue
   clusters.append({
    "function_rva":hex(st),"scripts_method_indices":inds,"base_register":br,
    "offsets":",".join(hex(x) for x in sorted(ofs)),
    "w30":wc[0x30],"w34":wc[0x34],"w38":wc[0x38],"w3c":wc[0x3c],
    "w40":wc[0x40],"w50":wc[0x50],"w64":wc[0x64],"w68":wc[0x68],
    "r30":rc[0x30],"r34":rc[0x34],"r38":rc[0x38],"r3c":rc[0x3c],
    "layout_signature":str(layout).lower(),"generation_signature":str(generation).lower(),
    "candidate":str(candidate).lower()
   })
 return rows,clusters,writes
def disassemble(m,funcs,selected,lookup,label):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=False;out=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  out.append("\n"+"="*88+"\n"+label+"_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):out.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 return "\n".join(out)+"\n"
def direct_calls(m,secs,off,funcs,starts,targets):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;rows=[]
 by={x:[] for x in targets}
 for s in secs:
  if not(s["flags"]&0x20000000):continue
  lo=s["raw"];hi=min(len(m),lo+s["rs"]);b=m[lo:hi];p=b.find(b"\xe8")
  while p>=0 and p<=len(b)-5:
   rel=struct.unpack_from("<i",b,p+1)[0];site=s["va"]+p;tr=site+5+rel
   if tr in by:
    so=off(site);ins=next(md.disasm(m[so:min(so+15,len(m))],BASE+site,count=1),None) if so is not None else None
    if ins is not None and ins.id==X86_INS_CALL and ins.operands and ins.operands[0].type==X86_OP_IMM and ins.operands[0].imm-BASE==tr:
     st=owner(site,funcs,starts)
     if st is not None:by[tr].append((st,site))
   p=b.find(b"\xe8",p+1)
 for tr,vals in by.items():
  for st,site in vals:rows.append({"target_rva":hex(tr),"caller_rva":hex(st),"call_site_rva":hex(site),"caller_size":funcs[st][0]-st})
 return rows
def static_ptrs(m,secs,method_byidx,funcs):
 local={v for i,v in method_byidx.items() if IDX_START<=i<IDX_END}
 target_set=set(TARGETS)|local
 byva={BASE+x:x for x in target_set};hits=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=u64(m,p)
   if v in byva:
    hits.append((s,p,s["va"]+p-s["raw"],byva[v]))
 rows=[];cells=set()
 for s,p,rv,tr in hits:
  cells.add(rv)
  rows.append({"section":s["name"],"cell_rva":hex(rv),"target_rva":hex(tr),"target_method_indices":",".join(str(i) for i,x in method_byidx.items() if x==tr and IDX_START<=i<IDX_END)})
 windows=[]
 for s,p,rv,tr in hits:
  lo=max(s["raw"],p-0x20);hi=min(len(m),s["raw"]+s["rs"],p+0x28)
  for q in range(lo,hi,8):
   val=u64(m,q);pr=val-BASE if BASE<=val<BASE+0x80000000 else -1
   if pr>=0 and (pr in target_set or pr in funcs):
    windows.append({"section":s["name"],"cell_rva":hex(s["va"]+q-s["raw"]),"value":hex(val),"target_rva":hex(pr),"is_focus_method":str(pr in target_set).lower(),"near_focus_cell":hex(rv)})
 return rows,windows,cells,len(local)
def code_ptr_refs(m,funcs,lookup,cells,off):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;rows=[]
 if not cells:return rows
 for st in sorted(lookup):
  if st not in funcs:continue
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    cell=ins.address+ins.size+op.mem.disp-BASE
    if cell not in cells:continue
    co=off(cell);val=u64(m,co) if co is not None and co+8<=len(m) else 0
    tr=val-BASE if BASE<=val<BASE+0x80000000 else -1
    rows.append({"function_rva":hex(st),"scripts_method_indices":",".join(map(str,lookup[st])),"site_rva":hex(ins.address-BASE),"cell_rva":hex(cell),"cell_qword":hex(val),"target_rva":hex(tr) if tr>=0 else "","instruction":ins.mnemonic+" "+ins.op_str})
 return rows
def store_contexts(m,funcs,lookup,functions):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[];count=0
 for st in sorted(functions):
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));ix={x.address-BASE:i for i,x in enumerate(ins)}
  relevant=[]
  for k,x in enumerate(ins):
   for op in x.operands:
    if op.type==X86_OP_MEM and op.mem.base not in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) and not op.mem.index and op.mem.disp in (0x30,0x34,0x38,0x3c,0x40,0x50,0x64,0x68):
     if access(op,x) in ("W","RW"):relevant.append(k)
  if not relevant:continue
  out.append("\n"+"="*84+"\nSTORE_FUNCTION="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[]))))
  last=-100
  for k in relevant:
   if k-last<4:continue
   out.append("\nSTORE_SITE="+hex(ins[k].address-BASE))
   for i in range(max(0,k-7),min(len(ins),k+5)):
    x=ins[i];out.append((">>" if i==k else "  ")+" %08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
   last=k
  count+=1
 return "\n".join(out)+"\n",count
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=pdata_functions(m,secs,off);sm=scripts_module(m,secs,off,secname);lookup,byidx,method_rows=method_map(m,sm,funcs,starts)
 print("PHASE=MAP FUNCTIONS="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" SCRIPT_OWNERS="+str(len(lookup)),flush=True)
 rows,clusters,writes=scan_script_fields(m,funcs,lookup)
 near={st for idx,st in byidx.items() if NEAR_START<=idx<NEAR_END}
 target_st=set(TARGETS)
 if not target_st.issubset(funcs):raise SystemExit("TARGET_FUNCTION_MISSING")
 cand_st={int(x["function_rva"],16) for x in clusters if x["candidate"]=="true"}
 selected=near|target_st
 if len(selected)>1000:raise SystemExit("NEAR_FUNCTION_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected if x in funcs)
 if codebytes>50000000:raise SystemExit("NEAR_CODE_BYTES_LIMIT="+str(codebytes))
 near_dis=disassemble(m,funcs,selected,lookup,"NEIGHBORHOOD")
 # Store-level context only for methods in the generation neighborhood.
 ctx_functions=near & {int(x["function_rva"],16) for x in writes}
 store_ctx,ctx_count=store_contexts(m,funcs,lookup,ctx_functions)
 xrefs=direct_calls(m,secs,off,funcs,starts,target_st)
 ptrs,ptr_windows,cells,local_count=static_ptrs(m,secs,byidx,funcs)
 code_refs=code_ptr_refs(m,funcs,lookup,cells,off)
 # Keep candidate tables limited to methods with direct writes in the generation neighborhood.
 near_candidates=[x for x in clusters if int(x["function_rva"],16) in near and x["candidate"]=="true"]
 near_writes=[x for x in writes if int(x["function_rva"],16) in near]
 key_methods=[x for x in method_rows if 19530<=int(x["method_index"])<=19600]
 summary=[
  "ANIIMO GA90 DISPATCHER OBJECT LINEAGE AND CONFIG INITIALIZATION (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_UNIQUE_OWNER_FUNCTIONS="+str(len(lookup)),
  "FIELD_OFFSETS="+",".join(hex(x) for x in FIELDS),
  "SCRIPT_FIELD_ACCESS_ROWS="+str(len(rows)),"SCRIPT_FIELD_CLUSTERS="+str(len(clusters)),
  "SCRIPT_RELEVANT_FIELD_WRITES="+str(len(writes)),"NEIGHBORHOOD_METHODS="+str(len(near)),
  "NEIGHBORHOOD_DISASSEMBLY_BYTES="+str(codebytes),"NEIGHBORHOOD_CANDIDATE_CLUSTERS="+str(len(near_candidates)),
  "NEIGHBORHOOD_RELEVANT_WRITES="+str(len(near_writes)),"STORE_CONTEXT_FUNCTIONS="+str(ctx_count),
  "DIRECT_CALL_XREF_ROWS="+str(len(xrefs)),"STATIC_TARGET_POINTER_CELLS="+str(len(ptrs)),
  "STATIC_POINTER_WINDOW_ROWS="+str(len(ptr_windows)),"CODE_REFERENCES_TO_POINTER_CELLS="+str(len(code_refs)),
  "LOCAL_METHOD_POINTER_TARGETS="+str(local_count),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=11","DISPATCH_OBJECT_LINEAGE_TRACE_COMPLETE=True"]
 csvout(out/"01_methods.csv",["method_index","method_token","pointer_rva","owner_rva","exact_function_start"],method_rows)
 csvout(out/"02_field_clusters.csv",["function_rva","scripts_method_indices","base_register","offsets","w30","w34","w38","w3c","w40","w50","w64","w68","r30","r34","r38","r3c","layout_signature","generation_signature","candidate"],clusters)
 csvout(out/"03_field_writes.csv",["function_rva","scripts_method_indices","site_rva","field_offset","base_register","access","instruction"],writes)
 (out/"04_neighborhood_disasm.txt").write_text(near_dis,encoding="utf-8")
 (out/"05_store_contexts.txt").write_text(store_ctx,encoding="utf-8")
 csvout(out/"06_direct_calls.csv",["target_rva","caller_rva","call_site_rva","caller_size"],xrefs)
 csvout(out/"07_static_ptrs.csv",["section","cell_rva","target_rva","target_method_indices"],ptrs)
 csvout(out/"08_ptr_windows.csv",["section","cell_rva","value","target_rva","is_focus_method","near_focus_cell"],ptr_windows)
 csvout(out/"09_code_ptr_refs.csv",["function_rva","scripts_method_indices","site_rva","cell_rva","cell_qword","target_rva","instruction"],code_refs)
 (out/"10_notes.txt").write_text("\n".join([
  "GA90 STATIC ANALYSIS NOTES",
  "The dispatch receiver is passed in RCX and saved in RBX by 0x17A80B0. It reads +0x30 as mode; mode 1 routes to 0x17A82E0 with +0x40 as an argument; other modes route to 0x17A8750 with +0x34 as EDX and +0x38 as XMM2.",
  "The generation callback 0x17A8260 repeats the same mode/+0x34/+0x38 routing.",
  "The candidate initializer 0x17A7A00 writes +0x38=0.5, +0x3c=1, clears +0x40/+0x50, writes +0x64=2, and creates a reference at +0x68. This layout overlap is evidence of a related object shape, not by itself proof that its instance is the dispatcher receiver.",
  "The scan maps the Scripts codegen method table and inspects all Script-owner functions for field offsets. It exports direct E8 callers, static code-pointer cells, adjacent pointer windows, and Script methods with RIP references to those cells.",
  "Static pointer scans and direct calls cannot prove virtual/interface call targets. Absence of a direct call is not proof of absence of a caller.",
  "Same-register field grouping is a heuristic. Constructor, property, callback and receiver identity must be distinguished using dataflow and object-flow evidence.",
  "The integer +0x34 has not been assigned a semantic name. It may be a spatial sampling budget/loop bound; it is not proven to equal visible blade count.",
  "No process memory is accessed. No game or UAB files are modified. Input files are SHA-256 checked before analysis."
 ])+"\n",encoding="utf-8")
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 # Compact, high-signal details are emitted separately for the runner clipboard.
 print("===== KEY METHODS 19530-19600 =====",flush=True)
 for x in key_methods:print(",".join([str(x["method_index"]),x["pointer_rva"],x["owner_rva"]]),flush=True)
 print("===== NEIGHBORHOOD CANDIDATE CLUSTERS =====",flush=True)
 for x in near_candidates:print(",".join([x["function_rva"],x["scripts_method_indices"],x["base_register"],x["offsets"],x["w30"],x["w34"],x["w38"],x["layout_signature"],x["generation_signature"]]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
