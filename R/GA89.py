#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,re,struct
from pathlib import Path
from bisect import bisect_right
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_INS_CALL,X86_OP_IMM

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
WIN_START=19380
WIN_END=19750
FIELDS=(0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x64,0x68)
FOCUS=(0x179cae0,0x179e860,0x179f5b0,0x17a31c0,0x17a33d0,0x17a7a00,0x17a80b0,0x17a8260,0x17a8750,0x17ac5f0,0x17ac7a0,0x17ac900,0x17af510,0x17b2e00,0x17b6710)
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
 lookup={};rows=[]
 for j in range(sm["count"]):
  v=u64(m,sm["array_off"]+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1;own=owner(rv,funcs,starts) if rv>=0 else None
  if own is not None:lookup.setdefault(own,[]).append(j)
  if WIN_START<=j<WIN_END:
   rows.append({"method_index":j,"method_token":hex(0x06000000|(j+1)),"pointer_rva":hex(rv) if rv>=0 else "","owner_rva":hex(own) if own is not None else "","exact_function_start":str(rv==own).lower() if own is not None else "false"})
 return lookup,rows
def access(op,ins,oi):
 a=getattr(op,"access",0)
 if a==1:return "R"
 if a==2:return "W"
 if a==3:return "RW"
 mn=ins.mnemonic.lower()
 if mn in ("cmp","test","lea","push","bt"):return "R"
 if mn.startswith(("mov","stos")):return "W"
 if mn in ("inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"):return "RW"
 return "?"
def scan_fields(m,funcs,lookup,starts_filter=None):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 rows=[];clusters={};writer_funcs=set();writer_rows=[]
 for st in sorted(lookup):
  if st not in funcs:continue
  en,fo=funcs[st];groups={}
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in FIELDS:continue
    br=ins.reg_name(me.base);ac=access(op,ins,oi)
    x={"function_rva":hex(st),"scripts_method_indices":",".join(map(str,lookup[st])),"site_rva":hex(ins.address-BASE),"field_offset":hex(me.disp),"base_register":br,"access":ac,"instruction":ins.mnemonic+" "+ins.op_str}
    rows.append(x);groups.setdefault(br,{}).setdefault(me.disp,[]).append(x)
  for br,gm in groups.items():
   ofs=set(gm);w34=[x for x in gm.get(0x34,[]) if x["access"] in ("W","RW")]
   if w34:
    writer_funcs.add(st);writer_rows.extend(w34)
   if not (0x34 in ofs or (0x38 in ofs and 0x3c in ofs) or (0x30 in ofs and 0x38 in ofs)):continue
   clusters[(st,br)]={"function_rva":hex(st),"scripts_method_indices":",".join(map(str,lookup[st])),"base_register":br,"offsets":",".join(hex(x) for x in sorted(ofs)),"writes_34":len(w34),"has_30":int(0x30 in ofs),"has_34":int(0x34 in ofs),"has_38":int(0x38 in ofs),"has_3c":int(0x3c in ofs),"has_48":int(0x48 in ofs),"has_64":int(0x64 in ofs),"candidate":str(bool(w34 and 0x38 in ofs and (0x30 in ofs or 0x3c in ofs))).lower()}
 return rows,list(clusters.values()),writer_rows,writer_funcs
def direct_xrefs(m,secs,off,funcs,starts,targets):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;by={x:[] for x in targets}
 for s in secs:
  if not(s["flags"]&0x20000000):continue
  lo=s["raw"];hi=min(len(m),lo+s["rs"]);b=m[lo:hi];p=b.find(b"\xE8")
  while p>=0 and p<=len(b)-5:
   rel=struct.unpack_from("<i",b,p+1)[0];site=s["va"]+p;tr=site+5+rel
   if tr in by:
    so=off(site);ins=next(md.disasm(m[so:min(so+15,len(m))],BASE+site,count=1),None) if so is not None else None
    if ins is not None and ins.id==X86_INS_CALL and ins.operands and ins.operands[0].type==X86_OP_IMM and ins.operands[0].imm-BASE==tr:
     st=owner(site,funcs,starts)
     if st is not None:by[tr].append((st,site))
   p=b.find(b"\xE8",p+1)
 rows=[];caller_st=set()
 for tr,ls in by.items():
  for st,site in ls:
   rows.append({"target_rva":hex(tr),"caller_rva":hex(st),"call_site_rva":hex(site),"caller_size":funcs[st][0]-st});caller_st.add(st)
 return rows,caller_st
def disasm_functions(m,funcs,starts,selected,lookup,title):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=False;out=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];out.append("\n"+"="*88+"\n"+title+"_RVA="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):out.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 return "\n".join(out)+"\n"
def caller_context(m,off,funcs,starts,rows):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[];seen=set()
 for x in rows:
  st=int(x["caller_rva"],16);site=int(x["call_site_rva"],16)
  if st in seen or st not in funcs:continue
  seen.add(st);en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));ix=next((i for i,z in enumerate(ins) if z.address-BASE==site),None)
  if ix is None:continue
  out.append("\nCALLER="+hex(st)+" TARGET="+x["target_rva"]+" SITE="+hex(site))
  for i in range(max(0,ix-10),min(len(ins),ix+7)):
   z=ins[i];out.append((">>" if i==ix else "  ")+" %08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return "\n".join(out)+"\n",len(seen)
def riprefs(m,off,secname,funcs,lookup,selected):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;rows=[]
 def astr(o):
  if o is None:return ""
  b=bytes(m[o:min(o+120,len(m))]).split(b"\0",1)[0]
  if len(b)<3 or any(x<32 or x>126 for x in b):return ""
  return b.decode("ascii","replace")
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    rv=ins.address+ins.size+op.mem.disp-BASE;ro=off(rv);q=u64(m,ro) if ro is not None and ro+8<=len(m) else 0
    pr=q-BASE if BASE<=q<BASE+0x80000000 else -1;po=off(pr) if pr>=0 else None
    rows.append({"function_rva":hex(st),"scripts_method_indices":",".join(map(str,lookup.get(st,[]))),"site_rva":hex(ins.address-BASE),"cell_rva":hex(rv),"cell_section":secname(rv),"cell_qword":hex(q),"pointer_rva":hex(pr) if pr>=0 else "","ascii_at_cell":astr(ro),"ascii_at_pointer":astr(po),"instruction":ins.mnemonic+" "+ins.op_str})
 return rows
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=pdata_functions(m,secs,off);sm=scripts_module(m,secs,off,secname);lookup,local_methods=method_map(m,sm,funcs,starts)
 local=set()
 for j in range(WIN_START,min(WIN_END,sm["count"])):
  v=u64(m,sm["array_off"]+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1;st=owner(rv,funcs,starts) if rv>=0 else None
  if st is not None:local.add(st)
 print("PHASE=MAP FUNCTIONS="+str(len(funcs))+" METHODS="+str(sm["count"])+" LOCAL_OWNERS="+str(len(local)),flush=True)
 field_rows,clusters,writer_rows,writers=scan_fields(m,funcs,lookup)
 cand=[x for x in clusters if x["candidate"]=="true"]
 candidate_funcs={int(x["function_rva"],16) for x in cand}
 all_focus=set(FOCUS)|local|writers|candidate_funcs
 if len(all_focus)>5000:raise SystemExit("FOCUS_FUNCTION_LIMIT="+str(len(all_focus)))
 focus_bytes=sum(funcs[x][0]-x for x in all_focus if x in funcs)
 if focus_bytes>100_000_000:raise SystemExit("FOCUS_CODE_BYTES_LIMIT="+str(focus_bytes))
 local_dis=disasm_functions(m,funcs,starts,local,lookup,"LOCAL")
 writer_dis=disasm_functions(m,funcs,starts,writers,lookup,"PLUS34_WRITER")
 # Direct calls are checked for the focus list, local window and all candidate writer functions.
 targets=sorted(all_focus)
 xrefs,callers=direct_xrefs(m,secs,off,funcs,starts,targets)
 ctx,ctx_count=caller_context(m,off,funcs,starts,xrefs)
 rips=riprefs(m,off,secname,funcs,lookup,all_focus)
 local_fields=[x for x in field_rows if int(x["function_rva"],16) in local]
 writer_fields=[x for x in field_rows if int(x["function_rva"],16) in writers]
 summary=[
  "ANIIMO GA89 LOCAL +0x34 WRITER PROVENANCE AND GENERATION NEIGHBORHOOD (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_UNIQUE_OWNER_FUNCTIONS="+str(len(lookup)),
  "LOCAL_METHOD_WINDOW="+str(WIN_START)+"-"+str(WIN_END),"LOCAL_METHOD_ROWS="+str(len(local_methods)),
  "LOCAL_OWNER_FUNCTIONS="+str(len(local)),"LOCAL_DISASSEMBLY_BYTES="+str(sum(funcs[x][0]-x for x in local)),
  "ALL_PLUS34_WRITER_FUNCTIONS="+str(len(writers)),"ALL_PLUS34_WRITER_ROWS="+str(len(writer_rows)),
  "PLUS34_WRITER_DISASSEMBLY_BYTES="+str(sum(funcs[x][0]-x for x in writers)),
  "CANDIDATE_SIGNATURE_ROWS="+str(len(cand)),"CANDIDATE_SIGNATURE_FUNCTIONS="+str(len(candidate_funcs)),
  "LOCAL_FIELD_ACCESS_ROWS="+str(len(local_fields)),"WRITER_FIELD_ACCESS_ROWS="+str(len(writer_fields)),
  "FOCUS_FUNCTIONS="+str(len(all_focus)),"DIRECT_CALL_XREF_ROWS="+str(len(xrefs)),
  "DIRECT_CALLER_FUNCTIONS="+str(len(callers)),"CALLER_CONTEXT_FUNCTIONS="+str(ctx_count),
  "RIP_REFERENCE_ROWS="+str(len(rips)),"PROCESS_MEMORY_ACCESSED=FALSE",
  "PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE",
  "READ_ONLY=True","REPORT_FILES=11","LOCAL_WRITER_TRACE_COMPLETE=True"]
 csvout(out/"01_local_methods.csv",["method_index","method_token","pointer_rva","owner_rva","exact_function_start"],local_methods)
 csvout(out/"02_local_fields.csv",["function_rva","scripts_method_indices","site_rva","field_offset","base_register","access","instruction"],local_fields)
 (out/"03_local_disasm.txt").write_text(local_dis,encoding="utf-8")
 (out/"04_writer_disasm.txt").write_text(writer_dis,encoding="utf-8")
 csvout(out/"05_candidates.csv",["function_rva","scripts_method_indices","base_register","offsets","writes_34","has_30","has_34","has_38","has_3c","has_48","has_64","candidate"],cand)
 csvout(out/"06_writer_fields.csv",["function_rva","scripts_method_indices","site_rva","field_offset","base_register","access","instruction"],writer_fields)
 csvout(out/"07_direct_callers.csv",["target_rva","caller_rva","call_site_rva","caller_size"],xrefs)
 (out/"08_caller_context.txt").write_text(ctx,encoding="utf-8")
 csvout(out/"09_rip_refs.csv",["function_rva","scripts_method_indices","site_rva","cell_rva","cell_section","cell_qword","pointer_rva","ascii_at_cell","ascii_at_pointer","instruction"],rips)
 (out/"10_notes.txt").write_text("\n".join([
  "GA89 STATIC ANALYSIS NOTES",
  "Local disassembly includes every Scripts method owner in indices 19380-19749, including functions immediately before and after the GA87 generation methods.",
  "All methods that write offset +0x34 are disassembled separately; candidate rows require +0x34 writes and co-access to +0x38 plus +0x30 or +0x3c on the same register base within a function.",
  "Same-register clustering remains a heuristic. Object identity must be proven by dataflow, constructor flow, or confirmed callers; register reuse and multiple objects in one function remain possible.",
  "The target generation dispatcher remains 0x17A80B0 -> 0x17A8750, with receiver +0x34 passed as integer and +0x38 as float.",
  "Direct E8 xrefs are incomplete for virtual/interface dispatch and must not be interpreted as complete caller graphs.",
  "RIP references are raw; no Type-5 strings or old-build token names are inferred.",
  "No process memory is accessed. No game or UAB files are modified."
 ])+"\n",encoding="utf-8")
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
