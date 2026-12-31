#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,re,struct
from pathlib import Path
from bisect import bisect_right
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_INS_CALL

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
FIELDS=(0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x64,0x68)
ANCHORS=(0x30,0x38,0x3c,0x48,0x64)
KNOWN={0x17A7A00:"observed config defaults initializer",0x17A7250:"reads +0x38/+0x3c/+0x64 config fields",0x17A80B0:"generation dispatcher",0x17A8260:"generation callback",0x17A8750:"spatial sampling/generation",0x17A8BB0:"mode-dependent growth factor accessor"}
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
 starts=sorted(funcs)
 return funcs,starts
def owner(rva,funcs,starts):
 i=bisect_right(starts,rva)-1
 if i<0:return None
 st=starts[i]
 return st if st<=rva<funcs[st][0] else None
def scripts_module(m,secs,off,secname):
 names={}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  block=bytes(m[s["raw"]:min(len(m),s["raw"]+s["rs"])])
  for mt in DLL_RE.finditer(block):names[BASE+s["va"]+mt.start()]=mt.group()[:-1].decode("ascii","replace")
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
   if total and good>=total*.70:return {"count":cnt,"array_off":po,"array_rva":pr,"descriptor_rva":dr,"sample_exec":str(good)+"/"+str(total)}
 raise RuntimeError("SCRIPTS_CODEGEN_MODULE_NOT_VALIDATED")
def access_name(op,ins,oi):
 a=getattr(op,"access",0)
 if a==1:return "R"
 if a==2:return "W"
 if a==3:return "RW"
 if oi!=0 and ins.mnemonic.lower() in ("cmp","test","lea"):return "R"
 mn=ins.mnemonic.lower()
 if mn in ("cmp","test","lea","push","bt"):return "R"
 if mn.startswith(("mov","stos","xchg")) or mn in ("inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"):
  return "W" if mn.startswith(("mov","stos")) else "RW"
 return "?"
def method_map(m,sm,funcs,starts):
 lookup={};rows=[]
 for j in range(sm["count"]):
  v=u64(m,sm["array_off"]+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1;own=owner(rv,funcs,starts) if rv>=0 else None
  if own is not None:lookup.setdefault(own,[]).append(j)
  rows.append({"method_index":j,"method_token":hex(0x06000000|(j+1)),"pointer_rva":hex(rv) if rv>=0 else "","owner_rva":hex(own) if own is not None else "","exact_function_start":str(rv==own).lower() if own is not None else "false"})
 return lookup,rows
def candidate_relation(ofs):
 return ((0x30 in ofs and 0x34 in ofs and 0x38 in ofs) or
         (0x34 in ofs and 0x38 in ofs and 0x3c in ofs) or
         (0x34 in ofs and 0x38 in ofs and 0x64 in ofs) or
         (0x34 in ofs and 0x3c in ofs and 0x48 in ofs))
def related_relation(ofs):
 return ((0x38 in ofs and 0x3c in ofs) or
         (0x38 in ofs and 0x64 in ofs) or
         (0x30 in ofs and 0x38 in ofs))
def scan_methods(m,funcs,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 rows=[];clusters=[];writers=[];candidate_st=set();related_st=set();events={}
 starts=sorted(lookup)
 total_ins=0
 for st in starts:
  if st not in funcs:continue
  en,fo=funcs[st];bybase={};local=[];inds=",".join(str(x) for x in lookup.get(st,[]))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   total_ins+=1
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in FIELDS:continue
    base=ins.reg_name(me.base);acc=access_name(op,ins,oi)
    r={"function_rva":hex(st),"scripts_method_indices":inds,"site_rva":hex(ins.address-BASE),"field_offset":hex(me.disp),"base_register":base,"access":acc,"instruction":ins.mnemonic+" "+ins.op_str}
    rows.append(r);local.append(r);bybase.setdefault(base,{}).setdefault(me.disp,[]).append(r)
  for base,fieldmap in bybase.items():
   ofs=set(fieldmap);w34=[x for x in fieldmap.get(0x34,[]) if x["access"] in ("W","RW")]
   if 0x34 not in ofs and not related_relation(ofs):continue
   names=",".join(hex(x) for x in sorted(ofs))
   is_candidate=candidate_relation(ofs);is_related=related_relation(ofs)
   clusters.append({"function_rva":hex(st),"scripts_method_indices":inds,"base_register":base,"offsets":names,"offset_count":len(ofs),"has_34":str(0x34 in ofs).lower(),"writes_34":len(w34),"candidate_signature":str(is_candidate).lower(),"related_signature":str(is_related).lower()})
   if w34:
    candidate_st.add(st)
    for x in w34:writers.append(x)
   if is_candidate:candidate_st.add(st)
   if is_related:related_st.add(st)
   if w34 or is_candidate or is_related:
    events.setdefault(st,[]).extend(local)
 for st in events:
  events[st]=sorted({(x["site_rva"],x["field_offset"],x["base_register"]):x for x in events[st]}.values(),key=lambda x:int(x["site_rva"],16))
 return rows,clusters,writers,candidate_st,related_st,events,total_ins
def contexts(m,funcs,starts,lookup,events,limit=450):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[];count=0
 for st in sorted(events):
  if count>=limit:break
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  ix={x.address-BASE:i for i,x in enumerate(ins)}
  out.append("\n"+"="*72+"\nFUNCTION="+hex(st)+" METHODS="+",".join(map(str,lookup.get(st,[])))+" SIZE="+str(en-st))
  for ev in events[st]:
   site=int(ev["site_rva"],16);k=ix.get(site)
   if k is None:continue
   out.append("\nFIELD="+ev["field_offset"]+" BASE="+ev["base_register"]+" ACCESS="+ev["access"]+" SITE="+hex(site))
   for i in range(max(0,k-5),min(len(ins),k+6)):
    x=ins[i];out.append((">>" if i==k else "  ")+" %08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
  count+=1
 return "\n".join(out)+"\n",count
def direct_xrefs(m,secs,off,funcs,starts,target_rvas):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;sites={x:[] for x in target_rvas}
 for s in secs:
  if not(s["flags"]&0x20000000):continue
  lo=s["raw"];hi=min(len(m),lo+s["rs"]);block=m[lo:hi];p=block.find(b"\xE8")
  while p>=0 and p<=len(block)-5:
   rel=struct.unpack_from("<i",block,p+1)[0];site=s["va"]+p;tr=site+5+rel
   if tr in sites:
    so=off(site);ins=next(md.disasm(m[so:min(so+15,len(m))],BASE+site,count=1),None) if so is not None else None
    if ins is not None and ins.id==X86_INS_CALL and ins.operands and ins.operands[0].type==X86_OP_IMM and ins.operands[0].imm-BASE==tr:sites[tr].append(site)
   p=block.find(b"\xE8",p+1)
 rows=[];owners=set()
 for tr,ss in sites.items():
  for site in ss:
   st=owner(site,funcs,starts)
   if st is not None:
    rows.append({"target_rva":hex(tr),"caller_rva":hex(st),"call_site_rva":hex(site),"caller_size":funcs[st][0]-st});owners.add(st)
 return rows,owners
def pointer_cells(m,secs,target_rvas):
 byva={BASE+x:x for x in target_rvas};rows=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=u64(m,p)
   if v in byva:rows.append({"section":s["name"],"cell_rva":hex(s["va"]+p-s["raw"]),"target_rva":hex(byva[v])})
 return rows
def riprefs(m,off,secname,funcs,lookup,selected):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;rows=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st];inds=",".join(str(x) for x in lookup.get(st,[]))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    rv=ins.address+ins.size+op.mem.disp-BASE;ro=off(rv);q=u64(m,ro) if ro is not None and ro+8<=len(m) else 0
    pr=q-BASE if BASE<=q<BASE+0x80000000 else -1;po=off(pr) if pr>=0 else None
    def astr(o):
     if o is None:return ""
     b=bytes(m[o:min(o+120,len(m))]).split(b"\0",1)[0]
     if len(b)<3 or any(x<32 or x>126 for x in b):return ""
     return b.decode("ascii","replace")
    rows.append({"function_rva":hex(st),"scripts_method_indices":inds,"site_rva":hex(ins.address-BASE),"cell_rva":hex(rv),"cell_section":secname(rv),"cell_qword":hex(q),"pointer_rva":hex(pr) if pr>=0 else "","ascii_at_cell":astr(ro),"ascii_at_pointer":astr(po),"instruction":ins.mnemonic+" "+ins.op_str})
 return rows
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=pdata_functions(m,secs,off);sm=scripts_module(m,secs,off,secname)
 lookup,method_rows=method_map(m,sm,funcs,starts)
 print("PHASE=MAP FUNCTIONS="+str(len(funcs))+" SCRIPTS_METHODS="+str(sm["count"])+" SCRIPT_OWNERS="+str(len(lookup)),flush=True)
 rows,clusters,writers,candidate_st,related_st,events,total_ins=scan_methods(m,funcs,lookup)
 anchors=set(KNOWN)
 selected=candidate_st|related_st|anchors
 if len(selected)>5000:raise SystemExit("SELECTED_FUNCTION_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected if x in funcs)
 if codebytes>100000000:raise SystemExit("SELECTED_CODE_BYTES_LIMIT="+str(codebytes))
 context,ctx_count=contexts(m,funcs,starts,lookup,events)
 all_targets=sorted(candidate_st|anchors)
 xrefs,caller_owners=direct_xrefs(m,secs,off,funcs,starts,all_targets)
 ptrs=pointer_cells(m,secs,all_targets)
 rips=riprefs(m,off,secname,funcs,lookup,selected)
 crows=[x for x in clusters if x["candidate_signature"]=="true"]
 rrows=[x for x in clusters if x["related_signature"]=="true"]
 summary=[
  "ANIIMO GA88 GLOBAL SCRIPTS FIELD +0x34 WRITER AND CONFIG SIGNATURE TRACE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_UNIQUE_OWNER_FUNCTIONS="+str(len(lookup)),
  "SCRIPTS_INSTRUCTIONS_SCANNED="+str(total_ins),"FIELD_OFFSETS="+",".join(hex(x) for x in FIELDS),
  "FIELD_ACCESS_ROWS="+str(len(rows)),"FIELD_CLUSTER_ROWS="+str(len(clusters)),
  "PLUS34_WRITER_ROWS="+str(len(writers)),"PLUS34_WRITER_FUNCTIONS="+str(len(set(x["function_rva"] for x in writers))),
  "CANDIDATE_SIGNATURE_ROWS="+str(len(crows)),"CANDIDATE_SIGNATURE_FUNCTIONS="+str(len(candidate_st)),
  "RELATED_CONFIG_SIGNATURE_ROWS="+str(len(rrows)),"RELATED_CONFIG_FUNCTIONS="+str(len(related_st)),
  "CONTEXT_FUNCTIONS="+str(ctx_count),"DIRECT_CALL_XREF_ROWS="+str(len(xrefs)),
  "STATIC_FUNCTION_POINTER_ROWS="+str(len(ptrs)),"RIP_REFERENCE_ROWS="+str(len(rips)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE",
  "UAB_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=10","GLOBAL_FIELD34_TRACE_COMPLETE=True"]
 csvout(out/"01_methods.csv",["method_index","method_token","pointer_rva","owner_rva","exact_function_start"],method_rows)
 csvout(out/"02_field_clusters.csv",["function_rva","scripts_method_indices","base_register","offsets","offset_count","has_34","writes_34","candidate_signature","related_signature"],clusters)
 csvout(out/"03_34_writers.csv",["function_rva","scripts_method_indices","site_rva","field_offset","base_register","access","instruction"],writers)
 csvout(out/"04_candidates.csv",["function_rva","scripts_method_indices","base_register","offsets","offset_count","has_34","writes_34","candidate_signature","related_signature"],crows)
 csvout(out/"05_related.csv",["function_rva","scripts_method_indices","base_register","offsets","offset_count","has_34","writes_34","candidate_signature","related_signature"],rrows)
 (out/"06_context.txt").write_text(context,encoding="utf-8")
 csvout(out/"07_direct_callers.csv",["target_rva","caller_rva","call_site_rva","caller_size"],xrefs)
 csvout(out/"08_pointer_cells.csv",["section","cell_rva","target_rva"],ptrs)
 csvout(out/"09_rip_refs.csv",["function_rva","scripts_method_indices","site_rva","cell_rva","cell_section","cell_qword","pointer_rva","ascii_at_cell","ascii_at_pointer","instruction"],rips)
 (out/"10_notes.txt").write_text("\n".join([
  "GA88 STATIC ANALYSIS NOTES",
  "The scan covers all functions mapped from the current Scripts codegen module, not only the GA87 method window.",
  "The known generation dispatcher reads receiver +0x34 as an integer and +0x38 as a float; +0x30 selects the mode.",
  "The defaults initializer writes +0x38=0.5, +0x3c=1, +0x64=2. The related method reads those fields in grid processing.",
  "Clusters group memory operands by function and base register only. This is a candidate-generation heuristic, not proof of object identity.",
  "All +0x34 writes are listed separately. A writer is only a strong match when it also accesses the observed config signature on the same base register.",
  "Direct E8 references and static pointer cells do not prove virtual/interface dispatch targets.",
  "RIP-relative data references remain raw; no Type-5 token names are inferred from older builds.",
  "No process memory is accessed and no game/UAB files are modified."
 ])+"\n",encoding="utf-8")
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
