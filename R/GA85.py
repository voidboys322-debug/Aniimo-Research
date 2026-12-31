#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,re,struct
from pathlib import Path
from bisect import bisect_right
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_INS_CALL

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
WIN_START=19480
WIN_END=19640
FIELDS=(0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x5c,0x60,0x64,0x68)
FIELD_LABELS={0x30:"field_30",0x34:"field_34",0x38:"field_38",0x3c:"field_3c",
 0x40:"field_40",0x48:"field_48",0x50:"field_50",0x5c:"field_5c",
 0x60:"field_60",0x64:"field_64",0x68:"field_68"}
TARGETS={
 0x17A31C0:"candidate writer near FoliageVoxel method range",
 0x17A33D0:"candidate writer near FoliageVoxel method range",
 0x17A5DE0:"FoliageVoxel-adjacent vector transform candidate",
 0x17A5F90:"FoliageVoxel-adjacent object setup candidate",
 0x17A7A00:"FoliageVoxel defaults initializer",
 0x17A80B0:"FoliageVoxel generation dispatcher",
 0x17A8260:"FoliageVoxel generation callback",
 0x17A82E0:"FoliageVoxel voxel data builder",
 0x17A8750:"FoliageVoxel voxel sampling and generation",
 0x17A8C10:"FoliageVoxel grow dispatcher",
 0x17A8D70:"FoliageVoxel grow fallback",
 0x17A9120:"FoliageVoxel GrowDensity",
 0x17A93A0:"FoliageVoxel GrowDensity alternate",
 0x17A97A0:"FoliageVoxel-adjacent method candidate",
 0x17A98F0:"FoliageVoxel-adjacent large method candidate",
 0x17AA360:"FoliageVoxel-adjacent method candidate",
 0x17AC5F0:"FoliageVoxel-adjacent initializer candidate",
 0x17AC7A0:"FoliageVoxel-adjacent method candidate",
 0x17AC900:"FoliageVoxel-adjacent method candidate",
 0x17AD6B0:"FoliageVoxel-adjacent method candidate",
 0x17AF510:"FoliageVoxel-adjacent method candidate"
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
  secs.append({"name":bytes(m[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "va":u32(m,o+12),"vs":u32(m,o+8),"rs":u32(m,o+16),"raw":u32(m,o+20),"flags":u32(m,o+36)})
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
 funcs={};limit=min(len(m),pd["raw"]+pd["rs"])
 execs=[s for s in secs if s["flags"]&0x20000000]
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
  for mt in DLL_RE.finditer(block):
   names[BASE+s["va"]+mt.start()]=mt.group()[:-1].decode("ascii","replace")
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   if names.get(u64(m,p))!="FunPlus.WorldX.Scripts.dll":continue
   dr=s["va"]+(p-s["raw"]);dp=off(dr)
   if dp is None or dp+0x28>len(m):continue
   cnt=u64(m,dp+8);ptr=u64(m,dp+0x10)
   pr=ptr-BASE if BASE<=ptr<BASE+0x80000000 else -1
   po=off(pr) if pr>=0 else None
   if po is None or not (0<cnt<1000000):continue
   good=total=0
   for j in list(range(min(16,cnt)))+list(range(max(0,cnt-16),cnt)):
    v=u64(m,po+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
    if rv>=0 and secname(rv) in ("il2cpp",".text"):good+=1
    total+=1
   if total and good>=total*.70:
    return {"count":cnt,"array_off":po,"array_rva":pr,"descriptor_rva":dr,"sample_exec":str(good)+"/"+str(total)}
 raise RuntimeError("SCRIPTS_CODEGEN_MODULE_NOT_VALIDATED")
def access_name(op,ins,oi):
 a=getattr(op,"access",0)
 if a==1:return "R"
 if a==2:return "W"
 if a==3:return "RW"
 if oi!=0:return "R"
 mn=ins.mnemonic.lower()
 if mn in ("cmp","test","lea","push","bt"):return "R"
 if mn.startswith(("mov","stos","xchg")) or mn in ("inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror","neg","not","imul","bts","btr","btc","cmpxchg","xadd"):
  return "W" if mn.startswith(("mov","stos")) else "RW"
 return "?"
def field_accesses_for(m,functions,method_lookup,md):
 rows=[];disasm=[];clusters={}
 for st in sorted(functions):
  en,fo=functions[st];insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
  inds=method_lookup.get(st,[])
  label=",".join(str(x) for x in inds)
  disasm.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" SCRIPTS_METHOD_INDICES="+label+" SIZE="+str(en-st))
  per={}
  for ins in insns:
   disasm.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in FIELDS:continue
    acc=access_name(op,ins,oi);base=ins.reg_name(me.base)
    row={"function_rva":hex(st),"scripts_method_indices":label,
      "scripts_method_tokens":",".join(hex(0x06000000|(x+1)) for x in inds),
      "site_rva":hex(ins.address-BASE),"field_offset":hex(me.disp),
      "field_label":FIELD_LABELS[me.disp],"base_register":base,
      "access":acc,"mnemonic":ins.mnemonic,"instruction":ins.mnemonic+" "+ins.op_str}
    rows.append(row);per.setdefault(base,set()).add(me.disp)
  for base,offsets in per.items():
   if len(offsets)>=2:
    clusters.setdefault((st,base),[]).extend(sorted(offsets))
 cluster_rows=[]
 for (st,base),offs in sorted(clusters.items()):
  inds=method_lookup.get(st,[])
  cluster_rows.append({"function_rva":hex(st),"scripts_method_indices":",".join(str(x) for x in inds),
   "base_register":base,"distinct_offsets":",".join(hex(x) for x in sorted(set(offs))),
   "offset_count":len(set(offs))})
 return rows,cluster_rows,"\n".join(disasm)+"\n"
def direct_xrefs(m,secs,off,funcs,starts,target_rvas):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 sites={x:[] for x in target_rvas}
 for s in secs:
  if not(s["flags"]&0x20000000):continue
  lo=s["raw"];hi=min(len(m),lo+s["rs"]);block=m[lo:hi]
  p=block.find(b"\xE8")
  while p>=0 and p<=len(block)-5:
   rel=struct.unpack_from("<i",block,p+1)[0];site=s["va"]+p;tr=site+5+rel
   if tr in sites:
    so=off(site);ins=next(md.disasm(m[so:min(so+15,len(m))],BASE+site,count=1),None) if so is not None else None
    if ins is not None and ins.id==X86_INS_CALL and ins.operands and ins.operands[0].type==X86_OP_IMM and ins.operands[0].imm-BASE==tr:
     sites[tr].append(site)
   p=block.find(b"\xE8",p+1)
 rows=[];caller_owners=set();ctx=[]
 for tr,ss in sites.items():
  for site in ss:
   st=owner(site,funcs,starts)
   if st is None:continue
   rows.append({"target_rva":hex(tr),"target_label":TARGETS.get(tr,"Scripts window function"),
    "caller_rva":hex(st),"call_site_rva":hex(site),"caller_size":funcs[st][0]-st})
   caller_owners.add(st)
 return rows,caller_owners
def pointer_cells(m,secs,target_rvas):
 byva={BASE+x:x for x in target_rvas};rows=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=u64(m,p)
   if v in byva:
    rv=byva[v];rows.append({"section":s["name"],
      "cell_rva":hex(s["va"]+p-s["raw"]),"target_rva":hex(rv),
      "target_label":TARGETS.get(rv,"Scripts window function")})
 return rows
def caller_contexts(m,off,funcs,starts,caller_rows):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 out=[]
 for row in caller_rows[:300]:
  st=int(row["caller_rva"],16);site=int(row["call_site_rva"],16)
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  k=next((i for i,x in enumerate(ins) if x.address-BASE==site),None)
  if k is None:continue
  out.append("\nCALLER="+hex(st)+" TARGET="+row["target_rva"]+" SITE="+hex(site))
  for i in range(max(0,k-18),min(len(ins),k+10)):
   x=ins[i];mark=">>" if i==k else "  "
   out.append(mark+" %08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
 return "\n".join(out)+"\n"
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=pdata_functions(m,secs,off)
 sm=scripts_module(m,secs,off,secname)
 print("PHASE=PE_AND_SCRIPTS_MAP FUNCTIONS="+str(len(funcs))+" SCRIPTS_METHOD_COUNT="+str(sm["count"]),flush=True)
 method_rows=[];method_lookup={};window_owners=set()
 for j in range(WIN_START,min(WIN_END,sm["count"])):
  v=u64(m,sm["array_off"]+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
  own=owner(rv,funcs,starts) if rv>=0 else None
  if own is not None:
   window_owners.add(own);method_lookup.setdefault(own,[]).append(j)
  method_rows.append({"method_index":j,"method_token":hex(0x06000000|(j+1)),
   "pointer_rva":hex(rv) if rv>=0 else "","owner_rva":hex(own) if own is not None else "",
   "pointer_offset_in_owner":hex(rv-own) if own is not None else "",
   "exact_function_start":str(rv==own).lower() if own is not None else "false"})
 target_rows=[]
 target_owners=set()
 for rv,label in TARGETS.items():
  st=owner(rv,funcs,starts)
  if st is not None:target_owners.add(st)
  target_rows.append({"target_rva":hex(rv),"target_label":label,
   "owner_rva":hex(st) if st is not None else "",
   "scripts_method_indices":",".join(str(x) for x in method_lookup.get(st,[])) if st is not None else "",
   "scripts_method_tokens":",".join(hex(0x06000000|(x+1)) for x in method_lookup.get(st,[])) if st is not None else "",
   "exact_function_start":str(st==rv).lower() if st is not None else "false"})
 selected=set(window_owners)|target_owners
 if len(selected)>260:raise SystemExit("SELECTED_FUNCTION_LIMIT="+str(len(selected)))
 byte_count=sum(funcs[x][0]-x for x in selected)
 if byte_count>64000000:raise SystemExit("SELECTED_CODE_BYTES_LIMIT="+str(byte_count))
 print("PHASE=METHOD_WINDOW_DISASSEMBLY UNIQUE_OWNERS="+str(len(selected))+" CODE_BYTES="+str(byte_count),flush=True)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 selected_funcs={st:funcs[st] for st in selected}
 field_rows,cluster_rows,window_disasm=field_accesses_for(m,selected_funcs,method_lookup,md)
 print("PHASE=FIELD_ACCESS_MAP ROWS="+str(len(field_rows)),flush=True)
 xrefs,caller_owners=direct_xrefs(m,secs,off,funcs,starts,TARGETS)
 pointer_rows=pointer_cells(m,secs,TARGETS)
 contexts=caller_contexts(m,off,funcs,starts,xrefs)
 caller_disasm=[]
 for st in sorted(caller_owners-selected):
  en,fo=funcs[st]
  caller_disasm.append("\n"+"="*88+"\nCALLER_FUNCTION_RVA="+hex(st)+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   caller_disasm.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 summary=[
  "ANIIMO GA85 FOLIAGE OBJECT PROVENANCE AND METHOD WINDOW TRACE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "METHOD_WINDOW_START="+str(WIN_START),"METHOD_WINDOW_END="+str(WIN_END),
  "METHOD_WINDOW_ROWS="+str(len(method_rows)),
  "METHOD_WINDOW_UNIQUE_OWNERS="+str(len(window_owners)),
  "TARGET_ROWS="+str(len(target_rows)),
  "TARGETS_FOUND="+str(sum(1 for x in target_rows if x["owner_rva"])),
  "DIRECT_CALL_XREF_ROWS="+str(len(xrefs)),
  "DIRECT_CALLER_FUNCTIONS="+str(len(caller_owners)),
  "STATIC_FUNCTION_POINTER_ROWS="+str(len(pointer_rows)),
  "SELECTED_DISASSEMBLED_FUNCTIONS="+str(len(selected)),
  "FIELD_OFFSETS="+",".join(hex(x) for x in FIELDS),
  "FIELD_ACCESS_ROWS="+str(len(field_rows)),
  "FIELD_ACCESS_FUNCTIONS="+str(len(set(x["function_rva"] for x in field_rows))),
  "FUNCTION_BASE_MULTI_OFFSET_CLUSTERS="+str(len(cluster_rows)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=11","METHOD_WINDOW_TRACE_COMPLETE=True"]
 csvout(out/"01_method_window.csv",["method_index","method_token","pointer_rva","owner_rva","pointer_offset_in_owner","exact_function_start"],method_rows)
 csvout(out/"02_target_methods.csv",["target_rva","target_label","owner_rva","scripts_method_indices","scripts_method_tokens","exact_function_start"],target_rows)
 csvout(out/"03_direct_callers.csv",["target_rva","target_label","caller_rva","call_site_rva","caller_size"],xrefs)
 csvout(out/"04_static_function_pointers.csv",["section","cell_rva","target_rva","target_label"],pointer_rows)
 csvout(out/"05_field_accesses.csv",["function_rva","scripts_method_indices","scripts_method_tokens","site_rva","field_offset","field_label","base_register","access","mnemonic","instruction"],field_rows)
 csvout(out/"06_field_clusters.csv",["function_rva","scripts_method_indices","base_register","distinct_offsets","offset_count"],cluster_rows)
 (out/"07_method_window_disasm.txt").write_text(window_disasm,encoding="utf-8")
 (out/"08_caller_context.txt").write_text(contexts,encoding="utf-8")
 (out/"09_outside_caller_disasm.txt").write_text("\n".join(caller_disasm)+"\n",encoding="utf-8")
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"10_notes.txt").write_text("\n".join([
  "GA85 STATIC ANALYSIS NOTES",
  "The scan reads only GameAssembly.dll and global-metadata.dat, validates fixed SHA256 values, and performs no process-memory access.",
  "The Script method-pointer window is expanded to indices 19480-19639 to inspect methods preceding and following the FoliageVoxel cluster.",
  "Field offsets are compared across methods as structural clues only. Equal offsets do not establish equal object types.",
  "The two GA84 candidates at RVAs 0x17A31C0 and 0x17A33D0 are explicitly included so their callers and neighboring field operations can be compared with FoliageVoxel methods.",
  "Direct E8 references are validated by Capstone. Virtual/interface dispatch and reflection-based calls may not appear in the direct caller table.",
  "Static .data/.rdata function-pointer cells are listed separately and are not treated as proof of active callers.",
  "The access grouping is per base register within each function. Register reuse can refer to different objects at different points; inspect instruction order and caller context.",
  "No encrypted metadata strings are decoded. Method tokens are calculated from validated method-table indices.",
  "No game files, UAB bundles, textures, assets, or process memory are modified. No change is proposed before the FoliageVoxel object can be linked to generated buffers and visible grass instances."
 ])+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
