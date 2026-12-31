#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,re,struct,os
from pathlib import Path
from bisect import bisect_right
from concurrent.futures import ProcessPoolExecutor
import multiprocessing as mp
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_AC_WRITE
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_INS_CALL

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
TARGETS={
 0x17A7A00:"FoliageVoxel object defaults initializer",
 0x17A80B0:"FoliageVoxel generation dispatcher",
 0x17A8260:"FoliageVoxel generation callback",
 0x17A82E0:"FoliageVoxel voxel data builder",
 0x17A8750:"FoliageVoxel voxel sampling and generation",
 0x17A8C10:"FoliageVoxel grow dispatcher",
 0x17A8D70:"FoliageVoxel grow fallback",
 0x17A9120:"FoliageVoxel GrowDensity",
 0x17A93A0:"FoliageVoxel GrowDensity alternate"
}
FIELD_OFFSETS=(0x30,0x34,0x38,0x48,0x5C,0x64)
FIELD_NAMES={0x30:"result_or_mode",0x34:"integer_sampling_limit",0x38:"sampling_float",0x48:"growth_float",0x5C:"sample_distance_accumulator",0x64:"initializer_constant"}
DLL_RE=re.compile(rb"[\x20-\x7e]{3,160}?\.dll\x00",re.I)
_WMAP=None
_WFILE=None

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
def static_pointers(m,secs,targets):
 rows=[]
 target_by_va={BASE+r:r for r in targets}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=u64(m,p)
   if v in target_by_va:
    rv=target_by_va[v]
    rows.append({"section":s["name"],"cell_rva":hex(s["va"]+p-s["raw"]),
     "target_rva":hex(rv),"target_label":targets[rv]})
 return rows
def direct_callers(m,secs,off,funcs,starts):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 sites={x:[] for x in TARGETS}
 for s in secs:
  if not (s["flags"]&0x20000000):continue
  lo=s["raw"];hi=min(len(m),lo+s["rs"]);block=m[lo:hi]
  p=block.find(b"\xE8")
  while p>=0 and p<=len(block)-5:
   rel=struct.unpack_from("<i",block,p+1)[0];site=s["va"]+p;tr=site+5+rel
   if tr in sites:
    so=off(site);ins=next(md.disasm(m[so:min(so+15,len(m))],BASE+site,count=1),None) if so is not None else None
    if ins is not None and ins.id==X86_INS_CALL and ins.operands and ins.operands[0].type==X86_OP_IMM and ins.operands[0].imm-BASE==tr:
     sites[tr].append(site)
   p=block.find(b"\xE8",p+1)
 rows=[];owners=set()
 for tr,ss in sites.items():
  for site in ss:
   st=owner(site,funcs,starts)
   if st is None:continue
   rows.append({"target_rva":hex(tr),"target_label":TARGETS[tr],"caller_rva":hex(st),
    "call_site_rva":hex(site),"caller_size":funcs[st][0]-st})
   owners.add(st)
 return rows,owners
def init_worker(path):
 global _WMAP,_WFILE
 _WFILE=open(path,"rb")
 _WMAP=mmap.mmap(_WFILE.fileno(),0,access=mmap.ACCESS_READ)
def is_write(ins,oi,op):
 if getattr(op,"access",0)&CS_AC_WRITE:return True
 if oi!=0:return False
 mn=ins.mnemonic.lower()
 if mn in ("cmp","test","lea","push","bt","prefetchnta","prefetcht0","prefetcht1","prefetcht2"):return False
 return mn.startswith(("mov","stos","xchg")) or mn in (
  "inc","dec","add","sub","and","or","xor","shl","shr","sar","sal","rol","ror",
  "neg","not","imul","bts","btr","btc","cmpxchg","xadd")
def scan_chunk(items):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 rows=[]
 for st,fo,size in items:
  for ins in md.disasm(_WMAP[fo:fo+size],BASE+st):
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM or not is_write(ins,oi,op):continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in FIELD_OFFSETS:continue
    rows.append({"function_rva":hex(st),"site_rva":hex(ins.address-BASE),
     "field_offset":hex(me.disp),"field_name":FIELD_NAMES[me.disp],
     "base_register":ins.reg_name(me.base),"mnemonic":ins.mnemonic,
     "operand_access":getattr(op,"access",0),"instruction":ins.mnemonic+" "+ins.op_str})
    if len(rows)>250000:raise RuntimeError("FIELD_WRITE_ROW_LIMIT")
 return rows
def disassemble_targets(m,off,funcs,starts,caller_rows):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 text=[];seen=set()
 for rv,label in TARGETS.items():
  st=owner(rv,funcs,starts)
  if st is None or st in seen:continue
  seen.add(st);en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  text.append("\n"+"="*88+"\nTARGET_RVA="+hex(rv)+" OWNER_RVA="+hex(st)+" LABEL="+label+" SIZE="+str(en-st))
  for x in ins:text.append("%08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
 contexts=[];limit=250
 for row in caller_rows[:limit]:
  st=int(row["caller_rva"],16);site=int(row["call_site_rva"],16)
  if st not in funcs:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st))
  k=next((i for i,x in enumerate(ins) if x.address-BASE==site),None)
  if k is None:continue
  contexts.append("\nCALLER="+hex(st)+" TARGET="+row["target_rva"]+" SITE="+hex(site))
  for i in range(max(0,k-16),min(len(ins),k+7)):
   x=ins[i];mark=">>" if i==k else "  "
   contexts.append(mark+" %08X %-8s %s"%(x.address-BASE,x.mnemonic,x.op_str))
 return "\n".join(text)+"\n","\n".join(contexts)+"\n"
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=7)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=pdata_functions(m,secs,off)
 print("PHASE=PE_FUNCTION_MAP FUNCTIONS="+str(len(funcs)),flush=True)
 sm=scripts_module(m,secs,off,secname)
 method_rows=[];method_lookup={}
 for j in range(sm["count"]):
  v=u64(m,sm["array_off"]+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
  if rv<0:continue
  st=owner(rv,funcs,starts)
  method_rows.append({"method_index":j,"method_token":hex(0x06000000|(j+1)),
   "pointer_rva":hex(rv),"owner_rva":hex(st) if st is not None else "",
   "exact_function_start":str(st==rv).lower() if st is not None else "false"})
  if st is not None:method_lookup.setdefault(st,[]).append(j)
 target_methods=[]
 for rv,label in TARGETS.items():
  target_methods.append({"target_rva":hex(rv),"target_label":label,
   "script_method_indices":",".join(str(x) for x in method_lookup.get(rv,[])),
   "script_method_tokens":",".join(hex(0x06000000|(x+1)) for x in method_lookup.get(rv,[]))})
 print("PHASE=CALL_XREF_SCAN",flush=True)
 caller_rows,caller_owners=direct_callers(m,secs,off,funcs,starts)
 pointer_rows=static_pointers(m,secs,TARGETS)
 print("PHASE=FULL_FIELD_WRITE_SCAN WORKERS="+str(max(1,min(16,a.workers)))+" FUNCTIONS="+str(len(funcs)),flush=True)
 items=[(st,fo,en-st) for st,(en,fo) in funcs.items()]
 items.sort()
 workers=max(1,min(16,a.workers,os.cpu_count() or 1))
 chunks_n=workers*3
 chunk_size=(len(items)+chunks_n-1)//chunks_n
 chunks=[items[i:i+chunk_size] for i in range(0,len(items),chunk_size)]
 field_rows=[]
 if workers==1:
  init_worker(str(dll))
  for ch in chunks:field_rows.extend(scan_chunk(ch))
 else:
  ctx=mp.get_context("spawn")
  with ProcessPoolExecutor(max_workers=workers,mp_context=ctx,initializer=init_worker,initargs=(str(dll),)) as pool:
   for part in pool.map(scan_chunk,chunks,chunksize=1):field_rows.extend(part)
 field_rows.sort(key=lambda x:(int(x["field_offset"],16),int(x["function_rva"],16),int(x["site_rva"],16)))
 print("PHASE=FIELD_WRITE_SCAN_DONE ROWS="+str(len(field_rows)),flush=True)
 method_neigh=[];seen_neigh=set()
 for tm in target_methods:
  inds=[int(x) for x in tm["script_method_indices"].split(",") if x]
  for idx in inds:
   for j in range(max(0,idx-12),min(sm["count"],idx+13)):
    if j in seen_neigh:continue
    seen_neigh.add(j);v=u64(m,sm["array_off"]+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
    st=owner(rv,funcs,starts) if rv>=0 else None
    method_neigh.append({"target_rva":tm["target_rva"],"target_label":tm["target_label"],
     "method_index":j,"method_token":hex(0x06000000|(j+1)),
     "pointer_rva":hex(rv) if rv>=0 else "","owner_rva":hex(st) if st is not None else "",
     "pointer_offset_in_owner":hex(rv-st) if st is not None else "",
     "exact_function_start":str(rv==st).lower() if st is not None else "false"})
 for row in field_rows:
  st=int(row["function_rva"],16);inds=method_lookup.get(st,[])
  row["scripts_method_indices"]=",".join(str(x) for x in inds)
  row["scripts_method_tokens"]=",".join(hex(0x06000000|(x+1)) for x in inds)
 summary_rows=[]
 for offv in FIELD_OFFSETS:
  rr=[x for x in field_rows if int(x["field_offset"],16)==offv]
  mapped=[x for x in rr if x["scripts_method_indices"]]
  summary_rows.append({"field_offset":hex(offv),"field_name":FIELD_NAMES[offv],
   "write_rows":len(rr),"unique_functions":len(set(x["function_rva"] for x in rr)),
   "scripts_mapped_rows":len(mapped),
   "scripts_mapped_functions":len(set(x["function_rva"] for x in mapped))})
 target_disasm,caller_context=disassemble_targets(m,off,funcs,starts,caller_rows)
 csvout(out/"01_target_methods.csv",["target_rva","target_label","script_method_indices","script_method_tokens"],target_methods)
 csvout(out/"02_direct_callers.csv",["target_rva","target_label","caller_rva","call_site_rva","caller_size"],caller_rows)
 csvout(out/"03_static_function_pointers.csv",["section","cell_rva","target_rva","target_label"],pointer_rows)
 csvout(out/"04_field_writers.csv",["function_rva","scripts_method_indices","scripts_method_tokens","site_rva","field_offset","field_name","base_register","mnemonic","operand_access","instruction"],field_rows)
 csvout(out/"05_field_writer_summary.csv",["field_offset","field_name","write_rows","unique_functions","scripts_mapped_rows","scripts_mapped_functions"],summary_rows)
 (out/"06_target_disasm.txt").write_text(target_disasm,encoding="utf-8")
 (out/"07_caller_context.txt").write_text(caller_context,encoding="utf-8")
 csvout(out/"08_script_method_neighbors.csv",["target_rva","target_label","method_index","method_token","pointer_rva","owner_rva","pointer_offset_in_owner","exact_function_start"],method_neigh)
 summary=[
  "ANIIMO GA84 FOLIAGE GENERATION ARGUMENT AND FIELD WRITER TRACE (STATIC READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),
  "SCRIPTS_METHOD_COUNT="+str(sm["count"]),
  "TARGET_METHOD_ROWS="+str(sum(1 for x in target_methods if x["script_method_indices"])),
  "DIRECT_CALL_XREF_ROWS="+str(len(caller_rows)),
  "DIRECT_CALLER_FUNCTIONS="+str(len(caller_owners)),
  "STATIC_FUNCTION_POINTER_ROWS="+str(len(pointer_rows)),
  "FULL_FIELD_SCAN_FUNCTIONS="+str(len(funcs)),
  "FULL_FIELD_SCAN_WORKERS="+str(workers),
  "FIELD_OFFSETS_SCANNED="+",".join(hex(x) for x in FIELD_OFFSETS),
  "FIELD_WRITE_ROWS="+str(len(field_rows)),
  "FIELD_WRITE_FUNCTIONS="+str(len(set(x["function_rva"] for x in field_rows))),
  "SCRIPTS_MAPPED_FIELD_WRITE_ROWS="+str(sum(1 for x in field_rows if x["scripts_method_indices"])),
  "METHOD_NEIGHBOR_ROWS="+str(len(method_neigh)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
  "REPORT_FILES=10","FULL_FIELD_SCAN_COMPLETE=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"09_notes.txt").write_text("\n".join([
  "GA84 STATIC ANALYSIS NOTES",
  "GameAssembly.dll and global-metadata.dat are opened read-only and checked against fixed SHA256 values before analysis.",
  "The full .pdata function map is disassembled to find writes to selected object offsets. No game process is opened, queried, or modified.",
  "Field offsets are structural observations only; names such as integer_sampling_limit and growth_float are hypotheses based on how the known target methods consume those offsets.",
  "A field writer with the same displacement is not automatically a writer for the FoliageVoxel object. Validate candidates by caller context, Scripts.dll method table neighborhood, and object provenance.",
  "Direct E8 call sites are byte-searched then validated with Capstone. Virtual/interface calls may not appear in the direct caller table; static function-pointer cells are reported separately.",
  "Type-5 metadata tokens are not decoded or decrypted. Method tokens are derived from validated IL2CPP method pointer table indices only.",
  "The target method disassembly and caller context show register setup near direct calls, not complete interprocedural data-flow proof.",
  "No original game file, metadata file, UAB bundle, texture, asset, or process memory is modified.",
  "No vegetation parameter or asset is recommended for modification until a field writer is tied to generated particle buffers and visible grass instances."
 ])+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 m.close();f.close()
if __name__=="__main__":
 mp.freeze_support()
 main()
