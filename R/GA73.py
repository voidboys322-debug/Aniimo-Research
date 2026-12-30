#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,struct
from pathlib import Path
from bisect import bisect_right
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_INS_CALL
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
MODULE="FunPlus.WorldX.XRender.Runtime.dll"
ROOTS={
 0x1eeccd0:"chunk_grid_producer",
 0x1eec3c0:"chunk_grid_orchestrator",
 0x1eedb70:"compute_dispatcher",
 0x1ef98b0:"post_dispatch_finalize",
 0x1edac00:"vegetation_multidraw_builder",
 0x25e52d0:"density_writer",
 0x2201400:"density_getter"}
HELPERS={
 0x1801990d0:"grid_count_helper",
 0x18056dd20:"native_object_or_array_alloc",
 0x18056d290:"native_buffer_alloc",
 0x18018f270:"buffer_attach_helper",
 0x184418730:"buffer_or_array_alloc",
 0x18445a420:"compute_buffer_or_kernel_helper",
 0x18445a120:"compute_resource_helper_a",
 0x18445a320:"compute_resource_helper_b",
 0x18445a520:"compute_resource_helper_c",
 0x1833aca50:"resource_lookup_helper",
 0x1844779d0:"grid_result_finalize"}
TRACK={x for x in ROOTS}
TRACK.update(x-BASE for x in HELPERS)
TRACK.update(0x1eec3c0 for _ in [0])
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
def pe_open(path):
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
 if pd is None:raise RuntimeError("PDATA_SECTION_MISSING")
 funcs={}
 end=min(len(m),pd["raw"]+pd["rs"])
 for p in range(pd["raw"],end-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(s["flags"]&0x20000000 and s["va"]<=st and en<=s["va"]+max(s["vs"],s["rs"]) for s in secs):continue
  a=off(st);z=off(en-1)
  if a is not None and z is not None:funcs[st]=(en,a)
 starts=sorted(funcs)
 return funcs,starts
def owner(target,funcs,starts):
 i=bisect_right(starts,target)-1
 if i<0:return None
 st=starts[i];en,_=funcs[st]
 return st if st<=target<en else None
def cstring(m,off,rv):
 p=off(rv)
 if p is None:return ""
 raw=bytes(m[p:min(len(m),p+256)]).split(b"\0",1)[0]
 if len(raw)<3:return ""
 return raw.decode("ascii","replace")
def disassemble(md,m,off,funcs,starts,fn,max_ins=10000):
 st=owner(fn,funcs,starts)
 if st is None:return None,[]
 en,p=funcs[st]
 ins=list(md.disasm(m[p:p+(en-st)],BASE+st))
 if max_ins and len(ins)>max_ins:ins=ins[:max_ins]
 return (st,en),ins
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=pe_open(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=pdata_functions(m,secs,off)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 # Find exact module descriptor for XRender.Runtime and validate its complete pointer array.
 nb=MODULE.encode("ascii")+b"\0";name_hits=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  p=bytes(m[s["raw"]:min(len(m),s["raw"]+s["rs"])]).find(nb)
  while p>=0:
   name_hits.append(s["va"]+p);p=bytes(m[s["raw"]:min(len(m),s["raw"]+s["rs"])]).find(nb,p+1)
 descriptor=None;module_rows=[];method_arr=None;method_count=0
 if len(name_hits)==1:
  nrv=name_hits[0];nva=BASE+nrv
  refs=[]
  for s in secs:
   if s["name"] not in (".rdata",".data"):continue
   lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
   for p in range(lo,hi+1,8):
    if u64(m,p)==nva:refs.append((s["name"],s["va"]+p-s["raw"]))
  for sn,dr in refs:
   dp=off(dr)
   if dp is None or dp+0x28>len(m):continue
   cnt=u64(m,dp+8);ptr=u64(m,dp+0x10);adjcnt=u64(m,dp+0x18);adj=u64(m,dp+0x20)
   pr=ptr-BASE if BASE<=ptr<BASE+0x80000000 else -1
   ar=adj-BASE if BASE<=adj<BASE+0x80000000 else -1
   po=off(pr) if pr>=0 else None
   end=pr+cnt*8 if po is not None and cnt<1000000 else -1
   valid=bool(po is not None and end>pr and off(end-8) is not None and ar==end+8)
   module_rows.append({"source_section":sn,"descriptor_rva":hex(dr),"module_name":cstring(m,off,nrv),
    "method_pointer_count":cnt,"method_pointers_rva":hex(pr) if pr>=0 else "",
    "method_pointers_end_rva":hex(end) if end>=0 else "",
    "adjustor_thunk_count":adjcnt,"adjustor_thunks_rva":hex(ar) if ar>=0 else "",
    "gap_bytes":ar-end if ar>=0 and end>=0 else "","valid":str(valid).lower()})
   if valid and descriptor is None:descriptor=(dr,po,pr,cnt,end,ar)
 if descriptor:
  dr,method_arr,method_ptr_rva,method_count,method_end,adj_rva=descriptor
 else:
  dr=method_ptr_rva=method_count=method_end=adj_rva=None
 # Resolve all interesting target functions against the entire code pointer table.
 map_rows=[]
 if descriptor:
  lookup={}
  for rva,label in list(ROOTS.items())+[(x-BASE,y) for x,y in HELPERS.items()]:
   if rva in lookup:continue
   hits=[]
   for i in range(method_count):
    if u64(m,method_arr+i*8)==BASE+rva:hits.append(i)
   if hits:
    for i in hits:map_rows.append({"label":label,"function_rva":hex(rva),"method_index":i,
     "method_token":hex(0x06000000|(i+1)),"pointer_slot_rva":hex(method_ptr_rva+i*8)})
   else:map_rows.append({"label":label,"function_rva":hex(rva),"method_index":"NOT_FOUND","method_token":"","pointer_slot_rva":""})
 # Direct E8-call scan of executable sections; candidates are validated by Capstone in the owning function.
 sites={x:[] for x in TRACK}
 for s in secs:
  if not (s["flags"]&0x20000000):continue
  lo=s["raw"];hi=min(len(m),lo+s["rs"])
  for p in range(lo,hi-4):
   if m[p]!=0xE8:continue
   rel=struct.unpack_from("<i",m,p+1)[0]
   site=s["va"]+(p-lo);target=site+5+rel
   if target in sites:sites[target].append(site)
 caller_rows=[];caller_funcs=set()
 for target,ss in sites.items():
  for site in ss:
   own=owner(site,funcs,starts)
   if own is None:continue
   insns=list(md.disasm(m[funcs[own][1]:funcs[own][1]+(funcs[own][0]-own)],BASE+own))
   valid=False
   for ins in insns:
    if ins.address-BASE==site and ins.id==X86_INS_CALL and ins.operands and ins.operands[0].type==X86_OP_IMM and ins.operands[0].imm-BASE==target:
     valid=True;break
   if valid:
    caller_funcs.add(own)
    caller_rows.append({"target_rva":hex(target),"target_label":ROOTS.get(target,HELPERS.get(BASE+target,"helper")),
     "caller_function":hex(own),"call_site":hex(site),"caller_size":funcs[own][0]-own})
 # Detailed disassembly for core roots, allocator helpers and any caller of chunk-grid orchestration/production.
 important=set(ROOTS.keys())-{0x2201400}
 important.update(x-BASE for x in HELPERS)
 for t in (0x1eeccd0,0x1eec3c0,0x1eedb70,0x1ef98b0,0x1edac00):
  for r in caller_rows:
   if int(r["target_rva"],16)==t:important.add(int(r["caller_function"],16))
 # Root direct-call map, field operands and RIP-relative static cells.
 root_call_rows=[];field_rows=[];cell_rows=[];dis_lines=[]
 dyn_rows=[]
 for fn in sorted(important):
  owner_tuple,insns=disassemble(md,m,off,funcs,starts,fn)
  if owner_tuple is None:continue
  st,en=owner_tuple
  label=ROOTS.get(fn,HELPERS.get(BASE+fn,"caller_"+hex(fn)))
  dis_lines.append("\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" REQUESTED_RVA="+hex(fn)+" LABEL="+label+
   " SIZE="+str(en-st)+" INSTRUCTIONS="+str(len(insns)))
  prev_rip={}
  for ins in insns:
   line="%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   dis_lines.append(line)
   if ins.mnemonic=="call":
    target=""
    if ins.operands and ins.operands[0].type==X86_OP_IMM:target=hex(ins.operands[0].imm-BASE)
    root_call_rows.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
     "call_target_rva":target,"call_operand":ins.op_str})
    if ins.operands and ins.operands[0].type!=X86_OP_IMM:
     dyn_rows.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
      "call_operand":ins.op_str,"previous_rip_loads":";".join(prev_rip[-4:])})
   # Memory operands: retain object field offsets and effective static pointer cells.
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    mem=op.mem;base_name=ins.reg_name(mem.base) if mem.base else ""
    index_name=ins.reg_name(mem.index) if mem.index else ""
    if mem.base==X86_REG_RIP:
     cell_va=ins.address+ins.size+mem.disp;cell_rva=cell_va-BASE;cell_off=off(cell_rva)
     val=u64(m,cell_off) if cell_off is not None and cell_off+8<=len(m) else 0
     val_rva=val-BASE if BASE<=val<BASE+0x80000000 else None
     cell_rows.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
      "cell_rva":hex(cell_rva),"instruction":ins.mnemonic+" "+ins.op_str,
      "qword_value":hex(val),"points_to_rva":hex(val_rva) if val_rva is not None else "",
      "target_section":secname(val_rva) if val_rva is not None else ""})
     prev_rip.append(hex(cell_rva))
    elif mem.disp or base_name:
     field_rows.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
      "instruction":ins.mnemonic+" "+ins.op_str,"operand_index":oi,"base":base_name,
      "index":index_name,"displacement":hex(mem.disp) if mem.disp>=0 else "-"+hex(-mem.disp)})
 # Summary-level disassembly facts for 1EECCD0.
 producer=None;producer_ins=[]
 owner_tuple,producer_ins=disassemble(md,m,off,funcs,starts,0x1eeccd0)
 density_call=False;field44=False;cvtt=0;plus8=0;prod_imul=False;alloc730=False
 if owner_tuple:
  producer_lines=["%08X %s %s"%(x.address-BASE,x.mnemonic,x.op_str) for x in producer_ins]
  density_call=any(x.mnemonic=="call" and x.operands and x.operands[0].type==X86_OP_IMM and x.operands[0].imm-BASE==0x2201400 for x in producer_ins)
  field44=any("[rbx + 0x44]" in x.op_str for x in producer_ins)
  cvtt=sum(1 for x in producer_ins if x.mnemonic.startswith("cvttss2si"))
  plus8=sum(1 for x in producer_ins if x.mnemonic=="add" and "0x8" in x.op_str)
  prod_imul=any(x.mnemonic=="imul" and "r9d, r12d" in x.op_str for x in producer_ins)
  alloc730=any(x.mnemonic=="call" and x.operands and x.operands[0].type==X86_OP_IMM and x.operands[0].imm-BASE==0x184418730 for x in producer_ins)
 # Root function presence.
 root_found={rva:owner(rva,funcs,starts) is not None for rva in ROOTS}
 key_targets=[0x1eeccd0,0x1eec3c0,0x1eedb70,0x1ef98b0,0x1edac00,0x25e52d0,0x2201400]
 caller_counts={hex(t):sum(1 for x in caller_rows if int(x["target_rva"],16)==t) for t in key_targets}
 # Report files.
 csvout(out/"01_pipeline_functions.csv",["target_rva","label","function_start_rva","function_end_rva","function_size","section","found"],[
  {"target_rva":hex(t),"label":label,"function_start_rva":hex(owner(t,funcs,starts)) if owner(t,funcs,starts) is not None else "",
   "function_end_rva":hex(funcs[owner(t,funcs,starts)][0]) if owner(t,funcs,starts) is not None else "",
   "function_size":funcs[owner(t,funcs,starts)][0]-owner(t,funcs,starts) if owner(t,funcs,starts) is not None else 0,
   "section":secname(t),"found":str(root_found[t]).lower()} for t,label in ROOTS.items()])
 csvout(out/"02_pipeline_callers.csv",["target_rva","target_label","caller_function","call_site","caller_size"],caller_rows)
 csvout(out/"03_root_calls.csv",["function_rva","label","site","call_target_rva","call_operand"],root_call_rows)
 csvout(out/"04_object_fields.csv",["function_rva","label","site","instruction","operand_index","base","index","displacement"],field_rows)
 csvout(out/"05_static_cells.csv",["function_rva","label","site","cell_rva","instruction","qword_value","points_to_rva","target_section"],cell_rows)
 csvout(out/"06_xrender_codegen.csv",["label","function_rva","method_index","method_token","pointer_slot_rva"],map_rows)
 csvout(out/"07_indirect_calls.csv",["function_rva","label","site","call_operand","previous_rip_loads"],dyn_rows)
 (out/"08_pipeline_disasm.txt").write_text("\n".join(dis_lines)+"\n",encoding="utf-8")
 notes=[
  "GA73 READ-ONLY CHUNK-GRID / VEGETATION INSTANCE PIPELINE SCAN",
  "Scope is the amount of vegetation data generated or retained per chunk, not wind animation, grass sway, or draw distance.",
  "The chunk-grid producer at 0x1EECCD0 reads an input object field at RBX+0x44, calls XRenderVegetationDensity getter 0x2201400, and reads the returned singleton field +0x190.",
  "The producer then calculates two integer dimensions and multiplies them before a buffer/allocation call. This is a grid/buffer-size dataflow, not yet proof of the final grass-instance count.",
  "The orchestrator at 0x1EEC3C0 calls the producer and the compute dispatcher. The dispatcher is inspected for resource setup and indirect kernel calls.",
  "Direct call xrefs are first found by E8 rel32 scan, then validated against Capstone decoding and .pdata function boundaries.",
  "XRender.Runtime method tokens are computed only when an exact code pointer is found in the validated full Il2CppCodeGenModule methodPointers array.",
  "No process memory is accessed or written. GameAssembly.dll and global-metadata.dat are read-only. No game or UAB file is modified."
 ]
 (out/"09_notes.txt").write_text("\n".join(notes)+"\n",encoding="utf-8")
 summary=[
  "ANIIMO GA73 CHUNK GRID / VEGETATION COUNT TRACE (READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "PDATA_FUNCTIONS="+str(len(funcs)),
  "CHUNK_GRID_PRODUCER_FOUND="+str(root_found[0x1eeccd0]).upper(),
  "CHUNK_GRID_ORCHESTRATOR_FOUND="+str(root_found[0x1eec3c0]).upper(),
  "COMPUTE_DISPATCHER_FOUND="+str(root_found[0x1eedb70]).upper(),
  "VEGETATION_MULTIDRAW_BUILDER_FOUND="+str(root_found[0x1edac00]).upper(),
  "DENSITY_WRITER_FOUND="+str(root_found[0x25e52d0]).upper(),
  "POST_DISPATCH_FINALIZE_FOUND="+str(root_found[0x1ef98b0]).upper(),
  "DENSITY_GETTER_CALLED_BY_GRID_PRODUCER="+str(density_call).upper(),
  "GRID_INPUT_FIELD_RBX_44="+str(field44).upper(),
  "GRID_DIMENSION_FLOAT_TO_INT_SITES="+str(cvtt),
  "GRID_DIMENSION_PLUS_8_SITES="+str(plus8),
  "GRID_CELL_PRODUCT_IMUL_R9D_R12D="+str(prod_imul).upper(),
  "GRID_PRODUCT_CALLS_BUFFER_ALLOC_184418730="+str(alloc730).upper(),
  "PIPELINE_DIRECT_CALLER_ROWS="+str(len(caller_rows)),
  "PIPELINE_FUNCTIONS_DISASSEMBLED="+str(len(important)),
  "OBJECT_FIELD_OPERAND_ROWS="+str(len(field_rows)),
  "STATIC_POINTER_CELL_ROWS="+str(len(cell_rows)),
  "INDIRECT_CALL_ROWS="+str(len(dyn_rows)),
  "XRENDER_RUNTIME_DESCRIPTOR_FOUND="+str(bool(descriptor)).upper(),
  "XRENDER_METHOD_POINTER_COUNT="+str(method_count if descriptor else 0),
  "XRENDER_TARGET_METHOD_ROWS="+str(sum(1 for x in map_rows if x["method_index"]!="NOT_FOUND")),
  "CALLERS_GRID_PRODUCER="+str(caller_counts[hex(0x1eeccd0)]),
  "CALLERS_GRID_ORCHESTRATOR="+str(caller_counts[hex(0x1eec3c0)]),
  "CALLERS_COMPUTE_DISPATCHER="+str(caller_counts[hex(0x1eedb70)]),
  "CALLERS_VEGETATION_BUILDER="+str(caller_counts[hex(0x1edac00)]),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=9"
 ]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 m.close();f.close()
if __name__=="__main__":main()
