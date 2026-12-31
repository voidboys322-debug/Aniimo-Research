#!/usr/bin/env python3
import argparse,csv,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_INS_CALL,X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP
import GA75 as base

BASE=base.BASE
DLL_SHA=base.DLL_SHA
META_SHA=base.META_SHA
RESOLVER=0x586A40
FOCUS={
 0x17A6860:"FoliageVoxel particle configuration",
 0x17A7AD5:"FoliageVoxel particle settings loader",
 0x17A7DA0:"FoliageVoxel count helper",
 0x17A82E0:"FoliageVoxel voxel data builder",
 0x17A8750:"FoliageVoxel voxel sampling and generation",
 0x17A8C10:"FoliageVoxel grow dispatcher",
 0x17A8D70:"FoliageVoxel grow fallback",
 0x17A8E70:"FoliageVoxel growth preparation",
 0x17A9050:"FoliageVoxel zero-count preparation",
 0x17A9120:"FoliageVoxel GrowDensity",
 0x17A93A0:"FoliageVoxel GrowDensity alternate",
 0x1EEC120:"DensityChunkTask storage reference check",
 0x1EEC3C0:"Chunk grid and leaf orchestrator",
 0x1EECCD0:"Chunk density grid producer",
 0x1EED840:"DensityChunkTask instance/count processing",
 0x1EEDB70:"GenerateLeafAABBCompress compute setup",
 0x1EEF880:"DensityMap initializer",
 0x1EF3A40:"Density storage caller",
 0x1EF45A0:"AddDensityStorage",
 0x1EF5FA0:"DensityChunkTask processor",
 0x1F13AC0:"SegmentGrass registration",
 0x1EDAC00:"VegetationMultiDraw builder",
 0x1ECE420:"Vegetation LOD and cull buffer setup",
 0x1ED46D0:"VegetationNew PerCameraCull",
 0x1ED54A0:"VegetationNew Draw",
 0x25E52D0:"XRenderVegetationDensity writer",
 0x2201400:"XRenderVegetationDensity getter"
}
VOLATILE=("rax","rcx","rdx","r8","r9","r10","r11")
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
  w.writeheader();w.writerows(rows)
def off_string(m,off,rva):
 o=off(rva)
 if o is None:return ""
 raw=bytes(m[o:min(len(m),o+512)])
 end=raw.find(b"\0")
 if end<0:end=len(raw)
 raw=raw[:end]
 if not raw:return ""
 try:s=raw.decode("utf-8")
 except UnicodeDecodeError:s=raw.decode("latin-1","replace")
 if sum(1 for c in s if c.isprintable())<max(1,len(s)*0.85):return ""
 return s.strip()
def map_methods(mods,m,selected):
 out={}
 for mod in mods:
  if mod.get("valid")!="true":continue
  arr=mod["_array_off"];cnt=mod["method_count"]
  for j in range(cnt):
   v=struct.unpack_from("<Q",m,arr+j*8)[0]
   rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in selected:
    out.setdefault(rv,[]).append({"module":mod["module"],"method_index":j,
     "method_token":hex(0x06000000|(j+1))})
 return out
def decode_managed_string(m,off,ptr):
 if not isinstance(ptr,int) or ptr<BASE or ptr>=BASE+0x80000000:return ""
 rv=ptr-BASE;o=off(rv)
 if o is None or o+0x14>len(m):return ""
 try:
  length=struct.unpack_from("<i",m,o+0x10)[0]
  if length<1 or length>512 or o+0x14+length*2>len(m):return ""
  raw=bytes(m[o+0x14:o+0x14+length*2])
  s=raw.decode("utf-16le","strict")
  if not s or any((not ch.isprintable()) and ch not in "\r\n\t" for ch in s):return ""
  return s
 except Exception:return ""
def qword_info(m,off,q):
 row={"source_qword":hex(q),"direct_rva":"","token_type":"","token_index":"","managed_string":""}
 if BASE<=q<BASE+0x80000000:
  rv=q-BASE;row["direct_rva"]=hex(rv)
  row["managed_string"]=decode_managed_string(m,off,q)
 elif q>>32==0 and ((q&0xE0000000)>>29)==5:
  lo=q&0xffffffff
  row["token_type"]=5
  row["token_index"]=(lo&0x1FFFFFFE)>>1
 return row
def provenance_for(ins,op,m,off):
 if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
  cell=ins.address+ins.size+op.mem.disp-BASE
  co=off(cell);q=struct.unpack_from("<Q",m,co)[0] if co is not None and co+8<=len(m) else 0
  z={"source_kind":"rip_qword","source_cell_rva":hex(cell)}
  z.update(qword_info(m,off,q))
  return z
 if op.type==X86_OP_MEM:
  bn=ins.reg_name(op.mem.base) if op.mem.base else ""
  ix=ins.reg_name(op.mem.index) if op.mem.index else ""
  return {"source_kind":"derived_memory","source_cell_rva":"","source_qword":"",
   "direct_rva":"","token_type":"","token_index":"","managed_string":"",
   "source_expression":"["+bn+(("+"+ix+"*"+str(op.mem.scale)) if ix else "")+
    (("+"+hex(op.mem.disp)) if op.mem.disp>=0 else ("-"+hex(-op.mem.disp)))+"]"}
 if op.type==X86_OP_REG:
  return {"source_kind":"register_copy","source_cell_rva":"","source_qword":"",
   "direct_rva":"","token_type":"","token_index":"","managed_string":""}
 if op.type==X86_OP_IMM:
  return {"source_kind":"immediate","source_cell_rva":"","source_qword":hex(op.imm),
   "direct_rva":"","token_type":"","token_index":"","managed_string":""}
 return None
def resolver_name(insns,i,m,off):
 for prev in reversed(insns[max(0,i-9):i]):
  if prev.mnemonic=="lea" and len(prev.operands)>=2 and prev.operands[0].type==X86_OP_REG:
   if prev.reg_name(prev.operands[0].reg)!="rcx":continue
   op=prev.operands[1]
   if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
    rv=prev.address+prev.size+op.mem.disp-BASE
    return off_string(m,off,rv),rv
 return "",None
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=base.sha(dll);ms=base.sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,imagebase=base.parse_pe(dll)
 if imagebase!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=base.pdata_functions(m,secs,off)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 owners={}
 for addr,label in FOCUS.items():
  st=base.owner(addr,funcs,starts)
  if st is not None:owners.setdefault(st,[]).append((addr,label))
 selected=set(owners)
 mods=base.modules(m,secs,off,secname)
 method_lookup=map_methods(mods,m,selected)
 accessor_rows=[];arg_rows=[];disasm=[];function_rows=[]
 for st in sorted(selected):
  en,fo=funcs[st]
  insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
  labels=owners[st]
  label="; ".join(sorted(set(x[1] for x in labels)))
  mm=method_lookup.get(st,[])
  function_rows.append({"function_owner_rva":hex(st),"focus_addresses":";".join(hex(x[0]) for x in labels),
   "focus_labels":label,"module":";".join(sorted(set(x["module"] for x in mm))),
   "method_tokens":";".join(x["method_token"] for x in mm),"function_size":en-st,
   "instruction_count":len(insns)})
  disasm.append("\n"+"="*88+"\nOWNER_RVA="+hex(st)+" LABEL="+label)
  for ins in insns:disasm.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
  prov={};pending=None
  for i,ins in enumerate(insns):
   is_call=ins.id==X86_INS_CALL
   target=None;callreg=""
   if is_call and ins.operands:
    op=ins.operands[0]
    if op.type==X86_OP_IMM:target=op.imm-BASE
    elif op.type==X86_OP_REG:callreg=ins.reg_name(op.reg)
   if target==RESOLVER:
    name,string_rva=resolver_name(insns,i,m,off)
    pending={"name":name,"resolver_rva":ins.address-BASE,"string_rva":hex(string_rva) if string_rva is not None else "","index":i}
   elif is_call and pending and callreg=="rax" and i-pending["index"]<=40:
    args={}
    for reg in ("rcx","rdx","r8","r9"):
     z=prov.get(reg)
     if z:args[reg]=z.copy()
     else:args[reg]={"source_kind":"unknown","source_cell_rva":"","source_qword":"",
      "direct_rva":"","token_type":"","token_index":"","managed_string":""}
    store=""
    for x in insns[i+1:min(len(insns),i+18)]:
     if x.mnemonic=="mov" and len(x.operands)>=2 and x.operands[0].type==X86_OP_MEM and x.operands[1].type==X86_OP_REG and x.reg_name(x.operands[1].reg)=="eax":
      d=x.operands[0].mem.disp
      store=hex(d) if d>=0 else "-"+hex(-d)
      break
    mm=method_lookup.get(st,[])
    row={"function_rva":hex(st),"function_label":label,
     "module":";".join(sorted(set(x["module"] for x in mm))),
     "method_token":";".join(x["method_token"] for x in mm),
     "resolver_call_rva":hex(pending["resolver_rva"]),
     "accessor_call_rva":hex(ins.address-BASE),"accessor_method":pending["name"],
     "result_store_offset":store}
    for reg in ("rcx","rdx","r8","r9"):
     z=args[reg]
     row["arg_"+reg+"_kind"]=z.get("source_kind","")
     row["arg_"+reg+"_cell"]=z.get("source_cell_rva","")
     row["arg_"+reg+"_qword"]=z.get("source_qword","")
     row["arg_"+reg+"_string"]=z.get("managed_string","")
     row["arg_"+reg+"_token_index"]=z.get("token_index","")
     if z.get("source_expression"):row["arg_"+reg+"_expression"]=z["source_expression"]
     if z.get("direct_rva"):row["arg_"+reg+"_direct_rva"]=z["direct_rva"]
    accessor_rows.append(row)
    for reg in ("rcx","rdx","r8","r9"):
     z=args[reg]
     if z.get("source_cell_rva") or z.get("direct_rva") or z.get("managed_string") or z.get("token_index")!="":
      arg_rows.append({"function_rva":hex(st),"function_label":label,
       "accessor_method":pending["name"],"accessor_call_rva":hex(ins.address-BASE),
       "argument_register":reg,"source_kind":z.get("source_kind",""),
       "source_cell_rva":z.get("source_cell_rva",""),"source_qword":z.get("source_qword",""),
       "direct_rva":z.get("direct_rva",""),"token_type":z.get("token_type",""),
       "token_index":z.get("token_index",""),"managed_string":z.get("managed_string",""),
       "source_expression":z.get("source_expression","")})
    pending=None
   elif pending and i-pending["index"]>40:pending=None
   if is_call:
    for reg in VOLATILE:prov.pop(reg,None)
    continue
   try:_,written=ins.regs_access()
   except Exception:written=[]
   for rr in written:
    try:prov.pop(ins.reg_name(rr),None)
    except Exception:pass
   if ins.mnemonic in ("mov","lea") and len(ins.operands)>=2 and ins.operands[0].type==X86_OP_REG:
    dst=ins.reg_name(ins.operands[0].reg);src=ins.operands[1];z=None
    if ins.mnemonic=="lea" and src.type==X86_OP_MEM and src.mem.base==X86_REG_RIP:
     rv=ins.address+ins.size+src.mem.disp-BASE
     z={"source_kind":"lea_rip","source_cell_rva":"","source_qword":hex(BASE+rv),
      "direct_rva":hex(rv),"token_type":"","token_index":"",
      "managed_string":off_string(m,off,rv)}
    elif src.type==X86_OP_MEM and src.mem.base==X86_REG_RIP:
     z=provenance_for(ins,src,m,off)
    elif src.type==X86_OP_REG:
     old=prov.get(ins.reg_name(src.reg))
     if old:z=old.copy()
     else:z={"source_kind":"register_copy","source_cell_rva":"","source_qword":"",
      "direct_rva":"","token_type":"","token_index":"","managed_string":""}
    elif src.type==X86_OP_IMM:
     z=provenance_for(ins,src,m,off)
    if z:prov[dst]=z
 # Cross references for strings and important shader/compute calls.
 prop=[x for x in accessor_rows if "Shader::PropertyToID" in x["accessor_method"]]
 comp=[x for x in accessor_rows if "ComputeShader::" in x["accessor_method"]]
 source_rows=[];seen=set()
 for x in arg_rows:
  key=(x["source_cell_rva"],x["source_qword"],x["direct_rva"],x["managed_string"],x["token_index"])
  if key in seen:continue
  seen.add(key);source_rows.append(x.copy())
 csvout(out/"01_accessor_args.csv",
  ["function_rva","function_label","module","method_token","resolver_call_rva","accessor_call_rva",
   "accessor_method","result_store_offset",
   "arg_rcx_kind","arg_rcx_cell","arg_rcx_qword","arg_rcx_string","arg_rcx_token_index","arg_rcx_direct_rva",
   "arg_rdx_kind","arg_rdx_cell","arg_rdx_qword","arg_rdx_string","arg_rdx_token_index","arg_rdx_direct_rva",
   "arg_r8_kind","arg_r8_cell","arg_r8_qword","arg_r8_string","arg_r8_token_index","arg_r8_direct_rva",
   "arg_r9_kind","arg_r9_cell","arg_r9_qword","arg_r9_string","arg_r9_token_index","arg_r9_direct_rva"],accessor_rows)
 csvout(out/"02_argument_sources.csv",
  ["function_rva","function_label","accessor_method","accessor_call_rva","argument_register","source_kind",
   "source_cell_rva","source_qword","direct_rva","token_type","token_index","managed_string","source_expression"],arg_rows)
 csvout(out/"03_shader_property_ids.csv",
  ["function_rva","function_label","module","method_token","resolver_call_rva","accessor_call_rva",
   "accessor_method","result_store_offset","arg_rcx_kind","arg_rcx_cell","arg_rcx_qword",
   "arg_rcx_string","arg_rcx_token_index","arg_rcx_direct_rva"],prop)
 csvout(out/"04_compute_args.csv",
  ["function_rva","function_label","module","method_token","resolver_call_rva","accessor_call_rva",
   "accessor_method","result_store_offset","arg_rcx_kind","arg_rcx_cell","arg_rcx_qword","arg_rcx_string",
   "arg_rcx_token_index","arg_rdx_kind","arg_rdx_cell","arg_rdx_qword","arg_rdx_string",
   "arg_rdx_token_index","arg_r8_kind","arg_r8_cell","arg_r8_qword","arg_r8_string","arg_r8_token_index",
   "arg_r9_kind","arg_r9_cell","arg_r9_qword","arg_r9_string","arg_r9_token_index"],comp)
 csvout(out/"05_focus_functions.csv",
  ["function_owner_rva","focus_addresses","focus_labels","module","method_tokens","function_size","instruction_count"],function_rows)
 (out/"06_focus_disasm.txt").write_text("\n".join(disasm)+"\n",encoding="utf-8")
 summary=[
  "ANIIMO GA77 SHADER PROPERTY / COMPUTE ARGUMENT TRACE (READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"FOCUS_ADDRESSES="+str(len(FOCUS)),
  "FOCUS_OWNERS_FOUND="+str(len(owners)),"DISASSEMBLED_FUNCTIONS="+str(len(selected)),
  "RESOLVER_ACCESSOR_CALLS="+str(len(accessor_rows)),
  "SHADER_PROPERTY_TO_ID_CALLS="+str(len(prop)),
  "COMPUTE_FINDKERNEL_CALLS="+str(sum(1 for x in comp if "FindKernel" in x["accessor_method"])),
  "COMPUTE_SETINT_CALLS="+str(sum(1 for x in comp if "::SetInt" in x["accessor_method"])),
  "COMPUTE_SETVECTOR_CALLS="+str(sum(1 for x in comp if "::SetVector" in x["accessor_method"])),
  "COMPUTE_DISPATCH_CALLS="+str(sum(1 for x in comp if "::Dispatch" in x["accessor_method"])),
  "ARGUMENT_SOURCE_ROWS="+str(len(arg_rows)),
  "UNIQUE_SOURCE_CELLS="+str(len(seen)),
  "DECODED_MANAGED_STRINGS="+str(sum(1 for x in arg_rows if x["managed_string"])),
  "TYPE5_TOKEN_ARGUMENTS="+str(sum(1 for x in arg_rows if x["token_index"]!="")),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=8"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"07_notes.txt").write_text("\n".join([
  "GA77 traces values passed to late-bound Unity accessors within selected vegetation/FoliageVoxel methods.",
  "The first Windows x64 argument registers are recorded as provenance; RIP-relative qwords are read from the on-disk GameAssembly image.",
  "A managed string is decoded only when a static qword points to a valid in-image IL2CPP string object with a bounded UTF-16 length.",
  "Type-5 metadata values are reported as encoded token indices only. No protected metadata decryption is attempted.",
  "PropertyToID results are shader property identifiers, not scalar density values. ComputeShader FindKernel/SetInt/SetVector/Dispatch arguments are captured for pipeline correlation.",
  "Static/offline analysis only. No process handle, process-memory API, runtime patch, or game/UAB file modification is used.",
  "No setting should be changed until the configuration value is linked through generated counts/buffers to visible grass draw."
 ])+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary))
 print("\n===== SHADER PROPERTY ARGUMENTS =====")
 for x in prop:
  print(str(x.get("function_rva","")),str(x.get("accessor_call_rva","")),"CELL="+str(x.get("arg_rcx_cell","")),
   "QWORD="+str(x.get("arg_rcx_qword","")),"STRING="+str(x.get("arg_rcx_string","")),"TOKEN="+str(x.get("arg_rcx_token_index","")),
   "FIELD="+str(x.get("result_store_offset","")))
 print("\n===== COMPUTE ARGUMENTS =====")
 for x in comp:
  print(x["function_rva"],x["accessor_call_rva"],x["accessor_method"],
   "RDX="+x.get("arg_rdx_string",""),"RDX_CELL="+x.get("arg_rdx_cell",""),
   "R8="+x.get("arg_r8_qword",""),"R9="+x.get("arg_r9_qword",""))
 m.close();f.close()
if __name__=="__main__":main()
