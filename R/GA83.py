#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,re,struct
from pathlib import Path
from bisect import bisect_right
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_INS_CALL
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
FOCUS={
0x17A6460:"FoliageVoxel vector property converter",
0x17A6860:"FoliageVoxel particle configuration",
0x17A7AD5:"FoliageVoxel grass and flower particles per voxel",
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
0x2201400:"XRenderVegetationDensity getter"}
API_TARGETS={
0x22D7750:"Foliage configuration call A",
0x22D34B0:"Foliage configuration call B",
0x22D45B0:"Foliage configuration float-argument call",
0x22D8810:"Foliage configuration vector-argument call A",
0x22D85F0:"Foliage configuration vector-argument call B",
0x22D25F0:"Foliage configuration cleanup call A",
0x22F29E0:"Foliage configuration cleanup call B",
0x22D2580:"Foliage configuration cleanup call C",
0x22D21D0:"Foliage configuration cleanup call D",
}
KNOWN={
0x6FF2520:"_Blossom_GrowRange",0x6FF2558:"_Blossom_GrowGroupCount",
0x6FF2570:"_GrowGroupCount",0x6FF2578:"_GrowDensity",0x6FF2580:"_GrowRange",
0x6FF2588:"_FoliageVoxel_GrassParticlesPerVoxel",
0x6FF2590:"_FoliageVoxel_FlowerParticlesPerVoxel",
0x6FF2610:"_FoliageVoxel_VoxelCount",
0x7011AD8:"AddDensityStorage",0x7011F98:"DensityMap",
0x7011FE8:"DensityChunkTask invalid instance count",
0x7012080:"GenerateLeafAABBCompress",
0x7012118:"DensityChunkTask storage ref count",0x7017D48:"SegmentGrass"}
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
def modules(m,secs,off,secname):
 names={}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  block=bytes(m[s["raw"]:min(len(m),s["raw"]+s["rs"])])
  for mt in DLL_RE.finditer(block):
   nm=mt.group()[:-1].decode("ascii","replace")
   names[BASE+s["va"]+mt.start()]=nm
 rows=[]
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   nv=u64(m,p)
   if nv not in names:continue
   dr=s["va"]+(p-s["raw"]);dp=off(dr)
   if dp is None or dp+0x28>len(m):continue
   cnt=u64(m,dp+8);ptr=u64(m,dp+0x10);ac=u64(m,dp+0x18);adj=u64(m,dp+0x20)
   pr=ptr-BASE if BASE<=ptr<BASE+0x80000000 else -1
   ar=adj-BASE if BASE<=adj<BASE+0x80000000 else -1
   po=off(pr) if pr>=0 else None
   end=pr+cnt*8 if po is not None and 0<cnt<1000000 else -1
   arr_ok=bool(po is not None and end>pr and off(end-8) is not None)
   good=total=0
   if arr_ok:
    for j in list(range(min(12,cnt)))+list(range(max(0,cnt-12),cnt)):
     v=u64(m,po+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
     if rv>=0 and secname(rv) in ("il2cpp",".text"):good+=1
     total+=1
   valid=bool(arr_ok and total and good>=total*.70)
   rows.append({"module":names[nv],"descriptor_rva":hex(dr),"method_count":cnt,
    "method_pointers_rva":hex(pr) if pr>=0 else "",
    "method_end_rva":hex(end) if end>=0 else "",
    "adjustor_count":ac,"adjustor_rva":hex(ar) if ar>=0 else "",
    "sample_exec":str(good)+"/"+str(total),"valid":str(valid).lower(),
    "_array_off":po if valid else None,"_array_rva":pr if valid else None})
 return rows
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=pdata_functions(m,secs,off);md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 print("PHASE=PE_FUNCTION_MAP FUNCTIONS="+str(len(funcs)),flush=True)
 mods=modules(m,secs,off,secname);valid=[x for x in mods if x["valid"]=="true"]
 print("PHASE=CODEGEN_MODULES VALID="+str(len(valid)),flush=True)
 method_rows=[]
 for mod in valid:
  arr=mod["_array_off"];cnt=mod["method_count"];pr=mod["_array_rva"]
  for target,label in FOCUS.items():
   va=BASE+target
   for j in range(cnt):
    if u64(m,arr+j*8)==va:
     method_rows.append({"module":mod["module"],"function_label":label,"function_rva":hex(target),
      "method_index":j,"method_token":hex(0x06000000|(j+1)),"pointer_slot_rva":hex(pr+j*8)})
 target_sites={x:[] for x in FOCUS}
 for s in secs:
  if not (s["flags"]&0x20000000):continue
  lo=s["raw"];hi=min(len(m),lo+s["rs"])
  block=m[lo:hi]
  p=block.find(bytes([0xE8]))
  while p>=0 and p<=len(block)-5:
   rel=struct.unpack_from("<i",block,p+1)[0]
   site=s["va"]+p
   target=site+5+rel
   if target in target_sites:target_sites[target].append(site)
   p=block.find(bytes([0xE8]),p+1)
 callers=[];caller_functions=set()
 for target,ss in target_sites.items():
  for site in ss:
   st=owner(site,funcs,starts)
   if st is None:continue
   so=off(site)
   if so is None:continue
   ins=next(md.disasm(m[so:min(so+15,len(m))],BASE+site,count=1),None)
   if ins is None or ins.id!=X86_INS_CALL or not ins.operands or ins.operands[0].type!=X86_OP_IMM:
    continue
   if ins.operands[0].imm-BASE!=target:continue
   callers.append({"target_rva":hex(target),"target_label":FOCUS[target],"caller_rva":hex(st),
    "call_site_rva":hex(site),"caller_size":funcs[st][0]-st})
   caller_functions.add(st)
 ptr_rows=[]
 target_vas={BASE+x:x for x in FOCUS}
 for s in secs:
  if s["name"] not in (".rdata",".data"):continue
  lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
  for p in range(lo,hi+1,8):
   v=u64(m,p)
   if v in target_vas:
    ptr_rows.append({"section":s["name"],"cell_rva":hex(s["va"]+p-s["raw"]),
     "target_rva":hex(target_vas[v]),"target_label":FOCUS[target_vas[v]]})
 selected={owner(x,funcs,starts) for x in FOCUS}
 selected.discard(None)
 api_owners={owner(x,funcs,starts):label for x,label in API_TARGETS.items()}
 api_owners={k:v for k,v in api_owners.items() if k is not None}
 selected.update(api_owners);selected.update(caller_functions)
 # Add only direct call targets and out-of-function branch continuations of the nine API wrappers.
 helper_target_rows=[];helper_owner_set=set()
 for src,label in sorted(api_owners.items()):
  en,fo=funcs[src]
  for ins in md.disasm(m[fo:fo+en-src],BASE+src):
   kind=""
   if ins.mnemonic=="call":kind="CALL"
   elif ins.mnemonic.startswith("j"):kind="BRANCH"
   if not kind or not ins.operands or ins.operands[0].type!=X86_OP_IMM:continue
   tr=ins.operands[0].imm-BASE
   own=owner(tr,funcs,starts) if tr>=0 else None
   if kind=="BRANCH" and own==src:continue
   if own is not None and own!=src:helper_owner_set.add(own)
   helper_target_rows.append({"source_function_rva":hex(src),"source_label":label,
    "site":hex(ins.address-BASE),"target_kind":kind,"target_rva":hex(tr),
    "owner_rva":hex(own) if own is not None else "",
    "owner_size":funcs[own][0]-own if own is not None else "",
    "exact_function_start":str(own==tr).lower() if own is not None else "false"})
 helper_owner_labels={x:"API helper/continuation" for x in helper_owner_set}
 selected.update(helper_owner_set)
 # Inspect only the Scripts.dll method-table neighborhood containing the known FoliageVoxel methods.
 scripts_mod=next((x for x in valid if x["module"]=="FunPlus.WorldX.Scripts.dll"),None)
 if scripts_mod is None:raise SystemExit("SCRIPTS_CODEGEN_MODULE_MISSING")
 WIN_START=19510;WIN_END=19600
 method_window_rows=[];method_window_owner_set=set();method_window_labels={}
 arr=scripts_mod["_array_off"];cnt=scripts_mod["method_count"];pr=scripts_mod["_array_rva"]
 for j in range(WIN_START,min(WIN_END,cnt)):
  va=u64(m,arr+j*8);rv=va-BASE if BASE<=va<BASE+0x80000000 else -1
  own=owner(rv,funcs,starts) if rv>=0 else None
  if own is not None:
   method_window_owner_set.add(own)
   method_window_labels.setdefault(own,[]).append(j)
  method_window_rows.append({"module":scripts_mod["module"],"method_index":j,
   "method_token":hex(0x06000000|(j+1)),"pointer_slot_rva":hex(pr+j*8),
   "pointer_rva":hex(rv) if rv>=0 else "",
   "owner_rva":hex(own) if own is not None else "",
   "owner_size":funcs[own][0]-own if own is not None else "",
   "pointer_offset_in_owner":hex(rv-own) if own is not None else "",
   "exact_function_start":str(rv==own).lower() if own is not None else "false"})
 selected.update(method_window_owner_set)
 window_labels={st:"Scripts.dll method index "+",".join(str(j) for j in js) for st,js in method_window_labels.items()}
 if len(selected)>500:raise SystemExit("SELECTED_FUNCTION_LIMIT="+str(len(selected)))
 selected_bytes=sum(funcs[st][0]-st for st in selected)
 if selected_bytes>64000000:raise SystemExit("SELECTED_CODE_BYTES_LIMIT="+str(selected_bytes))
 token_rows=[];field_rows=[];indirect=[];calls_out=[];ptr_code=[];dump=[]
 global_refs=[];global_users=set();api_calls=[];cfg_cells=[]
 api_target_calls=[];api_target_rip_refs=[];api_target_disasm=[]
 helper_calls=[];helper_rip_refs=[];helper_disasm=[]
 method_window_disasm=[];method_window_field_ops=[]
 print("PHASE=SELECTED_FUNCTIONS COUNT="+str(len(selected))+" CODE_BYTES="+str(selected_bytes),flush=True)
 ptr_cells={int(x["cell_rva"],16):x for x in ptr_rows}
 for st in sorted(selected):
  en,fo=funcs[st];label=FOCUS.get(st,api_owners.get(st,helper_owner_labels.get(st,window_labels.get(st,"direct caller"))));insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
  head="\n"+"="*88+"\nFUNCTION_RVA="+hex(st)+" LABEL="+label+" SIZE="+str(en-st)+" INSTRUCTIONS="+str(len(insns))
  dump.append(head)
  if st in api_owners:api_target_disasm.append(head)
  if st in helper_owner_set:helper_disasm.append(head)
  if st in method_window_owner_set:method_window_disasm.append(head)
  near=[]
  for ins in insns:
   line="%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   dump.append(line)
   if st in api_owners:api_target_disasm.append(line)
   if st in helper_owner_set:helper_disasm.append(line)
   if st in method_window_owner_set:method_window_disasm.append(line)
   if ins.mnemonic=="call":
    if ins.operands and ins.operands[0].type==X86_OP_IMM:
     tr=ins.operands[0].imm-BASE
     call_row={"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
      "target_rva":hex(tr),"target_label":FOCUS.get(tr,API_TARGETS.get(tr,""))}
     calls_out.append(call_row)
     if st in api_owners:api_target_calls.append(call_row)
     if st in helper_owner_set:helper_calls.append(call_row)
     if st==0x17A6860 and tr in API_TARGETS:
      api_calls.append({"function_rva":hex(st),"site":hex(ins.address-BASE),
       "target_rva":hex(tr),"target_label":API_TARGETS[tr],"instruction":ins.mnemonic+" "+ins.op_str})
    else:
     indirect.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
      "call_operand":ins.op_str,"nearby_cells":";".join(near[-5:])})
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    mem=op.mem;bn=ins.reg_name(mem.base) if mem.base else "";ix=ins.reg_name(mem.index) if mem.index else ""
    if st in method_window_owner_set and mem.base not in (X86_REG_RSP,X86_REG_RBP) and mem.disp in (0x20,0x28,0x30,0x38,0x40,0x48,0x50,0x58,0x60,0x68,0x70,0x78):
     method_window_field_ops.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
      "mnemonic":ins.mnemonic,"instruction":ins.mnemonic+" "+ins.op_str,
      "operand_index":oi,"base":bn,"index":ix,"displacement":hex(mem.disp),
      "operand_access":getattr(op,"access",0)})
    if mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+mem.disp-BASE;co=off(cell)
     q=u64(m,co) if co is not None and co+8<=len(m) else 0
     if st in helper_owner_set:
      preview=""
      if co is not None and secname(cell)==".rdata":
       rawtxt=bytes(m[co:min(co+160,len(m))]);mt=re.match(rb"[\x20-\x7e]{4,120}\x00",rawtxt)
       if mt:preview=mt.group()[:-1].decode("ascii","replace")
      etype=(q>>29)&7 if q>>32==0 else 0
      eidx=(q&0x1fffffff) if q>>32==0 and etype else ""
      helper_rip_refs.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
       "cell_rva":hex(cell),"cell_section":secname(cell),"qword":hex(q),
       "encoded_type":etype if eidx!="" else "","encoded_index":eidx,
       "ascii_preview":preview,"instruction":ins.mnemonic+" "+ins.op_str})
     if st in api_owners:
      preview=""
      if co is not None and secname(cell)==".rdata":
       rawtxt=bytes(m[co:min(co+160,len(m))]);mt=re.match(rb"[\x20-\x7e]{4,120}\x00",rawtxt)
       if mt:preview=mt.group()[:-1].decode("ascii","replace")
      api_target_rip_refs.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
       "cell_rva":hex(cell),"cell_section":secname(cell),"qword":hex(q),
       "ascii_preview":preview,"instruction":ins.mnemonic+" "+ins.op_str})
     if st==0x17A6860:
      tok=(q&0xffffffff) if (q>>32)==0 and ((q&0xE0000000)>>29)==5 else 0
      cfg_cells.append({"function_rva":hex(st),"site":hex(ins.address-BASE),
       "cell_rva":hex(cell),"cell_section":secname(cell),"qword":hex(q),
       "token":hex(tok) if tok else "",
       "token_index":(tok&0x1FFFFFFE)>>1 if tok else "",
       "instruction":ins.mnemonic+" "+ins.op_str})
     if cell in ptr_cells:
      p=ptr_cells[cell];ptr_code.append({"target_rva":p["target_rva"],"target_label":p["target_label"],
       "function_rva":hex(st),"site":hex(ins.address-BASE),"instruction":ins.mnemonic+" "+ins.op_str})
     if q>>32==0 and ((q&0xE0000000)>>29)==5:
      lo=q&0xffffffff
      token_rows.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
       "cell_rva":hex(cell),"known_name":KNOWN.get(cell,""),"qword":hex(q),"token":hex(lo),
       "token_type":5,"token_index":(lo&0x1FFFFFFE)>>1,"instruction":ins.mnemonic+" "+ins.op_str})
     if cell in KNOWN:
      near.append(hex(cell)+":"+KNOWN[cell])
      tok=(q&0xffffffff) if (q>>32)==0 and ((q&0xE0000000)>>29)==5 else 0
      global_refs.append({"function_rva":hex(st),"site":hex(ins.address-BASE),
       "cell_rva":hex(cell),"known_name":KNOWN[cell],"qword":hex(q),
       "encoded_token":hex(tok) if tok else "",
       "instruction":ins.mnemonic+" "+ins.op_str})
      global_users.add(st)
    elif mem.base not in (X86_REG_RSP,X86_REG_RBP) and mem.disp:
     field_rows.append({"function_rva":hex(st),"label":label,"site":hex(ins.address-BASE),
      "instruction":ins.mnemonic+" "+ins.op_str,"operand_index":oi,"base":bn,"index":ix,
      "scale":mem.scale,"displacement":hex(mem.disp) if mem.disp>=0 else "-"+hex(-mem.disp)})

 # The selected focus/caller functions are the bounded scope for static-cell refs.
 # No full .pdata disassembly sweep is performed.
 print("PHASE=FOCUS_DISASSEMBLY_DONE STATIC_CELL_REFS="+str(len(global_refs)),flush=True)
 # Resolve register-indirect calls when the target pointer was loaded from a RIP-relative cell.
 indirect_targets=[];call_target_rvas=set()
 for st in sorted(selected):
  en,fo=funcs[st];insns=list(md.disasm(m[fo:fo+en-st],BASE+st));prov={}
  for ins in insns:
   if ins.id==X86_INS_CALL and ins.operands:
    op=ins.operands[0];p=None
    if op.type==X86_OP_REG:p=prov.get(ins.reg_name(op.reg))
    elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE;co=off(cell)
     if co is not None and co+8<=len(m):
      q=u64(m,co);p={"cell":cell,"q":q}
    if p:
     q=p["q"];tr=q-BASE if BASE<=q<BASE+0x80000000 else -1
     own=owner(tr,funcs,starts) if tr>=0 else None
     if tr>=0:call_target_rvas.add(tr)
     if own is not None:call_target_rvas.add(own)
     indirect_targets.append({"function_rva":hex(st),"label":FOCUS.get(st,"direct caller"),
      "site":hex(ins.address-BASE),"call_operand":ins.op_str,
      "source_cell_rva":hex(p["cell"]) if p.get("cell") is not None else "",
      "source_qword":hex(q),"target_rva":hex(tr) if tr>=0 else "",
      "target_owner_rva":hex(own) if own is not None else "",
      "target_label":FOCUS.get(own,"") if own is not None else ""})
   try:_,written=ins.regs_access()
   except Exception:written=[]
   for rr in written:
    prov.pop(ins.reg_name(rr),None)
   if ins.mnemonic=="mov" and len(ins.operands)>=2 and ins.operands[0].type==X86_OP_REG:
    dst=ins.reg_name(ins.operands[0].reg);src=ins.operands[1];v=None
    if src.type==X86_OP_MEM and src.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+src.mem.disp-BASE;co=off(cell)
     if co is not None and co+8<=len(m):v={"cell":cell,"q":u64(m,co)}
    elif src.type==X86_OP_REG:
     old=prov.get(ins.reg_name(src.reg))
     if old:v=old.copy()
    elif src.type==X86_OP_IMM:v={"cell":None,"q":src.imm}
    if v:prov[dst]=v
 # Map global-cell users and resolved indirect-call targets back to CodeGenModule entries.
 wanted=set(global_users)|call_target_rvas|helper_owner_set
 method_lookup={}
 for mod in valid:
  arr=mod["_array_off"];cnt=mod["method_count"]
  for j in range(cnt):
   v=u64(m,arr+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in wanted:
    method_lookup.setdefault(rv,[]).append({"module":mod["module"],"method_index":j,
     "method_token":hex(0x06000000|(j+1))})
 for row in global_refs:
  st=int(row["function_rva"],16);mm=method_lookup.get(st,[])
  row["module"]=";".join(sorted(set(x["module"] for x in mm)))
  row["method_index"]=";".join(str(x["method_index"]) for x in mm)
  row["method_token"]=";".join(x["method_token"] for x in mm)
 for row in indirect_targets:
  tr=int(row["target_rva"],16) if row["target_rva"] else -1
  own=int(row["target_owner_rva"],16) if row["target_owner_rva"] else -1
  mm=method_lookup.get(tr,[]) or method_lookup.get(own,[])
  row["target_module"]=";".join(sorted(set(x["module"] for x in mm)))
  row["target_method_index"]=";".join(str(x["method_index"]) for x in mm)
  row["target_method_token"]=";".join(x["method_token"] for x in mm)
 api_method_rows=[];api_target_vas={BASE+x:x for x in API_TARGETS}
 for mod in valid:
  arr=mod["_array_off"];cnt=mod["method_count"];pr=mod["_array_rva"]
  for j in range(cnt):
   v=u64(m,arr+j*8)
   if v in api_target_vas:
    tr=api_target_vas[v]
    api_method_rows.append({"module":mod["module"],"target_label":API_TARGETS[tr],
     "target_rva":hex(tr),"method_index":j,
     "method_token":hex(0x06000000|(j+1)),"pointer_slot_rva":hex(pr+j*8)})
 api_mapped=sorted(set(int(x["target_rva"],16) for x in api_method_rows))
 helper_methods={}
 for mod in valid:
  arr=mod["_array_off"];cnt=mod["method_count"]
  for j in range(cnt):
   v=u64(m,arr+j*8);rv=v-BASE if BASE<=v<BASE+0x80000000 else -1
   if rv in helper_owner_set:
    helper_methods.setdefault(rv,[]).append({"module":mod["module"],"method_index":j,"method_token":hex(0x06000000|(j+1))})
 for row in helper_target_rows:
  own=int(row["owner_rva"],16) if row["owner_rva"] else -1
  mm=helper_methods.get(own,[])
  row["module"]=";".join(sorted(set(x["module"] for x in mm)))
  row["method_index"]=";".join(str(x["method_index"]) for x in mm)
  row["method_token"]=";".join(x["method_token"] for x in mm)
 helper_summary=[]
 for st in sorted(helper_owner_set):
  targets=[x for x in helper_target_rows if x["owner_rva"]==hex(st)]
  calls=[x for x in helper_calls if int(x["function_rva"],16)==st]
  helper_summary.append({"owner_rva":hex(st),"owner_size":funcs[st][0]-st,
   "module":";".join(sorted(set(x["module"] for x in helper_methods.get(st,[])))),
   "method_token":";".join(x["method_token"] for x in helper_methods.get(st,[])),
   "target_reference_rows":len(targets),"outgoing_call_rows":len(calls)})
 api_owner_rows=[]
 for target,label in API_TARGETS.items():
  st=owner(target,funcs,starts)
  api_owner_rows.append({"target_rva":hex(target),"target_label":label,
   "owner_rva":hex(st) if st is not None else "",
   "owner_size":funcs[st][0]-st if st is not None else "",
   "exact_function_start":str(st==target).lower()})
 cell_summary=[]
 for cell,name in sorted(KNOWN.items()):
  rows=[x for x in global_refs if int(x["cell_rva"],16)==cell]
  cell_summary.append({"cell_rva":hex(cell),"known_name":name,"reference_rows":len(rows),
   "unique_functions":len(set(x["function_rva"] for x in rows)),
   "mapped_functions":len(set(x["function_rva"] for x in rows if x.get("module")))})

 module_out=[{k:v for k,v in x.items() if not k.startswith("_")} for x in mods]
 csvout(out/"01_modules.csv",["module","descriptor_rva","method_count","method_pointers_rva","method_end_rva","adjustor_count","adjustor_rva","sample_exec","valid"],module_out)
 csvout(out/"02_method_map.csv",["module","function_label","function_rva","method_index","method_token","pointer_slot_rva"],method_rows)
 csvout(out/"03_direct_callers.csv",["target_rva","target_label","caller_rva","call_site_rva","caller_size"],callers)
 csvout(out/"04_function_pointers.csv",["section","cell_rva","target_rva","target_label"],ptr_rows)
 csvout(out/"05_pointer_code_refs.csv",["target_rva","target_label","function_rva","site","instruction"],ptr_code)
 csvout(out/"06_static_tokens.csv",["function_rva","label","site","cell_rva","known_name","qword","token","token_type","token_index","instruction"],token_rows)
 csvout(out/"07_object_fields.csv",["function_rva","label","site","instruction","operand_index","base","index","scale","displacement"],field_rows)
 csvout(out/"08_indirect_calls.csv",["function_rva","label","site","call_operand","nearby_cells"],indirect)

 csvout(out/"11_global_cell_refs.csv",["function_rva","label","module","method_index","method_token","site","cell_rva","known_name","qword","encoded_token","instruction"],
  [{"label":FOCUS.get(int(x["function_rva"],16),"global static-cell user"),**x} for x in global_refs])
 csvout(out/"12_global_cell_summary.csv",["cell_rva","known_name","reference_rows","unique_functions","mapped_functions"],cell_summary)
 csvout(out/"13_indirect_call_targets.csv",["function_rva","label","site","call_operand","source_cell_rva","source_qword","target_rva","target_owner_rva","target_label","target_module","target_method_index","target_method_token"],indirect_targets)
 csvout(out/"14_api_target_methods.csv",["module","target_label","target_rva","method_index","method_token","pointer_slot_rva"],api_method_rows)
 csvout(out/"15_foliage_config_calls.csv",["function_rva","site","target_rva","target_label","instruction"],api_calls)
 csvout(out/"16_foliage_config_cells.csv",["function_rva","site","cell_rva","cell_section","qword","token","token_index","instruction"],cfg_cells)
 csvout(out/"17_api_target_calls.csv",["function_rva","label","site","target_rva","target_label"],api_target_calls)
 csvout(out/"18_api_target_rip_refs.csv",["function_rva","label","site","cell_rva","cell_section","qword","ascii_preview","instruction"],api_target_rip_refs)
 csvout(out/"19_api_target_owners.csv",["target_rva","target_label","owner_rva","owner_size","exact_function_start"],api_owner_rows)
 (out/"20_api_target_disasm.txt").write_text("\n".join(api_target_disasm)+"\n",encoding="utf-8")
 csvout(out/"21_api_helper_targets.csv",["source_function_rva","source_label","site","target_kind","target_rva","owner_rva","owner_size","exact_function_start","module","method_index","method_token"],helper_target_rows)
 (out/"22_api_helper_disasm.txt").write_text("\n".join(helper_disasm)+"\n",encoding="utf-8")
 csvout(out/"23_api_helper_calls.csv",["function_rva","label","site","target_rva","target_label"],helper_calls)
 csvout(out/"24_api_helper_rip_refs.csv",["function_rva","label","site","cell_rva","cell_section","qword","encoded_type","encoded_index","ascii_preview","instruction"],helper_rip_refs)
 csvout(out/"25_api_helper_summary.csv",["owner_rva","owner_size","module","method_token","target_reference_rows","outgoing_call_rows"],helper_summary)
 window_calls=[x for x in calls_out if int(x["function_rva"],16) in method_window_owner_set]
 window_static_refs=[x for x in global_refs if int(x["function_rva"],16) in method_window_owner_set]
 window_summary=[]
 for st in sorted(method_window_owner_set):
  js=method_window_labels.get(st,[])
  window_summary.append({"owner_rva":hex(st),"owner_size":funcs[st][0]-st,
   "method_indices":",".join(str(j) for j in js),
   "method_tokens":",".join(hex(0x06000000|(j+1)) for j in js),
   "field_operation_rows":sum(1 for x in method_window_field_ops if int(x["function_rva"],16)==st),
   "outgoing_call_rows":sum(1 for x in window_calls if int(x["function_rva"],16)==st)})
 csvout(out/"27_scripts_method_window.csv",["module","method_index","method_token","pointer_slot_rva","pointer_rva","owner_rva","owner_size","pointer_offset_in_owner","exact_function_start"],method_window_rows)
 (out/"28_scripts_window_disasm.txt").write_text("\\n".join(method_window_disasm)+"\\n",encoding="utf-8")
 csvout(out/"29_scripts_window_field_ops.csv",["function_rva","label","site","mnemonic","instruction","operand_index","base","index","displacement","operand_access"],method_window_field_ops)
 csvout(out/"30_scripts_window_calls.csv",["function_rva","label","site","target_rva","target_label"],window_calls)
 csvout(out/"31_scripts_window_static_refs.csv",["function_rva","label","module","method_index","method_token","site","cell_rva","known_name","qword","encoded_token","instruction"],window_static_refs)
 csvout(out/"32_scripts_window_summary.csv",["owner_rva","owner_size","method_indices","method_tokens","field_operation_rows","outgoing_call_rows"],window_summary)

 (out/"09_disasm.txt").write_text("\n".join(dump)+"\n",encoding="utf-8")
 def mset(rva):
  vals=[x["module"] for x in method_rows if int(x["function_rva"],16)==rva]
  return ";".join(sorted(set(vals))) if vals else "NOT_MAPPED"
 def tset(rva):
  vals=[x["method_token"] for x in method_rows if int(x["function_rva"],16)==rva]
  return ";".join(sorted(set(vals))) if vals else "NOT_MAPPED"
 summary=[
  "ANIIMO GA83 FOLIAGE CONFIG METHOD WINDOW TRACE (BOUNDED READ ONLY)",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "FOCUS_FUNCTIONS="+str(len(FOCUS)),
  "FOCUS_FUNCTIONS_FOUND="+str(sum(1 for x in FOCUS if owner(x,funcs,starts) is not None)),
  "CODEGEN_MODULE_CANDIDATES="+str(len(mods)),"VALID_CODEGEN_MODULES="+str(len(valid)),
  "TARGET_METHOD_MAP_ROWS="+str(len(method_rows)),
  "FOLIAGE_GROWDENSITY_MODULE="+mset(0x17A9120),"FOLIAGE_GROWDENSITY_TOKEN="+tset(0x17A9120),
  "FOLIAGE_COUNT_HELPER_MODULE="+mset(0x17A7DA0),"FOLIAGE_COUNT_HELPER_TOKEN="+tset(0x17A7DA0),
  "FOLIAGE_GRASS_PARTICLES_MODULE="+mset(0x17A7AD5),"FOLIAGE_GRASS_PARTICLES_TOKEN="+tset(0x17A7AD5),
  "DIRECT_CALL_XREF_ROWS="+str(len(callers)),"DIRECT_CALLER_FUNCTIONS="+str(len(caller_functions)),
  "STATIC_FUNCTION_POINTER_ROWS="+str(len(ptr_rows)),"STATIC_POINTER_CODE_REF_ROWS="+str(len(ptr_code)),
  "TYPE5_STATIC_TOKEN_ROWS="+str(len(token_rows)),"OBJECT_FIELD_ROWS="+str(len(field_rows)),
  "INDIRECT_CALL_ROWS="+str(len(indirect)),"RESOLVED_INDIRECT_CALL_ROWS="+str(len(indirect_targets)),
  "SELECTED_STATIC_CELL_REF_ROWS="+str(len(global_refs)),"SELECTED_STATIC_CELL_USER_FUNCTIONS="+str(len(global_users)),
  "FOLIAGE_CONFIG_API_CALL_ROWS="+str(len(api_calls)),
  "FOLIAGE_CONFIG_RIP_CELL_ROWS="+str(len(cfg_cells)),
  "API_TARGET_METHOD_MAP_ROWS="+str(len(api_method_rows)),
  "API_TARGETS_MAPPED="+str(len(api_mapped))+"/"+str(len(API_TARGETS)),
  "API_TARGET_OWNER_FUNCTIONS="+str(len(api_owners)),
  "API_TARGET_OUTGOING_CALL_ROWS="+str(len(api_target_calls)),
  "API_TARGET_RIP_REF_ROWS="+str(len(api_target_rip_refs)),
  "API_TARGET_DISASM_FUNCTIONS="+str(len(api_owners)),
  "API_HELPER_TARGET_ROWS="+str(len(helper_target_rows)),
  "API_HELPER_UNIQUE_OWNERS="+str(len(helper_owner_set)),
  "API_HELPER_OUTGOING_CALLS="+str(len(helper_calls)),
  "API_HELPER_RIP_REFS="+str(len(helper_rip_refs)),
  "API_HELPER_DISASSEMBLED_FUNCS="+str(len(helper_owner_set)),
  "SCRIPTS_METHOD_WINDOW_START=19510",
  "SCRIPTS_METHOD_WINDOW_END=19600",
  "SCRIPTS_METHOD_WINDOW_ROWS="+str(len(method_window_rows)),
  "SCRIPTS_METHOD_WINDOW_UNIQUE_OWNERS="+str(len(method_window_owner_set)),
  "SCRIPTS_METHOD_WINDOW_FIELD_OP_ROWS="+str(len(method_window_field_ops)),
  "SCRIPTS_METHOD_WINDOW_OUTGOING_CALLS="+str(len(window_calls)),
  "SCRIPTS_METHOD_WINDOW_STATIC_REFS="+str(len(window_static_refs)),
  "DISASSEMBLED_FUNCTIONS="+str(len(selected)),
  "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
  "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=32"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"10_notes.txt").write_text("\n".join([
  "GA83 FOLIAGE CONFIG METHOD WINDOW TRACE",
  "The scan is entirely static and offline; it has no PID option and uses no process-memory API.",
  "It scans only the focus-function owners and validated direct callers for RIP-relative references to the known FoliageVoxel, GrowDensity, DensityMap, GenerateLeafAABBCompress and SegmentGrass static cells. It deliberately does not disassemble every .pdata function.",
  "It also resolves register-indirect calls when a code pointer is loaded from a RIP-relative cell, then maps resolved targets to CodeGenModule methods where possible.",
  "It maps FoliageVoxel GrowDensity, its count helper and GrassParticlesPerVoxel against all validated IL2CPP CodeGenModule method-pointer arrays.",
  "It also maps the DensityChunkTask/grid producer and downstream vegetation draw/cull functions for cross-pipeline comparison.",
  "Direct E8 candidates are found with a byte-search fast path, then individually validated by Capstone decoding and .pdata function boundaries. Static function-pointer references are listed separately.",
  "Type-5 static cells are reported as encoded tokens only. This scan does not claim to decrypt the protected global-metadata.dat string-literal table.",
  "Selected-function static-cell references identify property/metadata users in the traced call neighborhood, not a complete module-wide census or necessarily live values.",
  "GA82 adds only the direct call targets and out-of-function branch continuations of the nine GA81 wrapper methods, resolves their .pdata owners, disassembles those owners, and records their outgoing calls and RIP-relative references.",
  "Helper tracing remains bounded to one level from the nine wrappers. GA83 additionally scans only Scripts.dll method-table indices 19510 through 19599, maps pointer aliases to .pdata owners, and records only those functions. No complete .pdata or complete module disassembly sweep is performed.",
  "The method window covers the known FoliageVoxel methods around tokens 0x6004c47 through 0x6004c77. It reports reads/writes to common object field offsets including +0x40 and +0x50 for source-value tracing.",
  "The nine target bodies are added as a bounded set to the existing focus/caller scan; no full .pdata disassembly sweep is performed.",
  "The target labels remain neutral call-site descriptions, not assumed Unity API method names. Protected metadata names are not guessed or decrypted.",
  "RIP-relative cells inside FoliageVoxel particle configuration are reported as raw image qwords and Type-5 token candidates; no encrypted metadata is guessed or decrypted.",
  "No setting is recommended for modification until the per-voxel grass count is linked through generated buffers to visible grass draw instances."
 ])+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary));m.close();f.close()
if __name__=="__main__":main()
