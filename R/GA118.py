#!/usr/bin/env python3
"""GA118: GrowDensity field lineage, property sink, GPU-facing consumers."""
import argparse,csv,hashlib,struct,time,re
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_OP_REG
BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
FOCUS={
 0x17a780:"near_writer_adapter",0x1b00250:"method1579_pair_writer",
 0x17a7a00:"method19540_initializer",0x17a7aa0:"method19541_registry_wrapper",
 0x17a7da0:"position_list_helper",0x17a80b0:"generation_dispatcher",
 0x17a8260:"generation_callback",0x17a82e0:"mode1_voxel_builder",
 0x17a8750:"spatial_sampler",0x17a8c10:"generation_gate",
 0x17a8e70:"generated_position_helper",0x17a9120:"GrowDensity_route_A",
 0x17a93a0:"Blossom_route_B",0x17b6710:"method19710_mode_values_writer",
 0x17f9270:"method20596_writer_candidate",
 0x1822d45b0:"property_value_sink_candidate",
 0x1822d6e70:"resource_property_accessor_candidate",
 0x1802d5b30:"property_resolver_candidate",
 0x1806594e0:"numeric_conversion_candidate"
}
SEEDS={0x17a9120,0x17a93a0,0x17a8750,0x17a8c10,0x17a80b0,0x17a82e0,0x17a7a00,0x17a7da0}
KEYFIELDS={0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x58,0x5c,0x60,0x64,0x68}
PROPERTY_TERMS=["_GrowDensity","_GrowRange","_GrowGroupCount","_Blossom_GrowRange","_Blossom_GrowGroupCount","_FoliageVoxel_GrassParticlesPerVoxel","_FoliageVoxel_FlowerParticlesPerVoxel","Vegetation","Foliage","ComputeShader","GraphicsBuffer","ComputeBuffer","DrawMeshInstancedIndirect","RenderMeshIndirect","DrawProceduralIndirect","Dispatch","DispatchCompute","SetFloat","SetBuffer","CopyCount","IndirectArgs","instanceCount","argsBuffer","CommandBuffer","DrawMesh","DrawProcedural","RenderMesh"]
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def mids(lookup,st):return ",".join(map(str,lookup.get(st,[])))
def owner_ids(lookup,byidx,rv):return ",".join(str(i) for i,st in byidx.items() if st==rv)
def direct_rows(m,secs,off,funcs,starts,targets,lookup,tier):
 raw=g.direct_calls(m,secs,off,funcs,starts,set(targets));out=[]
 for x in raw:
  y=x.copy();tr=int(y["target_rva"],16);cr=int(y["caller_rva"],16)
  y["tier"]=tier;y["target_role"]=FOCUS.get(tr,"");y["caller_methods"]=mids(lookup,cr)
  out.append(y)
 return out
def scan_writers_chunk(args):
 m,part,lookup=args;md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 rows=[];fps=[]
 for st,en,fo in part:
  methods=mids(lookup,st);groups={}
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM:continue
    me=op.mem
    if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index or me.disp not in KEYFIELDS:continue
    ac=g.access(op,ins)
    if ac not in ("R","W","RW"):continue
    br=ins.reg_name(me.base).lower();key=(st,br)
    item={"function_rva":hex(st),"methods":methods,"base_register":br,"site_rva":hex(ins.address-BASE),
     "field_offset":hex(me.disp),"access":ac,"size":op.size,"instruction":ins.mnemonic+" "+ins.op_str}
    groups.setdefault(key,[]).append(item)
  for (owner,br),items in groups.items():
   w=lambda o:sum(1 for x in items if int(x["field_offset"],16)==o and x["access"] in ("W","RW"))
   r=lambda o:sum(1 for x in items if int(x["field_offset"],16)==o and x["access"] in ("R","RW"))
   if not (w(0x34) or w(0x3c)) and owner not in SEEDS:continue
   ofs={int(x["field_offset"],16) for x in items}
   score=12*w(0x34)+12*w(0x3c)+4*w(0x30)+3*w(0x38)+2*w(0x40)+2*w(0x50)+2*w(0x5c)+w(0x64)+w(0x68)+r(0x34)+r(0x3c)
   fp={"function_rva":hex(owner),"methods":methods,"base_register":br,
    "offsets":",".join(hex(x) for x in sorted(ofs)),"w30":w(0x30),"w34":w(0x34),"w38":w(0x38),
    "w3c":w(0x3c),"w40":w(0x40),"w50":w(0x50),"w5c":w(0x5c),
    "r30":r(0x30),"r34":r(0x34),"r38":r(0x38),"r3c":r(0x3c),
    "score":score,"generation_owner":str(owner in SEEDS).lower()}
   rows.extend(items);fps.append(fp)
 return rows,fps
def string_hits(blob,base_rva,section,terms,limit=120):
 out=[]
 for term in terms:
  b=term.encode("ascii");p=0;n=0
  while n<limit:
   p=blob.find(b,p)
   if p<0:break
   a=p
   while a>0 and blob[a-1] in range(32,127) and p-a<160:a-=1
   z=p+len(b)
   while z<len(blob) and blob[z] in range(32,127) and z-p<160:z+=1
   out.append({"section":section,"rva":hex(base_rva+p),"term":term,"string":blob[a:z].decode("ascii","replace")})
   p+=len(b);n+=1
 return out
def rip_refs(m,secs,off,funcs,selected,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;rows=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    rv=ins.address+ins.size+op.mem.disp-BASE;po=off(rv)
    if po is None:continue
    raw=bytes(m[po:min(po+48,len(m))])
    q=[]
    for k in (0,8,16,24,32,40):
     if po+k+8<=len(m):
      v=struct.unpack_from("<Q",m,po+k)[0];q.append(hex(v))
    asc="".join(chr(x) if 32<=x<127 else "." for x in raw)
    rows.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(ins.address-BASE),
     "data_rva":hex(rv),"instruction":ins.mnemonic+" "+ins.op_str,"qwords":";".join(q),
     "ascii_window":asc})
 return rows
def indirect_calls(m,funcs,selected,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;rows=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if not ins.group(CS_GRP_CALL) or not ins.operands:continue
   op=ins.operands[0]
   if op.type==X86_OP_IMM:continue
   kind="REGISTER" if op.type==X86_OP_REG else "MEMORY" if op.type==X86_OP_MEM else str(op.type)
   rows.append({"function_rva":hex(st),"methods":mids(lookup,st),"site_rva":hex(ins.address-BASE),
    "operand":ins.op_str,"kind":kind})
 return rows
def contexts(m,funcs,selected,lookup,callrows):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;out=[];calls={}
 for x in callrows:calls.setdefault(int(x["caller_rva"],16),{}).setdefault(int(x["call_site_rva"],16),[]).append(x)
 for st in sorted(selected):
  if st not in funcs or st not in calls:continue
  en,fo=funcs[st];ins=list(md.disasm(m[fo:fo+en-st],BASE+st));by={x.address:i for i,x in enumerate(ins)}
  out.append("\n"+"="*84+"\nFUNCTION="+hex(st)+" METHODS="+mids(lookup,st))
  for site,xs in calls[st].items():
   ix=by.get(BASE+site)
   if ix is None:continue
   rcx="unknown"
   for j in range(ix-1,max(-1,ix-22),-1):
    z=ins[j]
    if z.operands and z.operands[0].type==X86_OP_REG and z.reg_name(z.operands[0].reg).lower() in ("rcx","ecx"):
     rcx="%08X %s %s"%(z.address-BASE,z.mnemonic,z.op_str);break
   out.append("\nCALL="+hex(site)+" TARGET="+",".join(sorted({x["target_role"] for x in xs}))+" RCX_LAST_DEF="+rcx)
   for j in range(max(0,ix-12),min(len(ins),ix+7)):
    z=ins[j];out.append((">>" if j==ix else "  ")+" %08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str))
 return "\n".join(out)+"\n"
def selected_disasm(m,funcs,selected,lookup):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=False;out=[]
 for st in sorted(selected):
  if st not in funcs:continue
  en,fo=funcs[st]
  out.append("\n"+"="*84+"\nFUNCTION="+hex(st)+" METHODS="+mids(lookup,st)+" SIZE="+str(en-st))
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   out.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 return "\n".join(out)+"\n"
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=7);a=ap.parse_args()
 dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds,ms=sha(dll),sha(meta)
 if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,secname,base=g.parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 funcs,starts=g.pdata_functions(m,secs,off);sm=g.scripts_module(m,secs,off,secname);lookup,byidx,_=g.method_map(m,sm,funcs,starts)
 missing=sorted(SEEDS-set(funcs))
 if missing:raise SystemExit("GENERATION_METHOD_MISSING="+",".join(hex(x) for x in missing))
 print("PHASE=MAP PDATA="+str(len(funcs))+" SCRIPT_METHODS="+str(sm["count"])+" SCRIPT_OWNERS="+str(len(lookup)),flush=True)
 # Direct inbound across all generation methods and suspected property API sinks.
 direct=direct_rows(m,secs,off,funcs,starts,FOCUS,lookup,"DIRECT_INBOUND")
 callers={int(x["caller_rva"],16) for x in direct}
 api_owners={g.owner(rv,funcs,starts) for rv in FOCUS}
 api_owners={x for x in api_owners if x is not None}
 # Upstream of generation entrypoints and property sinks.
 upstream=direct_rows(m,secs,off,funcs,starts,callers,lookup,"UPSTREAM_CALLER") if len(callers)<=450 else []
 upowners={int(x["caller_rva"],16) for x in upstream}
 selected=api_owners|callers|upowners|SEEDS
 if len(selected)>900:raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(selected)))
 codebytes=sum(funcs[x][0]-x for x in selected if x in funcs)
 if codebytes>80_000_000:raise SystemExit("SELECTED_CODE_LIMIT="+str(codebytes))
 print("PHASE=CALL_GRAPH DIRECT="+str(len(direct))+" CALLERS="+str(len(callers))+" UPSTREAM="+str(len(upstream))+" SELECTED="+str(len(selected)),flush=True)
 # Full PDATA field writer scan for +0x34 and +0x3c, in parallel.
 entries=[(st,en,fo) for st,(en,fo) in funcs.items()]
 chunk=(len(entries)+a.workers-1)//a.workers
 parts=[entries[i:i+chunk] for i in range(0,len(entries),chunk)]
 t=time.monotonic()
 with ThreadPoolExecutor(max_workers=a.workers) as ex:
  raw=list(ex.map(scan_writers_chunk,[(m,p,lookup) for p in parts]))
 writer_rows=[x for rows0,fp0 in raw for x in rows0]
 fps=[x for rows0,fp0 in raw for x in fp0]
 fps=sorted(fps,key=lambda x:(-x["score"],x["function_rva"]))
 print("PHASE=ALL_PDATA_FIELD_SCAN WRITER_GROUPS="+str(len(fps))+" WRITER_SITES="+str(len(writer_rows))+" ELAPSED_S="+str(round(time.monotonic()-t,1)),flush=True)
 # Prioritize fields in generation method owners, plus highest-scoring candidates.
 fp_keep=[x for x in fps if x["generation_owner"]=="true"]+fps[:600]
 fp_keep=list({(x["function_rva"],x["base_register"]):x for x in fp_keep}.values())
 keepkeys={(x["function_rva"],x["base_register"]) for x in fp_keep}
 write_keep=[x for x in writer_rows if (x["function_rva"],x["base_register"]) in keepkeys]
 # Static strings and static pointer-like references.
 sh=[]
 for s in secs:
  if s["name"] in (".rdata",".data"):
   blob=bytes(m[s["raw"]:min(len(m),s["raw"]+s["rs"])])
   sh.extend(string_hits(blob,s["va"],s["name"],PROPERTY_TERMS))
 mh=[]
 mb=meta.read_bytes()
 for term in PROPERTY_TERMS:
  b=term.encode("ascii");p=0;n=0
  while n<80:
   p=mb.find(b,p)
   if p<0:break
   mh.append({"offset":hex(p),"term":term,"context":mb[max(0,p-20):min(len(mb),p+len(b)+20)].hex()})
   p+=len(b);n+=1
 deep=SEEDS|api_owners
 rip=rip_refs(m,secs,off,funcs,selected,lookup)
 ind=indirect_calls(m,funcs,selected,lookup)
 ctx=contexts(m,funcs,selected,lookup,direct+upstream)
 full=selected_disasm(m,funcs,deep,lookup)
 # Direct outgoing edges of the core generation route.
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;outbound=[]
 for st in sorted(SEEDS):
  en,fo=funcs[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    outbound.append({"caller_rva":hex(st),"caller_method":mids(lookup,st),"site_rva":hex(ins.address-BASE),
     "target_rva":hex(tr),"target_owner":hex(g.owner(tr,funcs,starts) or -1)})
 # Multi-target callers that directly connect route, writer candidates or property API.
 bycaller={}
 for x in direct:bycaller.setdefault(x["caller_rva"],set()).add(x["target_role"])
 multi=[{"caller_rva":k,"caller_methods":mids(lookup,int(k,16)),"target_roles":";".join(sorted(v))}
  for k,v in bycaller.items() if len(v)>1]
 targetrows=[{"target_rva":hex(rv),"role":role,"script_methods":owner_ids(lookup,byidx,rv),
  "is_pdata_start":str(rv in funcs).lower(),"inbound_calls":sum(1 for x in direct if int(x["target_rva"],16)==rv)} for rv,role in FOCUS.items()]
 summary=[
 "ANIIMO GA118 GROWDENSITY FIELD DATAFLOW AND GPU SINK TRACE (STATIC READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"P_DATA_FUNCTIONS="+str(len(funcs)),
 "SCRIPTS_METHOD_COUNT="+str(sm["count"]),"SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
 "FOCUS_TARGETS="+str(len(FOCUS)),"DIRECT_INBOUND_ROWS="+str(len(direct)),
 "DIRECT_CALLER_OWNERS="+str(len(callers)),"UPSTREAM_CALL_ROWS="+str(len(upstream)),
 "UPSTREAM_CALLER_OWNERS="+str(len(upowners)),"MULTI_TARGET_CALLERS="+str(len(multi)),
 "SELECTED_OWNERS="+str(len(selected)),"SELECTED_CODE_BYTES="+str(codebytes),
 "ALL_PDATA_MATCHED_FIELD_GROUPS="+str(len(fps)),"SAVED_FIELD_WRITER_GROUPS="+str(len(fp_keep)),
 "SAVED_FIELD_ACCESS_SITES="+str(len(write_keep)),"STATIC_STRING_HITS="+str(len(sh)),
 "METADATA_PROPERTY_HITS="+str(len(mh)),"FOCUS_RIP_REFERENCE_ROWS="+str(len(rip)),
 "SELECTED_INDIRECT_CALLS="+str(len(ind)),"CORE_OUTBOUND_CALLS="+str(len(outbound)),
 "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
 "REPORT_FILES=14","GA118_GROWDENSITY_TRACE_COMPLETE=True"]
 csvout(out/"00_focus_targets.csv",["target_rva","role","script_methods","is_pdata_start","inbound_calls"],targetrows)
 csvout(out/"01_direct_inbound.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],direct)
 csvout(out/"02_upstream_callers.csv",["tier","target_rva","target_role","caller_rva","caller_methods","call_site_rva","caller_size"],upstream)
 csvout(out/"03_multi_target_callers.csv",["caller_rva","caller_methods","target_roles"],multi)
 csvout(out/"04_field_writer_fingerprints.csv",["function_rva","methods","base_register","offsets","w30","w34","w38","w3c","w40","w50","w5c","r30","r34","r38","r3c","score","generation_owner"],fp_keep)
 csvout(out/"05_field_writer_sites.csv",["function_rva","methods","base_register","site_rva","field_offset","access","size","instruction"],write_keep)
 csvout(out/"06_core_outbound_calls.csv",["caller_rva","caller_method","site_rva","target_rva","target_owner"],outbound)
 (out/"07_core_call_contexts.txt").write_text(ctx,encoding="utf-8")
 csvout(out/"08_focus_rip_refs.csv",["function_rva","methods","site_rva","data_rva","instruction","qwords","ascii_window"],rip)
 csvout(out/"09_property_strings_gameassembly.csv",["section","rva","term","string"],sh)
 csvout(out/"10_property_strings_metadata.csv",["offset","term","context"],mh)
 csvout(out/"11_selected_indirect_calls.csv",["function_rva","methods","site_rva","operand","kind"],ind)
 (out/"12_selected_disasm.txt").write_text(full,encoding="utf-8")
 (out/"13_summary.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>=100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 print("===== ROUTE/PROPERTY INBOUND =====",flush=True)
 for x in direct:print(",".join([x["target_rva"],x["target_role"],x["caller_rva"],x["caller_methods"],x["call_site_rva"]]),flush=True)
 print("===== TOP +34/+3C WRITERS =====",flush=True)
 for x in fp_keep[:90]:print(",".join([x["function_rva"],x["methods"],x["base_register"],x["offsets"],str(x["w34"]),str(x["w3c"]),str(x["score"])]),flush=True)
 print("===== PROPERTY STRING HITS =====",flush=True)
 for x in sh[:100]:print(",".join([x["section"],x["rva"],x["term"],x["string"]]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
