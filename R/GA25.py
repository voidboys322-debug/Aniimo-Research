#!/usr/bin/env python3
import argparse,csv,hashlib,json,mmap,os,struct,math
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP

EXPECTED="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
BASE=0x180000000
LIMIT=100_000_000
FOCUS={
 0x25E50D0:"XRenderVegetationDensity",
 0x1EF45A0:"AddDensityStorage",
 0x1EF5FA0:"DensityChunkTask processor",
 0x1EEC120:"DensityChunkTask storage reference check",
 0x1EED840:"DensityChunkTask instance count",
 0x1EEC3C0:"Density chunk and leaf processing",
 0x1EEDB70:"GenerateLeafAABBCompress compute setup",
 0x1EEF880:"DensityMap",
 0x1ECE420:"Vegetation LOD/cull buffer setup",
 0x1ED46D0:"VegetationNew PerCameraCull",
 0x1ED54A0:"VegetationNew Draw",
 0x1EDAC00:"Vegetation submesh/mesh processing",
 0x1F13AC0:"SegmentGrass",
 0x120EB9E:"AcquireCullMapGrass / HomeGrass init",
 0x122175E:"Grass/tree/impostor cull distance",
 0x134BBA1:"Vegetation control registration",
 0x135EAC1:"Vegetation storage LOD controls",
 0x1376F3E:"showVegetationMode registration",
 0x21DC340:"m_EnableVegetation registration",
 0x1C523F0:"ComputeShader float setters (5 params)"
}
API={
 0x4459DA0:"ComputeShader.SetFloat(int)",
 0x445AD50:"ComputeShader.SetFloat(string)",
 0x445A320:"ComputeShader.Internal_SetGraphicsBuffer",
 0x445A420:"ComputeShader.SetConstantGraphicsBuffer",
 0x445A520:"ComputeShader.Dispatch",
 0x4459CE0:"ComputeShader.FindKernel"
}
TARGETS=dict(FOCUS);TARGETS.update(API)
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def parse_pe(path):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 u16=lambda o:struct.unpack_from("<H",m,o)[0]
 u32=lambda o:struct.unpack_from("<I",m,o)[0]
 u64=lambda o:struct.unpack_from("<Q",m,o)[0]
 if m[:2]!=b"MZ":raise RuntimeError("BAD_MZ")
 pe=u32(0x3c)
 if m[pe:pe+4]!=b"PE\0\0" or u16(pe+4)!=0x8664:raise RuntimeError("BAD_PE_X64")
 n=u16(pe+6);opt=pe+24;osz=u16(pe+20)
 if u16(opt)!=0x20b:raise RuntimeError("NOT_PE32_PLUS")
 base=u64(opt+24);secs=[]
 for i in range(n):
  o=opt+osz+i*40
  secs.append({"name":bytes(m[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "va":u32(o+12),"vs":u32(o+8),"rs":u32(o+16),"raw":u32(o+20),"flags":u32(o+36)})
 def off(r):
  for s in secs:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
    d=r-s["va"];return s["raw"]+d if d<s["rs"] else None
  return None
 return f,m,secs,off,base
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def fmt(v):return "0x%X"%v
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_SHA_MISMATCH="+digest)
 f,mm,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGEBASE_CHANGED")
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not pdata:raise SystemExit("PDATA_MISSING")
 exec_secs=[s for s in secs if s["flags"]&0x20000000]
 fns=set()
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",mm,p)
  if st>=en or en-st>2_000_000:continue
  if any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in exec_secs):
   if off(st) is not None and off(en-1) is not None:fns.add(st)
 missing=[fmt(x) for x in FOCUS if x not in fns]
 # Find absolute pointers to known native function entry points in initialized data.
 data_secs=[s for s in secs if s["name"] in (".rdata",".data")]
 if not data_secs:
  data_secs=[s for s in secs if (s["flags"]&0x40000000) and not (s["flags"]&0x20000000)
             and s["name"] not in (".pdata",".reloc")]
 targets={base+r:label for r,label in TARGETS.items()}
 hits=[]
 qword=struct.Struct("<Q")
 print("MODE=GA25_NATIVE_FUNCTION_POINTER_XREFS","SHA256="+digest,
       "FUNCTIONS="+str(len(fns)),"DATA_SECTIONS="+",".join(x["name"] for x in data_secs),flush=True)
 for s in data_secs:
  start=s["raw"];end=min(len(mm),start+s["rs"])
  if end-start<8:continue
  first=start+((-(s["va"]))&7)
  for fo in range(first,end-7,8):
   v=qword.unpack_from(mm,fo)[0]
   label=targets.get(v)
   if label:
    hits.append({"section":s["name"],"slot_rva":s["va"]+(fo-start),
      "file_off":fo,"target_rva":v-base,"target":label,"value":fmt(v)})
  print("SCANNED",s["name"],"BYTES",end-start,"HITS",len(hits),flush=True)
 # Cluster pointer hits by nearby qword slot locations in the same data section.
 groups={}
 for i,h in enumerate(sorted(hits,key=lambda x:(x["section"],x["slot_rva"]))):
  prev=groups.get(h["section"],[])
  if prev and h["slot_rva"]-prev[-1]["members"][-1]["slot_rva"]<=0x100:prev[-1]["members"].append(h)
  else:prev.append({"members":[h]})
  groups[h["section"]]=prev
 group_rows=[];context_rows=[];group_id=0
 for sec,clusters in groups.items():
  for cl in clusters:
   group_id+=1;members=cl["members"];lo=min(x["slot_rva"] for x in members);hi=max(x["slot_rva"] for x in members)
   for h in members:
    h["group"]=group_id
    group_rows.append({"group":group_id,"section":sec,"slot_rva":fmt(h["slot_rva"]),
      "target_rva":fmt(h["target_rva"]),"target":h["target"],"value":h["value"],
      "cluster_start":fmt(lo),"cluster_end":fmt(hi),"cluster_hits":len(members)})
   s=next(x for x in data_secs if x["name"]==sec)
   for slot in range(max(s["va"],lo-0x40),min(s["va"]+s["rs"]-8,hi+0x40)+1,8):
    fo=s["raw"]+(slot-s["va"])
    v=qword.unpack_from(mm,fo)[0]
    if base<=v<base+0x40000000:
     rv=v-base
     near=TARGETS.get(rv,"")
     if not near and rv in fns:near="FUNCTION_ENTRY"
     if near or v in targets:
      context_rows.append({"group":group_id,"section":sec,"slot_rva":fmt(slot),
        "value":fmt(v),"pointed_rva":fmt(rv),"label":near or targets.get(v,"")})
 # Resolve the five SetFloat(string) name-token cells referenced by 0x1C523F0.
 setfloat_rows=[]
 st=0x1C523F0
 ro=off(st)
 end=next((x for x in []),None)
 pentry=next((struct.unpack_from("<III",mm,p) for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12)
              if struct.unpack_from("<I",mm,p)[0]==st),None)
 if pentry:
  fn_end=pentry[1];md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
  code=bytes(mm[ro:off(fn_end-1)+1-ro])
  ins=list(md.disasm(code,base+st))
  for i,x in enumerate(ins):
   if x.mnemonic=="call" and x.operands and x.operands[0].type==X86_OP_IMM and x.operands[0].imm-base==0x445AD50:
    prev=next((z for z in reversed(ins[max(0,i-5):i]) if z.mnemonic=="mov" and len(z.operands)>=2 and z.operands[1].type==X86_OP_MEM and z.operands[1].mem.base==X86_REG_RIP),None)
    cell=None;token=None;hexval=""
    if prev:
     cell=prev.address+prev.size+prev.operands[1].mem.disp-base
     fo=off(cell)
     if fo is not None and fo+8<=len(mm):
      token=struct.unpack_from("<Q",mm,fo)[0];hexval=fmt(token)
    setfloat_rows.append({"call_rva":fmt(x.address-base),"cell_rva":fmt(cell) if cell is not None else "",
      "token_qword":hexval,"token_high":fmt((token>>32)&0xffffffff) if token is not None else "",
      "token_low":fmt(token&0xffffffff) if token is not None else ""})
 # Emit compact focused disassembly for the relevant density setup and setter owner.
 dump=[];md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 selected=[x for x in FOCUS if x in fns]
 for st in selected:
  p=next((p for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12)
    if struct.unpack_from("<I",mm,p)[0]==st),None)
  if p is None:continue
  _,en,_=struct.unpack_from("<III",mm,p);r=off(st)
  if r is None:continue
  dump.extend(["","="*80,"FUNCTION="+fmt(st)+" END="+fmt(en)+" LABEL="+FOCUS[st]])
  for ins in md.disasm(bytes(mm[r:off(en-1)+1-r]),base+st):
   ann=[]
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-base
    if t in TARGETS:ann.append("CALL="+TARGETS[t])
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     rr=ins.address+ins.size+op.mem.disp-base
     if st==0x25E50D0 and ins.mnemonic=="movss":
      fo=off(rr)
      if fo is not None and fo+4<=len(mm):
       val=struct.unpack_from("<f",mm,fo)[0]
       if math.isfinite(val):ann.append("FLOAT_CONST="+repr(val)+"@"+fmt(rr))
     if st==0x1C523F0 and ins.mnemonic=="mov":
      ann.append("RIP_CELL="+fmt(rr))
   line=" %08X  %-8s %s"%(ins.address-base,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dump.append(line)
 # Summary and bounded report.
 csvout(out/"01.csv",["group","section","slot_rva","target_rva","target","value","cluster_start","cluster_end","cluster_hits"],group_rows)
 csvout(out/"02.csv",["group","section","slot_rva","value","pointed_rva","label"],context_rows)
 csvout(out/"03.csv",["call_rva","cell_rva","token_qword","token_high","token_low"],setfloat_rows)
 (out/"04.txt").write_text("\n".join(dump)+"\n",encoding="utf-8")
 summary=["ANIIMO GA25 NATIVE FUNCTION POINTER XREFS",
  "GAMEASSEMBLY_SHA256="+digest,"IMAGE_BASE="+fmt(base),
  "P_DATA_FUNCTIONS="+str(len(fns)),"DATA_SECTIONS="+",".join(x["name"] for x in data_secs),
  "TARGETS="+str(len(TARGETS)),"FUNCTION_POINTER_HITS="+str(len(hits)),
  "POINTER_CLUSTERS="+str(group_id),"CONTEXT_FUNCTION_POINTER_ROWS="+str(len(context_rows)),
  "SETFLOAT_STRING_CALLS="+str(len(setfloat_rows)),
  "SETFLOAT_CELLS="+json.dumps(setfloat_rows,separators=(",",":")),
  "MISSING_FOCUS="+",".join(missing),
  "XRENDER_POINTER_HITS="+str(sum(1 for x in hits if x["target_rva"]==0x25E50D0)),
  "DENSITY_PIPELINE_POINTER_HITS="+str(sum(1 for x in hits if x["target_rva"] in
    (0x1EF45A0,0x1EF5FA0,0x1EEC120,0x1EED840,0x1EEC3C0,0x1EEDB70,0x1EEF880))),
  "GAME_FILES_MODIFIED=FALSE","PROCESS_MEMORY_ACCESSED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for q in out.iterdir():
  if q.is_file() and q.stat().st_size>LIMIT:raise SystemExit("FILE_OVER_100MB="+q.name)
 print("\n".join(summary),flush=True)
 mm.close();f.close()
if __name__=="__main__":main()
