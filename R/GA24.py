#!/usr/bin/env python3
import argparse,csv,hashlib,json,mmap,os,struct,multiprocessing as mp,math
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP

EXPECTED="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
BASE=0x180000000
LIMIT=100_000_000
FOCUS={
 0x134BBA1:"Vegetation control registration",
 0x135EAC1:"Vegetation storage LOD controls",
 0x122175E:"Grass/tree/impostor cull distance",
 0x120EB9E:"AcquireCullMapGrass / HomeGrass init",
 0x25E50D0:"XRenderVegetationDensity",
 0x1ECA410:"VegetationUtil.compute kernel setup",
 0x1ECE420:"Vegetation LOD/cull buffer setup",
 0x1EEDB70:"GenerateLeafAABBCompress compute setup",
 0x1EED840:"DensityChunkTask instance count",
 0x1EEC120:"DensityChunkTask storage reference check",
 0x1EEF880:"DensityMap",
 0x1EF45A0:"AddDensityStorage",
 0x1ED46D0:"VegetationNew PerCameraCull",
 0x1ED54A0:"VegetationNew Draw",
 0x1EDAC00:"Vegetation submesh/mesh processing",
 0x1EFECA0:"Vegetation render target",
 0x17A7AD5:"FoliageVoxel grass/flower particles per voxel",
 0x17A9120:"FoliageVoxel GrowDensity",
 0x1F13AC0:"SegmentGrass"
}
API={
 0x4402460:"QualitySettings.get_terrainDetailDensityScale",
 0x44024B0:"QualitySettings.set_terrainDetailDensityScale",
 0x4459CE0:"ComputeShader.FindKernel",
 0x4459DA0:"ComputeShader.SetFloat(int)",
 0x445AD50:"ComputeShader.SetFloat(string)",
 0x4459E80:"ComputeShader.SetVector",
 0x445A2A0:"ComputeShader.Internal_SetBuffer",
 0x445A320:"ComputeShader.Internal_SetGraphicsBuffer",
 0x445A3A0:"ComputeShader.SetConstantComputeBuffer",
 0x445A420:"ComputeShader.SetConstantGraphicsBuffer",
 0x445A520:"ComputeShader.Dispatch"
}
CELLS={
 0x708B2C8:"XRenderVegetationDensity",
 0x70C35D8:"ChangeGrassCullDistance",
 0x70C3608:"ChangeTreeCullDistance",
 0x70C34E8:"ChangeImpostorCullDistance",
 0x7009728:"SetVegetationShow",
 0x700C350:"SetVegetationStorageLodDistance",
 0x700C3F0:"GetVegetationStorageLodDistance",
 0x700F928:"VegetationUtil.compute is null",
 0x700F930:"FillCullMap",
 0x700F960:"UpdateDyeingForCertainVegetation",
 0x700F9D0:"UpdateVisibilityNoDisCull",
 0x700F7E8:"AllLodCount",
 0x700F900:"CullCount",
 0x700F8F8:"CullPlanes",
 0x700F808:"DstCustomCullMap",
 0x700F7D0:"LodArgsCount",
 0x700F7C8:"LodCountBuffer",
 0x700F7B0:"LodOffsetBuffer",
 0x700F860:"PerLodClusterInfoBuffer",
 0x700F8F0:"PerLodInfoBuffer",
 0x700F880:"RWIndirectBuffer",
 0x700F888:"RWIndirectOffsetBuffer",
 0x700F7D8:"RWLodCountBuffer",
 0x700F7C0:"RWLodOffsetBuffer",
 0x700F800:"SrcCullDataBuffer",
 0x700F8D0:"VegetationIndex",
 0x700F7F8:"VisibleCullDataCount",
 0x700F770:"_CustomCullMap",
 0x700F850:"_VegetationVisibility",
 0x7011FE8:"DensityChunkTask invalid instance count",
 0x7012118:"DensityChunkTask storage ref count",
 0x7011F98:"DensityMap",
 0x7011AD8:"AddDensityStorage",
 0x7012080:"GenerateLeafAABBCompress",
 0x700F608:"VegetationNew PerCameraCull",
 0x700F5A8:"VegetationNew Draw",
 0x700F5C8:"VegetationNew Draw invalid buffer",
 0x700F5C0:"VegetationNew Draw null buffer",
 0x6FF2588:"_FoliageVoxel_GrassParticlesPerVoxel",
 0x6FF2590:"_FoliageVoxel_FlowerParticlesPerVoxel",
 0x6FF2578:"_GrowDensity",
 0x6FF8630:"m_EnableVegetation",
 0x700E210:"showVegetationMode",
 0x7017D48:"SegmentGrass",
 0x70B76E0:"AcquireCullMapGrass",
 0x7011F38:"blockInstanceCount"
}
G_MM=None;G_OFF=None;G_BASE=BASE;G_TARGETS=None;G_CELLS=None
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
def init_worker(path,secs,base,targets,cells):
 global G_MM,G_OFF,G_BASE,G_TARGETS,G_CELLS
 f=open(path,"rb");G_MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def off(r):
  for s in secs:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
    d=r-s["va"];return s["raw"]+d if d<s["rs"] else None
  return None
 G_OFF=off;G_BASE=base;G_TARGETS=targets;G_CELLS=cells
def scan_batch(batch):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 calls=[];cellrefs=[];done=0
 for st,en in batch:
  ro=G_OFF(st)
  if ro is None or en<=st or en-st>2_000_000:continue
  for ins in md.disasm(bytes(G_MM[ro:ro+en-st]),G_BASE+st):
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-G_BASE
    if t in G_TARGETS:
     calls.append({"owner":st,"end":en,"site":ins.address-G_BASE,
      "target":t,"label":G_TARGETS[t]})
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     r=ins.address+ins.size+op.mem.disp-G_BASE
     if r in G_CELLS:
      cellrefs.append({"owner":st,"end":en,"site":ins.address-G_BASE,
       "cell":r,"label":G_CELLS[r],"mn":ins.mnemonic,"ops":ins.op_str})
  done+=1
 return done,calls,cellrefs
def chunks(items,n):
 for i in range(0,len(items),n):yield items[i:i+n]
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def fmt(v):return "0x%X"%v
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=7);a=ap.parse_args()
 dll=Path(a.dll);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_SHA_MISMATCH="+digest)
 f,mm,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGEBASE_CHANGED")
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 if not pd:raise SystemExit("PDATA_MISSING")
 ex=[s for s in secs if s["flags"]&0x20000000];fns=[]
 for p in range(pd["raw"],pd["raw"]+pd["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",mm,p)
  if st>=en or en-st>2_000_000:continue
  z=next((q for q in ex if q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"])),None)
  if z and off(st) is not None and off(en-1) is not None:fns.append((st,en))
 ends={x:y for x,y in fns}
 present={x for x in FOCUS if x in ends};missing={x:v for x,v in FOCUS.items() if x not in ends}
 targets=dict(FOCUS);targets.update(API)
 workers=max(1,min(a.workers,os.cpu_count() or 1));calls=[];refs=[];done=0
 print("MODE=GA24_VEGETATION_DENSITY_CALLGRAPH","SHA256="+digest,
  "FUNCTIONS="+str(len(fns)),"FOCUS_FOUND="+str(len(present)),
  "FOCUS_MISSING="+",".join(fmt(x) for x in missing),flush=True)
 ctx=mp.get_context("spawn");nchunks=(len(fns)+499)//500
 with ctx.Pool(workers,initializer=init_worker,
  initargs=(dll,secs,base,targets,CELLS)) as pool:
  for j,(n,cr,rr) in enumerate(pool.imap_unordered(scan_batch,chunks(fns,500),chunksize=1),1):
   done+=n;calls.extend(cr);refs.extend(rr)
   if j%12==0 or j==nchunks:
    print("PASS",done,"/",len(fns),"CALLS",len(calls),"CELL_XREFS",len(refs),flush=True)
 caller_starts=sorted({x["owner"] for x in calls})
 cell_owners=sorted({x["owner"] for x in refs})
 selected=sorted(present|set(caller_starts)|set(cell_owners))
 # Keep the dump focused while retaining every function that touches target cells.
 if len(selected)>450:raise SystemExit("SELECTED_FUNCTION_LIMIT="+str(len(selected)))
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dump=[];callrows=[];insn_count=0
 for st in selected:
  en=ends.get(st)
  if en is None:continue
  ro=off(st)
  if ro is None:continue
  label=FOCUS.get(st,"DIRECT_CALLER_OR_CELL_OWNER")
  dump.extend(["","="*90,"FUNCTION="+fmt(st)+" END="+fmt(en)+" LABEL="+label])
  for ins in md.disasm(bytes(mm[ro:ro+en-st]),base+st):
   site=ins.address-base;ann=[]
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-base
    if t in targets:
     ann.append("CALL="+targets[t])
     callrows.append({"owner":fmt(st),"site":fmt(site),"target":fmt(t),"label":targets[t]})
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     rr=ins.address+ins.size+op.mem.disp-base
     if rr in CELLS:ann.append("CELL="+CELLS[rr]+"@"+fmt(rr))
     if st==0x25E50D0 and ins.mnemonic=="movss":
      fo=off(rr)
      if fo is not None and fo+4<=len(mm):
       val=struct.unpack_from("<f",mm,fo)[0]
       if math.isfinite(val):ann.append("FLOAT_CONST="+repr(val)+"@"+fmt(rr))
   line=" %08X  %-8s %s"%(site,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dump.append(line);insn_count+=1
 csvout(out/"01.csv",["rva","end","size","label"],[
  {"rva":fmt(x),"end":fmt(ends[x]),"size":ends[x]-x,"label":FOCUS.get(x,"")}
  for x in sorted(present)])
 csvout(out/"02.csv",["owner","end","site","target","label"],[
  {"owner":fmt(x["owner"]),"end":fmt(x["end"]),"site":fmt(x["site"]),
   "target":fmt(x["target"]),"label":x["label"]}
  for x in sorted(calls,key=lambda q:(q["label"],q["owner"],q["site"]))])
 csvout(out/"03.csv",["owner","end","site","cell_rva","label","mnemonic","operands"],[
  {"owner":fmt(x["owner"]),"end":fmt(x["end"]),"site":fmt(x["site"]),
   "cell_rva":fmt(x["cell"]),"label":x["label"],"mnemonic":x["mn"],"operands":x["ops"]}
  for x in sorted(refs,key=lambda q:(q["label"],q["owner"],q["site"]))])
 (out/"04.txt").write_text("\n".join(dump)+"\n",encoding="utf-8")
 call_counts={}
 for x in calls:call_counts[x["label"]]=call_counts.get(x["label"],0)+1
 cell_counts={}
 for x in refs:cell_counts[x["label"]]=cell_counts.get(x["label"],0)+1
 by={fmt(k):sorted({x["label"] for x in calls if x["owner"]==k}) for k in caller_starts}
 summary=["ANIIMO GA24 VEGETATION DENSITY CALLGRAPH",
  "GAMEASSEMBLY_SHA256="+digest,"IMAGE_BASE=0x%X"%base,
  "P_DATA_FUNCTIONS="+str(len(fns)),"FOCUS_REQUESTED="+str(len(FOCUS)),
  "FOCUS_FOUND="+str(len(present)),"DIRECT_CALL_XREFS="+str(len(calls)),
  "DIRECT_CALLER_FUNCTIONS="+str(len(caller_starts)),
  "CELL_XREFS="+str(len(refs)),"CELL_OWNER_FUNCTIONS="+str(len(cell_owners)),
  "DISASSEMBLED_FUNCTIONS="+str(len(selected)),
  "DISASSEMBLED_INSTRUCTIONS="+str(insn_count),
  "CALL_COUNTS="+json.dumps(call_counts,sort_keys=True),
  "CELL_COUNTS="+json.dumps(cell_counts,sort_keys=True),
  "DIRECT_CALLER_MAP="+json.dumps(by,sort_keys=True),
  "GAME_FILES_MODIFIED=FALSE","PROCESS_MEMORY_ACCESSED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for q in out.iterdir():
  if q.is_file() and q.stat().st_size>LIMIT:raise SystemExit("FILE_OVER_100MB="+q.name)
 print("\n".join(summary),flush=True)
 mm.close();f.close()
if __name__=="__main__":main()
