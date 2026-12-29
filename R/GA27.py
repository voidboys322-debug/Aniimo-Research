#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
EXPECTED="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
BASE=0x180000000
TABLE=0x6F34F80
WINDOW=0x20000
WORKERS=7
BATCH=1200
LIMIT=100_000_000
CALLS={
 0x1EF45A0:"AddDensityStorage",
 0x1EF5FA0:"DensityChunkTask processor",
 0x1EEC120:"DensityChunkTask storage reference check",
 0x1EED840:"DensityChunkTask instance count",
 0x1EEC3C0:"Density chunk and leaf processing",
 0x1EEDB70:"GenerateLeafAABBCompress",
 0x1EEF880:"DensityMap",
 0x1EF3A40:"AddDensityStorage caller",
 0x1F13AC0:"SegmentGrass",
 0x1ECE420:"Vegetation LOD/cull setup",
 0x1ED46D0:"VegetationNew PerCameraCull",
 0x1ED54A0:"VegetationNew Draw",
 0x1EDAC00:"Vegetation submesh/mesh processing",
 0x25E50D0:"XRenderVegetationDensity",
 0x1EECCD0:"Density compute dispatch helper",
}
_G={}
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def pe(path):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 u16=lambda o:struct.unpack_from("<H",m,o)[0]
 u32=lambda o:struct.unpack_from("<I",m,o)[0]
 u64=lambda o:struct.unpack_from("<Q",m,o)[0]
 if m[:2]!=b"MZ":raise RuntimeError("BAD_MZ")
 p=u32(0x3c)
 if m[p:p+4]!=b"PE\0\0" or u16(p+4)!=0x8664 or u16(p+24)!=0x20b:raise RuntimeError("BAD_PE_X64")
 n=u16(p+6);opt=p+24;sz=u16(p+20);base=u64(opt+24);ss=[]
 for i in range(n):
  o=opt+sz+i*40
  ss.append({"name":bytes(m[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "va":u32(o+12),"vs":u32(o+8),"rs":u32(o+16),"raw":u32(o+20),"flags":u32(o+36)})
 def off(r):
  for s in ss:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
    d=r-s["va"];return s["raw"]+d if d<s["rs"] else None
  return None
 return f,m,ss,off,base
def init(path,targets,data):
 f,m= open(path,"rb"),None
 m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,targets=set(targets),data=data)
def work(batch):
 m=_G["mm"];md=_G["md"];targets=_G["targets"];d=_G["data"]
 direct=[];near=[];pages={};nins=0
 dlo,dhi=d["va"],d["va"]+d["rs"]
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in targets:
     direct.append({"caller":st,"caller_end":en,"ins":ins.address-BASE,
      "target":t,"label":CALLS[t],"mnemonic":ins.mnemonic,"op":ins.op_str,"bytes":ins.bytes.hex()})
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    me=op.mem;addr=None;kind=""
    if me.base==X86_REG_RIP:
     addr=ins.address+ins.size+me.disp-BASE;kind="RIP_REL"
    elif me.base==0 and me.index==0:
     v=me.disp
     if BASE<=v<BASE+0x80000000:addr=v-BASE;kind="ABS"
    if addr is None or not (dlo<=addr<dhi):continue
    page=addr&~0xFFF
    z=pages.setdefault(page,{"refs":0,"functions":set(),"mnemonics":set()})
    z["refs"]+=1;z["functions"].add(st);z["mnemonics"].add(ins.mnemonic)
    if abs(addr-TABLE)<=WINDOW:
     near.append({"caller":st,"caller_end":en,"ins":ins.address-BASE,
      "target":addr,"delta":addr-TABLE,"kind":kind,"operand":oi,
      "mnemonic":ins.mnemonic,"op":ins.op_str,"bytes":ins.bytes.hex()})
 return len(batch),nins,direct,near,pages
def csvout(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def hxrows(rows,keys):
 out=[]
 for r in rows:
  z=dict(r)
  for k in keys:
   if z.get(k) is not None:z[k]=hex(z[k])
  out.append(z)
 return out
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=WORKERS)
 a=ap.parse_args();dll=Path(a.dll);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_HASH_MISMATCH="+digest)
 f,m,ss,off,base=pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_CHANGED")
 pdata=next((s for s in ss if s["name"]==".pdata"),None)
 data=next((s for s in ss if s["name"]==".data"),None)
 if not pdata or not data:raise SystemExit("SECTION_MISSING")
 execs=[s for s in ss if s["flags"]&0x20000000];funcs=[]
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if any(x["va"]<=st and en<=x["va"]+max(x["vs"],x["rs"]) for x in execs):
   fo=off(st);last=off(en-1)
   if fo is not None and last is not None:funcs.append((st,en,fo))
 print("MODE=GA27_DENSITY_CALLGRAPH_DATA_REFS","SHA256="+digest,
  "FUNCTIONS="+str(len(funcs)),"DATA="+hex(data["va"])+"-"+hex(data["va"]+data["rs"]),
  "TABLE="+hex(TABLE),"WORKERS="+str(a.workers),flush=True)
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 direct=[];near=[];pages={};nf=ni=0
 with ProcessPoolExecutor(max_workers=max(1,a.workers),initializer=init,
   initargs=(str(dll),tuple(CALLS.keys()),data)) as pool:
  for i,(a1,a2,dr,nr,pg) in enumerate(pool.map(work,batches,chunksize=1),1):
   nf+=a1;ni+=a2;direct.extend(dr);near.extend(nr)
   for k,v in pg.items():
    z=pages.setdefault(k,{"refs":0,"functions":set(),"mnemonics":set()})
    z["refs"]+=v["refs"];z["functions"].update(v["functions"]);z["mnemonics"].update(v["mnemonics"])
   if i%20==0 or i==len(batches):
    print("PROGRESS_BATCH",i,"/",len(batches),"INSTRUCTIONS",ni,
      "DIRECT_CALLS",len(direct),"NEAR_DATA_REFS",len(near),flush=True)
 direct.sort(key=lambda x:(x["target"],x["caller"],x["ins"]))
 near.sort(key=lambda x:(x["target"],x["caller"],x["ins"]))
 pr=[]
 for k,v in sorted(pages.items()):
  pr.append({"page":hex(k),"refs":v["refs"],"functions":len(v["functions"]),
   "mnemonics":";".join(sorted(v["mnemonics"]))})
 summary=["ANIIMO GA27 DENSITY CALLGRAPH AND DATA XREFS",
  "GAMEASSEMBLY_SHA256="+digest,"P_DATA_FUNCTIONS="+str(len(funcs)),
  "FUNCTIONS_SCANNED="+str(nf),"INSTRUCTIONS_SCANNED="+str(ni),
  "DATA_SECTION_START="+hex(data["va"]),"DATA_SECTION_END="+hex(data["va"]+data["rs"]),
  "TABLE_RVA="+hex(TABLE),"TABLE_WINDOW="+hex(WINDOW),
  "DIRECT_CALL_XREFS="+str(len(direct)),
  "DIRECT_CALLER_FUNCTIONS="+str(len(set(x["caller"] for x in direct))),
  "NEAR_DATA_XREFS="+str(len(near)),
  "NEAR_DATA_CALLER_FUNCTIONS="+str(len(set(x["caller"] for x in near))),
  "DATA_PAGES_REFERENCED="+str(len(pr)),
  "PROCESS_MEMORY_ACCESSED=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01.csv",["target","label","caller","caller_end","ins","mnemonic","op","bytes"],
  hxrows(direct,["target","caller","caller_end","ins"]))
 csvout(out/"02.csv",["target","delta","caller","caller_end","ins","kind","operand","mnemonic","op","bytes"],
  hxrows(near,["target","delta","caller","caller_end","ins"]))
 csvout(out/"03.csv",["page","refs","functions","mnemonics"],pr)
 det=["GA27 FOCUSED REFERENCES"]
 for x in direct:
  det.append("CALL "+hex(x["ins"])+" FN "+hex(x["caller"])+" -> "+hex(x["target"])+" "+x["label"])
  det.append("  "+x["mnemonic"]+" "+x["op"]+" BYTES="+x["bytes"])
 for x in near[:3000]:
  det.append("DATA "+hex(x["ins"])+" FN "+hex(x["caller"])+" -> "+hex(x["target"])+" delta="+hex(x["delta"])+" "+x["kind"])
  det.append("  "+x["mnemonic"]+" "+x["op"]+" BYTES="+x["bytes"])
 if not direct:det.append("NO_DIRECT_CALLS_TO_FOCUS_FUNCTIONS")
 if not near:det.append("NO_DIRECT_CODE_XREFS_TO_DATA_WINDOW")
 (out/"04.txt").write_text("\n".join(det)+"\n",encoding="utf-8")
 for q in out.iterdir():
  if q.is_file() and q.stat().st_size>LIMIT:raise SystemExit("FILE_OVER_100MB="+q.name)
 print("\n".join(summary),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
