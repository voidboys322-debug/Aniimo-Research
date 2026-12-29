#!/usr/bin/env python3
import argparse,csv,hashlib,json,mmap,os,struct,multiprocessing as mp
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM
EXPECTED="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
BASE=0x180000000
LIMIT=100_000_000
TARGETS={
 0x4459CE0:"ComputeShader.FindKernel",
 0x4459DA0:"ComputeShader.SetFloat",
 0x445AD50:"ComputeShader.SetFloat.alt",
 0x4459E80:"ComputeShader.SetVector",
 0x445A2A0:"ComputeShader.Internal_SetBuffer",
 0x445B740:"ComputeShader.Internal_SetBuffer.alt",
 0x445A320:"ComputeShader.Internal_SetGraphicsBuffer",
 0x445A3A0:"ComputeShader.SetConstantComputeBuffer",
 0x445B890:"ComputeShader.SetConstantComputeBuffer.alt",
 0x445A420:"ComputeShader.SetConstantGraphicsBuffer",
 0x445A520:"ComputeShader.Dispatch",
 0x4402460:"QualitySettings.get_terrainDetailDensityScale",
 0x44024B0:"QualitySettings.set_terrainDetailDensityScale"
}
FOCUS=[
 0x1ECA410,0x1ECE420,0x1EEDB70,0x1EED840,0x1EEC120,
 0x1ED46D0,0x1ED54A0,0x1EF45A0,0x1EDAC00,0x1EFECA0,
 0x25E50D0,0x134BBA1,0x135EAC1,0x1AF5790,0x1AF5A00,
 0x1F4A6A0,0x1F4A8A4
]
G_MM=None;G_OFF=None;G_BASE=BASE;G_TARGETS=None
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for x in iter(lambda:f.read(1<<20),b""):h.update(x)
 return h.hexdigest()
def parse(path):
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
def init(path,secs,base,targets):
 global G_MM,G_OFF,G_BASE,G_TARGETS
 f=open(path,"rb");G_MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def off(r):
  for s in secs:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
    d=r-s["va"];return s["raw"]+d if d<s["rs"] else None
  return None
 G_OFF=off;G_BASE=base;G_TARGETS=targets
def batch(items):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;hits=[];done=0
 for st,en in items:
  ro=G_OFF(st)
  if ro is None or en<=st or en-st>2_000_000:continue
  for ins in md.disasm(bytes(G_MM[ro:ro+en-st]),G_BASE+st):
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-G_BASE
    if t in G_TARGETS:
     hits.append({"owner":st,"end":en,"site":ins.address-G_BASE,
      "target":t,"label":G_TARGETS[t]})
  done+=1
 return done,hits
def chunks(x,n):
 for i in range(0,len(x),n):yield x[i:i+n]
def csvout(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def fmtfn(x):return "0x%X"%x
def dump_functions(mm,off,base,ends,starts,labels,path,callrows):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 out=[];seen=set();total=0
 for st in starts:
  if st in seen or st not in ends:continue
  seen.add(st);en=ends[st];ro=off(st)
  if ro is None:continue
  label=labels.get(st,"CALLER")
  out.extend(["","="*92,"FUNCTION="+fmtfn(st)+" END="+fmtfn(en)+" LABEL="+label])
  for ins in md.disasm(bytes(mm[ro:ro+en-st]),base+st):
   rva=ins.address-base;ann=[]
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-base
    if t in TARGETS:ann.append("CALL="+TARGETS[t])
    callrows.append({"owner":fmtfn(st),"site":fmtfn(rva),"target":fmtfn(t),
      "label":TARGETS.get(t,"")})
   line=" %08X  %-8s %s"%(rva,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   out.append(line);total+=1
 path.write_text("\n".join(out)+"\n",encoding="utf-8")
 return len(seen),total
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=7);a=ap.parse_args()
 dll=Path(a.dll);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_SHA_MISMATCH="+digest)
 f,mm,secs,off,base=parse(dll)
 if base!=BASE:raise SystemExit("IMAGEBASE_CHANGED")
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not pdata:raise SystemExit("PDATA_MISSING")
 ex=[s for s in secs if s["flags"]&0x20000000];fns=[]
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",mm,p)
  if st>=en or en-st>2_000_000:continue
  z=next((s for s in ex if s["va"]<=st and en<=s["va"]+max(s["vs"],s["rs"])),None)
  if z and off(st) is not None and off(en-1) is not None:fns.append((st,en))
 ends={x:y for x,y in fns};focus=[x for x in FOCUS if x in ends]
 missing=[fmtfn(x) for x in FOCUS if x not in ends]
 workers=max(1,min(a.workers,os.cpu_count() or 1));hits=[];done=0
 print("MODE=GA23_GLOBAL_CALLERS_READ_ONLY","SHA256="+digest,
  "FUNCTIONS="+str(len(fns)),"FOCUS_FOUND="+str(len(focus)),
  "FOCUS_MISSING="+",".join(missing),flush=True)
 ctx=mp.get_context("spawn");nchunks=(len(fns)+999)//1000
 with ctx.Pool(workers,initializer=init,initargs=(dll,secs,base,TARGETS)) as pool:
  for j,(n,res) in enumerate(pool.imap_unordered(batch,chunks(fns,1000),chunksize=1),1):
   done+=n;hits.extend(res)
   if j%12==0 or j==nchunks:
    print("PASS",done,"/",len(fns),"CALL_XREFS",len(hits),flush=True)
 caller_starts=sorted({x["owner"] for x in hits})
 labels={x:"FOCUS" for x in focus}
 for x in caller_starts:labels.setdefault(x,"CALLER_OF_API")
 for x in TARGETS:labels[x]="UNITY_API_WRAPPER:"+TARGETS[x]
 disasm_starts=sorted(set(focus)|set(caller_starts)|set(TARGETS))
 # Limit accidental explosion while preserving every wrapper caller.
 if len(disasm_starts)>500:raise SystemExit("CALLER_LIMIT="+str(len(disasm_starts)))
 callrows=[]
 nf,ni=dump_functions(mm,off,base,ends,disasm_starts,labels,out/"03.txt",callrows)
 csvout(out/"01.csv",["rva","end","size","label"],[
  {"rva":fmtfn(x),"end":fmtfn(ends[x]),"size":ends[x]-x,"label":labels.get(x,"")}
  for x in disasm_starts if x in ends])
 csvout(out/"02.csv",["owner","end","site","target","label"],[
  {"owner":fmtfn(x["owner"]),"end":fmtfn(x["end"]),"site":fmtfn(x["site"]),
   "target":fmtfn(x["target"]),"label":x["label"]}
  for x in sorted(hits,key=lambda z:(z["label"],z["owner"],z["site"]))])
 csvout(out/"04.csv",["owner","site","target","label"],callrows)
 counts={}
 for x in hits:counts[x["label"]]=counts.get(x["label"],0)+1
 by_owner={}
 for x in hits:by_owner.setdefault(x["owner"],set()).add(x["label"])
 summary=["ANIIMO GA23 GLOBAL DIRECT CALLERS + FOCUSED DISASSEMBLY",
  "GAMEASSEMBLY_SHA256="+digest,"IMAGE_BASE=0x%X"%base,
  "P_DATA_FUNCTIONS="+str(len(fns)),"FOCUS_REQUESTED="+str(len(FOCUS)),
  "FOCUS_FOUND="+str(len(focus)),"CALL_TARGETS="+str(len(TARGETS)),
  "GLOBAL_DIRECT_CALL_XREFS="+str(len(hits)),
  "CALLER_FUNCTIONS="+str(len(caller_starts)),
  "DISASSEMBLED_FUNCTIONS="+str(nf),"DISASSEMBLED_INSTRUCTIONS="+str(ni),
  "CALL_COUNTS="+json.dumps(counts,sort_keys=True),
  "CALLER_OWNER_LABELS="+json.dumps({fmtfn(k):sorted(v) for k,v in by_owner.items()},sort_keys=True),
  "GAME_FILES_MODIFIED=FALSE","PROCESS_MEMORY_ACCESSED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>LIMIT:raise SystemExit("OUTPUT_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True);mm.close();f.close()
if __name__=="__main__":main()
