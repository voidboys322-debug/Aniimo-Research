#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
EXPECTED="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
BASE=0x180000000
WORKERS=7
BATCH=1200
LIMIT=100_000_000
FOCUS={
 0x1EF8C65:"AddDensityStorage upstream",
 0x1EF3A40:"AddDensityStorage wrapper",
 0x1EF45A0:"AddDensityStorage",
 0x1EF7E28:"DensityChunkTask wrapper",
 0x1EF5FA0:"DensityChunkTask processor",
 0x1EEC120:"DensityChunkTask storage check",
 0x1EEC3C0:"Density chunk and leaf processing",
 0x1EECCD0:"Density compute dispatch helper",
 0x1EEDB70:"GenerateLeafAABBCompress",
 0x1EEF880:"DensityMap",
 0x1EED840:"DensityChunkTask instance count",
 0x1EF4900:"Density storage adjacent",
 0x1EF4C20:"Density storage adjacent 2",
 0x1EF53D0:"Density storage adjacent 3",
 0x1EF5B40:"Density task adjacent",
 0x1EF5E50:"Density task adjacent 2",
 0x1EF6490:"Density task adjacent 3",
 0x1F13AC0:"SegmentGrass",
}
RELATED={
 0x1ED46D0:"VegetationNew PerCameraCull",
 0x1ED54A0:"VegetationNew Draw",
 0x1EDAC00:"Vegetation submesh/mesh processing",
}
TARGETS=dict(FOCUS);TARGETS.update(RELATED)
_G={}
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
 p=u32(0x3c)
 if m[p:p+4]!=b"PE\0\0" or u16(p+4)!=0x8664 or u16(p+24)!=0x20b:raise RuntimeError("BAD_PE_X64")
 n=u16(p+6);opt=p+24;sz=u16(p+20);base=u64(opt+24);sections=[]
 for i in range(n):
  o=opt+sz+i*40
  sections.append({"name":bytes(m[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "va":u32(o+12),"vs":u32(o+8),"rs":u32(o+16),"raw":u32(o+20),"flags":u32(o+36)})
 def off(r):
  for s in sections:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
    d=r-s["va"];return s["raw"]+d if d<s["rs"] else None
  return None
 return f,m,sections,off,base
def section_for(r,sections):
 for s in sections:
  if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):return s
 return None
def init_worker(path,targets):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,targets=set(targets))
def work(batch):
 m=_G["mm"];md=_G["md"];targets=_G["targets"];rows=[];nins=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   if ins.mnemonic not in ("call","jmp") or not ins.operands or ins.operands[0].type!=X86_OP_IMM:continue
   t=ins.operands[0].imm-BASE
   if t in targets:
    rows.append({"caller":st,"caller_end":en,"ins":ins.address-BASE,
     "target":t,"label":TARGETS[t],"mnemonic":ins.mnemonic,"op":ins.op_str,"bytes":ins.bytes.hex()})
 return len(batch),nins,rows
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def hx(rows,keys):
 out=[]
 for r in rows:
  z=dict(r)
  for k in keys:
   if z.get(k) is not None:z[k]=hex(z[k])
  out.append(z)
 return out
def printable(b):
 b=b.split(b"\0",1)[0]
 if len(b)<4:return ""
 try:s=b.decode("utf-8")
 except UnicodeDecodeError:return ""
 if sum((c.isprintable() or c in "\t\r\n") for c in s)/max(1,len(s))<0.9:return ""
 return s[:120]
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=WORKERS)
 a=ap.parse_args();dll=Path(a.dll);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_HASH_MISMATCH="+digest)
 f,m,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_CHANGED")
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not pdata:raise SystemExit("PDATA_MISSING")
 execsecs=[s for s in secs if s["flags"]&0x20000000];funcs=[];fnmap={}
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in execsecs):
   fo=off(st);last=off(en-1)
   if fo is not None and last is not None:
    funcs.append((st,en,fo));fnmap[st]=(en,fo)
 missing=[hex(x) for x in FOCUS if x not in fnmap]
 print("MODE=GA28_DENSITY_FUNCTION_DISASSEMBLY","SHA256="+digest,
  "FUNCTIONS="+str(len(funcs)),"FOCUS="+str(len(FOCUS)),"WORKERS="+str(a.workers),flush=True)
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 calls=[];nf=ni=0
 with ProcessPoolExecutor(max_workers=max(1,a.workers),initializer=init_worker,
  initargs=(str(dll),tuple(TARGETS.keys()))) as pool:
  for i,(x,y,rr) in enumerate(pool.map(work,batches,chunksize=1),1):
   nf+=x;ni+=y;calls.extend(rr)
   if i%20==0 or i==len(batches):
    print("PROGRESS_BATCH",i,"/",len(batches),"INSTRUCTIONS",ni,"CALL_XREFS",len(calls),flush=True)
 calls.sort(key=lambda x:(x["target"],x["caller"],x["ins"]))
 # Full disassembly of selected pipeline functions and direct callers discovered in GA27.
 selected=set(FOCUS)
 selected.update(x["caller"] for x in calls if x["target"] in FOCUS)
 dis_rows=[];rip_rows=[];dump=[]
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 for st in sorted(selected):
  if st not in fnmap:continue
  en,fo=fnmap[st];code=m[fo:fo+(en-st)]
  name=FOCUS.get(st,"Caller discovered by GA28")
  dump.extend(["","="*86,"FUNCTION="+hex(st)+" END="+hex(en)+" SIZE="+str(en-st)+" LABEL="+name])
  for ins in md.disasm(code,BASE+st):
   ann=[]
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in TARGETS:ann.append("TARGET="+TARGETS[t])
   for oi,op in enumerate(ins.operands):
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     target=ins.address+ins.size+op.mem.disp-BASE
     sec=section_for(target,secs);secname=sec["name"] if sec else "UNMAPPED"
     txt=""
     fo2=off(target)
     if fo2 is not None:txt=printable(bytes(m[fo2:fo2+128]))
     rip_rows.append({"fn":st,"ins":ins.address-BASE,"target":target,"section":secname,
      "mnemonic":ins.mnemonic,"op":ins.op_str,"operand":oi,"string":txt})
     if txt:ann.append("STRING="+repr(txt[:72]))
     else:ann.append("RIP_"+secname+"="+hex(target))
   line=" %08X  %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dump.append(line)
 calls_fields=["target","label","caller","caller_end","ins","mnemonic","op","bytes"]
 csvout(out/"01.csv",calls_fields,hx(calls,["target","caller","caller_end","ins"]))
 csvout(out/"02.csv",["fn","ins","target","section","mnemonic","op","operand","string"],
  hx(rip_rows,["fn","ins","target"]))
 fnrows=[]
 for st in sorted(selected):
  if st in fnmap:
   en,fo=fnmap[st];fnrows.append({"fn":hex(st),"end":hex(en),"size":en-st,
     "label":FOCUS.get(st,"Caller discovered by GA28")})
 csvout(out/"03.csv",["fn","end","size","label"],fnrows)
 (out/"04.txt").write_text("\n".join(dump)+"\n",encoding="utf-8")
 summary=["ANIIMO GA28 DENSITY FUNCTION DISASSEMBLY","GAMEASSEMBLY_SHA256="+digest,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nf),
  "INSTRUCTIONS_SCANNED="+str(ni),"CALL_XREFS_TO_FOCUS="+str(len(calls)),
  "DISTINCT_CALLERS="+str(len(set(x["caller"] for x in calls))),
  "SELECTED_FUNCTIONS_DISASSEMBLED="+str(len(fnrows)),
  "RIP_RELATIVE_REFERENCES="+str(len(rip_rows)),
  "STRING_REFERENCES="+str(sum(1 for x in rip_rows if x["string"])),
  "MISSING_FOCUS="+",".join(missing),
  "PROCESS_MEMORY_ACCESSED=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for q in out.iterdir():
  if q.is_file() and q.stat().st_size>LIMIT:raise SystemExit("FILE_OVER_100MB="+q.name)
 print("\n".join(summary),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
