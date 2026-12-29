#!/usr/bin/env python3
import argparse,csv,hashlib,json,struct,mmap,os,multiprocessing as mp
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_REG_RIP,X86_OP_IMM

EXPECTED="782c614f72c31148143074911a177c7afa56ea326f204163bd2aabb73a0b0140"
BASE=0x180000000
LIMIT=100_000_000
TOKENS=[
 b"SetConstantBuffer",b"ConstantBufferImpl",b"ComputeShader::",
 b"VegetationCulling",b"terrainDetailDensityScale",
 b"detailObjectDensity",b"softVegetation",b"vegetationDensityScale"
]
G_MM=None;G_OFF=None;G_BASE=BASE;G_TARGETS=None

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()

def parse_pe(path):
 f=open(path,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 u16=lambda o:struct.unpack_from("<H",mm,o)[0]
 u32=lambda o:struct.unpack_from("<I",mm,o)[0]
 u64=lambda o:struct.unpack_from("<Q",mm,o)[0]
 if mm[:2]!=b"MZ":raise ValueError("BAD_MZ")
 pe=u32(0x3c)
 if mm[pe:pe+4]!=b"PE\0\0":raise ValueError("BAD_PE")
 if u16(pe+4)!=0x8664:raise ValueError("NOT_X64")
 n=u16(pe+6);optsz=u16(pe+20);opt=pe+24
 if u16(opt)!=0x20b:raise ValueError("NOT_PE32_PLUS")
 base=u64(opt+24);secs=[]
 for i in range(n):
  o=opt+optsz+i*40
  secs.append({"name":bytes(mm[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "vs":u32(o+8),"va":u32(o+12),"rs":u32(o+16),"raw":u32(o+20),"flags":u32(o+36)})
 def off(rva):
  for s in secs:
   if s["va"]<=rva<s["va"]+max(s["vs"],s["rs"]):
    d=rva-s["va"]
    return s["raw"]+d if d<s["rs"] else None
  return None
 return f,mm,secs,off,base

def find_all(mm,pat,start,end):
 out=[];p=start
 while True:
  p=mm.find(pat,p,end)
  if p<0:break
  out.append(p);p+=1
 return out

def section_for_raw(secs,pos):
 for s in secs:
  if s["raw"]<=pos<s["raw"]+s["rs"]:return s
 return None

def init_worker(path,secs,base,targets):
 global G_MM,G_OFF,G_BASE,G_TARGETS
 f=open(path,"rb");G_MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def off(rva):
  for s in secs:
   if s["va"]<=rva<s["va"]+max(s["vs"],s["rs"]):
    d=rva-s["va"]
    return s["raw"]+d if d<s["rs"] else None
  return None
 G_OFF=off;G_BASE=base;G_TARGETS=targets

def scan_batch(batch):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;hits=[];done=0
 for start,end in batch:
  o=G_OFF(start)
  if o is None:continue
  size=end-start
  if size<=0 or size>2_000_000:continue
  data=bytes(G_MM[o:o+size])
  for ins in md.disasm(data,G_BASE+start):
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     target=ins.address+ins.size+op.mem.disp-G_BASE
     if target in G_TARGETS:
      hits.append({"fn":start,"end":end,"site":ins.address-G_BASE,
       "target":target,"kind":G_TARGETS[target]["kind"],
       "label":G_TARGETS[target]["label"],"mn":ins.mnemonic,"ops":ins.op_str})
  done+=1
 return done,hits

def chunks(items,n):
 for i in range(0,len(items),n):yield items[i:i+n]

def parallel_scan(path,secs,base,targets,fns,workers):
 ctx=mp.get_context("spawn");hits=[];done=0;total=len(fns)
 batches=(total+999)//1000
 with ctx.Pool(processes=workers,initializer=init_worker,
   initargs=(path,secs,base,targets)) as pool:
  for j,(n,res) in enumerate(pool.imap_unordered(scan_batch,chunks(fns,1000),chunksize=1),1):
   done+=n;hits.extend(res)
   if j%12==0 or j==batches:
    print("PASS FUNCTIONS",done,"/",total,"REFS",len(hits),flush=True)
 return hits

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=7);x=ap.parse_args()
 dll=Path(x.dll);out=Path(x.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_SHA_MISMATCH="+digest)
 f,mm,secs,off,base=parse_pe(dll)
 rdata=next((s for s in secs if s["name"]==".rdata"),None)
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not rdata or not pdata:raise SystemExit("REQUIRED_SECTION_MISSING")
 strings={}
 for tok in TOKENS:
  for pos in find_all(mm,tok,rdata["raw"],rdata["raw"]+rdata["rs"]):
   start=mm.rfind(b"\0",max(rdata["raw"],pos-256),pos)+1
   rva=rdata["va"]+(start-rdata["raw"])
   end=mm.find(b"\0",pos,min(rdata["raw"]+rdata["rs"],start+1024))
   if end<0:continue
   txt=bytes(mm[start:end]).decode("utf-8","replace")
   ent=strings.setdefault(rva,{"rva":rva,"raw":start,"text":txt,"tags":set()})
   ent["tags"].add(tok.decode())
 # Build code targets for every actual C-string start.
 targets={};string_rows=[]
 for rva,e in strings.items():
  label="|".join(sorted(e["tags"]))
  targets[rva]={"kind":"STRING","label":label}
  string_rows.append({"rva":"0x%X"%rva,"raw":"0x%X"%e["raw"],
   "tags":label,"text":e["text"]})
 # Search non-executable sections for pointer cells referencing each string.
 ptr_rows=[];ptr_cells={}
 nonexec=[s for s in secs if not(s["flags"]&0x20000000) and s["rs"]]
 for rva,e in strings.items():
  for sec in nonexec:
   lo=sec["raw"];hi=lo+sec["rs"]
   for enc,pat in (("VA64",struct.pack("<Q",base+rva)),("RVA32",struct.pack("<I",rva))):
    for pos in find_all(mm,pat,lo,hi):
     cell=sec["va"]+(pos-sec["raw"])
     tags="|".join(sorted(e["tags"]))
     ptr_cells[cell]={"kind":"POINTER","label":tags+"->0x%X"%rva}
     ptr_rows.append({"string_rva":"0x%X"%rva,"tags":tags,
       "section":sec["name"],"cell_rva":"0x%X"%cell,"encoding":enc})
 targets.update(ptr_cells)
 # All executable functions from .pdata.
 raw_start=pdata["raw"];raw_end=raw_start+pdata["rs"]
 exec_secs=[s for s in secs if s["flags"]&0x20000000];fns=[]
 for o in range(raw_start,raw_end-11,12):
  start,end,unwind=struct.unpack_from("<III",mm,o)
  if start>=end or end-start>2_000_000:continue
  ss=next((z for z in exec_secs if z["va"]<=start and end<=z["va"]+max(z["vs"],z["rs"])),None)
  if ss and off(start) is not None and off(end-1) is not None:fns.append((start,end))
 workers=max(1,min(x.workers,os.cpu_count() or 1))
 print("MODE=READ_ONLY_GA19","SHA256="+digest,"FUNCTIONS="+str(len(fns)),
  "STRINGS="+str(len(strings)),"POINTER_CELLS="+str(len(ptr_cells)),flush=True)
 hits=parallel_scan(dll,secs,base,targets,fns,workers)
 ends={a:b for a,b in fns};owners=sorted({h["fn"] for h in hits})
 xref_rows=[{"fn":"0x%X"%h["fn"],"end":"0x%X"%h["end"],
  "site":"0x%X"%h["site"],"target":"0x%X"%h["target"],
  "kind":h["kind"],"label":h["label"],"mnemonic":h["mn"],"operands":h["ops"]}
  for h in sorted(hits,key=lambda z:(z["label"],z["fn"],z["site"]))]
 csvout(out/"01.csv",["rva","raw","tags","text"],string_rows)
 csvout(out/"02.csv",["string_rva","tags","section","cell_rva","encoding"],ptr_rows)
 csvout(out/"03.csv",["fn","end","site","target","kind","label","mnemonic","operands"],xref_rows)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;lines=[];ins_total=0
 for start in owners[:220]:
  end=ends[start];o=off(start)
  if o is None:continue
  lines.extend(["","="*88,"FUNCTION=0x%X END=0x%X"%(start,end)])
  for ins in md.disasm(bytes(mm[o:o+end-start]),base+start):
   site=ins.address-base;ann=[]
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     t=ins.address+ins.size+op.mem.disp-base
     if t in targets:ann.append("REF="+targets[t]["kind"]+":"+targets[t]["label"])
   line=" %08X  %-8s %s"%(site,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   lines.append(line);ins_total+=1
 (out/"04.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
 csvout(out/"05.csv",["stage","detail"],[])
 counts={}
 for h in hits:counts[h["kind"]+":"+h["label"]]=counts.get(h["kind"]+":"+h["label"],0)+1
 summary=["ANIIMO GA19 STRING POINTER CROSSREF","SHA256="+digest,
  "P_DATA_FUNCTIONS="+str(len(fns)),"TOKENS="+str(len(TOKENS)),
  "UNIQUE_STRINGS="+str(len(strings)),"POINTER_CELLS="+str(len(ptr_cells)),
  "CODE_XREFS="+str(len(hits)),"OWNER_FUNCTIONS="+str(len(owners)),
  "XREF_COUNTS="+json.dumps(counts,sort_keys=True),
  "DISASSEMBLED_FUNCTIONS="+str(min(len(owners),220)),
  "DISASSEMBLED_INSTRUCTIONS="+str(ins_total),
  "GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>LIMIT:raise SystemExit("OUTPUT_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True);mm.close();f.close()
if __name__=="__main__":main()
