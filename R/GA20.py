#!/usr/bin/env python3
import argparse,csv,hashlib,json,struct,mmap,os,multiprocessing as mp
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP

EXPECTED="782c614f72c31148143074911a177c7afa56ea326f204163bd2aabb73a0b0140"
BASE=0x180000000
LIMIT=100_000_000
SLOTS={
 0x6FD5120:"KERNEL_NAME",
 0x6FD5138:"PROP_A",
 0x6FD5148:"PROP_B",
 0x6FD5158:"PROP_C",
 0x6FD50A8:"PROP_D",
 0x6FD50B8:"PROP_E",
 0x6FD50D0:"BUFFER_A",
 0x6FD50E0:"BUFFER_B"
}
CALLS={
 0x1C523F0:"CS_SETUP_A",
 0x1F4A6A0:"CS_SETUP_B",
 0x1F4A8A4:"CS_SETUP_C",
 0x4459DA0:"CS_SET_FLOAT",
 0x445AD50:"CS_SET_FLOAT_BY_NAME",
 0x445A3A0:"CS_SET_CBUFFER",
 0x445A420:"CS_SET_GBUFFER",
 0x445A520:"CS_DISPATCH",
 0x445B470:"CS_CALL_B470",
 0x4459E10:"CS_CALL_9E10",
 0x445A120:"CS_CALL_A120",
 0x445A320:"CS_CALL_A320",
 0x4459E80:"CS_SET_VECTOR",
}
G_MM=None;G_OFF=None;G_BASE=BASE;G_SLOTS=None;G_CALLS=None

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

def init_worker(path,secs,base,slots,calls):
 global G_MM,G_OFF,G_BASE,G_SLOTS,G_CALLS
 f=open(path,"rb");G_MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def off(rva):
  for s in secs:
   if s["va"]<=rva<s["va"]+max(s["vs"],s["rs"]):
    d=rva-s["va"]
    return s["raw"]+d if d<s["rs"] else None
  return None
 G_OFF=off;G_BASE=base;G_SLOTS=slots;G_CALLS=calls

def scan_batch(batch):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 slots=[];calls=[];done=0
 for start,end in batch:
  o=G_OFF(start)
  if o is None:continue
  size=end-start
  if size<=0 or size>2_000_000:continue
  for ins in md.disasm(bytes(G_MM[o:o+size]),G_BASE+start):
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     t=ins.address+ins.size+op.mem.disp-G_BASE
     if t in G_SLOTS:
      slots.append({"fn":start,"end":end,"site":ins.address-G_BASE,
       "slot":t,"name":G_SLOTS[t],"mn":ins.mnemonic,"ops":ins.op_str})
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-G_BASE
    if t in G_CALLS:
     calls.append({"fn":start,"end":end,"site":ins.address-G_BASE,
      "target":t,"name":G_CALLS[t]})
  done+=1
 return done,slots,calls

def chunks(items,n):
 for i in range(0,len(items),n):yield items[i:i+n]

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def cstr(mm,off,limit=512):
 if off is None:return ""
 end=mm.find(b"\0",off,min(len(mm),off+limit))
 if end<0:end=min(len(mm),off+limit)
 return bytes(mm[off:end]).decode("utf-8","replace")

def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=7);x=ap.parse_args()
 dll=Path(x.dll);out=Path(x.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_SHA_MISMATCH="+digest)
 f,mm,secs,off,base=parse_pe(dll)
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not pdata:raise SystemExit("P_DATA_MISSING")
 exec_secs=[s for s in secs if s["flags"]&0x20000000];fns=[]
 for o in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  start,end,unwind=struct.unpack_from("<III",mm,o)
  if start>=end or end-start>2_000_000:continue
  sec=next((z for z in exec_secs if z["va"]<=start and end<=z["va"]+max(z["vs"],z["rs"])),None)
  if sec and off(start) is not None and off(end-1) is not None:fns.append((start,end))
 # Slot values and API string addresses.
 slot_rows=[]
 for rva,name in SLOTS.items():
  ro=off(rva);raw=struct.unpack_from("<Q",mm,ro)[0] if ro is not None and ro+8<=len(mm) else None
  sec=next((z for z in secs if z["va"]<=rva<z["va"]+max(z["vs"],z["rs"])),None)
  slot_rows.append({"name":name,"rva":"0x%X"%rva,
   "section":sec["name"] if sec else "NONE","raw":"0x%X"%ro if ro is not None else "",
   "qword":"0x%016X"%raw if raw is not None else "UNMAPPED",
   "points_into_image":bool(raw is not None and base<=raw<base+0x80000000)})
 api_rvas=[0x599ECE0,0x59B0DD8,0x59B15B0,0x59B1B50,0x59B1C30,0x59B1CB0,0x59B1DA0,0x59B1E40]
 api_rows=[]
 for rva in api_rvas:
  ro=off(rva);api_rows.append({"rva":"0x%X"%rva,"section":next((z["name"] for z in secs if z["va"]<=rva<z["va"]+max(z["vs"],z["rs"])),"NONE"),
    "text":cstr(mm,ro)})
 workers=max(1,min(x.workers,os.cpu_count() or 1));slot_hits=[];call_hits=[];done=0
 batches=(len(fns)+999)//1000
 ctx=mp.get_context("spawn")
 with ctx.Pool(processes=workers,initializer=init_worker,initargs=(dll,secs,base,SLOTS,CALLS)) as pool:
  for j,(n,sh,ch) in enumerate(pool.imap_unordered(scan_batch,chunks(fns,1000),chunksize=1),1):
   done+=n;slot_hits.extend(sh);call_hits.extend(ch)
   if j%12==0 or j==batches:
    print("PASS",done,"/",len(fns),"SLOT_XREFS",len(slot_hits),"CALLS",len(call_hits),flush=True)
 owners=sorted({r["fn"] for r in slot_hits}|{r["fn"] for r in call_hits})
 ends={a:b for a,b in fns};md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 lines=[];ins_total=0
 for start in owners[:220]:
  end=ends[start];ro=off(start)
  if ro is None:continue
  lines.extend(["","="*88,"FUNCTION=0x%X END=0x%X"% (start,end)])
  for ins in md.disasm(bytes(mm[ro:ro+end-start]),base+start):
   site=ins.address-base;ann=[]
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     t=ins.address+ins.size+op.mem.disp-base
     if t in SLOTS:ann.append("SLOT="+SLOTS[t])
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-base
    if t in CALLS:ann.append("CALL="+CALLS[t])
   ln=" %08X  %-8s %s"%(site,ins.mnemonic,ins.op_str)
   if ann:ln+=" ; "+" | ".join(ann)
   lines.append(ln);ins_total+=1
 (out/"04.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
 csvout(out/"01.csv",["name","rva","section","raw","qword","points_into_image"],slot_rows)
 csvout(out/"02.csv",["name","rva","section","text"],api_rows)
 csvout(out/"03.csv",["fn","end","site","slot","name","mnemonic","operands"],[
  {"fn":"0x%X"%r["fn"],"end":"0x%X"%r["end"],"site":"0x%X"%r["site"],
   "slot":"0x%X"%r["slot"],"name":r["name"],"mnemonic":r["mn"],"operands":r["ops"]}
  for r in sorted(slot_hits,key=lambda z:(z["name"],z["fn"],z["site"]))])
 csvout(out/"05.csv",["fn","end","site","target","name"],[
  {"fn":"0x%X"%r["fn"],"end":"0x%X"%r["end"],"site":"0x%X"%r["site"],
   "target":"0x%X"%r["target"],"name":r["name"]}
  for r in sorted(call_hits,key=lambda z:(z["name"],z["fn"],z["site"]))])
 counts={}
 for r in call_hits:counts[r["name"]]=counts.get(r["name"],0)+1
 summary=["ANIIMO GA20 COMPUTE SETTER TRACE","SHA256="+digest,
  "P_DATA_FUNCTIONS="+str(len(fns)),"DATA_SLOTS="+str(len(SLOTS)),
  "SLOT_XREFS="+str(len(slot_hits)),"CALL_TARGETS="+str(len(CALLS)),
  "DIRECT_CALLS="+str(len(call_hits)),"CALL_COUNTS="+json.dumps(counts,sort_keys=True),
  "OWNER_FUNCTIONS="+str(len(owners)),"DISASSEMBLED_FUNCTIONS="+str(min(220,len(owners))),
  "DISASSEMBLED_INSTRUCTIONS="+str(ins_total),
  "GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>LIMIT:raise SystemExit("OUTPUT_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True);mm.close();f.close()
if __name__=="__main__":main()
