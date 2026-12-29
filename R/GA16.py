#!/usr/bin/env python3
import argparse,csv,hashlib,json,struct,mmap,os,collections,multiprocessing as mp
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_REG_RIP,X86_OP_IMM

EXPECTED="782c614f72c31148143074911a177c7afa56ea326f204163bd2aabb73a0b0140"
BASE=0x180000000
LIMIT=100_000_000
TARGETS={
 0x59A1276:"CS_SET_CONSTANT_BUFFER",
 0x599E84D:"CONSTANT_BUFFER_IMPL",
 0x599FBD9:"CONSTANT_BUFFER_ID",
 0x59A1B59:"CONSTANT_BUFFER_INJECTED",
 0x59B3A40:"SET_CONSTANT_BUFFER",
 0x59B3A73:"CONSTANT_BUFFER_ALIGNMENT",
 0x59B3AB3:"CONSTANT_BUFFER_SIZE",
 0x59B15BC:"CS_SET_VECTOR",
 0x59B1B5C:"CS_SET_BUFFER",
 0x59B1BCC:"CS_SET_GRAPHICS_BUFFER",
 0x59B1E4C:"CS_SET_FLOAT",
 0x59B1ECC:"CS_SET_FLOAT_ARRAY",
 0x59B1F6C:"CS_SET_VECTOR_ARRAY",
 0x59B1DAC:"CS_DISPATCH",
 0x59B0DE4:"CS_FIND_KERNEL",
 0x59D4E61:"VEG_CULL_SCHEDULE",
 0x59D4E69:"VEG_CULL_JOB",
 0x5999339:"TERRAIN_DETAIL_GET",
 0x599A0B1:"TERRAIN_DETAIL_SET",
 0x59D5381:"DETAIL_DENSITY_GET",
 0x59D5421:"DETAIL_DENSITY_SET",
 0x59998E1:"SOFT_VEGETATION_GET",
 0x5999921:"SOFT_VEGETATION_SET"
}
G_MM=None
G_OFF=None
G_BASE=BASE
G_TARGETS=None
G_OWNERS=None

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()

def parse_pe(path):
 f=open(path,"rb")
 mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 u16=lambda o:struct.unpack_from("<H",mm,o)[0]
 u32=lambda o:struct.unpack_from("<I",mm,o)[0]
 u64=lambda o:struct.unpack_from("<Q",mm,o)[0]
 if mm[:2]!=b"MZ":raise ValueError("BAD_MZ")
 pe=u32(0x3c)
 if mm[pe:pe+4]!=b"PE\0\0":raise ValueError("BAD_PE")
 if u16(pe+4)!=0x8664:raise ValueError("NOT_X64")
 n=u16(pe+6);optsz=u16(pe+20);opt=pe+24
 if u16(opt)!=0x20b:raise ValueError("NOT_PE32_PLUS")
 base=u64(opt+24)
 if base!=BASE:raise ValueError("IMAGE_BASE_CHANGED")
 secs=[]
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

def init_worker(path,secs,base,targets,owners=None):
 global G_MM,G_OFF,G_BASE,G_TARGETS,G_OWNERS
 f=open(path,"rb")
 G_MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def off(rva):
  for s in secs:
   if s["va"]<=rva<s["va"]+max(s["vs"],s["rs"]):
    d=rva-s["va"]
    return s["raw"]+d if d<s["rs"] else None
  return None
 G_OFF=off;G_BASE=base;G_TARGETS=targets;G_OWNERS=set(owners or [])

def batch_refs(batch):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 hits=[];scanned=0
 for start,end in batch:
  off=G_OFF(start)
  if off is None:continue
  size=end-start
  if size<=0 or size>2_000_000:continue
  data=bytes(G_MM[off:off+size])
  for ins in md.disasm(data,G_BASE+start):
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     target=ins.address+ins.size+op.mem.disp-G_BASE
     if target in G_TARGETS:
      hits.append({"fn":start,"end":end,"site":ins.address-G_BASE,
       "target":target,"name":G_TARGETS[target],"mn":ins.mnemonic,"ops":ins.op_str})
  scanned+=1
 return scanned,hits

def batch_calls(batch):
 found=[];scanned=0;owners=G_OWNERS
 for start,end in batch:
  off=G_OFF(start)
  if off is None:continue
  size=end-start
  if size<=0 or size>2_000_000:continue
  data=G_MM[off:off+size]
  p=0
  while True:
   p=data.find(b"\xE8",p)
   if p<0 or p+5>len(data):break
   disp=struct.unpack_from("<i",data,p+1)[0]
   dest=start+p+5+disp
   if dest in owners:found.append((start,end,dest,start+p))
   p+=1
  scanned+=1
 return scanned,found

def chunks(items,n):
 for i in range(0,len(items),n):yield items[i:i+n]

def run_pool(path,secs,base,targets,fns,owners=None,kind="refs",workers=7):
 ctx=mp.get_context("spawn")
 fn="batch_refs" if kind=="refs" else "batch_calls"
 work=chunks(fns,2000)
 hits=[];done=0;total=len(fns);batch_count=(total+1999)//2000
 with ctx.Pool(processes=workers,initializer=init_worker,
   initargs=(path,secs,base,targets,owners)) as pool:
  for j,(n,res) in enumerate(pool.imap_unordered(globals()[fn],work,chunksize=1),1):
   done+=n;hits.extend(res)
   if j%8==0 or j==batch_count:
    print("PASS",kind,"FUNCTIONS",done,"/",total,"MATCHES",len(hits),flush=True)
 return hits

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=7)
 x=ap.parse_args();dll=Path(x.dll);out=Path(x.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_SHA_MISMATCH="+digest)
 f,mm,secs,off,base=parse_pe(dll)
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not pdata:raise SystemExit("P_DATA_MISSING")
 exec_secs=[s for s in secs if s["flags"]&0x20000000]
 fns=[]
 raw_start=pdata["raw"];raw_end=raw_start+pdata["rs"]
 for o in range(raw_start,raw_end-11,12):
  start,end,unwind=struct.unpack_from("<III",mm,o)
  if start>=end or end-start>2_000_000:continue
  s=next((z for z in exec_secs if z["va"]<=start and end<=z["va"]+max(z["vs"],z["rs"])),None)
  if s and off(start) is not None and off(end-1) is not None:
   fns.append((start,end))
 if not fns:raise SystemExit("NO_PDATA_FUNCTIONS")
 workers=max(1,min(x.workers,os.cpu_count() or 1))
 print("MODE=READ_ONLY_GA16","SHA256="+digest,flush=True)
 print("P_DATA_FUNCTIONS="+str(len(fns)),"WORKERS="+str(workers),flush=True)
 hits=run_pool(dll,secs,base,TARGETS,fns,kind="refs",workers=workers)
 owners=sorted({h["fn"] for h in hits})
 endmap={}
 for a,b in fns:endmap[a]=b
 owner_rows=[]
 for h in sorted(hits,key=lambda z:(z["name"],z["fn"],z["site"])):
  owner_rows.append({"api":h["name"],"api_rva":"0x%X"%h["target"],
   "fn":"0x%X"%h["fn"],"end":"0x%X"%h["end"],
   "site":"0x%X"%h["site"],"mnemonic":h["mn"],"operands":h["ops"]})
 csvout(out/"01.csv",["api","api_rva","fn","end","site","mnemonic","operands"],owner_rows)
 print("API_OWNER_FUNCTIONS="+str(len(owners)),"API_XREFS="+str(len(hits)),flush=True)
 calls=[]
 if owners:
  rawcalls=run_pool(dll,secs,base,TARGETS,fns,owners=owners,kind="calls",workers=workers)
  candidate_starts=sorted({a for a,b,c,d in rawcalls})
  mdv=Cs(CS_ARCH_X86,CS_MODE_64);mdv.detail=True
  owner_set=set(owners)
  for caller in candidate_starts:
   end=endmap.get(caller)
   o=off(caller)
   if not end or o is None:continue
   data=bytes(mm[o:o+end-caller])
   for ins in mdv.disasm(data,base+caller):
    if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
     dest=ins.operands[0].imm-base
     if dest in owner_set:
      calls.append({"caller":caller,"end":end,"owner":dest,"site":ins.address-base})
 csvout(out/"02.csv",["caller","end","owner","site"],[
  {"caller":"0x%X"%z["caller"],"end":"0x%X"%z["end"],
   "owner":"0x%X"%z["owner"],"site":"0x%X"%z["site"]} for z in calls])
 callers=sorted({z["caller"] for z in calls})
 wanted=sorted(set(owners)|set(callers))
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 lines=[];dis_rows=[];shown=0;ins_total=0
 for start in wanted[:160]:
  end=endmap.get(start)
  if not end:continue
  o=off(start)
  if o is None:continue
  label="API_OWNER" if start in owners else "CALLER"
  data=bytes(mm[o:o+end-start])
  lines.extend(["","="*90,"FUNCTION=0x%X END=0x%X TYPE=%s"%(start,end,label)])
  for ins in md.disasm(data,base+start):
   site=ins.address-base;ann=[]
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     target=ins.address+ins.size+op.mem.disp-base
     if target in TARGETS:ann.append("API="+TARGETS[target])
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-base
    if dest in owners:ann.append("CALLS_API_OWNER=0x%X"%dest)
   ln=" %08X  %-8s %s"%(site,ins.mnemonic,ins.op_str)
   if ann:ln+=" ; "+" | ".join(ann)
   lines.append(ln);ins_total+=1
  shown+=1
 txt="\n".join(lines)+"\n"
 if len(txt.encode("utf-8"))>LIMIT:raise SystemExit("DISASM_OVER_100MB")
 (out/"03.txt").write_text(txt,encoding="utf-8")
 api_counts=collections.Counter(z["name"] for z in hits)
 summary=["ANIIMO GA16 GLOBAL API CROSSREF","SHA256="+digest,
  "P_DATA_FUNCTIONS="+str(len(fns)),"API_TARGETS="+str(len(TARGETS)),
  "API_XREFS="+str(len(hits)),"API_OWNER_FUNCTIONS="+str(len(owners)),
  "API_COUNTS="+json.dumps(api_counts,sort_keys=True),
  "DIRECT_CALL_EDGES="+str(len(calls)),"CALLER_FUNCTIONS="+str(len(callers)),
  "DISASSEMBLED_FUNCTIONS="+str(shown),"DISASSEMBLED_INSTRUCTIONS="+str(ins_total),
  "GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"04.csv",["api","count"],[{"api":k,"count":v} for k,v in sorted(api_counts.items())])
 csvout(out/"05.csv",["stage","detail"],[])
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>LIMIT:raise SystemExit("OUTPUT_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 mm.close();f.close()
if __name__=="__main__":main()
