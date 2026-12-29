#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP

EXPECTED="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
BASE=0x180000000
TABLE_START=0x6F34F80
TABLE_END=0x6F35180
LIMIT=100_000_000
WORKERS=7
BATCH=1200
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
def init_worker(path,targets):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update({"file":f,"mm":m,"md":md,"targets":set(targets)})
def inside(r):
 return TABLE_START<=r<TABLE_END or r in _G["targets"]
def worker(batch):
 mm=_G["mm"];md=_G["md"];rows=[];scanned=0;inscount=0
 for st,en,fo in batch:
  code=mm[fo:fo+(en-st)]
  found=[]
  for ins in md.disasm(code,BASE+st):
   inscount+=1
   for oi,op in enumerate(ins.operands):
    target=None;kind=""
    if op.type==X86_OP_MEM:
     me=op.mem
     if me.base==X86_REG_RIP:
      target=ins.address+ins.size+me.disp-BASE;kind="RIP_MEM"
     elif me.base==0 and me.index==0:
      v=me.disp
      if BASE<=v<BASE+0x80000000:target=v-BASE;kind="ABS_MEM"
    elif op.type==X86_OP_IMM:
     v=op.imm
     if BASE<=v<BASE+0x80000000:target=v-BASE;kind="IMM"
    if target is not None and inside(target):
     found.append({"fn_rva":st,"fn_end":en,"ins_rva":ins.address-BASE,
       "target_rva":target,"target_class":"TABLE_WINDOW" if TABLE_START<=target<TABLE_END else "TABLE_POINTER_CELL",
       "offset":target-TABLE_START if TABLE_START<=target<TABLE_END else None,"kind":kind,
       "operand":oi,"mnemonic":ins.mnemonic,"op_str":ins.op_str,
       "bytes":ins.bytes.hex()})
  if found:
   for x in found:rows.append(x)
  scanned+=1
 return scanned,inscount,rows
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
  w.writeheader();w.writerows(rows)
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=WORKERS)
 a=ap.parse_args()
 dll=Path(a.dll);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_HASH_MISMATCH="+digest)
 f,mm,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_CHANGED")
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not pdata:raise SystemExit("PDATA_MISSING")
 execsecs=[s for s in secs if s["flags"]&0x20000000]
 funcs=[]
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",mm,p)
  if st>=en or en-st>2_000_000:continue
  if any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in execsecs):
   fo=off(st);last=off(en-1)
   if fo is not None and last is not None:funcs.append((st,en,fo))
 data_secs=[s for s in secs if s["name"] in (".rdata",".data")]
 ptr_rows=[]
 for s in data_secs:
  start=s["raw"];end=min(len(mm),start+s["rs"])
  first=start+((-(s["va"]))&7)
  for fo in range(first,end-7,8):
   v=struct.unpack_from("<Q",mm,fo)[0]
   if BASE+TABLE_START<=v<BASE+TABLE_END:
    ptr_rows.append({"section":s["name"],"cell_rva":s["va"]+(fo-start),
      "target_rva":v-BASE,"target_offset":v-BASE-TABLE_START})
 ptr_cells=[x["cell_rva"] for x in ptr_rows]
 print("MODE=GA26_GROUP5_CODE_XREFS","SHA256="+digest,
  "FUNCTIONS="+str(len(funcs)),"TABLE="+hex(TABLE_START)+"-"+hex(TABLE_END),
  "DATA_POINTERS="+str(len(ptr_rows)),"WORKERS="+str(a.workers),flush=True)
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 allrows=[];totalf=0;totali=0
 with ProcessPoolExecutor(max_workers=max(1,a.workers),initializer=init_worker,
   initargs=(str(dll),ptr_cells)) as pool:
  for done,(nf,ni,rr) in enumerate(pool.map(worker,batches,chunksize=1),1):
   totalf+=nf;totali+=ni;allrows.extend(rr)
   if done%20==0 or done==len(batches):
    print("PROGRESS_BATCH",done,"/",len(batches),"FUNCTIONS",totalf,
      "INSTRUCTIONS",totali,"XREFS",len(allrows),flush=True)
 allrows.sort(key=lambda x:(x["fn_rva"],x["ins_rva"],x["target_rva"]))
 fs={}
 for x in allrows:
  k=x["fn_rva"]
  if k not in fs:fs[k]={"fn_rva":k,"fn_end":x["fn_end"],"refs":0,"targets":set(),"kinds":set()}
  fs[k]["refs"]+=1;fs[k]["targets"].add(x["target_rva"]);fs[k]["kinds"].add(x["kind"])
 frows=[]
 for v in fs.values():
  frows.append({"fn_rva":hex(v["fn_rva"]),"fn_end":hex(v["fn_end"]),
   "refs":v["refs"],"unique_targets":len(v["targets"]),
   "targets":";".join(hex(z) for z in sorted(v["targets"])),
   "kinds":";".join(sorted(v["kinds"]))})
 fields=["fn_rva","fn_end","ins_rva","target_rva","target_class","offset","kind","operand","mnemonic","op_str","bytes"]
 csvout(out/"02.csv",fields,[{**x,"fn_rva":hex(x["fn_rva"]),"fn_end":hex(x["fn_end"]),
  "ins_rva":hex(x["ins_rva"]),"target_rva":hex(x["target_rva"]),
  "offset":hex(x["offset"]) if x["offset"] is not None else ""} for x in allrows])
 csvout(out/"01.csv",["section","cell_rva","target_rva","target_offset"],
  [{**x,"cell_rva":hex(x["cell_rva"]),"target_rva":hex(x["target_rva"]),
    "target_offset":hex(x["target_offset"])} for x in ptr_rows])
 csvout(out/"03.csv",["fn_rva","fn_end","refs","unique_targets","targets","kinds"],frows)
 lines=["ANIIMO GA26 GROUP5 CODE XREFS","GAMEASSEMBLY_SHA256="+digest,
  "P_DATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(totalf),
  "INSTRUCTIONS_SCANNED="+str(totali),"TABLE_RVA_START="+hex(TABLE_START),
  "TABLE_RVA_END="+hex(TABLE_END),"DATA_POINTER_REFS="+str(len(ptr_rows)),
  "CODE_XREFS="+str(len(allrows)),"REFERENCING_FUNCTIONS="+str(len(fs)),
  "PROCESS_MEMORY_ACCESSED=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
 txt=["GA26 CODE REFERENCE DETAILS"]
 if not allrows:txt.append("NO_CODE_REFERENCES_TO_GROUP5_WINDOW")
 for x in allrows[:2000]:
  txt.append("FN "+hex(x["fn_rva"])+" INS "+hex(x["ins_rva"])+" TARGET "+hex(x["target_rva"])+" "+x["target_class"]+" "+x["kind"])
  txt.append("  "+x["mnemonic"]+" "+x["op_str"]+" BYTES="+x["bytes"])
 (out/"04.txt").write_text("\n".join(txt)+"\n",encoding="utf-8")
 for q in out.iterdir():
  if q.is_file() and q.stat().st_size>LIMIT:raise SystemExit("FILE_OVER_100MB="+q.name)
 print("\n".join(lines),flush=True)
 mm.close();f.close()
if __name__=="__main__":main()
