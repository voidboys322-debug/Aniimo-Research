#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from collections import defaultdict
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
BASE=0x180000000
EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
WORKERS=7
BATCH=1000
KEY={
 0x17a7a00:"Foliage candidate object initializer",
 0x17a6860:"FoliageVoxel particle-property application",
 0x17a7ad5:"FoliageVoxel property-ID setup",
 0x17a7da0:"FoliageVoxel count helper",
 0x17a80b0:"FoliageVoxel generation coordinator",
 0x17a82e0:"FoliageVoxel voxel-data builder",
 0x17a8750:"FoliageVoxel voxel sampler",
 0x17a8c10:"FoliageVoxel grow dispatcher",
 0x17a9120:"FoliageVoxel GrowDensity",
 0x17a93a0:"FoliageVoxel GrowDensity alternate",
 0x17b6d7e:"Foliage property configuration caller",
 0x17b7470:"Foliage vector property setter",
 0x17b8107:"Foliage state configuration updater",
 0x17b8433:"Foliage state interpolation/update",
 0x17b8650:"Foliage state reset/update",
 0x17b83d0:"Foliage state update continuation",
 0x17b9a40:"Foliage value conversion/helper",
 0x17b7f30:"Foliage value helper",
 0x17b9bc0:"Foliage state helper",
 0x17b8fc0:"Foliage state apply helper",
 0x17b8b50:"Foliage interpolation helper",
 0x17b8d76:"Foliage interpolation continuation",
 0x17b7c44:"Foliage helper caller",
 0x17b7c9a:"Foliage helper caller",
 0x17b8000:"Foliage state coordinator",
 0x17b8370:"Foliage state caller",
 0x17b8869:"Foliage state caller",
 0x17b78b7:"Foliage state caller",
}
TARGETS=dict(KEY)
KEY_CALLS={0x17a7a00,0x17a6860,0x17a7ad5,0x17b6d7e,0x17b7470,0x17b8107,0x17b8433,0x17b8650,0x17a9120,0x17a93a0}
SLOT_CELLS={
 0x6ed06b0:0x17a6460,0x6ed06d8:0x17a6860,0x6ed07a8:0x17a7da0,
 0x6ed07e0:0x17a82e0,0x6ed07e8:0x17a8750,0x6ed0808:0x17a8c10,
 0x6ed0810:0x17a8d70,0x6ed0818:0x17a8e70,0x6ed0820:0x17a9050,
 0x6ed0828:0x17a9120,0x6ed0830:0x17a93a0,0x6f1e770:0x1c523f0,
 0x6f4a5b8:0x22d4260,0x6f4a5c8:0x22d45b0,0x6f4a650:0x22d6e70,
 0x6f59ad8:0x25e50d0,0x6f4a498:0x22d34b0,0x6f4a4a0:0x22d3510,
 0x72fd990:0x445ad50,0x72fd8c8:0x445a520,0x72fd828:0x4459ce0}
_G={}
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def parse(path):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 if m[:2]!=b"MZ":raise RuntimeError("BAD_MZ")
 pe=u32(m,0x3c)
 if m[pe:pe+4]!=b"PE\0\0" or u16(m,pe+4)!=0x8664:raise RuntimeError("BAD_PE")
 opt=pe+24
 if u16(m,opt)!=0x20b:raise RuntimeError("NOT_PE32_PLUS")
 base=u64(m,opt+24);n=u16(m,pe+6);osz=u16(m,pe+20);secs=[]
 for i in range(n):
  o=opt+osz+i*40
  secs.append({"name":bytes(m[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "va":u32(m,o+12),"vs":u32(m,o+8),"rs":u32(m,o+16),"raw":u32(m,o+20),"flags":u32(m,o+36)})
 def off(r):
  for s in secs:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
    d=r-s["va"];return s["raw"]+d if d<s["rs"] else None
  return None
 return f,m,secs,off,base
def init_worker(path,targets):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,targets=set(targets),slots=set(SLOT_CELLS))
def worker(batch):
 m=_G["mm"];md=_G["md"];targets=_G["targets"];slots=_G["slots"]
 calls=[];slotrefs=[];nins=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in targets:
     calls.append({"caller":st,"site":ins.address-BASE,"target":t,"mnemonic":ins.mnemonic,"op":ins.op_str})
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in slots:
      slotrefs.append({"caller":st,"site":ins.address-BASE,"cell":cell,"mnemonic":ins.mnemonic,"op":ins.op_str})
 return len(batch),nins,calls,slotrefs
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def getstr(m,off,rva):
 p=off(rva)
 if p is None:return ""
 b=bytes(m[p:p+240]).split(b"\0",1)[0]
 if len(b)<4:return ""
 try:s=b.decode("utf-8")
 except UnicodeDecodeError:return ""
 if sum(c.isprintable() or c in "\t\r\n" for c in s)/len(s)<.9:return ""
 return s[:200]
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True);ap.add_argument("--workers",type=int,default=WORKERS)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,base=parse(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 if not pd:raise SystemExit("PDATA_MISSING")
 ex=[s for s in secs if s["flags"]&0x20000000];funcs=[];fnmap={}
 for p in range(pd["raw"],pd["raw"]+pd["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in ex):
   fo=off(st);last=off(en-1)
   if fo is not None and last is not None:funcs.append((st,en,fo));fnmap[st]=(en,fo)
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 calls=[];slotrefs=[];nfun=nins=0;wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,initargs=(str(dll),tuple(TARGETS))) as pool:
  for i,(nf,ni,cr,sr) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nfun+=nf;nins+=ni;calls.extend(cr);slotrefs.extend(sr)
   if i%20==0 or i==len(batches):
    print("PROGRESS_BATCH",i,"/",len(batches),"INSTRUCTIONS",nins,"CALL_XREFS",len(calls),"SLOT_XREFS",len(slotrefs),flush=True)
 calls.sort(key=lambda x:(x["target"],x["caller"],x["site"]))
 slotrefs.sort(key=lambda x:(x["cell"],x["caller"],x["site"]))
 ptrrows=[]
 for sec in secs:
  if sec["name"] not in (".rdata",".data") or not sec["rs"]:continue
  start=sec["raw"];end=start+sec["rs"]
  for target,label in TARGETS.items():
   pat=struct.pack("<Q",BASE+target);pos=m.find(pat,start,end)
   while pos>=0:
    ptrrows.append({"section":sec["name"],"file_offset":hex(pos),"cell_rva":hex(sec["va"]+pos-start),
     "target_rva":hex(target),"label":label,"aligned":str((pos-start)%8==0)})
    pos=m.find(pat,pos+1,end)
 # Include target functions and every direct caller of the key constructor/property functions.
 call_counts=defaultdict(int);callers_by_target=defaultdict(set)
 for x in calls:
  call_counts[x["target"]]+=1
  if x["target"] in KEY_CALLS:callers_by_target[x["target"]].add(x["caller"])
 selected=set(TARGETS)
 for t,fs in callers_by_target.items():selected.update(fs)
 if len(selected)>500:
  priority=set(TARGETS)
  for t in KEY_CALLS:
   priority.update(callers_by_target[t])
  selected=priority|set(sorted(selected-priority)[:max(0,500-len(priority))])
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dump=[];strrows=[];headers=[]
 for st in sorted(selected):
  if st not in fnmap:continue
  en,fo=fnmap[st];label=TARGETS.get(st,"Direct caller of key Foliage method")
  headers.append({"function":hex(st),"label":label,"size":en-st,
   "calls_key_methods":sum(1 for x in calls if x["caller"]==st)})
  for ins in md.disasm(bytes(m[fo:fo+(en-st)]),BASE+st):
   ann=[]
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in TARGETS:ann.append("CALL="+TARGETS[t])
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in SLOT_CELLS:ann.append("METHOD_SLOT="+hex(cell)+"->"+hex(SLOT_CELLS[cell]))
     s=getstr(m,off,cell)
     if s:
      strrows.append({"function":hex(st),"site":hex(ins.address-BASE),"cell":hex(cell),"text":s})
      if any(z in s for z in ("UnityEngine.","ComputeShader","Foliage","Vegetation","Grass","Voxel","Grow")):ann.append("RDATA="+s)
   line=" %08X  %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dump.append((st,label,line))
 slotrows=[]
 for cell,t in sorted(SLOT_CELLS.items()):
  p=off(cell);v=u64(m,p) if p is not None and p+8<=len(m) else 0
  slotrows.append({"cell":hex(cell),"value":hex(v),"expected":hex(BASE+t),"matches":v==BASE+t,"target":hex(t),"label":TARGETS.get(t,"")})
 summary=[
 "ANIIMO GA40 GLOBAL CALLERS / FOLIAGE CONFIG CONSTRUCTOR TRACE",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"METADATA_SIZE="+str(meta.stat().st_size),
 "P_DATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nfun),"INSTRUCTIONS_SCANNED="+str(nins),
 "TARGET_METHODS="+str(len(TARGETS)),"DIRECT_CALL_XREFS="+str(len(calls)),
 "CALLERS_OF_KEY_METHODS="+str(len(callers_by_target)),"POINTER_REFS="+str(len(ptrrows)),
 "EXACT_METHOD_SLOTS="+str(len(slotrows)),"RIP_SLOT_XREFS="+str(len(slotrefs)),
 "SELECTED_FUNCTIONS="+str(len(selected)),"STATIC_STRING_REFS="+str(len(strrows)),
 "PROCESS_MEMORY_ACCESSED=False","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01_callers.csv",["caller","site","target","mnemonic","op"],[
  {**x,"caller":hex(x["caller"]),"site":hex(x["site"]),"target":hex(x["target"])} for x in calls])
 csvout(out/"02_pointer_refs.csv",["section","file_offset","cell_rva","target_rva","label","aligned"],ptrrows)
 csvout(out/"03_function_map.csv",["function","label","size","calls_key_methods"],headers)
 csvout(out/"04_exact_slots.csv",["cell","value","expected","matches","target","label"],slotrows)
 csvout(out/"05_slot_xrefs.csv",["caller","site","cell","mnemonic","op"],[
  {**x,"caller":hex(x["caller"]),"site":hex(x["site"]),"cell":hex(x["cell"])} for x in slotrefs])
 csvout(out/"06_static_strings.csv",["function","site","cell","text"],strrows)
 with (out/"07_focus.txt").open("w",encoding="utf-8") as z:
  z.write("\n".join(summary)+"\n");current=None
  for st,label,line in dump:
   if st!=current:current=st;z.write("\n"+"="*86+"\nFUNCTION="+hex(st)+" LABEL="+label+"\n")
   z.write(line+"\n")
 print("\n".join(summary))
 for t in sorted(TARGETS):
  print("TARGET_CALLERS",hex(t),TARGETS[t],"count="+str(call_counts[t]))
  for x in [q for q in calls if q["target"]==t][:35]:
   print("CALLER",hex(x["caller"]),hex(x["site"]),x["mnemonic"])
 for x in ptrrows:print("PTR_REF",x["section"],x["cell_rva"],x["target_rva"],x["label"])
 for x in slotrefs[:100]:print("SLOT_XREF",hex(x["caller"]),hex(x["site"]),hex(x["cell"]))
 m.close();f.close()
if __name__=="__main__":main()
