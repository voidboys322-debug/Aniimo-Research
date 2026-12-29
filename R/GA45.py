#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from collections import defaultdict
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP

BASE=0x180000000
EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
WORKERS=7
BATCH=1000
TARGETS={
 0x25e50d0:"Register XRenderVegetationDensity",
 0x25e5382:"Log vegetationDensityScale",
 0x25e52d0:"Write vegetation density config field +0x190",
 0x25e51c7:"Read vegetation density config field +0x190",
 0x25e2fd0:"Register XRenderGrassCullDistance",
 0x25e3282:"Log grassCullDistanceScale",
 0x25e30c7:"Read grass cull config field +0x1F0",
 0x2201400:"Shared config singleton getter",
 0x41200a0:"Config registration setup helper",
 0x56d9a0:"Float/string formatter",
 0x36830f0:"Config log emitter",
}
_G={}
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def parse_pe(path):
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
    d=r-s["va"];p=s["raw"]+d
    return p if d<s["rs"] and p<len(m) else None
  return None
 return f,m,secs,off,base
def open_reader(pid):
 import ctypes
 from ctypes import wintypes
 if os.name!="nt":return None,"NOT_WINDOWS",0
 k=ctypes.WinDLL("kernel32",use_last_error=True);ps=ctypes.WinDLL("psapi",use_last_error=True)
 k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];k.OpenProcess.restype=wintypes.HANDLE
 k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
 k.ReadProcessMemory.restype=wintypes.BOOL;k.CloseHandle.argtypes=[wintypes.HANDLE]
 ps.EnumProcessModulesEx.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.HMODULE),wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.DWORD]
 ps.EnumProcessModulesEx.restype=wintypes.BOOL
 ps.GetModuleBaseNameW.argtypes=[wintypes.HANDLE,wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD]
 ps.GetModuleBaseNameW.restype=wintypes.DWORD
 h=k.OpenProcess(0x0410,False,pid)
 if not h:return None,"OPEN_PROCESS_FAILED",0
 mods=(wintypes.HMODULE*2048)();needed=wintypes.DWORD()
 if not ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03):
  k.CloseHandle(h);return None,"ENUM_MODULES_FAILED",0
 base=0;count=min(2048,needed.value//ctypes.sizeof(wintypes.HMODULE))
 for mod in mods[:count]:
  name=ctypes.create_unicode_buffer(260)
  if ps.GetModuleBaseNameW(h,mod,name,260) and name.value.lower()=="gameassembly.dll":
   base=ctypes.cast(mod,ctypes.c_void_p).value if not isinstance(mod,int) else mod;break
 if not base:k.CloseHandle(h);return None,"GAMEASSEMBLY_NOT_FOUND",0
 def read(addr,n):
  buf=ctypes.create_string_buffer(n);got=ctypes.c_size_t()
  ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),buf,n,ctypes.byref(got))
  return buf.raw[:got.value] if ok and got.value==n else None
 def close():k.CloseHandle(h)
 return (read,close),"READ_ONLY_OPEN",base
def init_worker(path,slots,targets):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,slots=set(slots),targets=set(targets))
def worker(batch):
 m=_G["mm"];md=_G["md"];slots=_G["slots"];targets=_G["targets"]
 refs=[];direct=[];nins=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr in targets:
     direct.append({"function":st,"site":ins.address-BASE,"target":tr,"mnemonic":ins.mnemonic})
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     slot=ins.address+ins.size+op.mem.disp-BASE
     if slot in slots:
      refs.append({"function":st,"site":ins.address-BASE,"slot":slot,
       "mnemonic":ins.mnemonic,"op":ins.op_str})
 return len(batch),nins,refs,direct
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--pid",type=int,required=True);ap.add_argument("--workers",type=int,default=WORKERS)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 reader,status,live_base=open_reader(a.pid)
 if not reader:raise SystemExit("LIVE_PROCESS_OPEN_FAILED="+status)
 if reader[0](live_base,2)!=b"MZ":raise SystemExit("LIVE_GAMEASSEMBLY_HEADER_MISMATCH")
 target_names={BASE+r:n for r,n in TARGETS.items()}
 target_vas=set(target_names)
 slots=[]
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  start=(sec["raw"]+7)//8*8;end=min(len(m),sec["raw"]+sec["rs"])
  for pos in range(start,end-7,8):
   v=u64(m,pos)
   if v in target_vas:
    rva=sec["va"]+(pos-sec["raw"])
    slots.append({"section":sec["name"],"slot":rva,"target":v-BASE,"label":target_names[v]})
 slotmap={x["slot"]:x for x in slots}
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 if not pd:raise SystemExit("PDATA_MISSING")
 ex=[s for s in secs if s["flags"]&0x20000000];funcs=[]
 for p in range(pd["raw"],pd["raw"]+pd["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in ex):continue
  fo=off(st);last=off(en-1)
  if fo is not None and last is not None:funcs.append((st,en,fo))
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 refs=[];direct=[];nfun=nins=0;wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,initargs=(str(dll),tuple(slotmap),tuple(TARGETS))) as pool:
  for i,(nf,ni,rr,dd) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nfun+=nf;nins+=ni;refs.extend(rr);direct.extend(dd)
   if i%20==0 or i==len(batches):
    print("PROGRESS",i,"/",len(batches),"INS",nins,"SLOT_XREFS",len(refs),"DIRECT_CALLS",len(direct),flush=True)
 owners=defaultdict(set)
 for x in refs:owners[x["slot"]].add(x["function"])
 for x in slots:x["owner_count"]=len(owners[x["slot"]])
 csvout(out/"01_method_pointer_slots.csv",["section","slot","target","label","owner_count"],[
  {"section":x["section"],"slot":hex(x["slot"]),"target":hex(x["target"]),"label":x["label"],"owner_count":x["owner_count"]} for x in slots])
 csvout(out/"02_pointer_slot_xrefs.csv",["function","site","slot","target","label","mnemonic","op"],[
  {"function":hex(x["function"]),"site":hex(x["site"]),"slot":hex(x["slot"]),
   "target":hex(slotmap[x["slot"]]["target"]),"label":slotmap[x["slot"]]["label"],
   "mnemonic":x["mnemonic"],"op":x["op"]} for x in refs])
 csvout(out/"03_direct_calls.csv",["function","site","target","label","mnemonic"],[
  {"function":hex(x["function"]),"site":hex(x["site"]),"target":hex(x["target"]),
   "label":TARGETS[x["target"]],"mnemonic":x["mnemonic"]} for x in direct])
 # Dump all ref-owner functions in full unless unusually large; cap at 3000 instructions.
 owners_fns=sorted({x["function"] for x in refs}|{x["function"] for x in direct})
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dumps=[]
 for st in owners_fns:
  entry=next((x for x in funcs if x[0]==st),None)
  if not entry:continue
  en,fo=entry[1],entry[2]
  il=list(md.disasm(m[fo:fo+en-st],BASE+st))
  dumps += ["\n"+"="*80+"\nFUNCTION="+hex(st)+" SIZE="+str(en-st)]
  if len(il)>3000:il=il[:3000];dumps.append("BODY_TRUNCATED=TRUE")
  slotrefs=[x for x in refs if x["function"]==st]
  for ins in il:
   ann=[]
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     sl=ins.address+ins.size+op.mem.disp-BASE
     if sl in slotmap:ann.append("METHOD_PTR="+hex(sl)+" -> "+hex(slotmap[sl]["target"])+" "+slotmap[sl]["label"])
   line="%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dumps.append(line)
 (out/"04_focus.txt").write_text("\n".join(dumps)+"\n",encoding="utf-8")
 summary=[
 "ANIIMO GA45 VEGETATION DENSITY METHOD POINTER / INDIRECT CALLER MAP (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nfun),
 "INSTRUCTIONS_SCANNED="+str(nins),"TARGET_METHODS="+str(len(TARGETS)),
 "STATIC_METHOD_POINTER_SLOTS="+str(len(slots)),"POINTER_SLOT_XREFS="+str(len(refs)),
 "UNIQUE_POINTER_SLOT_OWNERS="+str(len(owners_fns)),"DIRECT_METHOD_CALLS="+str(len(direct)),
 "TARGETS="+",".join(hex(x) for x in TARGETS),
 "PID="+str(a.pid),"LIVE_STATUS="+status,"LIVE_GAMEASSEMBLY_BASE=0x%X"%live_base,
 "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=5"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"05_interpretation.txt").write_text(
  "This read-only scan searches .data/.rdata for exact pointers to density/culling registration, getter, setter and log methods, then scans every .pdata function for RIP-relative loads of those pointer slots and direct calls to the methods.\n"
  "An indirect-call path is only established when an owner function loads a discovered method pointer and the local control flow calls through that value. Pointer ownership alone is not proof of execution.\n"
  "No process memory writes or game-file modifications were performed.\n",encoding="utf-8")
 print("\n".join(summary))
 for x in slots:print("PTR",x["section"],hex(x["slot"]),hex(x["target"]),x["label"],"OWNERS",x["owner_count"])
 for fn in owners_fns:print("OWNER",hex(fn),"SLOT_REFS",sum(1 for x in refs if x["function"]==fn))
 reader[1]();m.close();f.close()
if __name__=="__main__":main()
