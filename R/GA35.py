#!/usr/bin/env python3
import argparse,csv,ctypes,hashlib,mmap,os,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP

EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
BASE=0x180000000
LIMIT=100_000_000
WORKERS=7
BATCH=1000

# Data cells containing shader/configuration property names or static strings.
CELLS={
 0x708B2C8:"XRenderVegetationDensity",
 0x6FF2578:"_GrowDensity",
 0x6FF2588:"_FoliageVoxel_GrassParticlesPerVoxel",
 0x6FF2590:"_FoliageVoxel_FlowerParticlesPerVoxel",
 0x6FD5138:"SetFloat property A",
 0x6FD5140:"SetFloat property B",
 0x6FD5150:"SetFloat property C",
 0x6FD50A0:"SetFloat property D",
 0x6FD50B0:"SetFloat property E",
}
TARGETS={
 0x22D45B0:"Foliage property setter candidate",
 0x22D6E70:"Foliage property lookup candidate",
 0x2D5B30:"Foliage property lookup helper",
 0x445AD50:"ComputeShader.SetFloat(string)",
 0x445A520:"ComputeShader.Dispatch",
 0x4459CE0:"ComputeShader.FindKernel",
 0x25E50D0:"XRenderVegetationDensity registration",
}
FOCUS={
 0x17A9120:"FoliageVoxel GrowDensity",
 0x25E50D0:"XRenderVegetationDensity registration",
 0x1C523F0:"ComputeShader SetFloat caller",
 0x22D45B0:"Foliage property setter candidate",
 0x22D6E70:"Foliage property lookup candidate",
 0x2D5B30:"Foliage property lookup helper",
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
def parse_pe(path):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 if m[:2]!=b"MZ":raise RuntimeError("BAD_MZ")
 pe=u32(m,0x3c)
 if m[pe:pe+4]!=b"PE\0\0" or u16(m,pe+4)!=0x8664:raise RuntimeError("BAD_PE_X64")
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
def section_for(r,secs):
 for s in secs:
  if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):return s
 return None
def raw_text(m,off,rva,limit=180):
 p=off(rva)
 if p is None:return ""
 b=bytes(m[p:p+limit]).split(b"\0",1)[0]
 if len(b)<5:return ""
 try:s=b.decode("utf-8")
 except UnicodeDecodeError:return ""
 if sum(ch.isprintable() or ch in "\t\r\n" for ch in s)/max(1,len(s))<0.92:return ""
 return s[:160]
def read_live(pid,slot_rvas):
 if os.name!="nt" or ctypes.sizeof(ctypes.c_void_p)!=8:return {},"WINDOWS_X64_REQUIRED"
 from ctypes import wintypes
 k=ctypes.WinDLL("kernel32",use_last_error=True);ps=ctypes.WinDLL("psapi",use_last_error=True)
 k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];k.OpenProcess.restype=wintypes.HANDLE
 k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID,wintypes.LPVOID,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
 k.ReadProcessMemory.restype=wintypes.BOOL;k.CloseHandle.argtypes=[wintypes.HANDLE]
 ps.EnumProcessModulesEx.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.HMODULE),wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.DWORD]
 ps.EnumProcessModulesEx.restype=wintypes.BOOL
 ps.GetModuleBaseNameW.argtypes=[wintypes.HANDLE,wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD]
 ps.GetModuleBaseNameW.restype=wintypes.DWORD
 def read(h,addr,n):
  if not addr or n<=0:return None
  buf=ctypes.create_string_buffer(n);got=ctypes.c_size_t()
  ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),buf,n,ctypes.byref(got))
  return buf.raw[:got.value] if ok and got.value==n else None
 h=k.OpenProcess(0x0410,False,pid) # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
 if not h:return {},"OPEN_PROCESS_FAILED"
 try:
  mods=(wintypes.HMODULE*4096)();needed=wintypes.DWORD()
  if not ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03):
   return {},"ENUM_MODULES_FAILED"
  count=min(4096,needed.value//ctypes.sizeof(wintypes.HMODULE));mb=None
  for mod in mods[:count]:
   nm=ctypes.create_unicode_buffer(260)
   if ps.GetModuleBaseNameW(h,mod,nm,260) and nm.value.lower()=="gameassembly.dll":
    mb=mod if isinstance(mod,int) else ctypes.cast(mod,ctypes.c_void_p).value;break
  if not mb:return {},"GAMEASSEMBLY_NOT_FOUND"
  out={};cache={}
  for rva in slot_rvas:
   raw=read(h,mb+rva,8);ptr=struct.unpack("<Q",raw)[0] if raw else 0
   decoded="UNRESOLVED_OR_NOT_A_POINTER"
   if 0x10000<ptr<0x0000800000000000:
    if ptr in cache:decoded=cache[ptr]
    else:
     hdr=read(h,ptr+0x10,4)
     if hdr:
      n=struct.unpack("<i",hdr)[0]
      if 0<=n<=4096:
       chars=read(h,ptr+0x14,n*2) if n else b""
       if chars is not None:
        try:
         st=chars.decode("utf-16le")
         if sum(ch.isprintable() or ch in "\t\r\n" for ch in st)/max(1,len(st))>=0.9:decoded=st
        except UnicodeDecodeError:pass
     cache[ptr]=decoded
   out[rva]={"ptr":ptr,"string":decoded,"raw_qword":struct.unpack("<Q",raw)[0] if raw else None}
  return out,"READ_ATTEMPTED"
 finally:k.CloseHandle(h)
def init_worker(path,targets,cells):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,targets=set(targets),cells=set(cells))
def worker(batch):
 m=_G["mm"];md=_G["md"];targets=_G["targets"];cells=_G["cells"]
 calls=[];refs=[];nins=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in targets:
     calls.append({"caller":st,"caller_end":en,"site":ins.address-BASE,
      "target":t,"label":TARGETS[t],"mnemonic":ins.mnemonic,"op":ins.op_str})
   for oi,op in enumerate(ins.operands):
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in cells:
      refs.append({"caller":st,"site":ins.address-BASE,"cell":cell,
       "label":CELLS[cell],"mnemonic":ins.mnemonic,"op":ins.op_str,"operand":oi})
 return len(batch),nins,calls,refs
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--pid",required=True,type=int);ap.add_argument("--out",required=True)
 ap.add_argument("--workers",type=int,default=WORKERS)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_SHA256_MISMATCH="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_SHA256_MISMATCH="+ms)
 f,m,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not pdata:raise SystemExit("PDATA_MISSING")
 execsecs=[s for s in secs if s["flags"]&0x20000000]
 funcs=[];fnmap={}
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in execsecs):
   fo=off(st);last=off(en-1)
   if fo is not None and last is not None:
    funcs.append((st,en,fo));fnmap[st]=(en,fo)
 missing=[hex(x) for x in FOCUS if x not in fnmap]
 live,status=read_live(a.pid,sorted(CELLS))
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 calls=[];refs=[];nfun=nins=0
 workers=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=workers,initializer=init_worker,
  initargs=(str(dll),tuple(TARGETS.keys()),tuple(CELLS.keys()))) as pool:
  for i,(nf,ni,cr,rr) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nfun+=nf;nins+=ni;calls.extend(cr);refs.extend(rr)
   if i%20==0 or i==len(batches):
    print("PROGRESS_BATCH",i,"/",len(batches),"FUNCTIONS",nfun,"INSTRUCTIONS",nins,
     "CALL_XREFS",len(calls),"CELL_XREFS",len(refs),flush=True)
 calls.sort(key=lambda x:(x["target"],x["caller"],x["site"]))
 refs.sort(key=lambda x:(x["cell"],x["caller"],x["site"]))
 selected=set(FOCUS)
 selected.update(x["caller"] for x in calls)
 selected.update(x["caller"] for x in refs)
 if len(selected)>900:raise SystemExit("SELECTED_FUNCTION_LIMIT="+str(len(selected)))
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dump=[]
 for st in sorted(selected):
  if st not in fnmap:continue
  en,fo=fnmap[st];label=FOCUS.get(st,"Caller discovered by GA35")
  for ins in md.disasm(bytes(m[fo:fo+(en-st)]),BASE+st):
   ann=[]
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in TARGETS:ann.append("CALL="+TARGETS[t])
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in CELLS:
      val=live.get(cell,{}).get("string","NOT_READ")
      ann.append("CELL="+hex(cell)+" "+CELLS[cell]+"="+val)
     else:
      sec=section_for(cell,secs)
      if sec and sec["name"]==".rdata":
       stxt=raw_text(m,off,cell)
       if stxt and ("UnityEngine." in stxt or "ComputeShader" in stxt):
        ann.append("RDATA="+stxt)
   line=" %08X  %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dump.append((st,label,line))
 summary=["ANIIMO GA35 FOLIAGE DENSITY / COMPUTE SETTER TRACE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"METADATA_SIZE="+str(meta.stat().st_size),
  "P_DATA_FUNCTIONS="+str(len(funcs)),"FOCUS_FUNCTIONS="+str(len(FOCUS)),
  "MISSING_FOCUS="+",".join(missing),"FUNCTIONS_SCANNED="+str(nfun),
  "INSTRUCTIONS_SCANNED="+str(nins),"DIRECT_CALL_XREFS="+str(len(calls)),
  "NAMED_CELL_XREFS="+str(len(refs)),"SELECTED_FUNCTIONS="+str(len(selected)),
  "LIVE_STATUS="+status,"PID="+str(a.pid),"LIVE_DECODED_CELLS="+str(sum(
   x.get("string") not in (None,"UNRESOLVED_OR_NOT_A_POINTER","NOT_READ") for x in live.values())),
  "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 cellrows=[]
 for rva,label in CELLS.items():
  x=live.get(rva,{})
  raw=x.get("raw_qword")
  cellrows.append({"cell":hex(rva),"label":label,
   "raw_qword":("0x%016X"%raw if raw is not None else ""),
   "live_ptr":("0x%X"%x["ptr"] if x.get("ptr") else ""),
   "decoded":x.get("string","NOT_READ")})
 csvout(out/"01_cells.csv",["cell","label","raw_qword","live_ptr","decoded"],cellrows)
 csvout(out/"02_calls.csv",["caller","caller_end","site","target","label","mnemonic","op"],[
  {**x,"caller":hex(x["caller"]),"caller_end":hex(x["caller_end"]),
   "site":hex(x["site"]),"target":hex(x["target"])} for x in calls])
 csvout(out/"03_cellrefs.csv",["caller","site","cell","label","mnemonic","op","operand"],[
  {**x,"caller":hex(x["caller"]),"site":hex(x["site"]),"cell":hex(x["cell"])} for x in refs])
 with (out/"04_focus.txt").open("w",encoding="utf-8") as z:
  z.write("\n".join(summary)+"\n");current=None
  for st,label,line in dump:
   if st!=current:
    current=st;z.write("\n"+"="*86+"\nFUNCTION="+hex(st)+" LABEL="+label+"\n")
   z.write(line+"\n")
 for q in out.iterdir():
  if q.is_file() and q.stat().st_size>LIMIT:raise SystemExit("FILE_OVER_100MB="+q.name)
 print("\n".join(summary),flush=True)
 for rva,label in CELLS.items():
  print("LIVE_CELL",hex(rva),label,repr(live.get(rva,{}).get("string","NOT_READ")),flush=True)
 for x in calls:
  if x["target"] in (0x22D45B0,0x445AD50,0x25E50D0):
   print("CALL_XREF",hex(x["caller"]),hex(x["site"]),x["label"],flush=True)
 m.close();f.close()
if __name__=="__main__":main()
