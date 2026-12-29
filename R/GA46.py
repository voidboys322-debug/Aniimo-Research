#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,struct
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
from collections import defaultdict
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_AC_READ,CS_AC_WRITE
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_OP_REG,X86_REG_RIP

BASE=0x180000000
EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
GETTER=0x2201400
REG_HELPER=0x41200a0
TARGETS={
 GETTER:"Shared config singleton getter",
 REG_HELPER:"Config registration helper",
 0x25e50d0:"Register XRenderVegetationDensity",
 0x25e51c7:"Read vegetation density field +0x190",
 0x25e52d0:"Write vegetation density field +0x190",
 0x25e5382:"Log vegetationDensityScale",
 0x25e2fd0:"Register XRenderGrassCullDistance",
 0x25e30c7:"Read grass cull field +0x1F0",
 0x25e3282:"Log grassCullDistanceScale",
}
BATCH=1000
_G={}
VOLATILE={"rax","rcx","rdx","r8","r9","r10","r11"}
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def csvout(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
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
def init_worker(path,targets):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,targets=set(targets))
def worker(batch):
 m=_G["mm"];md=_G["md"];targets=_G["targets"];calls=[];nins=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in targets:
     calls.append({"function":st,"site":ins.address-BASE,"target":t,"mnemonic":ins.mnemonic})
 return len(batch),nins,calls
def decode_cstr(m,off):
 if off is None:return ""
 b=m[off:off+160].split(b"\0",1)[0]
 if len(b)<3 or any(x<32 or x>126 for x in b):return ""
 return b.decode("ascii","replace")
def classify_rip(m,off,rva,ins):
 if off is None:return ""
 if ins.mnemonic=="movss" and off+4<=len(m):
  try:return "FLOAT="+str(struct.unpack_from("<f",m,off)[0])
  except:pass
 s=decode_cstr(m,off)
 if s:return "STR="+s
 if off+8<=len(m):
  v=u64(m,off)
  if BASE<=v<BASE+0x80000000:
   so=off # pointer decode handled below using PE map externally
  return "QWORD=0x%X"%v
 return ""
def track_accesses(md,insns,getter):
 out=[]
 for ix,ins in enumerate(insns):
  if ins.mnemonic!="call" or not ins.operands or ins.operands[0].type!=X86_OP_IMM or ins.operands[0].imm-BASE!=getter:
   continue
  aliases={"rax"}
  for j,nx in enumerate(insns[ix+1:ix+81],1):
   if nx.mnemonic in ("ret","int3"):break
   for oi,op in enumerate(nx.operands):
    if op.type==X86_OP_MEM:
     bn=nx.reg_name(op.mem.base) if op.mem.base else ""
     disp=op.mem.disp
     if bn in aliases and disp in (0x190,0x1f0):
      acc=op.access
      if acc & CS_AC_WRITE and acc & CS_AC_READ:mode="READ_WRITE"
      elif acc & CS_AC_WRITE:mode="WRITE"
      elif acc & CS_AC_READ:mode="READ"
      else:mode="WRITE" if oi==0 and nx.mnemonic not in ("lea",) else "READ"
      out.append({"getter_site":hex(ins.address-BASE),"access_site":hex(nx.address-BASE),
       "offset":hex(disp),"mode":mode,"base":bn,"mnemonic":nx.mnemonic,"op":nx.op_str,"distance":j})
   if nx.mnemonic in ("call","jmp"):
    if nx.mnemonic=="call":aliases-=VOLATILE
    elif nx.mnemonic=="jmp":break
    continue
   if nx.operands and nx.operands[0].type==X86_OP_REG:
    d=nx.reg_name(nx.operands[0].reg);a=nx.operands[0].access
    if a & CS_AC_WRITE:
     src=""
     if len(nx.operands)>1 and nx.operands[1].type==X86_OP_REG:
      src=nx.reg_name(nx.operands[1].reg)
     if src in aliases:aliases.add(d)
     else:aliases.discard(d)
   if not aliases:break
 return out
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--pid",type=int,required=True);ap.add_argument("--workers",type=int,default=7)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 reader,status,live_base=open_reader(a.pid)
 if not reader:raise SystemExit("LIVE_PROCESS_OPEN_FAILED="+status)
 if reader[0](live_base,2)!=b"MZ":raise SystemExit("LIVE_GAMEASSEMBLY_HEADER_MISMATCH")
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 ex=[s for s in secs if s["flags"]&0x20000000]
 if not pd:raise SystemExit("PDATA_MISSING")
 funcs=[]
 for p in range(pd["raw"],pd["raw"]+pd["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in ex):continue
  fo=off(st);last=off(en-1)
  if fo is not None and last is not None:funcs.append((st,en,fo))
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 calls=[];nfun=nins=0;wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,initargs=(str(dll),tuple(TARGETS))) as pool:
  for i,(nf,ni,cc) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nfun+=nf;nins+=ni;calls.extend(cc)
   if i%20==0 or i==len(batches):
    print("PROGRESS",i,"/",len(batches),"INS",nins,"CALL_REFS",len(calls),flush=True)
 fmap={st:(en,fo) for st,en,fo in funcs}
 bytarget=defaultdict(list)
 for c in calls:bytarget[c["target"]].append(c)
 regs=sorted({x["function"] for x in bytarget[REG_HELPER]})
 getter_funcs=sorted({x["function"] for x in bytarget[GETTER]})
 focusset=set(regs)|{0x25e51c7,0x25e52d0,0x25e5382,0x25e30c7,0x25e3282,0x25e2fd0,0x25e50d0}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 decoded={};access_rows=[];caller_rows=[]
 for st in getter_funcs:
  if st not in fmap:continue
  en,fo=fmap[st];il=list(md.disasm(m[fo:fo+en-st],BASE+st));decoded[st]=il
  acc=track_accesses(md,il,GETTER)
  callsites=[x for x in bytarget[GETTER] if x["function"]==st]
  for c in callsites:
   matching=[x for x in acc if x["getter_site"]==hex(c["site"])]
   for x in matching:access_rows.append({"function":hex(st),**x})
   caller_rows.append({"function":hex(st),"getter_sites":";".join(hex(x["site"]) for x in callsites),
    "tracked_190_1f0":len(matching),"accesses":";".join(x["offset"]+":"+x["mode"]+"@"+x["access_site"] for x in matching)})
  if acc:focusset.add(st)
 focus=[]
 for st in sorted(focusset):
  if st not in fmap:continue
  en,fo=fmap[st];il=decoded.get(st)
  if il is None:il=list(md.disasm(m[fo:fo+en-st],BASE+st))
  focus.extend(["\n"+"="*80+"\nFUNCTION="+hex(st)+" SIZE="+str(en-st)])
  for ins in il:
   focus.append("%08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str))
 # registration methods and their direct call relationships
 regrows=[]
 for st in regs:
  en,fo=fmap[st];il=list(md.disasm(m[fo:fo+en-st],BASE+st))
  dsx=[x for x in il if x.mnemonic in ("call","jmp") and x.operands and x.operands[0].type==X86_OP_IMM]
  regrows.append({"function":hex(st),"size":en-st,"calls_reg_helper":sum(1 for x in dsx if x.operands[0].imm-BASE==REG_HELPER),
   "calls_singleton":sum(1 for x in dsx if x.operands[0].imm-BASE==GETTER),
   "rip_refs":sum(1 for x in il for op in x.operands if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP)})
 # Decode RIP-relative data used only by registration methods
 constrows=[]
 for st in regs:
  en,fo=fmap[st]
  for ins in md.disasm(m[fo:fo+en-st],BASE+st):
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    rva=ins.address+ins.size+op.mem.disp-BASE;po=off(rva)
    desc=classify_rip(m,po,rva,ins)
    constrows.append({"function":hex(st),"site":hex(ins.address-BASE),"target_rva":hex(rva),
     "mnemonic":ins.mnemonic,"op":ins.op_str,"decoded":desc})
 csvout(out/"01_registration_methods.csv",["function","size","calls_reg_helper","calls_singleton","rip_refs"],regrows)
 csvout(out/"02_singleton_field_access.csv",["function","getter_site","access_site","offset","mode","base","mnemonic","op","distance"],access_rows)
 csvout(out/"03_getter_callers.csv",["function","getter_sites","tracked_190_1f0","accesses"],caller_rows)
 csvout(out/"04_constants.csv",["function","site","target_rva","mnemonic","op","decoded"],constrows)
 (out/"05_focus.txt").write_text("\n".join(focus)+"\n",encoding="utf-8")
 interp=[
 "This focused read-only pass disassembles only functions that call the config registration helper and functions that call the shared config singleton getter.",
 "Field accesses are reported only when a short register-alias trace connects the +0x190 or +0x1f0 memory operand to the getter return value in RAX.",
 "The alias trace is a local heuristic, not whole-program proof; call-preserved registers are retained across calls, volatile aliases are discarded.",
 "No process memory writes or game-file modifications were performed."
 ]
 (out/"06_interpretation.txt").write_text("\n".join(interp)+"\n",encoding="utf-8")
 summary=[
 "ANIIMO GA46 VEGETATION DENSITY CONFIG CONSUMER TRACE (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nfun),
 "INSTRUCTIONS_SCANNED="+str(nins),"DIRECT_CALL_REFS="+str(len(calls)),
 "REGISTRATION_METHODS="+str(len(regs)),"SINGLETON_GETTER_CALLER_FUNCTIONS="+str(len(getter_funcs)),
 "TRACKED_FIELD_ACCESSES="+str(len(access_rows)),"FOCUS_FUNCTIONS="+str(len(focusset)),
 "PID="+str(a.pid),"LIVE_STATUS="+status,"LIVE_GAMEASSEMBLY_BASE=0x%X"%live_base,
 "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=7"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 for x in access_rows:print("FIELD",x["function"],x["offset"],x["mode"],x["access_site"],x["op"])
 reader[1]();m.close();f.close()
if __name__=="__main__":main()
