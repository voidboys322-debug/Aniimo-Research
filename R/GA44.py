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
 0x25e2fd0:"Register XRenderGrassCullDistance",
 0x25e3282:"Log grassCullDistanceScale",
 0x2201400:"Config singleton getter",
 0x41200a0:"Registration setup helper",
 0x56d9a0:"Float/string formatter",
 0x36830f0:"Config log emitter",
}
OFFSETS={0x190:"vegetationDensityScale candidate",0x1f0:"grassCullDistanceScale candidate"}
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
def init_worker(path):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md)
def worker(batch):
 m=_G["mm"];md=_G["md"];calls=[];offs=[];nins=0
 for st,en,fo in batch:
  inslist=list(md.disasm(m[fo:fo+(en-st)],BASE+st));nins+=len(inslist)
  singleton_sites=[];field_rows=[];local=[]
  for ins in inslist:
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    tr=ins.operands[0].imm-BASE
    if tr in TARGETS:
     calls.append({"function":st,"site":ins.address-BASE,"target":tr,"label":TARGETS[tr],"mnemonic":ins.mnemonic})
     if tr==0x2201400:singleton_sites.append(ins.address-BASE)
   for oi,op in enumerate(ins.operands):
    if op.type==X86_OP_MEM and op.mem.disp in OFFSETS and op.mem.base!=X86_REG_RIP:
     wr=(oi==0 and ins.mnemonic.startswith(("mov","xchg","and","or","add","sub","xor")))
     row={"function":st,"site":ins.address-BASE,"offset":op.mem.disp,
       "label":OFFSETS[op.mem.disp],"base":ins.reg_name(op.mem.base),
       "mnemonic":ins.mnemonic,"op":ins.op_str,"write":wr}
     offs.append(row);field_rows.append(row)
  if singleton_sites and field_rows:
   local.append({"function":st,"sites":singleton_sites,"fields":field_rows})
  if local:
   # Only functions that combine the singleton and one of the two target fields.
   for x in local:
    for site in x["sites"]:
     nearby=[i for i,z in enumerate(inslist) if z.address-BASE==site]
     if not nearby:continue
     idx=nearby[0]
     win=inslist[max(0,idx-5):min(len(inslist),idx+36)]
     textlines=["%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str) for z in win]
     x.setdefault("windows",[]).append("\n".join(textlines))
  # Keep focus bodies for known target functions and any singleton+field user.
  if st in (0x25e50d0,0x25e5382,0x25e2fd0,0x25e3282) or (singleton_sites and field_rows):
   body=["%08X %-8s %s"%(z.address-BASE,z.mnemonic,z.op_str) for z in inslist[:1500]]
   if len(inslist)>1500:body.append("BODY_TRUNCATED")
   local.append({"function":st,"focus":body})
  if local: calls.append({"_local":local})
 return len(batch),nins,calls,offs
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
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 if not pd:raise SystemExit("PDATA_MISSING")
 reader,status,live_base=open_reader(a.pid)
 if not reader:raise SystemExit("LIVE_PROCESS_OPEN_FAILED="+status)
 # Verify that the live module maps the same PE image; read a small header slice only.
 hdr=reader[0](live_base,2)
 if hdr!=b"MZ":raise SystemExit("LIVE_GAMEASSEMBLY_HEADER_MISMATCH")
 funcs=[];ex=[s for s in secs if s["flags"]&0x20000000]
 for p in range(pd["raw"],pd["raw"]+pd["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in ex):continue
  fo=off(st);last=off(en-1)
  if fo is not None and last is not None:funcs.append((st,en,fo))
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 refs=[];offs=[];nfun=nins=0;wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,initargs=(str(dll),)) as pool:
  for i,(nf,ni,rows,ors) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nfun+=nf;nins+=ni;refs.extend(rows);offs.extend(ors)
   if i%20==0 or i==len(batches):
    print("PROGRESS",i,"/",len(batches),"INS",nins,"CALLREFS",sum(1 for x in refs if "target" in x),"OFFSET_ROWS",len(offs),flush=True)
 # Pull nested function windows/focus from worker results.
 direct=[x for x in refs if "target" in x]
 locals_=[z for x in refs if "_local" in x for z in x["_local"]]
 singleton=defaultdict(lambda:{"sites":set(),"fields":[],"windows":[]})
 focus={}
 for x in locals_:
  fn=x["function"]
  if "sites" in x:
   singleton[fn]["sites"].update(x["sites"]);singleton[fn]["fields"].extend(x["fields"]);singleton[fn]["windows"].extend(x.get("windows",[]))
  if "focus" in x:focus[fn]=x["focus"]
 direct.sort(key=lambda x:(x["target"],x["function"],x["site"]))
 offs.sort(key=lambda x:(x["offset"],x["function"],x["site"]))
 csvout(out/"01_call_refs.csv",["function","site","target","label","mnemonic"],[
  {"function":hex(x["function"]),"site":hex(x["site"]),"target":hex(x["target"]),"label":x["label"],"mnemonic":x["mnemonic"]} for x in direct])
 csvout(out/"02_singleton_fields.csv",["function","singleton_calls","field_accesses","writes","offsets"],[
  {"function":hex(fn),"singleton_calls":";".join(hex(v) for v in sorted(v["sites"])),
   "field_accesses":len(v["fields"]),"writes":sum(1 for z in v["fields"] if z["write"]),
   "offsets":";".join(sorted({hex(z["offset"]) for z in v["fields"]}))}
  for fn,v in sorted(singleton.items())])
 csvout(out/"03_field_offsets.csv",["function","site","offset","label","base","mnemonic","op","write"],[
  {"function":hex(x["function"]),"site":hex(x["site"]),"offset":hex(x["offset"]),"label":x["label"],
   "base":x["base"],"mnemonic":x["mnemonic"],"op":x["op"],"write":x["write"]} for x in offs])
 # Exact pointers in read-only data sections can expose method-table registrations.
 ptrrows=[]
 targets={BASE+r for r in TARGETS}
 for sec in secs:
  if sec["name"] not in (".data",".rdata"):continue
  st=sec["raw"];en=min(len(m),st+sec["rs"])
  for pos in range((st+7)//8*8,en-7,8):
   v=u64(m,pos)
   if v in targets:
    ptrrows.append({"section":sec["name"],"rva":sec["va"]+pos-st,"target":v-BASE,"label":TARGETS[v-BASE]})
 csvout(out/"04_pointer_refs.csv",["section","rva","target","label"],ptrrows)
 dump=[]
 for fn,lines in sorted(focus.items()):
  dump += ["\n"+"="*80+"\nFUNCTION="+hex(fn)]
  dump += lines
 for fn,v in sorted(singleton.items()):
  dump += ["\n"+"-"*80+"\nSINGLETON_FIELD_USER="+hex(fn)+" SITES="+",".join(hex(x) for x in sorted(v["sites"]))]
  for w in v["windows"]:dump += ["--- WINDOW ---",w]
 (out/"05_focus.txt").write_text("\n".join(dump)+"\n",encoding="utf-8")
 nset=sum(1 for x in direct if x["target"] in (0x25e50d0,0x25e5382,0x25e2fd0,0x25e3282))
 nget=sum(1 for x in direct if x["target"]==0x2201400)
 summary=[
 "ANIIMO GA44 VEGETATION DENSITY CONFIG / ACCESS TRACE (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nfun),
 "INSTRUCTIONS_SCANNED="+str(nins),"TARGET_FUNCTION_CALLREFS="+str(nset),
 "CONFIG_SINGLETON_GETTER_CALLREFS="+str(nget),"SINGLETON_WITH_FIELD_USERS="+str(len(singleton)),
 "FIELD_OFFSET_ACCESS_ROWS="+str(len(offs)),"STATIC_TARGET_POINTER_REFS="+str(len(ptrrows)),
 "TARGETS="+",".join(hex(x) for x in TARGETS),
 "PID="+str(a.pid),"LIVE_STATUS="+status,"LIVE_GAMEASSEMBLY_BASE=0x%X"%live_base,
 "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=7"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"06_interpretation.txt").write_text(
  "This scan traces direct call sites to the vegetation-density and grass-cull registration/logging functions, all direct callers of the shared config getter, and accesses to object offsets +0x190 / +0x1F0.\n"
  "A field offset match is only a structural candidate; object identity must be confirmed by call flow and surrounding instructions. A registration/logging function does not prove the value is writable or applied to vegetation.\n"
  "The game process was only checked/read through ReadProcessMemory. No process writes or game-file modifications were performed.\n",encoding="utf-8")
 print("\n".join(summary))
 for fn,v in sorted(singleton.items()):
  print("SINGLETON_FIELD_USER",hex(fn),"SITES",len(v["sites"]),"FIELD_ACCESSES",len(v["fields"]),"WRITES",sum(1 for x in v["fields"] if x["write"]))
 reader[1]();m.close();f.close()
if __name__=="__main__":main()
