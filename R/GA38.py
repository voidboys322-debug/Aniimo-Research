#!/usr/bin/env python3
import argparse,csv,ctypes,hashlib,mmap,os,struct,re
from pathlib import Path
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_AC_WRITE
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP

EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
BASE=0x180000000
WORKERS=7
BATCH=1000
TABLE_LO=0x6ece4a0
TABLE_HI=0x6ece650
FIELD_OFFSETS={0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x58,0x5c,0x60,0x68}
CRITICAL={0x38,0x3c,0x48,0x5c}
FOCUS={
 0x17a6460:"FoliageVoxel vector property converter",
 0x17a6860:"FoliageVoxel particle configuration",
 0x17a7ad5:"FoliageVoxel property ID setup",
 0x17a7da0:"FoliageVoxel count helper",
 0x17a80b0:"FoliageVoxel generation coordinator",
 0x17a8260:"FoliageVoxel generation continuation",
 0x17a82e0:"FoliageVoxel voxel data builder",
 0x17a8750:"FoliageVoxel voxel sampling / generation",
 0x17a8c10:"FoliageVoxel grow dispatcher",
 0x17a8d70:"FoliageVoxel grow fallback",
 0x17a8e70:"FoliageVoxel growth preparation",
 0x17a9050:"FoliageVoxel zero-count preparation",
 0x17a9120:"FoliageVoxel GrowDensity",
 0x17a93a0:"FoliageVoxel GrowDensity alternate",
 0x17b32a0:"Foliage property value helper",
 0x17b3be0:"Foliage property configuration caller",
 0x17b67d0:"Foliage vector conversion helper",
 0x17b6d7e:"Foliage configuration caller",
 0x17b72b6:"Foliage zero-property caller",
 0x17b7470:"Foliage vector property setter",
 0x22d34b0:"Foliage property exists check",
 0x22d45b0:"Foliage property setter",
 0x22d6e70:"Foliage property lookup",
 0x2d5b30:"Foliage property lookup helper",
}
TARGETS=dict(FOCUS)
TARGETS.update({
 0x22d3510:"Foliage property update helper",
 0x22d4260:"Foliage property record resolver",
 0x445ad50:"ComputeShader.SetFloat(string)",
 0x445a520:"ComputeShader.Dispatch",
 0x4459ce0:"ComputeShader.FindKernel",
})
CELL_NAMES={
 0x708b2c8:"XRenderVegetationDensity",
 0x6ff2520:"_Blossom_GrowRange",
 0x6ff2558:"_Blossom_GrowGroupCount",
 0x6ff2570:"_GrowGroupCount",
 0x6ff2578:"_GrowDensity",
 0x6ff2580:"_GrowRange",
 0x6ff2588:"_FoliageVoxel_GrassParticlesPerVoxel",
 0x6ff2590:"_FoliageVoxel_FlowerParticlesPerVoxel",
 0x6ff2610:"_FoliageVoxel_VoxelCount",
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
def init_worker(path,targets):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,targets=set(targets))
def worker(batch):
 m=_G["mm"];md=_G["md"];targets=_G["targets"]
 writes=[];calls=[];refs=[];nins=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in targets:
     calls.append({"caller":st,"site":ins.address-BASE,"target":t,"mnemonic":ins.mnemonic,"op":ins.op_str})
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    if op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if TABLE_LO-0x100<=cell<=TABLE_HI+0x100:
      refs.append({"caller":st,"site":ins.address-BASE,"cell":cell,"mnemonic":ins.mnemonic,"op":ins.op_str})
    if op.mem.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP):continue
    if op.mem.disp not in FIELD_OFFSETS:continue
    access=getattr(op,"access",0)
    if access&CS_AC_WRITE:
     writes.append({"function":st,"site":ins.address-BASE,"mnemonic":ins.mnemonic,
      "base":ins.reg_name(op.mem.base),"index":ins.reg_name(op.mem.index) if op.mem.index else "",
      "disp":op.mem.disp,"access":"W","instruction":ins.mnemonic+" "+ins.op_str})
 return len(batch),nins,writes,calls,refs
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def live_read(pid):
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
 h=k.OpenProcess(0x0410,False,pid)
 if not h:return {},"OPEN_PROCESS_FAILED"
 try:
  mods=(wintypes.HMODULE*4096)();needed=wintypes.DWORD()
  if not ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03):return {},"ENUM_MODULES_FAILED"
  mb=None
  for mod in mods[:min(4096,needed.value//ctypes.sizeof(wintypes.HMODULE))]:
   nm=ctypes.create_unicode_buffer(260)
   if ps.GetModuleBaseNameW(h,mod,nm,260) and nm.value.lower()=="gameassembly.dll":
    mb=mod if isinstance(mod,int) else ctypes.cast(mod,ctypes.c_void_p).value;break
  if not mb:return {},"GAMEASSEMBLY_NOT_FOUND"
  out={}
  for rva,name in CELL_NAMES.items():
   buf=ctypes.create_string_buffer(8);got=ctypes.c_size_t()
   ok=k.ReadProcessMemory(h,ctypes.c_void_p(mb+rva),buf,8,ctypes.byref(got))
   ptr=struct.unpack("<Q",buf.raw)[0] if ok and got.value==8 else 0
   txt="NOT_READ"
   if 0x10000<ptr<0x0000800000000000:
    hd=ctypes.create_string_buffer(4);gn=ctypes.c_size_t()
    if k.ReadProcessMemory(h,ctypes.c_void_p(ptr+0x10),hd,4,ctypes.byref(gn)) and gn.value==4:
     n=struct.unpack("<i",hd.raw)[0]
     if 0<=n<=4096:
      cb=ctypes.create_string_buffer(max(1,n*2));gc=ctypes.c_size_t()
      if n==0:txt=""
      elif k.ReadProcessMemory(h,ctypes.c_void_p(ptr+0x14),cb,n*2,ctypes.byref(gc)) and gc.value==n*2:
       try:
        q=cb.raw[:n*2].decode("utf-16le")
        if sum(x.isprintable() or x in "\t\r\n" for x in q)/max(1,len(q))>=0.9:txt=q
       except UnicodeDecodeError:pass
   out[rva]={"name":name,"text":txt,"ptr":ptr}
  return out,"READ_ATTEMPTED"
 finally:k.CloseHandle(h)
def raw_text(m,off,rva):
 p=off(rva)
 if p is None:return ""
 b=bytes(m[p:p+200]).split(b"\0",1)[0]
 if len(b)<5:return ""
 try:s=b.decode("utf-8")
 except UnicodeDecodeError:return ""
 if sum(ch.isprintable() or ch in "\t\r\n" for ch in s)/max(1,len(s))<0.92:return ""
 return s[:170]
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
 data=next((s for s in secs if s["name"]==".data"),None)
 if not pdata or not data:raise SystemExit("REQUIRED_SECTION_MISSING")
 execsecs=[s for s in secs if s["flags"]&0x20000000];funcs=[];fnmap={}
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in execsecs):
   fo=off(st);last=off(en-1)
   if fo is not None and last is not None:funcs.append((st,en,fo));fnmap[st]=(en,fo)
 missing=[hex(x) for x in FOCUS if x not in fnmap]
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 writes=[];calls=[];refs=[];nfun=nins=0;wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,initargs=(str(dll),tuple(TARGETS))) as pool:
  for i,(nf,ni,wr,cr,rr) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nfun+=nf;nins+=ni;writes.extend(wr);calls.extend(cr);refs.extend(rr)
   if i%20==0 or i==len(batches):
    print("PROGRESS_BATCH",i,"/",len(batches),"INSTRUCTIONS",nins,
     "FIELD_WRITES",len(writes),"CALL_XREFS",len(calls),"TABLE_XREFS",len(refs),flush=True)
 writes.sort(key=lambda x:(x["function"],x["site"]))
 calls.sort(key=lambda x:(x["target"],x["caller"],x["site"]))
 refs.sort(key=lambda x:(x["cell"],x["caller"],x["site"]))
 byfunc=defaultdict(list)
 for x in writes:byfunc[x["function"]].append(x)
 cand=[]
 for fn,rows in byfunc.items():
  offs=sorted(set(x["disp"] for x in rows if x["disp"] in CRITICAL))
  ncrit=sum(x["disp"] in CRITICAL for x in rows)
  if ncrit:
   cand.append({"function":hex(fn),"writes":len(rows),"critical_writes":ncrit,
    "critical_offsets":";".join(hex(z) for z in offs),"distinct_critical":len(offs),
    "score":len(offs)*100+ncrit*5+len(rows)})
 cand.sort(key=lambda x:(-int(x["score"]),x["function"]))
 live,status=live_read(a.pid)
 live_rows=[{"cell":hex(k),"name":v["name"],"live_ptr":hex(v["ptr"]) if v["ptr"] else "",
  "decoded":v["text"]} for k,v in live.items()]
 table_rows=[]
 for cell in range(TABLE_LO,TABLE_HI,8):
  p=off(cell);val=u64(m,p) if p is not None and p+8<=len(m) else 0
  target=val-BASE if BASE<=val<BASE+0x7000000 else None
  label=FOCUS.get(target,TARGETS.get(target,"")) if target is not None else ""
  table_rows.append({"cell_rva":hex(cell),"value":hex(val),"target_rva":hex(target) if target is not None else "",
   "target_label":label,"is_code_pointer":bool(target is not None)})
 selected=set(FOCUS)
 selected.update(x["caller"] for x in calls if x["target"] in FOCUS)
 selected.update(int(x["function"],16) for x in cand[:110])
 if len(selected)>260:
  priority=set(FOCUS)|{x["caller"] for x in calls if x["target"] in FOCUS}
  selected=priority|{int(x["function"],16) for x in cand[:max(0,260-len(priority))]}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dump=[];candidate_set={int(x["function"],16) for x in cand[:110]}
 for st in sorted(selected):
  if st not in fnmap:continue
  en,fo=fnmap[st];label=FOCUS.get(st,"Field writer candidate" if st in candidate_set else "Caller of FoliageVoxel function")
  for ins in md.disasm(bytes(m[fo:fo+(en-st)]),BASE+st):
   ann=[]
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in TARGETS:ann.append("CALL="+TARGETS[t])
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     stxt=raw_text(m,off,cell)
     if stxt and ("UnityEngine." in stxt or "ComputeShader" in stxt or "Vegetation" in stxt):ann.append("RDATA="+stxt)
     if TABLE_LO-0x100<=cell<=TABLE_HI+0x100:ann.append("FOLIAGE_TABLE_REF="+hex(cell))
   line=" %08X  %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dump.append((st,label,line))
 # Relevant name strings are kept concise and sourced from GameAssembly's static sections.
 name_rx=re.compile(r"grow|density|foliage|voxel|grass|flower|particle|vegetation|spawn|placement|pattern|storage|detail|prototype|config",re.I)
 names=[]
 ascii_rx=re.compile(rb"[\x20-\x7e]{5,220}")
 wide_rx=re.compile(rb"(?:[\x20-\x7e]\x00){5,220}")
 for sec in secs:
  if sec["name"] not in (".rdata",".data") or not sec["rs"]:continue
  blob=bytes(m[sec["raw"]:sec["raw"]+sec["rs"]])
  for rx,enc in ((ascii_rx,"ascii"),(wide_rx,"utf-16le")):
   for mt in rx.finditer(blob):
    try:s=mt.group().decode(enc)
    except UnicodeDecodeError:continue
    if name_rx.search(s):
     names.append({"source":"GameAssembly.dll:"+sec["name"],"rva":hex(sec["va"]+mt.start()),"encoding":enc,"text":s[:220]})
     if len(names)>=5000:break
   if len(names)>=5000:break
  if len(names)>=5000:break
 with open(meta,"rb") as mf:mb=mf.read()
 for rx,enc in ((ascii_rx,"ascii"),(wide_rx,"utf-16le")):
  for mt in rx.finditer(mb):
   try:s=mt.group().decode(enc)
   except UnicodeDecodeError:continue
   if name_rx.search(s):
    names.append({"source":"global-metadata.dat","rva":"","encoding":enc,"text":s[:220]})
    if len(names)>=7000:break
  if len(names)>=7000:break
 summary=[
  "ANIIMO GA38 FIELD WRITERS / FOLIAGE TABLE XREF TRACE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"METADATA_SIZE="+str(meta.stat().st_size),
  "P_DATA_FUNCTIONS="+str(len(funcs)),"FOCUS_FUNCTIONS="+str(len(FOCUS)),
  "MISSING_FOCUS="+",".join(missing),"FUNCTIONS_SCANNED="+str(nfun),
  "INSTRUCTIONS_SCANNED="+str(nins),"FIELD_WRITES="+str(len(writes)),
  "CRITICAL_WRITER_FUNCTIONS="+str(len(cand)),"DIRECT_CALL_XREFS="+str(len(calls)),
  "TABLE_XREFS="+str(len(refs)),"TABLE_QWORDS="+str(len(table_rows)),
  "NAME_HITS="+str(len(names)),"SELECTED_FUNCTIONS="+str(len(selected)),
  "LIVE_STATUS="+status,"PID="+str(a.pid),"LIVE_CELLS="+str(len(live_rows)),
  "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01_field_writes.csv",["function","site","mnemonic","base","index","disp","access","instruction"],[
  {**x,"function":hex(x["function"]),"site":hex(x["site"]),"disp":hex(x["disp"])} for x in writes])
 csvout(out/"02_candidates.csv",["function","writes","critical_writes","critical_offsets","distinct_critical","score"],cand)
 csvout(out/"03_calls.csv",["caller","site","target","label","mnemonic","op"],[
  {**x,"caller":hex(x["caller"]),"site":hex(x["site"]),"target":hex(x["target"]),"label":TARGETS[x["target"]]} for x in calls])
 csvout(out/"04_table.csv",["cell_rva","value","target_rva","target_label","is_code_pointer"],table_rows)
 csvout(out/"05_table_xrefs.csv",["caller","site","cell","mnemonic","op"],[
  {**x,"caller":hex(x["caller"]),"site":hex(x["site"]),"cell":hex(x["cell"])} for x in refs])
 csvout(out/"06_live_names.csv",["cell","name","live_ptr","decoded"],live_rows)
 csvout(out/"07_names.csv",["source","rva","encoding","text"],names)
 with (out/"08_focus.txt").open("w",encoding="utf-8") as z:
  z.write("\n".join(summary)+"\n");current=None
  for st,label,line in dump:
   if st!=current:current=st;z.write("\n"+"="*86+"\nFUNCTION="+hex(st)+" LABEL="+label+"\n")
   z.write(line+"\n")
 print("\n".join(summary),flush=True)
 for x in cand[:35]:print("TOP_WRITER",x["function"],"score="+str(x["score"]),"offsets="+x["critical_offsets"],"writes="+str(x["writes"]),flush=True)
 for x in refs[:50]:print("TABLE_XREF",hex(x["caller"]),hex(x["site"]),hex(x["cell"]),flush=True)
 for x in live_rows:print("LIVE_NAME",x["cell"],x["name"],repr(x["decoded"]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
