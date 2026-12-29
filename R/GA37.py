#!/usr/bin/env python3
import argparse,csv,ctypes,hashlib,mmap,os,struct,re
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
FOCUS={
 0x17a6860:"FoliageVoxel particle configuration",
 0x17a7ad5:"FoliageVoxel property ID setup",
 0x17a7da0:"FoliageVoxel count helper",
 0x17a6460:"FoliageVoxel vector property converter",
 0x17a82e0:"FoliageVoxel voxel data builder",
 0x17a8750:"FoliageVoxel voxel sampling / generation",
 0x17a8c10:"FoliageVoxel grow dispatcher",
 0x17a8d70:"FoliageVoxel grow fallback",
 0x17a8e70:"FoliageVoxel growth preparation",
 0x17a9050:"FoliageVoxel zero-count preparation",
 0x17a9120:"FoliageVoxel GrowDensity",
 0x17a93a0:"FoliageVoxel GrowDensity alternate",
 0x1c523f0:"ComputeShader SetFloat caller",
 0x22d4260:"Foliage property record resolver",
 0x22d45b0:"Foliage property setter",
 0x22d6e70:"Foliage property lookup",
 0x2d5b30:"Foliage property lookup helper",
 0x25e50d0:"XRenderVegetationDensity registration",
}
TARGETS={
 **FOCUS,
 0x22d34b0:"Foliage property exists check",
 0x22d3510:"Foliage property update helper",
 0x445ad50:"ComputeShader.SetFloat(string)",
 0x445a520:"ComputeShader.Dispatch",
 0x4459ce0:"ComputeShader.FindKernel",
}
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
 0x6fd5138:"SetFloat key 1",
 0x6fd5148:"SetFloat key 2",
 0x6fd5158:"SetFloat key 3",
 0x6fd50a8:"SetFloat key 4",
 0x6fd50b8:"SetFloat key 5",
}
FIELD_OFFSETS={0x30,0x38,0x3c,0x40,0x48,0x50,0x58,0x5c,0x60,0x68}
API_RE=re.compile(r"UnityEngine\.(?:ComputeShader|Shader|GraphicsBuffer)::")
_G={}
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def tok_type(v):return (v&0xE0000000)>>29
def tok_index(v):return (v&0x1FFFFFFE)>>1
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
 h=k.OpenProcess(0x0410,False,pid)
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
def init_worker(path,targets,data_va,data_rs,data_raw):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,targets=set(targets),data_va=data_va,data_rs=data_rs,data_raw=data_raw)
def worker(batch):
 m=_G["mm"];md=_G["md"];targets=_G["targets"];dva=_G["data_va"];drs=_G["data_rs"];draw=_G["data_raw"]
 calls=[];cells=[];nins=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in targets:
     calls.append({"caller":st,"caller_end":en,"site":ins.address-BASE,
      "target":t,"label":TARGETS[t],"mnemonic":ins.mnemonic,"op":ins.op_str})
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    cell=ins.address+ins.size+op.mem.disp-BASE
    if not (dva<=cell<dva+drs):continue
    pos=draw+(cell-dva)
    if pos+8>len(m):continue
    q=u64(m,pos);lo=q&0xffffffff
    if (q>>32)==0 and tok_type(lo)==5:
     cells.append({"caller":st,"site":ins.address-BASE,"cell":cell,"token":"0x%08X"%lo,
      "index":tok_index(lo),"mnemonic":ins.mnemonic,"op":ins.op_str,"operand":oi})
 return len(batch),nins,calls,cells
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def scan_funcptrs(mm,secs,targets):
 rows=[]
 for sec in secs:
  if sec["name"] not in (".rdata",".data") or not sec["rs"]:continue
  start=sec["raw"];end=start+sec["rs"]
  for target,label in targets.items():
   pat=struct.pack("<Q",BASE+target);pos=mm.find(pat,start,end)
   while pos>=0:
    rows.append({"section":sec["name"],"file_offset":hex(pos),
     "cell_rva":hex(sec["va"]+pos-start),"target_rva":hex(target),
     "target_label":label,"raw_value":hex(BASE+target),
     "aligned":str((pos-start)%8==0)})
    pos=mm.find(pat,pos+1,end)
 return rows
ASCII_RUN=re.compile(rb"[\x20-\x7e]{5,256}")
WIDE_RUN=re.compile(rb"(?:[\x20-\x7e]\x00){5,256}")
NAME_RE=re.compile(r"grow|density|foliage|voxel|grass|flower|particle|per.?voxel|vegetation|instance.?count",re.I)
def scan_names(mm,secs,meta_path):
 hits=[]
 def consume(blob,source,file_base=0,rva_base=None):
  for rx,enc in ((ASCII_RUN,"ascii"),(WIDE_RUN,"utf16le")):
   for mt in rx.finditer(blob):
    raw=mt.group()
    try:
     st=raw.decode("ascii" if enc=="ascii" else "utf-16le")
    except UnicodeDecodeError:continue
    if NAME_RE.search(st):
     off=file_base+mt.start()
     hits.append({"source":source,"file_offset":hex(off),
      "rva":hex(rva_base+mt.start()) if rva_base is not None else "",
      "encoding":enc,"text":st[:256]})
     if len(hits)>=25000:return
 for sec in secs:
  if sec["name"] not in (".rdata",".data") or not sec["rs"]:continue
  consume(bytes(mm[sec["raw"]:sec["raw"]+sec["rs"]]),
   "GameAssembly.dll:"+sec["name"],sec["raw"],sec["va"])
  if len(hits)>=25000:break
 if len(hits)<25000:
  with open(meta_path,"rb") as f:mb=f.read()
  consume(mb,"global-metadata.dat")
 return hits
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
 data=next((s for s in secs if s["name"]==".data"),None)
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not data or not pdata:raise SystemExit("REQUIRED_SECTION_MISSING")
 execsecs=[s for s in secs if s["flags"]&0x20000000];funcs=[];fnmap={}
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in execsecs):
   fo=off(st);last=off(en-1)
   if fo is not None and last is not None:funcs.append((st,en,fo));fnmap[st]=(en,fo)
 missing=[hex(x) for x in FOCUS if x not in fnmap]
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 calls=[];cells=[];nfun=nins=0;workers=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=workers,initializer=init_worker,
  initargs=(str(dll),tuple(TARGETS.keys()),data["va"],data["rs"],data["raw"])) as pool:
  for i,(nf,ni,cr,rr) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nfun+=nf;nins+=ni;calls.extend(cr);cells.extend(rr)
   if i%20==0 or i==len(batches):
    print("PROGRESS_BATCH",i,"/",len(batches),"INSTRUCTIONS",nins,
     "CALL_XREFS",len(calls),"TYPE5_XREFS",len(cells),flush=True)
 calls.sort(key=lambda x:(x["target"],x["caller"],x["site"]))
 cells.sort(key=lambda x:(x["cell"],x["caller"],x["site"]))
 funcptr_rows=scan_funcptrs(m,secs,TARGETS)
 name_hits=scan_names(m,secs,meta)
 selected=set(FOCUS)
 selected.update(x["caller"] for x in calls)
 selected.update(x["caller"] for x in cells if x["cell"] in CELL_NAMES)
 if len(selected)>1200:raise SystemExit("SELECTED_FUNCTION_LIMIT="+str(len(selected)))
 relevant_cells=sorted({x["cell"] for x in cells if x["caller"] in selected}|set(CELL_NAMES))
 live,status=read_live(a.pid,relevant_cells)
 cell_rows=[]
 for rva in relevant_cells:
  x=live.get(rva,{});decoded=x.get("string","NOT_READ");raw=x.get("raw_qword")
  cell_rows.append({"cell":hex(rva),"known_name":CELL_NAMES.get(rva,""),
   "token":("0x%08X"%(raw&0xffffffff) if raw is not None and raw>>32==0 else ""),
   "live_ptr":("0x%X"%x["ptr"] if x.get("ptr") else ""),"decoded":decoded})
 decoded_by_cell={x["cell"]:x["decoded"] for x in cell_rows}
 for x in cell_rows:
  if x["decoded"] not in ("NOT_READ","UNRESOLVED_OR_NOT_A_POINTER") and NAME_RE.search(x["decoded"]):
   name_hits.append({"source":"live_cell","file_offset":x["cell"],"rva":x["cell"],
    "encoding":"live_utf16","text":x["decoded"]})
 selected_rows=[x for x in cells if x["caller"] in selected]
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;dump=[];field_rows=[]
 for st in sorted(selected):
  if st not in fnmap:continue
  en,fo=fnmap[st];label=FOCUS.get(st,"Caller discovered by GA37")
  for ins in md.disasm(bytes(m[fo:fo+(en-st)]),BASE+st):
   for oi,op in enumerate(ins.operands):
    if op.type==X86_OP_MEM and op.mem.base not in (0,X86_REG_RIP) and op.mem.base not in (0):
     if op.mem.base not in (Cs.reg_name if False else -1,) and op.mem.disp in FIELD_OFFSETS:
      ac=getattr(op,"access",0);acc=("R" if ac&1 else "")+("W" if ac&2 else "") or "?"
      field_rows.append({"function":hex(st),"label":label,"site":hex(ins.address-BASE),
       "mnemonic":ins.mnemonic,"operand_index":oi,"base":ins.reg_name(op.mem.base),
       "index":ins.reg_name(op.mem.index) if op.mem.index else "",
       "scale":op.mem.scale,"disp":hex(op.mem.disp),"access":acc,"instruction":ins.mnemonic+" "+ins.op_str})
   ann=[]
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    t=ins.operands[0].imm-BASE
    if t in TARGETS:ann.append("CALL="+TARGETS[t])
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in decoded_by_cell and decoded_by_cell[cell] not in ("NOT_READ","UNRESOLVED_OR_NOT_A_POINTER"):
      ann.append("TYPE5["+hex(cell)+"]="+decoded_by_cell[cell])
     else:
      sec=section_for(cell,secs)
      if sec and sec["name"]==".rdata":
       stxt=raw_text(m,off,cell)
       if stxt and ("UnityEngine." in stxt or "ComputeShader" in stxt):
        ann.append("RDATA="+stxt)
   line=" %08X  %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dump.append((st,label,line))
 summary=["ANIIMO GA37 FOLIAGE CONFIG SOURCE / INDIRECT CALL TRACE",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"METADATA_SIZE="+str(meta.stat().st_size),
  "P_DATA_FUNCTIONS="+str(len(funcs)),"FOCUS_FUNCTIONS="+str(len(FOCUS)),
  "MISSING_FOCUS="+",".join(missing),"FUNCTIONS_SCANNED="+str(nfun),
  "INSTRUCTIONS_SCANNED="+str(nins),"DIRECT_CALL_XREFS="+str(len(calls)),
  "TYPE5_XREFS="+str(len(cells)),"UNIQUE_TYPE5_CELLS="+str(len(relevant_cells)),
  "NAME_HITS="+str(len(name_hits)),"FUNC_PTR_REFS="+str(len(funcptr_rows)),
  "FIELD_ACCESSES="+str(len(field_rows)),
  "SELECTED_FUNCTIONS="+str(len(selected)),"LIVE_STATUS="+status,"PID="+str(a.pid),
  "LIVE_DECODED_CELLS="+str(sum(x["decoded"] not in ("NOT_READ","UNRESOLVED_OR_NOT_A_POINTER") for x in cell_rows)),
  "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01_live_cells.csv",["cell","known_name","token","live_ptr","decoded"],cell_rows)
 csvout(out/"02_calls.csv",["caller","caller_end","site","target","label","mnemonic","op"],[
  {**x,"caller":hex(x["caller"]),"caller_end":hex(x["caller_end"]),"site":hex(x["site"]),"target":hex(x["target"])} for x in calls])
 csvout(out/"03_type5_refs.csv",["caller","site","cell","token","index","mnemonic","op","decoded"],[
  {**x,"caller":hex(x["caller"]),"site":hex(x["site"]),"cell":hex(x["cell"]),
   "decoded":decoded_by_cell.get(x["cell"],"NOT_READ")} for x in selected_rows])
 csvout(out/"05_name_hits.csv",["source","file_offset","rva","encoding","text"],name_hits)
 csvout(out/"06_funcptr_refs.csv",["section","file_offset","cell_rva","target_rva","target_label","raw_value","aligned"],funcptr_rows)
 csvout(out/"07_field_access.csv",["function","label","site","mnemonic","operand_index","base","index","scale","disp","access","instruction"],field_rows)
 with (out/"04_focus.txt").open("w",encoding="utf-8") as z:
  z.write("\n".join(summary)+"\n");current=None
  for st,label,line in dump:
   if st!=current:current=st;z.write("\n"+"="*86+"\nFUNCTION="+hex(st)+" LABEL="+label+"\n")
   z.write(line+"\n")
 print("\n".join(summary),flush=True)
 for x in cell_rows:
  if x["cell"] in [hex(v) for v in CELL_NAMES]:print("LIVE_CELL",x["cell"],x["known_name"],repr(x["decoded"]),flush=True)
 for x in cells:
  if x["cell"] in CELL_NAMES:print("CELL_XREF",hex(x["caller"]),hex(x["site"]),hex(x["cell"]),CELL_NAMES[x["cell"]],flush=True)
 m.close();f.close()
if __name__=="__main__":main()
