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
CELLS={
 0x6ff2610:"_FoliageVoxel_VoxelCount",
 0x6ff2590:"_FoliageVoxel_FlowerParticlesPerVoxel",
 0x6ff2588:"_FoliageVoxel_GrassParticlesPerVoxel",
 0x6ff2570:"_GrowGroupCount",
 0x6ff2558:"_Blossom_GrowGroupCount",
 0x6ff2580:"_GrowRange",
 0x6ff2578:"_GrowDensity",
 0x6ff2520:"_Blossom_GrowRange",
 0x6ff2620:"FoliageVoxel property cache pointer",
 0x6ff2628:"FoliageVoxel property cache init flag",
 0x7051bc0:"FoliageVoxel secondary cache pointer",
 0x7051bc8:"FoliageVoxel secondary cache init flag",
 0x7051d40:"FoliageVoxel tertiary cache pointer",
 0x7051d48:"FoliageVoxel tertiary cache init flag",
 0x6ff25a8:"FoliageVoxel runtime metadata slot",
 0x6ff2598:"FoliageVoxel list type slot",
 0x6ff2600:"FoliageVoxel list class slot",
 0x6ff25f8:"FoliageVoxel list method slot",
 0x6ff25b0:"FoliageVoxel secondary list type slot",
 0x6ff2550:"FoliageVoxel builder type slot",
 0x6ff25b8:"FoliageVoxel builder class slot",
 0x6ff2548:"FoliageVoxel sampler class slot",
 0x6fa91d8:"FoliageVoxel component property type",
 0x705ec60:"FoliageVoxel sampler static config",
 0x705aff0:"FoliageVoxel world sampling config",
 0x73cf8d8:"IL2CPP write-barrier state",
 0x73d4b48:"GraphicsBuffer count method cache",
 0x73d6100:"Unity Component transform method cache",
 0x73d6ee8:"Unity Transform position method cache",
 0x704fbd8:"Voxel sampler metadata slot",
 0x704fbe0:"Voxel sampler metadata init flag",
 0x705b248:"Voxel sample result storage",
 0x705afd8:"Voxel sampler type slot",
 0x705afe0:"Voxel sampler init flag"
}
KEY_FUNCS={
 0x17a6460:"VectorPropertyConverter",
 0x17a6860:"ParticlePropertyApplication",
 0x17a7a00:"PropertyObjectInitializer",
 0x17a7ad5:"PropertyIdSetup",
 0x17a7da0:"ListCountHelper",
 0x17a80b0:"GenerationCoordinator",
 0x17a82e0:"VoxelDataBuilder",
 0x17a8750:"VoxelSampler",
 0x17a8c10:"GrowDispatcher",
 0x17a8e70:"GrowthPreparation",
 0x17a9050:"ZeroCountPreparation",
 0x17a9120:"GrowDensity",
 0x17a93a0:"GrowDensityAlternate",
 0x17b6d7e:"FoliagePropertyConfiguration",
 0x17b7470:"FoliageVectorPropertySetter"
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
def typ(v):return ((v&0xffffffff)&0xE0000000)>>29
def index27(v):return ((v&0xffffffff)&0x1FFFFFFE)>>1
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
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
    d=r-s["va"]
    return s["raw"]+d if d<s["rs"] and s["raw"]+d<len(m) else None
  return None
 return f,m,secs,off,base
def init_worker(path,cells):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,cells=set(cells))
def classify(ins,op_index):
 if ins.mnemonic=="lea":return "ADDRESS"
 if ins.mnemonic in ("xchg","cmpxchg","lock"):return "READ_WRITE"
 if op_index==0 and ins.operands[op_index].type==X86_OP_MEM:
  if ins.mnemonic.startswith(("mov","stos")) or ins.mnemonic in ("add","sub","and","or","xor","inc","dec","neg","not"):return "WRITE"
 return "READ"
def worker(batch):
 m=_G["mm"];md=_G["md"];cells=_G["cells"];rows=[];nins=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   for oi,op in enumerate(ins.operands):
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in cells:
      rows.append({"function":st,"site":ins.address-BASE,"cell":cell,
       "mnemonic":ins.mnemonic,"op":ins.op_str,"access":classify(ins,oi)})
 return len(batch),nins,rows
def open_reader(pid):
 if os.name!="nt":return None,"NOT_WINDOWS",0
 from ctypes import wintypes
 k=__import__("ctypes").WinDLL("kernel32",use_last_error=True)
 ps=__import__("ctypes").WinDLL("psapi",use_last_error=True)
 k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];k.OpenProcess.restype=wintypes.HANDLE
 k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID,wintypes.LPVOID,__import__("ctypes").c_size_t,__import__("ctypes").POINTER(__import__("ctypes").c_size_t)];k.ReadProcessMemory.restype=wintypes.BOOL
 k.CloseHandle.argtypes=[wintypes.HANDLE]
 ps.EnumProcessModulesEx.argtypes=[wintypes.HANDLE,__import__("ctypes").POINTER(wintypes.HMODULE),wintypes.DWORD,__import__("ctypes").POINTER(wintypes.DWORD),wintypes.DWORD];ps.EnumProcessModulesEx.restype=wintypes.BOOL
 ps.GetModuleBaseNameW.argtypes=[wintypes.HANDLE,wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD];ps.GetModuleBaseNameW.restype=wintypes.DWORD
 ct=__import__("ctypes")
 h=k.OpenProcess(0x0410,False,pid)
 if not h:return None,"OPEN_PROCESS_FAILED",0
 mods=(wintypes.HMODULE*2048)();needed=wintypes.DWORD()
 if not ps.EnumProcessModulesEx(h,mods,ct.sizeof(mods),ct.byref(needed),0x03):
  k.CloseHandle(h);return None,"ENUM_MODULES_FAILED",0
 base=0;count=min(2048,needed.value//ct.sizeof(wintypes.HMODULE))
 for mod in mods[:count]:
  name=ct.create_unicode_buffer(260)
  if ps.GetModuleBaseNameW(h,mod,name,260) and name.value.lower()=="gameassembly.dll":
   base=ct.cast(mod,ct.c_void_p).value if not isinstance(mod,int) else mod;break
 if not base:k.CloseHandle(h);return None,"GAMEASSEMBLY_NOT_FOUND",0
 def read(addr,n):
  buf=ct.create_string_buffer(n);got=ct.c_size_t()
  ok=k.ReadProcessMemory(h,ct.c_void_p(addr),buf,n,ct.byref(got))
  return buf.raw[:got.value] if ok and got.value==n else None
 def close():k.CloseHandle(h)
 return (read,close),"READ_ONLY_OPEN",base
def resolve_live_string(reader,p):
 if not reader or not p or p<0x10000 or p>=0x0000800000000000:return ""
 read,_=reader;hdr=read(p+0x10,4)
 if not hdr:return ""
 n=struct.unpack("<i",hdr)[0]
 if n<0 or n>1024:return ""
 raw=read(p+0x14,n*2)
 if raw is None:return ""
 try:s=raw.decode("utf-16le")
 except UnicodeDecodeError:return ""
 if not all(c.isprintable() or c in "\t\r\n" for c in s):return ""
 return s
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--pid",type=int,default=0);ap.add_argument("--workers",type=int,default=WORKERS)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,base=parse(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 if not pd:raise SystemExit("PDATA_MISSING")
 funcs=[]
 ex=[s for s in secs if s["flags"]&0x20000000]
 for p in range(pd["raw"],pd["raw"]+pd["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in ex):continue
  fo=off(st);last=off(en-1)
  if fo is not None and last is not None:funcs.append((st,en,fo))
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 refs=[];nfun=nins=0;wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,initargs=(str(dll),tuple(CELLS))) as pool:
  for i,(nf,ni,rows) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nfun+=nf;nins+=ni;refs.extend(rows)
   if i%20==0 or i==len(batches):
    print("PROGRESS_BATCH",i,"/",len(batches),"INSTRUCTIONS",nins,"CELL_XREFS",len(refs),flush=True)
 refs.sort(key=lambda x:(x["cell"],x["function"],x["site"]))
 counts=defaultdict(int);owners=defaultdict(set);access_counts=defaultdict(lambda:defaultdict(int))
 for x in refs:
  counts[x["cell"]]+=1;owners[x["cell"]].add(x["function"]);access_counts[x["cell"]][x["access"]]+=1
 live=None;live_status="NOT_REQUESTED";live_base=0
 if a.pid:live,live_status,live_base=open_reader(a.pid)
 live_rows=[]
 for cell,label in CELLS.items():
  p=off(cell);q=u64(m,p) if p is not None and p+8<=len(m) else 0
  live_q=0;live_text=""
  if live:
   raw=live[0](live_base+cell,8)
   if raw:live_q=u64(raw,0)
   if live_q and q>>32==0 and typ(q)==5:live_text=resolve_live_string(live,live_q)
  live_rows.append({"cell":hex(cell),"label":label,"static_qword":hex(q),
   "static_type":typ(q) if q>>32==0 else -1,
   "static_index_v27":index27(q) if q>>32==0 and typ(q)==5 else -1,
   "live_qword":hex(live_q),"live_string":live_text,
   "xref_count":counts[cell],"owner_count":len(owners[cell]),
   "read_refs":access_counts[cell]["READ"],"write_refs":access_counts[cell]["WRITE"],
   "read_write_refs":access_counts[cell]["READ_WRITE"],"address_refs":access_counts[cell]["ADDRESS"]})
 # Select key functions and all callers of critical cells; cap at 180 to keep report bounded.
 selected=set(KEY_FUNCS)
 critical={0x6ff2610,0x6ff2590,0x6ff2588,0x6ff2570,0x6ff2558,0x6ff2580,0x6ff2578,0x6ff2520,0x6ff2620,0x6ff2628,0x7051bc0,0x7051bc8,0x7051d40,0x7051d48}
 for x in refs:
  if x["cell"] in critical:selected.add(x["function"])
 if len(selected)>180:
  core=set(KEY_FUNCS);other=sorted(selected-core)
  selected=core|set(other[:max(0,180-len(core))])
 fnmap={st:(en,fo) for st,en,fo in funcs}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dumps=[];frows=[]
 for st in sorted(selected):
  if st not in fnmap:continue
  en,fo=fnmap[st];label=KEY_FUNCS.get(st,"Global caller of FoliageVoxel data cell")
  own=[x for x in refs if x["function"]==st]
  frows.append({"function":hex(st),"label":label,"size":en-st,"cell_refs":len(own),
   "cells":";".join(sorted({hex(x["cell"]) for x in own}))})
  dumps.append("\n"+"="*86+"\nFUNCTION="+hex(st)+" LABEL="+label+" CELL_REFS="+str(len(own)))
  for ins in md.disasm(bytes(m[fo:fo+en-st]),BASE+st):
   ann=[]
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     c=ins.address+ins.size+op.mem.disp-BASE
     if c in CELLS:
      ann.append("CELL="+hex(c)+" "+CELLS[c])
   line=" %08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dumps.append(line)
 summary=[
 "ANIIMO GA42 GLOBAL FOLIAGEVOXEL DATA-CELL XREF / FIELD CONSUMER SCAN (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
 "P_DATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nfun),
 "INSTRUCTIONS_SCANNED="+str(nins),"TARGET_DATA_CELLS="+str(len(CELLS)),
 "GLOBAL_CELL_XREFS="+str(len(refs)),"SELECTED_FUNCTIONS="+str(len(frows)),
 "PID="+(str(a.pid) if a.pid else "NONE"),"LIVE_STATUS="+live_status,
 "LIVE_GAMEASSEMBLY_BASE=0x%X"%live_base,
 "PROCESS_HANDLE_OPENED="+("True" if live else "False"),
 "PROCESS_MEMORY_ACCESSED="+("True" if live else "False"),
 "PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True",
 "REPORT_FILES=6"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01_xrefs.csv",["function","site","cell","label","mnemonic","op","access"],[
  {"function":hex(x["function"]),"site":hex(x["site"]),"cell":hex(x["cell"]),
   "label":CELLS[x["cell"]],"mnemonic":x["mnemonic"],"op":x["op"],"access":x["access"]} for x in refs])
 csvout(out/"02_cells.csv",["cell","label","static_qword","static_type","static_index_v27","live_qword","live_string","xref_count","owner_count","read_refs","write_refs","read_write_refs","address_refs"],live_rows)
 csvout(out/"03_functions.csv",["function","label","size","cell_refs","cells"],frows)
 (out/"04_focus.txt").write_text("\n".join(dumps)+"\n",encoding="utf-8")
 (out/"05_interpretation.txt").write_text(
  "READ ONLY. This scan searches global RIP-relative code references to the known FoliageVoxel StringLiteral cells and adjacent static/cache cells.\n"
  "It does not assume that all FoliageVoxel code controls the static world vegetation renderer.\n"
  "WRITE classifications are heuristic from instruction form and should be checked against disassembly.\n"
  "StringLiteral names are decoded only when the process slot points to a valid UTF-16 IL2CPP String object.\n",encoding="utf-8")
 print("\n".join(summary))
 for x in live_rows:
  if x["xref_count"] or x["live_string"]:
   print("CELL",x["cell"],x["label"],"STATIC="+x["static_qword"],"LIVE="+x["live_qword"],
    "STRING="+(x["live_string"] or ""),"XREFS="+str(x["xref_count"]),"OWNERS="+str(x["owner_count"]))
 if live:live[1]()
 m.close();f.close()
if __name__=="__main__":main()
