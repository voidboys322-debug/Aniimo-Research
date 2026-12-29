#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,re,struct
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
SEMANTIC=re.compile(r"foliage|voxel|grass|vegetation|plant|grow|flower|blade|terrain|parmon",re.I)
STRONG=[
 ("manager",re.compile(r"FoliageVoxelManager|VoxelFoliageInfo",re.I)),
 ("voxel_foliage",re.compile(r"VoxelFoliage|FoliageVoxel",re.I)),
 ("grass_params",re.compile(r"GrassParticlesPerVoxel|FlowerParticlesPerVoxel|VoxelCount",re.I)),
 ("grow_params",re.compile(r"_GrowDensity|_GrowGroupCount|_GrowRange|Blossom_Grow",re.I)),
 ("vegetation_data",re.compile(r"VegetationData|VegetationDatas\.asset",re.I)),
 ("vegetation_compute",re.compile(r"VegetationUtil\.compute|VegetationCull|VegetationNew",re.I)),
 ("grass",re.compile(r"grass",re.I)),
 ("vegetation",re.compile(r"vegetation",re.I)),
]
KEY_FUNCS={
 0x17a6460:"FoliageVoxel vector-property converter",
 0x17a6860:"FoliageVoxel particle-property application",
 0x17a7a00:"FoliageVoxel object initializer candidate",
 0x17a7ad5:"FoliageVoxel property-ID setup",
 0x17a7da0:"FoliageVoxel list/count helper",
 0x17a80b0:"FoliageVoxel generation coordinator",
 0x17a82e0:"FoliageVoxel voxel-data builder",
 0x17a8750:"FoliageVoxel voxel sampler",
 0x17a8c10:"FoliageVoxel grow dispatcher",
 0x17a8e70:"FoliageVoxel growth preparation",
 0x17a9050:"FoliageVoxel zero-count preparation",
 0x17a9120:"FoliageVoxel GrowDensity",
 0x17a93a0:"FoliageVoxel GrowDensity alternate",
 0x17b6d7e:"Foliage property configuration",
 0x17b7470:"Foliage vector-property setter"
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
def token_type(v):return ((v&0xffffffff)&0xE0000000)>>29
def token_index(v):return ((v&0xffffffff)&0x1FFFFFFE)>>1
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
  if n<0 or n>0x1000000:return None
  buf=ctypes.create_string_buffer(n);got=ctypes.c_size_t()
  ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),buf,n,ctypes.byref(got))
  return buf.raw[:got.value] if ok and got.value==n else None
 def close():k.CloseHandle(h)
 return (read,close),"READ_ONLY_OPEN",base
def read_il2cpp_string(reader,ptr):
 if not ptr or ptr<0x10000 or ptr>=0x0000800000000000:return None
 read,_=reader
 hdr=read(ptr+0x10,4)
 if not hdr:return None
 n=struct.unpack("<i",hdr)[0]
 if n<0 or n>2048:return None
 raw=read(ptr+0x14,n*2)
 if raw is None:return None
 try:s=raw.decode("utf-16le")
 except UnicodeDecodeError:return None
 if not all(c.isprintable() or c in "\t\r\n" for c in s):return None
 return s
def category_list(s):
 return [name for name,rx in STRONG if rx.search(s)]
def init_worker(path,cells):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 _G.update(file=f,mm=m,md=md,cells=set(cells))
def worker(batch):
 m=_G["mm"];md=_G["md"];cells=_G["cells"];rows=[];nins=0
 for st,en,fo in batch:
  for ins in md.disasm(m[fo:fo+(en-st)],BASE+st):
   nins+=1
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in cells:
      rows.append({"function":st,"site":ins.address-BASE,"cell":cell,
       "mnemonic":ins.mnemonic,"op":ins.op_str})
 return len(batch),nins,rows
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
 data=next((s for s in secs if s["name"]==".data"),None)
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 if not data or not pd:raise SystemExit("DATA_OR_PDATA_MISSING")
 reader,live_status,live_base=open_reader(a.pid)
 if not reader:raise SystemExit("LIVE_PROCESS_OPEN_FAILED="+live_status)
 read=reader[0]
 bulk=read(live_base+data["va"],data["rs"])
 if bulk is None:raise SystemExit("LIVE_DATA_SECTION_READ_FAILED")
 slots=[];start=(data["va"]+7)//8*8;end=data["va"]+data["rs"]
 for cell in range(start,end-7,8):
  p=off(cell)
  if p is None:continue
  q=u64(m,p)
  if q>>32==0 and token_type(q)==5:
   live_q=u64(bulk,cell-data["va"])
   slots.append((cell,q,live_q))
 print("STRINGLITERAL_CANDIDATES",len(slots),flush=True)
 cache={};hits=[]
 for i,(cell,token,ptr) in enumerate(slots,1):
  if ptr not in cache:cache[ptr]=read_il2cpp_string(reader,ptr)
  s=cache[ptr]
  if s and SEMANTIC.search(s):
   cats=category_list(s)
   hits.append({"cell":cell,"token":token,"index":token_index(token),"ptr":ptr,"text":s,"categories":cats})
  if i%5000==0 or i==len(slots):
   print("PROGRESS_STRINGS",i,"/",len(slots),"UNIQUE_PTRS",len(cache),"MATCHES",len(hits),flush=True)
 if not hits:raise SystemExit("NO_SEMANTIC_STRINGLITERALS_RESOLVED")
 hit_by_cell={x["cell"]:x for x in hits}
 funcs=[];ex=[s for s in secs if s["flags"]&0x20000000]
 for p in range(pd["raw"],pd["raw"]+pd["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if not any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in ex):continue
  fo=off(st);last=off(en-1)
  if fo is not None and last is not None:funcs.append((st,en,fo))
 batches=[funcs[i:i+BATCH] for i in range(0,len(funcs),BATCH)]
 refs=[];nfun=nins=0;wk=max(1,min(a.workers,os.cpu_count() or 1))
 with ProcessPoolExecutor(max_workers=wk,initializer=init_worker,initargs=(str(dll),tuple(hit_by_cell))) as pool:
  for i,(nf,ni,rows) in enumerate(pool.map(worker,batches,chunksize=1),1):
   nfun+=nf;nins+=ni;refs.extend(rows)
   if i%20==0 or i==len(batches):
    print("PROGRESS_CODE",i,"/",len(batches),"INSTRUCTIONS",nins,"XREFS",len(refs),flush=True)
 refs.sort(key=lambda x:(x["cell"],x["function"],x["site"]))
 owners=defaultdict(set);sites=defaultdict(list)
 for x in refs:
  owners[x["cell"]].add(x["function"]);sites[x["cell"]].append(x)
 for x in hits:
  x["xref_count"]=len(sites[x["cell"]]);x["owner_count"]=len(owners[x["cell"]])
  x["categories_text"]=";".join(x["categories"])
 # Rank cells and functions: manager and VoxelFoliageInfo strings first, then parameter and asset paths.
 score={}
 def cell_score(h):
  s=0
  for c in h["categories"]:
   s+= {"manager":100,"voxel_foliage":70,"grass_params":60,"grow_params":55,
        "vegetation_data":45,"vegetation_compute":35,"grass":15,"vegetation":10}.get(c,0)
  if "not found" in h["text"].lower() or "is null" in h["text"].lower():s+=30
  return s
 for x in hits:
  for fn in owners[x["cell"]]:
   score[fn]=score.get(fn,0)+cell_score(x)
 ordered=sorted(score,key=lambda fn:(-score[fn],fn))
 selected=set(KEY_FUNCS)
 selected.update(ordered[:260])
 fnmap={st:(en,fo) for st,en,fo in funcs}
 # Include a call-target index for selected methods and xref owners.
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dumps=[];frows=[];callrows=[]
 for st in sorted(selected):
  if st not in fnmap:continue
  en,fo=fnmap[st];body=bytes(m[fo:fo+en-st]);inslist=list(md.disasm(body,BASE+st))
  own=[x for x in refs if x["function"]==st]
  texts=sorted({hit_by_cell[x["cell"]]["text"] for x in own})
  cats=sorted({c for x in own for c in hit_by_cell[x["cell"]]["categories"]})
  label=KEY_FUNCS.get(st,"Global caller of vegetation/foliage StringLiteral")
  frows.append({"function":hex(st),"label":label,"size":en-st,"xref_count":len(own),
    "categories":";".join(cats),"strings":" || ".join(texts)[:1800],"score":score.get(st,0)})
  dumps.append("\n"+"="*86+"\nFUNCTION="+hex(st)+" LABEL="+label+
    " SCORE="+str(score.get(st,0))+" XREFS="+str(len(own)))
  if len(body)>60000:
   dumps.append("FUNCTION_BODY_TRUNCATED=TRUE SIZE="+str(len(body)))
   inslist=inslist[:1200]
  for ins in inslist:
   ann=[]
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    callrows.append({"caller":hex(st),"site":hex(ins.address-BASE),"target":hex(ins.operands[0].imm-BASE),"mnemonic":ins.mnemonic})
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     c=ins.address+ins.size+op.mem.disp-BASE
     h=hit_by_cell.get(c)
     if h:ann.append("STRING_CELL="+hex(c)+" "+h["text"])
   line=" %08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dumps.append(line)
 # Save summary rows with exact text and all references.
 hits.sort(key=lambda x:(-cell_score(x),x["cell"]))
 csvout(out/"01_string_hits.csv",["cell","token","index","ptr","text","categories_text","xref_count","owner_count"],[
  {"cell":hex(x["cell"]),"token":hex(x["token"]),"index":x["index"],"ptr":hex(x["ptr"]),
   "text":x["text"],"categories_text":x["categories_text"],"xref_count":x["xref_count"],"owner_count":x["owner_count"]} for x in hits])
 csvout(out/"02_xrefs.csv",["function","site","cell","text","categories","mnemonic","op"],[
  {"function":hex(x["function"]),"site":hex(x["site"]),"cell":hex(x["cell"]),
   "text":hit_by_cell[x["cell"]]["text"],"categories":";".join(hit_by_cell[x["cell"]]["categories"]),
   "mnemonic":x["mnemonic"],"op":x["op"]} for x in refs])
 csvout(out/"03_functions.csv",["function","label","size","xref_count","categories","strings","score"],frows)
 csvout(out/"04_calls.csv",["caller","site","target","mnemonic"],callrows)
 (out/"05_focus.txt").write_text("\n".join(dumps)+"\n",encoding="utf-8")
 strong_hits=[x for x in hits if any(c in x["categories"] for c in ("manager","voxel_foliage","grass_params","grow_params","vegetation_data","vegetation_compute"))]
 summary=[
 "ANIIMO GA43 GLOBAL VEGETATION / FOLIAGE STRINGLITERAL CALLER MAP (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
 "DATA_RVA=0x%X DATA_RAW_SIZE=0x%X"%(data["va"],data["rs"]),
 "RAW_TYPE5_STRINGLITERAL_SLOTS="+str(len(slots)),"UNIQUE_LIVE_STRING_POINTERS="+str(len(cache)),
 "SEMANTIC_STRING_HITS="+str(len(hits)),"STRONG_VEGETATION_HITS="+str(len(strong_hits)),
 "P_DATA_FUNCTIONS="+str(len(funcs)),"FUNCTIONS_SCANNED="+str(nfun),
 "INSTRUCTIONS_SCANNED="+str(nins),"STRING_CELL_XREFS="+str(len(refs)),
 "UNIQUE_XREF_OWNER_FUNCTIONS="+str(len(owners)),"SELECTED_FUNCTIONS="+str(len(frows)),
 "PID="+str(a.pid),"LIVE_STATUS="+live_status,"LIVE_GAMEASSEMBLY_BASE=0x%X"%live_base,
 "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE",
 "GAME_FILES_MODIFIED=FALSE","READ_ONLY=True","REPORT_FILES=6"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 (out/"06_interpretation.txt").write_text(
  "This scan decodes live IL2CPP StringLiteral entries from the current .data section, then searches all .pdata functions for RIP-relative references to semantic vegetation/foliage strings.\n"
  "A string reference identifies a function that uses or reports that literal; it does not by itself prove that the function changes world vegetation density.\n"
  "Prioritize FoliageVoxelManager / VoxelFoliageInfo references, then GrassParticlesPerVoxel / VoxelCount and VegetationData asset paths.\n"
  "Static GameAssembly.dll and metadata were hashed and read-only. Process access used ReadProcessMemory only; no writes were performed.\n",encoding="utf-8")
 print("\n".join(summary))
 for x in hits:
  if x["categories"] and x["xref_count"]:
   print("STRING",hex(x["cell"]),x["text"],"CATS="+",".join(x["categories"]),
    "XREFS="+str(x["xref_count"]),"OWNERS="+str(x["owner_count"]))
 if reader:reader[1]()
 m.close();f.close()
if __name__=="__main__":main()
