#!/usr/bin/env python3
import argparse,csv,ctypes,hashlib,mmap,os,struct,re
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_REG_RIP

EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff"
BASE=0x180000000
LIMIT=100_000_000
TYPE_STRING=5
FOCUS={
 0x1eeb411:"Density upstream A",
 0x1eeb570:"Density upstream B",
 0x1eec120:"DensityChunkTask storage check",
 0x1eec3c0:"Density chunk and leaf processing",
 0x1eeccd0:"Density compute dispatch helper",
 0x1eed840:"DensityChunkTask instance count",
 0x1eedb70:"GenerateLeafAABBCompress",
 0x1eef880:"DensityMap",
 0x1ef3a40:"AddDensityStorage wrapper",
 0x1ef45a0:"AddDensityStorage",
 0x1ef4900:"Density storage adjacent A",
 0x1ef4c20:"Density storage adjacent B",
 0x1ef53d0:"Density storage adjacent C",
 0x1ef5b40:"Density task adjacent A",
 0x1ef5c42:"Density task adjacent B",
 0x1ef5cbb:"Density task adjacent C",
 0x1ef5e50:"Density task adjacent D",
 0x1ef5fa0:"DensityChunkTask processor",
 0x1ef6490:"Density task adjacent E",
 0x1ef7e28:"DensityChunkTask wrapper",
 0x1ef8c65:"AddDensityStorage upstream",
 0x1ef8d30:"Density caller adjacent A",
 0x1ef8e60:"Density caller adjacent B",
 0x1f13ac0:"SegmentGrass",
}
KEY=re.compile(r"kernel|density|vegetation|grass|foliage|leaf|blade|cull|lod|instance|chunk|buffer|wind|slope|toe|shoulder|clip|fade|terrain|detail|variation|grow",re.I)

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def token_type(v):return (v&0xE0000000)>>29
def token_index(v):return (v&0x1FFFFFFE)>>1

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
def get_live_strings(pid,base,slot_rvas):
 if os.name!="nt" or ctypes.sizeof(ctypes.c_void_p)!=8:
  return {},"WINDOWS_X64_REQUIRED"
 from ctypes import wintypes
 k=ctypes.WinDLL("kernel32",use_last_error=True)
 ps=ctypes.WinDLL("psapi",use_last_error=True)
 k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
 k.OpenProcess.restype=wintypes.HANDLE
 k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID, wintypes.LPVOID,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
 k.ReadProcessMemory.restype=wintypes.BOOL
 k.CloseHandle.argtypes=[wintypes.HANDLE]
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
  count=min(4096,needed.value//ctypes.sizeof(wintypes.HMODULE));module_base=None
  for mod in mods[:count]:
   nm=ctypes.create_unicode_buffer(260)
   if ps.GetModuleBaseNameW(h,mod,nm,260) and nm.value.lower()=="gameassembly.dll":
    module_base=mod if isinstance(mod,int) else ctypes.cast(mod,ctypes.c_void_p).value
    break
  if not module_base:return {},"GAMEASSEMBLY_NOT_FOUND"
  results={};cache={}
  for rva in slot_rvas:
   raw=read(h,module_base+rva,8)
   ptr=struct.unpack("<Q",raw)[0] if raw else 0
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
         printable=sum(ch.isprintable() or ch in "\t\r\n" for ch in st)/max(1,len(st))
         if printable>=0.9:decoded=st
        except UnicodeDecodeError:pass
     cache[ptr]=decoded
   results[rva]={"module_base":module_base,"ptr":ptr,"string":decoded}
  return results,"READ_ATTEMPTED"
 finally:k.CloseHandle(h)
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--pid",required=True,type=int);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_SHA256_MISMATCH="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_SHA256_MISMATCH="+ms)
 if meta.stat().st_size!=31_762_536:raise SystemExit("METADATA_SIZE_MISMATCH")
 f,m,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 data=next((s for s in secs if s["name"]==".data"),None)
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not data or not pdata:raise SystemExit("REQUIRED_SECTION_MISSING")
 executable=[s for s in secs if s["flags"]&0x20000000]
 fnmap={}
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if any(s["va"]<=st and en<=s["va"]+max(s["vs"],s["rs"]) for s in executable):
   if off(st) is not None and off(en-1) is not None:fnmap[st]=(en,off(st))
 missing=[hex(x) for x in FOCUS if x not in fnmap]
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 references=[]
 for st,label in FOCUS.items():
  if st not in fnmap:continue
  en,fo=fnmap[st]
  for ins in md.disasm(bytes(m[fo:fo+(en-st)]),base+st):
   for oi,op in enumerate(ins.operands):
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     r=ins.address+ins.size+op.mem.disp-base
     if data["va"]<=r<data["va"]+data["rs"]:
      cell_off=off(r)
      if cell_off is None or cell_off+8>len(m):continue
      q=u64(m,cell_off);lo=q&0xffffffff;hi=q>>32
      if hi==0 and token_type(lo)==TYPE_STRING:
       references.append({"cell":r,"token":lo,"index":token_index(lo),"fn":st,
         "label":label,"ins":ins.address-base,"op":ins.op_str,"operand":oi})
 slots=sorted(set(x["cell"] for x in references))
 if not slots:raise SystemExit("NO_TYPE5_STRING_LITERAL_SLOTS_FOUND")
 live,status=get_live_strings(a.pid,base,slots)
 rows=[]
 for x in sorted(references,key=lambda z:(z["cell"],z["fn"],z["ins"])):
  value=live.get(x["cell"],{})
  st=value.get("string","NOT_READ")
  rows.append({**x,"cell":hex(x["cell"]),"token":"0x%08X"%x["token"],
   "index":x["index"],"fn":hex(x["fn"]),"ins":hex(x["ins"]),
   "live_ptr":("0x%X"%value["ptr"] if value.get("ptr") else ""),
   "decoded":st,"relevant":bool(st and st!="UNRESOLVED_OR_NOT_A_POINTER" and KEY.search(st))})
 unique={}
 for x in rows:
  unique.setdefault(x["cell"],x)
 decoded=[x for x in unique.values() if x["decoded"] not in ("UNRESOLVED_OR_NOT_A_POINTER","NOT_READ")]
 relevant=[x for x in decoded if x["relevant"]]
 kernels=[x for x in decoded if re.search(r"kernel",x["decoded"],re.I)]
 properties=[x for x in decoded if x not in kernels]
 byfn=[]
 for st,label in FOCUS.items():
  rr=[x for x in unique.values() if x["fn"]==hex(st)]
  byfn.append({"fn":hex(st),"label":label,"type5_cells":len(rr),
   "decoded":sum(x["decoded"] not in ("UNRESOLVED_OR_NOT_A_POINTER","NOT_READ") for x in rr),
   "strings":"; ".join(sorted(set(x["decoded"] for x in rr if x["decoded"] not in ("UNRESOLVED_OR_NOT_A_POINTER","NOT_READ")))[:24])})
 summary=["ANIIMO GA30 LIVE IL2CPP STRINGLITERAL MAP",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
  "P_DATA_FUNCTIONS="+str(len(fnmap)),"FOCUS_FUNCTIONS="+str(len(FOCUS)),
  "MISSING_FOCUS="+",".join(missing),"RIP_DATA_TYPE5_REFERENCES="+str(len(references)),
  "UNIQUE_TYPE5_CELLS="+str(len(slots)),"LIVE_STATUS="+status,"PID="+str(a.pid),
  "LIVE_DECODED_STRINGS="+str(len(decoded)),"KEYWORD_STRINGS="+str(len(relevant)),
  "KERNEL_NAME_STRINGS="+str(len(kernels)),"OTHER_PROPERTY_STRINGS="+str(len(properties)),
  "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01.csv",["cell","token","index","fn","label","ins","op","operand"],rows)
 csvout(out/"02.csv",["cell","token","index","live_ptr","decoded","relevant"],[
  {"cell":hex(x["cell"]),"token":x["token"],"index":x["index"],
   "live_ptr":x["live_ptr"],"decoded":x["decoded"],"relevant":x["relevant"]} for x in sorted(unique.values(),key=lambda z:z["cell"])])
 csvout(out/"03.csv",["fn","label","type5_cells","decoded","strings"],byfn)
 csvout(out/"04.csv",["cell","token","index","live_ptr","decoded","relevant"],[
  {"cell":x["cell"],"token":x["token"],"index":x["index"],"live_ptr":x["live_ptr"],
   "decoded":x["decoded"],"relevant":x["relevant"]} for x in relevant])
 txt=["GA30 DECODED IL2CPP STRING LITERALS"]
 for x in sorted(unique.values(),key=lambda z:z["cell"]):
  txt.append("CELL "+hex(x["cell"])+" TOKEN "+x["token"]+" INDEX "+str(x["index"])+" "+x["decoded"])
 (out/"05.txt").write_text("\n".join(txt)+"\n",encoding="utf-8")
 for q in out.iterdir():
  if q.is_file() and q.stat().st_size>LIMIT:raise SystemExit("FILE_OVER_100MB="+q.name)
 print("\n".join(summary),flush=True)
 for x in relevant[:80]:print("STRING",hex(x["cell"]),x["token"],repr(x["decoded"]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
