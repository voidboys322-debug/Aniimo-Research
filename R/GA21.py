#!/usr/bin/env python3
import argparse,csv,ctypes,hashlib,json,os,re,struct
from pathlib import Path
from collections import defaultdict

EXPECTED_DLL="782c614f72c31148143074911a177c7afa56ea326f204163bd2aabb73a0b0140"
IMAGE_BASE=0x180000000
TYPE_STRING=5
LIMIT=100_000_000
FOCUS={
 0x6FD5120:"KERNEL_NAME",
 0x6FD5138:"PROP_A",
 0x6FD5148:"PROP_B",
 0x6FD5158:"PROP_C",
 0x6FD50A8:"PROP_D",
 0x6FD50B8:"PROP_E",
 0x6FD50D0:"BUFFER_A",
 0x6FD50E0:"BUFFER_B"
}
KEY=re.compile(r"density|veget|grass|foliage|terrain|detail|instance|generate|wind|cull|blade|leaf|tree|plant|slope|toe|shoulder|clip|fade|lod|compute|kernel|buffer",re.I)

def read(path):
 with open(path,"rb") as f:return f.read()
def sha(b):return hashlib.sha256(b).hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def typ(v):return (v&0xE0000000)>>29
def idx(v):return (v&0x1FFFFFFE)>>1
def parse_pe(d):
 if d[:2]!=b"MZ":raise RuntimeError("PE_MZ_MISSING")
 pe=u32(d,0x3c)
 if d[pe:pe+4]!=b"PE\0\0":raise RuntimeError("PE_SIGNATURE_MISSING")
 n=u16(d,pe+6);osz=u16(d,pe+20);op=pe+24
 if u16(d,op)!=0x20b:raise RuntimeError("NOT_PE32_PLUS")
 base=u64(d,op+24);secs=[]
 for i in range(n):
  o=op+osz+i*40
  secs.append({"name":d[o:o+8].split(b"\0",1)[0].decode("ascii","replace"),
   "va":u32(d,o+12),"vs":u32(d,o+8),"rawsize":u32(d,o+16),
   "raw":u32(d,o+20),"flags":u32(d,o+36)})
 return base,secs

def get_live(pid,data_sec,slots):
 if os.name!="nt" or ctypes.sizeof(ctypes.c_void_p)!=8:
  return {},None,"WINDOWS_X64_REQUIRED"
 from ctypes import wintypes
 k=ctypes.WinDLL("kernel32",use_last_error=True)
 ps=ctypes.WinDLL("psapi",use_last_error=True)
 k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
 k.OpenProcess.restype=wintypes.HANDLE
 k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID,wintypes.LPVOID,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
 k.ReadProcessMemory.restype=wintypes.BOOL
 k.CloseHandle.argtypes=[wintypes.HANDLE]
 ps.EnumProcessModulesEx.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.HMODULE),wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.DWORD]
 ps.EnumProcessModulesEx.restype=wintypes.BOOL
 ps.GetModuleBaseNameW.argtypes=[wintypes.HANDLE,wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD]
 ps.GetModuleBaseNameW.restype=wintypes.DWORD
 def rpm(h,addr,n):
  if n<=0:return b""
  buf=ctypes.create_string_buffer(n);got=ctypes.c_size_t()
  ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),buf,n,ctypes.byref(got))
  return buf.raw[:got.value] if ok and got.value==n else None
 h=k.OpenProcess(0x0410,False,pid) # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
 if not h:return {},None,"OPEN_PROCESS_FAILED"
 try:
  mods=(wintypes.HMODULE*4096)();needed=wintypes.DWORD()
  if not ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03):
   return {},None,"ENUM_MODULES_FAILED"
  count=min(4096,needed.value//ctypes.sizeof(wintypes.HMODULE));base=None
  for mod in mods[:count]:
   nm=ctypes.create_unicode_buffer(260)
   if ps.GetModuleBaseNameW(h,mod,nm,260) and nm.value.lower()=="gameassembly.dll":
    base=mod if isinstance(mod,int) else ctypes.cast(mod,ctypes.c_void_p).value
    break
  if not base:return {},None,"GAMEASSEMBLY_NOT_FOUND"
  bulk=rpm(h,base+data_sec["va"],data_sec["rawsize"])
  if bulk is None:return {},base,"DATA_READ_FAILED"
  strings={};rows={}
  for r,p,t,refs in slots:
   cell_off=r-data_sec["va"]
   val=u64(bulk,cell_off) if 0<=cell_off<=len(bulk)-8 else None
   decoded="UNRESOLVED_OR_NOT_A_POINTER"
   if val is not None and 0x10000<val<0x0000800000000000:
    if val in strings:decoded=strings[val]
    else:
     hdr=rpm(h,val+0x10,4)
     if hdr:
      n=struct.unpack("<i",hdr)[0]
      if 0<=n<=4096:
       raw=rpm(h,val+0x14,n*2) if n else b""
       if raw is not None:
        try:
         st=raw.decode("utf-16le")
         if all(ch.isprintable() or ch in "\t\r\n" for ch in st):
          decoded=json.dumps(st,ensure_ascii=False)
        except UnicodeDecodeError:pass
    strings[val]=decoded
   rows[r]={"pid":pid,"rva":r,"token":t,"ptr":val,"string":decoded}
  return rows,base,"READ_ATTEMPTED"
 finally:k.CloseHandle(h)

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True)
 ap.add_argument("--out",required=True);ap.add_argument("--pid",required=True,type=int)
 a=ap.parse_args()
 out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 d=read(a.dll);m=read(a.meta);ds=sha(d);ms=sha(m)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_SHA_MISMATCH="+ds)
 base,secs=parse_pe(d)
 if base!=IMAGE_BASE:raise SystemExit("IMAGE_BASE_CHANGED=0x%X"%base)
 data=next((s for s in secs if s["name"]==".data"),None)
 rd=next((s for s in secs if s["name"]==".rdata"),None)
 if not data or not rd:raise SystemExit("DATA_SECTION_MISSING")
 slots=[];start=(data["va"]+7)//8*8;end=data["va"]+data["rawsize"]
 for r in range(start,end-7,8):
  p=data["raw"]+(r-data["va"])
  if p<0 or p+8>len(d):continue
  q=u64(d,p);lo=q&0xffffffff;hi=q>>32
  if hi==0 and typ(lo)==TYPE_STRING:slots.append((r,p,lo,0))
 if len(slots)>100000:raise SystemExit("TYPE5_LIMIT="+str(len(slots)))
 # Index all aligned .rdata VA64 references to .data metadata-use cells.
 refs=defaultdict(int);rlo=rd["raw"];rhi=min(len(d),rlo+rd["rawsize"])
 dlo=data["va"];dhi=data["va"]+data["rawsize"];ptr_count=0
 for p in range((rlo+7)//8*8,rhi-7,8):
  v=u64(d,p)
  if base+dlo<=v<base+dhi:
   refs[v-base]+=1;ptr_count+=1
 slots=[(r,p,t,refs.get(r,0)) for r,p,t,_ in slots]
 slots.sort(key=lambda x:x[0])
 print("GAMEASSEMBLY="+ds,"METADATA="+ms,"TYPE5_SLOTS="+str(len(slots)),"PID="+str(a.pid),flush=True)
 live,modbase,status=get_live(a.pid,data,slots)
 decoded=[]
 for r,p,t,nref in slots:
  x=live.get(r,{})
  st=x.get("string","NOT_READ")
  decoded.append({"cell_rva":"0x%X"%r,"file":"0x%X"%p,"token":"0x%08X"%t,
   "index":idx(t),"rdata_refs":nref,"live_ptr":("0x%X"%x["ptr"] if x.get("ptr") else ""),
   "string":st})
 good=[x for x in decoded if x["string"].startswith('"')]
 density=[x for x in good if re.search(r"density",x["string"],re.I)]
 veg=[x for x in good if re.search(r"veget|grass|foliage|blade|leaf|plant|tree|cull",x["string"],re.I)]
 relevant=[x for x in good if KEY.search(x["string"])]
 focus=[]
 by_rva={int(x["cell_rva"],16):x for x in decoded}
 for r,name in FOCUS.items():
  x=dict(by_rva.get(r,{}))
  if x:x["focus_name"]=name
  else:x={"focus_name":name,"cell_rva":"0x%X"%r,"string":"CELL_NOT_FOUND"}
  focus.append(x)
 csvout(out/"01.csv",["cell_rva","file","token","index","rdata_refs","live_ptr","string"],decoded)
 csvout(out/"02.csv",["focus_name","cell_rva","file","token","index","rdata_refs","live_ptr","string"],focus)
 csvout(out/"03.csv",["cell_rva","token","index","rdata_refs","live_ptr","string"],relevant)
 csvout(out/"05.csv",["cell_rva","token","rdata_refs","string"],[
  {"cell_rva":x["cell_rva"],"token":x["token"],"rdata_refs":x["rdata_refs"],"string":x["string"]}
  for x in decoded if x["rdata_refs"] and x["string"].startswith('"')])
 with (out/"04.txt").open("w",encoding="utf-8") as f:
  f.write("ANIIMO GA21 LIVE STRING MAP\n")
  f.write("SHA256="+ds+"\nMETADATA_SHA256="+ms+"\n")
  f.write("PID=%d MODULE_BASE=%s LIVE_STATUS=%s\n"%(a.pid,("0x%X"%modbase if modbase else "NONE"),status))
  f.write("\n[DENSITY STRINGS]\n")
  for x in density:f.write("%s %s\n"%(x["cell_rva"],x["string"]))
  f.write("\n[VEGETATION STRINGS]\n")
  for x in veg:f.write("%s %s\n"%(x["cell_rva"],x["string"]))
  f.write("\n[OTHER RELEVANT STRINGS]\n")
  for x in relevant:
   if x not in density and x not in veg:f.write("%s %s\n"%(x["cell_rva"],x["string"]))
  f.write("\n[GA20 FOCUS CELLS]\n")
  for x in focus:f.write("%s %s TOKEN=%s STRING=%s\n"%(x.get("focus_name"),x.get("cell_rva"),x.get("token"),x.get("string")))
 counts=["ANIIMO GA21 LIVE STRING MAP","GAMEASSEMBLY_SHA256="+ds,
  "METADATA_SHA256="+ms,"METADATA_MAGIC=0x%08X"%(u32(m,0) if len(m)>=4 else 0),
  "TYPE5_QWORDS="+str(len(slots)),"RDATA_TO_DATA_POINTERS="+str(ptr_count),
  "PID="+str(a.pid),"MODULE_BASE="+("0x%X"%modbase if modbase else "NONE"),
  "LIVE_STATUS="+status,"LIVE_SLOT_ROWS="+str(len(live)),
  "LIVE_DECODED_STRINGS="+str(len(good)),"DENSITY_MATCHES="+str(len(density)),
  "VEGETATION_MATCHES="+str(len(veg)),"RELEVANT_MATCHES="+str(len(relevant)),
  "FOCUS_CELLS="+str(sum(1 for x in focus if x.get("string","").startswith('"'))),
  "GAME_FILES_MODIFIED=FALSE","PROCESS_MEMORY_ACCESSED=True",
  "PROCESS_MEMORY_WRITTEN=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(counts)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>LIMIT:raise SystemExit("OUTPUT_OVER_100MB="+p.name)
 print("\n".join(counts),flush=True)
if __name__=="__main__":main()
