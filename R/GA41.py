#!/usr/bin/env python3
import argparse,csv,ctypes,hashlib,json,os,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_REG_RIP

BASE=0x180000000
EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
FOCUS={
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

def sha_file(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def token_type(v):return ((v&0xffffffff)&0xE0000000)>>29
def token_index(v):return (((v&0xffffffff)&0x1FFFFFFE)>>1)
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)

def parse_pe(path):
 f=open(path,"rb");m=__import__("mmap").mmap(f.fileno(),0,access=__import__("mmap").ACCESS_READ)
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
 def sec(r):
  for s in secs:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):return s
  return None
 def off(r):
  s=sec(r)
  if not s:return None
  d=r-s["va"]
  if d>=s["rs"]:return None
  p=s["raw"]+d
  return p if p<len(m) else None
 return f,m,secs,sec,off,base

def read_ascii(m,off,rva):
 p=off(rva)
 if p is None:return ""
 b=bytes(m[p:min(p+240,len(m))]).split(b"\0",1)[0]
 if len(b)<3:return ""
 try:s=b.decode("utf-8")
 except UnicodeDecodeError:return ""
 if not all(c.isprintable() or c in "\t\r\n" for c in s):return ""
 return s[:180]

def open_reader(pid):
 if os.name!="nt":return None,"NOT_WINDOWS",0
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
 h=k.OpenProcess(0x0410,False,pid)
 if not h:return None,"OPEN_PROCESS_FAILED",0
 mods=(wintypes.HMODULE*2048)();needed=wintypes.DWORD()
 if not ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03):
  k.CloseHandle(h);return None,"ENUM_MODULES_FAILED",0
 base=0
 count=min(2048,needed.value//ctypes.sizeof(wintypes.HMODULE))
 for mod in mods[:count]:
  name=ctypes.create_unicode_buffer(260)
  if ps.GetModuleBaseNameW(h,mod,name,260) and name.value.lower()=="gameassembly.dll":
   base=ctypes.cast(mod,ctypes.c_void_p).value if not isinstance(mod,int) else mod
   break
 if not base:
  k.CloseHandle(h);return None,"GAMEASSEMBLY_NOT_FOUND",0
 def read(addr,n):
  if n<=0:return b""
  buf=ctypes.create_string_buffer(n);got=ctypes.c_size_t()
  ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),buf,n,ctypes.byref(got))
  return buf.raw[:got.value] if ok and got.value==n else None
 def close():k.CloseHandle(h)
 return (read,close),"READ_ONLY_OPEN",base

def live_string(reader,ptr):
 if not reader or not ptr or ptr<0x10000 or ptr>=0x0000800000000000:return ""
 read,_=reader
 h=read(ptr+0x10,4)
 if not h:return ""
 n=struct.unpack("<i",h)[0]
 if n<0 or n>1024:return ""
 raw=read(ptr+0x14,n*2)
 if raw is None:return ""
 try:s=raw.decode("utf-16le")
 except UnicodeDecodeError:return ""
 if not all(c.isprintable() or c in "\t\r\n" for c in s):return ""
 return json.dumps(s,ensure_ascii=False)

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--pid",type=int,default=0)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha_file(dll);ms=sha_file(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,sec,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not pdata:raise SystemExit("PDATA_MISSING")
 fn={}
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st<en and en-st<=0x200000 and off(st) is not None and off(en-1) is not None:fn[st]=(en,off(st))
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 reader=None;live_status="NOT_REQUESTED";live_base=0
 if a.pid:
  reader,live_status,live_base=open_reader(a.pid)
 refs=[];decoded=[];dump=[];frows=[]
 for rva,label in FOCUS.items():
  if rva not in fn:
   frows.append({"function":hex(rva),"label":label,"status":"NOT_IN_PDATA","size":0,"rip_refs":0})
   continue
  en,fo=fn[rva];body=bytes(m[fo:fo+en-rva]);inslist=list(md.disasm(body,BASE+rva));count=0
  dump.append("\n"+"="*84+"\nFUNCTION="+hex(rva)+" LABEL="+label)
  for ins in inslist:
   anns=[]
   for op in ins.operands:
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    cell=ins.address+ins.size+op.mem.disp-BASE
    p=off(cell);s=sec(cell);q=u64(m,p) if p is not None and p+8<=len(m) else 0
    lo=q&0xffffffff;typ=token_type(q) if q>>32==0 else -1
    idx=token_index(q) if typ==5 else -1
    at_cell=read_ascii(m,off,cell)
    qtxt=""
    if BASE<=q<BASE+0x80000000:qtxt=read_ascii(m,off,q-BASE)
    live_q=0
    if typ==5 and reader:
     raw_live=reader[0](live_base+cell,8)
     if raw_live:live_q=u64(raw_live,0)
    ltxt=live_string(reader,live_q) if typ==5 and reader and live_q else ""
    row={"function":hex(rva),"label":label,"site":hex(ins.address-BASE),"mnemonic":ins.mnemonic,
      "op":ins.op_str,"cell_rva":hex(cell),"section":s["name"] if s else "UNMAPPED",
      "qword":hex(q),"token_type":typ,"token_index_v27":idx,
      "text_at_cell":at_cell,"text_at_qword":qtxt,"live_qword":hex(live_q),"live_string":ltxt}
    refs.append(row);count+=1
    note="RIP="+hex(cell)+" QWORD="+hex(q)
    if typ==5:note+=" TYPE5_INDEX="+str(idx)
    if at_cell:note+=" CELL_TEXT="+at_cell
    if qtxt:note+=" VALUE_TEXT="+qtxt
    if ltxt:note+=" LIVE_STRING="+ltxt
    anns.append(note)
   line=" %08X %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if anns:line+=" ; "+" | ".join(anns)
   dump.append(line)
   if any(x.get("live_string") for x in refs if x["function"]==hex(rva) and x["site"]==hex(ins.address-BASE)):
    pass
  frows.append({"function":hex(rva),"label":label,"status":"OK","size":en-rva,"rip_refs":count})
 for x in refs:
  if x["token_type"]==5 and x["live_string"]:
   decoded.append(x)
 fields=["function","label","site","mnemonic","op","cell_rva","section","qword","token_type","token_index_v27","text_at_cell","text_at_qword","live_qword","live_string"]
 csvout(out/"01_refs.csv",fields,refs)
 csvout(out/"02_strings.csv",fields,decoded)
 csvout(out/"03_functions.csv",["function","label","status","size","rip_refs"],frows)
 (out/"04_focus.txt").write_text("\n".join(dump)+"\n",encoding="utf-8")
 summary=[
 "ANIIMO GA41 FOLIAGEVOXEL RIP DATA / PROPERTY STRING RESOLUTION (READ ONLY)",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
 "FOCUS_FUNCTIONS="+str(len(FOCUS)),"FUNCTIONS_FOUND="+str(sum(1 for x in frows if x["status"]=="OK")),
 "RIP_DATA_REFERENCES="+str(len(refs)),"TYPE5_REFERENCES="+str(sum(1 for x in refs if x["token_type"]==5)),
 "LIVE_DECODED_STRINGS="+str(len(decoded)),"PID="+(str(a.pid) if a.pid else "NONE"),
 "LIVE_STATUS="+live_status,"LIVE_GAMEASSEMBLY_BASE=0x%X"%live_base,
 "PROCESS_HANDLE_OPENED="+("True" if reader else "False"),
 "PROCESS_MEMORY_ACCESSED="+("True" if reader and any(x["token_type"]==5 for x in refs) else "False"),
 "PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True",
 "REPORT_FILES=4"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 print("\n".join(summary))
 for x in refs:
  if x["token_type"]==5 or x["text_at_cell"] or x["text_at_qword"]:
   print("RIP_CELL",x["function"],x["site"],x["cell_rva"],"VALUE="+x["qword"],
     "TYPE="+str(x["token_type"]),"INDEX="+str(x["token_index_v27"]),
     "LIVE="+(x["live_string"] or "UNRESOLVED"),"TEXT="+(x["text_at_cell"] or x["text_at_qword"] or ""))
 if reader:reader[1]()
 m.close();f.close()

if __name__=="__main__":main()
