#!/usr/bin/env python3
import argparse,csv,ctypes,hashlib,mmap,os,re,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP

EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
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
API_RE=re.compile(r"UnityEngine\\.(?:ComputeShader|Shader|GraphicsBuffer)::")
KERNEL_RE=re.compile(r"::FindKernel\\(")
SETTER_RE=re.compile(r"::(?:SetFloat|SetInt|SetInts|SetVector|SetVector_Injected|SetBuffer|SetTexture|SetMatrix|SetMatrix_Injected|Dispatch)\\(")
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
 if m[pe:pe+4]!=b"PE\\0\\0" or u16(m,pe+4)!=0x8664:raise RuntimeError("BAD_PE_X64")
 opt=pe+24
 if u16(m,opt)!=0x20b:raise RuntimeError("NOT_PE32_PLUS")
 base=u64(m,opt+24);n=u16(m,pe+6);osz=u16(m,pe+20);secs=[]
 for i in range(n):
  o=opt+osz+i*40
  secs.append({"name":bytes(m[o:o+8]).split(b"\\0",1)[0].decode("ascii","replace"),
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
def printable(m,off,target,limit=192):
 fo=off(target)
 if fo is None:return ""
 b=bytes(m[fo:fo+limit]).split(b"\\0",1)[0]
 if len(b)<5:return ""
 try:s=b.decode("utf-8")
 except UnicodeDecodeError:return ""
 if sum(ch.isprintable() or ch in "\\t\\r\\n" for ch in s)/max(1,len(s))<0.92:return ""
 return s[:180]
def get_live_strings(pid,slot_rvas):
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
  count=min(4096,needed.value//ctypes.sizeof(wintypes.HMODULE));module_base=None
  for mod in mods[:count]:
   nm=ctypes.create_unicode_buffer(260)
   if ps.GetModuleBaseNameW(h,mod,nm,260) and nm.value.lower()=="gameassembly.dll":
    module_base=mod if isinstance(mod,int) else ctypes.cast(mod,ctypes.c_void_p).value;break
  if not module_base:return {},"GAMEASSEMBLY_NOT_FOUND"
  result={};cache={}
  for rva in slot_rvas:
   raw=read(h,module_base+rva,8);ptr=struct.unpack("<Q",raw)[0] if raw else 0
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
         if sum(ch.isprintable() or ch in "\\t\\r\\n" for ch in st)/max(1,len(st))>=0.9:decoded=st
        except UnicodeDecodeError:pass
     cache[ptr]=decoded
   result[rva]={"ptr":ptr,"string":decoded}
  return result,"READ_ATTEMPTED"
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
 f,m,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 data=next((s for s in secs if s["name"]==".data"),None)
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not data or not pdata:raise SystemExit("REQUIRED_SECTION_MISSING")
 executable=[s for s in secs if s["flags"]&0x20000000];fnmap={}
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st>=en or en-st>2_000_000:continue
  if any(s["va"]<=st and en<=s["va"]+max(s["vs"],s["rs"]) for s in executable):
   if off(st) is not None and off(en-1) is not None:fnmap[st]=(en,off(st))
 missing=[hex(x) for x in FOCUS if x not in fnmap]
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 funcs={};slots=set();cell_refs=[];api_events=[];dump=[]
 for st,label in FOCUS.items():
  if st not in fnmap:continue
  en,fo=fnmap[st];items=[]
  for ins in md.disasm(bytes(m[fo:fo+(en-st)]),BASE+st):
   refs=[]
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    target=ins.address+ins.size+op.mem.disp-BASE
    sec=section_for(target,secs);secname=sec["name"] if sec else "UNMAPPED"
    ref={"target":target,"section":secname,"operand":oi,"decoded":"","token":None,"index":None,"ptr":None,"raw_string":""}
    if secname==".data":
     fo2=off(target)
     if fo2 is not None and fo2+8<=len(m):
      q=u64(m,fo2);lo=q&0xffffffff;hi=q>>32
      if hi==0 and token_type(lo)==TYPE_STRING:
       ref["token"]="0x%08X"%lo;ref["index"]=token_index(lo);slots.add(target)
    elif secname==".rdata":
     ref["raw_string"]=printable(m,off,target)
    refs.append(ref)
   items.append({"ins":ins,"refs":refs})
  funcs[st]={"label":label,"items":items}
 live,status=get_live_strings(a.pid,sorted(slots))
 for st,block in funcs.items():
  label=block["label"];items=block["items"]
  for i,item in enumerate(items):
   ins=item["ins"];addr=ins.address-BASE;annotations=[]
   for ref in item["refs"]:
    if ref["token"]:
     val=live.get(ref["target"],{});ref["ptr"]=val.get("ptr")
     ref["decoded"]=val.get("string","NOT_READ")
     cell_refs.append({"fn":hex(st),"label":label,"ins":hex(addr),"mnemonic":ins.mnemonic,
      "operand":ins.op_str,"cell":hex(ref["target"]),"token":ref["token"],"index":ref["index"],
      "decoded":ref["decoded"],"live_ptr":("0x%X"%ref["ptr"] if ref["ptr"] else "")})
     annotations.append("TYPE5_CELL="+hex(ref["target"])+" "+ref["decoded"])
    elif ref["raw_string"]:
     annotations.append("RDATA_STRING="+repr(ref["raw_string"]))
   for ref in item["refs"]:
    if ref["raw_string"] and API_RE.search(ref["raw_string"]):
     wrapper=ref["raw_string"]
     indirect=None;resolver=None
     for j in range(i+1,min(len(items),i+14)):
      nxt=items[j]["ins"]
      if nxt.mnemonic=="call" and nxt.operands:
       if nxt.operands[0].type==X86_OP_IMM and resolver is None:resolver=hex(nxt.address-BASE)
       elif nxt.operands[0].type in (X86_OP_REG,X86_OP_MEM):
        indirect=hex(nxt.address-BASE);break
     prior=[]
     for j in range(max(0,i-18),i):
      for rr in items[j]["refs"]:
       if rr["token"]:
        vv=live.get(rr["target"],{}).get("string","NOT_READ")
        if vv not in ("NOT_READ","UNRESOLVED_OR_NOT_A_POINTER"):prior.append(hex(rr["target"])+"="+vv)
     ctx=[]
     for j in range(max(0,i-7),min(len(items),i+8)):
      ii=items[j]["ins"];parts=[]
      for rr in items[j]["refs"]:
       if rr["token"]:parts.append("STRING["+hex(rr["target"])+"]="+live.get(rr["target"],{}).get("string","NOT_READ"))
       elif rr["raw_string"]:parts.append("RDATA="+rr["raw_string"])
      ctx.append("%08X %s %s"%(ii.address-BASE,ii.mnemonic,ii.op_str)+(" ; "+" | ".join(parts) if parts else ""))
     event={"fn":hex(st),"label":label,"wrapper":wrapper,"api_ins":hex(addr),
      "resolver_call":resolver or "","indirect_call":indirect or "",
      "prior_type5_values":"; ".join(dict.fromkeys(prior)),"context":"\\n".join(ctx)}
     api_events.append(event)
   line=" %08X  %-8s %s"%(addr,ins.mnemonic,ins.op_str)
   if annotations:line+=" ; "+" | ".join(annotations)
   dump.append((st,line))
 api_events.sort(key=lambda x:(int(x["fn"],16),int(x["api_ins"],16)))
 kernels=[x for x in api_events if KERNEL_RE.search(x["wrapper"])]
 setters=[x for x in api_events if SETTER_RE.search(x["wrapper"])]
 unique_cells={x["cell"] for x in cell_refs}
 decoded_cells={x["cell"] for x in cell_refs if x["decoded"] not in ("NOT_READ","UNRESOLVED_OR_NOT_A_POINTER")}
 summary=["ANIIMO GA34 COMPUTE API / TYPE5 ARGUMENT CORRELATION",
  "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"METADATA_SIZE="+str(meta.stat().st_size),
  "P_DATA_FUNCTIONS="+str(len(fnmap)),"FOCUS_REQUESTED="+str(len(FOCUS)),
  "FOCUS_FOUND="+str(len(funcs)),"MISSING_FOCUS="+",".join(missing),
  "TYPE5_REFERENCE_ROWS="+str(len(cell_refs)),"UNIQUE_TYPE5_CELLS="+str(len(unique_cells)),
  "LIVE_DECODED_CELLS="+str(len(decoded_cells)),"LIVE_STATUS="+status,"PID="+str(a.pid),
  "API_METADATA_REFERENCES="+str(len(api_events)),"FINDKERNEL_REFERENCES="+str(len(kernels)),
  "SETTER_DISPATCH_REFERENCES="+str(len(setters)),
  "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01_cells.csv",["fn","label","ins","mnemonic","operand","cell","token","index","decoded","live_ptr"],
  sorted(cell_refs,key=lambda x:(int(x["fn"],16),int(x["ins"],16))))
 fields=["fn","label","wrapper","api_ins","resolver_call","indirect_call","prior_type5_values","context"]
 csvout(out/"02_api.csv",fields,api_events)
 csvout(out/"03_kernel.csv",fields,kernels)
 csvout(out/"04_setters.csv",fields,setters)
 with (out/"05_disasm.txt").open("w",encoding="utf-8") as z:
  z.write("\n".join(summary)+"\n")
  current=None
  for st,line in dump:
   if st!=current:
    current=st;z.write("\n"+"="*86+"\nFUNCTION="+hex(st)+" LABEL="+funcs[st]["label"]+"\n")
   z.write(line+"\n")
 for q in out.iterdir():
  if q.is_file() and q.stat().st_size>LIMIT:raise SystemExit("FILE_OVER_100MB="+q.name)
 print("\n".join(summary),flush=True)
 for x in kernels:print("KERNEL_API",x["fn"],x["api_ins"],x["wrapper"],"ARG_CELLS="+x["prior_type5_values"],flush=True)
 for x in setters:print("SETTER_API",x["fn"],x["api_ins"],x["wrapper"],"ARG_CELLS="+x["prior_type5_values"],flush=True)
 m.close();f.close()
if __name__=="__main__":main()
