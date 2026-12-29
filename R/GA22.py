#!/usr/bin/env python3
import argparse,csv,ctypes,hashlib,json,mmap,os,re,struct,multiprocessing as mp
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP

EXPECTED="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
BASE=0x180000000
LIMIT=100_000_000
OLD_SLOTS={0x6FD5120:"KERNEL_NAME",0x6FD5138:"PROP_A",0x6FD5148:"PROP_B",
 0x6FD5158:"PROP_C",0x6FD50A8:"PROP_D",0x6FD50B8:"PROP_E",
 0x6FD50D0:"BUFFER_A",0x6FD50E0:"BUFFER_B"}
FOCUS=re.compile(r"density|vegetation|grass|foliage|cull|fade|slope|shoulder|toe|blade|leaf|plant|tree|wind|lod",re.I)
API=re.compile(r"ComputeShader|SetConstant.*Buffer|Internal_Set(Buffer|GraphicsBuffer)|SetFloat|SetVector|FindKernel|Dispatch|VegetationCull|DensityScale|FadeCurve",re.I)
G_MM=None
G_OFF=None
G_BASE=BASE
G_TARGETS=None

def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()

def parse_pe(path):
 f=open(path,"rb")
 mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 u16=lambda o:struct.unpack_from("<H",mm,o)[0]
 u32=lambda o:struct.unpack_from("<I",mm,o)[0]
 u64=lambda o:struct.unpack_from("<Q",mm,o)[0]
 if mm[:2]!=b"MZ":raise ValueError("BAD_MZ")
 pe=u32(0x3c)
 if mm[pe:pe+4]!=b"PE\0\0":raise ValueError("BAD_PE")
 if u16(pe+4)!=0x8664:raise ValueError("NOT_X64")
 n=u16(pe+6);optsz=u16(pe+20);opt=pe+24
 if u16(opt)!=0x20b:raise ValueError("NOT_PE32_PLUS")
 base=u64(opt+24);secs=[]
 for i in range(n):
  o=opt+optsz+i*40
  secs.append({"name":bytes(mm[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "vs":u32(o+8),"va":u32(o+12),"rs":u32(o+16),"raw":u32(o+20),"flags":u32(o+36)})
 def off(rva):
  for s in secs:
   if s["va"]<=rva<s["va"]+max(s["vs"],s["rs"]):
    d=rva-s["va"]
    return s["raw"]+d if d<s["rs"] else None
  return None
 return f,mm,secs,off,base

def init_worker(path,secs,base,targets):
 global G_MM,G_OFF,G_BASE,G_TARGETS
 f=open(path,"rb")
 G_MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 def off(rva):
  for s in secs:
   if s["va"]<=rva<s["va"]+max(s["vs"],s["rs"]):
    d=rva-s["va"]
    return s["raw"]+d if d<s["rs"] else None
  return None
 G_OFF=off;G_BASE=base;G_TARGETS=targets

def scan_batch(batch):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 hits=[];done=0
 for start,end in batch:
  o=G_OFF(start)
  if o is None or end<=start or end-start>2_000_000:continue
  for ins in md.disasm(bytes(G_MM[o:o+end-start]),G_BASE+start):
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     r=ins.address+ins.size+op.mem.disp-G_BASE
     hit=G_TARGETS.get(r)
     if hit:
      hits.append({"fn":start,"end":end,"site":ins.address-G_BASE,
       "target":r,"kind":hit["kind"],"label":hit["label"],
       "mn":ins.mnemonic,"ops":ins.op_str})
  done+=1
 return done,hits

def chunks(items,n):
 for i in range(0,len(items),n):yield items[i:i+n]

def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
  w.writeheader();w.writerows(rows)

def live_map(pid,data,slots):
 if os.name!="nt" or ctypes.sizeof(ctypes.c_void_p)!=8:return {},None,"WINDOWS_X64_REQUIRED"
 from ctypes import wintypes
 k=ctypes.WinDLL("kernel32",use_last_error=True)
 ps=ctypes.WinDLL("psapi",use_last_error=True)
 k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
 k.OpenProcess.restype=wintypes.HANDLE
 k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID,wintypes.LPVOID,
  ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
 k.ReadProcessMemory.restype=wintypes.BOOL
 k.CloseHandle.argtypes=[wintypes.HANDLE]
 ps.EnumProcessModulesEx.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.HMODULE),
  wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.DWORD]
 ps.EnumProcessModulesEx.restype=wintypes.BOOL
 ps.GetModuleBaseNameW.argtypes=[wintypes.HANDLE,wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD]
 ps.GetModuleBaseNameW.restype=wintypes.DWORD
 def rpm(h,addr,n):
  if n<=0:return b""
  buf=ctypes.create_string_buffer(n);got=ctypes.c_size_t()
  ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),buf,n,ctypes.byref(got))
  return buf.raw[:got.value] if ok and got.value==n else None
 h=k.OpenProcess(0x0410,False,pid)
 if not h:return {},None,"OPEN_PROCESS_FAILED"
 try:
  mods=(wintypes.HMODULE*4096)();needed=wintypes.DWORD()
  if not ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03):
   return {},None,"ENUM_MODULES_FAILED"
  count=min(4096,needed.value//ctypes.sizeof(wintypes.HMODULE));mb=None
  for mod in mods[:count]:
   name=ctypes.create_unicode_buffer(260)
   if ps.GetModuleBaseNameW(h,mod,name,260) and name.value.lower()=="gameassembly.dll":
    mb=mod if isinstance(mod,int) else ctypes.cast(mod,ctypes.c_void_p).value
    break
  if not mb:return {},None,"GAMEASSEMBLY_NOT_FOUND"
  bulk=rpm(h,mb+data["va"],data["rs"])
  if bulk is None:return {},mb,"DATA_READ_FAILED"
  cache={};rows={}
  for r,p,t in slots:
   off=r-data["va"];ptr=struct.unpack_from("<Q",bulk,off)[0]
   decoded="UNRESOLVED_OR_NOT_A_POINTER"
   if 0x10000<ptr<0x0000800000000000:
    if ptr in cache:decoded=cache[ptr]
    else:
     hdr=rpm(h,ptr+0x10,4)
     if hdr:
      n=struct.unpack("<i",hdr)[0]
      if 0<=n<=4096:
       raw=rpm(h,ptr+0x14,n*2) if n else b""
       if raw is not None:
        try:
         st=raw.decode("utf-16le")
         if all(ch.isprintable() or ch in "\t\r\n" for ch in st):
          decoded=json.dumps(st,ensure_ascii=False)
        except UnicodeDecodeError:pass
    cache[ptr]=decoded
   rows[r]={"ptr":ptr,"string":decoded}
  return rows,mb,"READ_ATTEMPTED"
 finally:k.CloseHandle(h)

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 ap.add_argument("--pid",required=True,type=int);ap.add_argument("--workers",type=int,default=7)
 a=ap.parse_args()
 dll=Path(a.dll);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_SHA_MISMATCH="+digest)
 f,mm,secs,off,base=parse_pe(dll)
 if base!=BASE:raise SystemExit("IMAGEBASE_CHANGED=0x%X"%base)
 data=next((s for s in secs if s["name"]==".data"),None)
 rd=next((s for s in secs if s["name"]==".rdata"),None)
 pdata=next((s for s in secs if s["name"]==".pdata"),None)
 if not data or not rd or not pdata:raise SystemExit("REQUIRED_SECTION_MISSING")
 slots=[]
 for r in range((data["va"]+7)//8*8,data["va"]+data["rs"]-7,8):
  p=off(r)
  if p is None:continue
  q=struct.unpack_from("<Q",mm,p)[0];lo=q&0xffffffff
  if q>>32==0 and ((lo&0xE0000000)>>29)==5:slots.append((r,p,lo))
 if len(slots)>150000:raise SystemExit("TYPE5_LIMIT="+str(len(slots)))
 live,mb,status=live_map(a.pid,data,slots)
 slot_rows=[];focus_slots=[];good=0
 for r,p,t in slots:
  x=live.get(r,{})
  st=x.get("string","NOT_READ")
  if st.startswith('"'):good+=1
  row={"cell_rva":"0x%X"%r,"file_off":"0x%X"%p,"token":"0x%08X"%t,
   "token_index":(t&0x1FFFFFFE)>>1,"live_ptr":("0x%X"%x["ptr"] if x.get("ptr") else ""),
   "string":st}
  slot_rows.append(row)
  if st.startswith('"') and FOCUS.search(st):focus_slots.append(row)
 api_strings={}
 lo=rd["raw"];hi=min(len(mm),lo+rd["rs"]);pos=lo
 while pos<hi:
  end=mm.find(b"\0",pos,hi)
  if end<0:break
  n=end-pos
  if 4<=n<=512:
   raw=bytes(mm[pos:end])
   if API.search(raw.decode("utf-8","ignore")):
    r=rd["va"]+(pos-rd["raw"])
    api_strings[r]=raw.decode("utf-8","replace")
  pos=end+1
 if len(api_strings)>5000:raise SystemExit("RDATA_API_STRING_LIMIT="+str(len(api_strings)))
 targets={}
 for x in focus_slots:
  r=int(x["cell_rva"],16)
  targets[r]={"kind":"TYPE5_CELL","label":x["string"]}
 for r,s in api_strings.items():targets[r]={"kind":"RDATA_STRING","label":s}
 ptr_targets={base+r:r for r in api_strings}
 rva_targets={r:r for r in api_strings}
 pointer_rows=[]
 for sec in secs:
  if sec["flags"]&0x20000000 or not sec["rs"]:continue
  start=sec["raw"];stop=min(len(mm),start+sec["rs"])
  p=(start+7)//8*8
  while p+8<=stop:
   tr=ptr_targets.get(struct.unpack_from("<Q",mm,p)[0])
   if tr is not None:
    cr=sec["va"]+(p-sec["raw"])
    targets[cr]={"kind":"STRING_POINTER","label":api_strings[tr]}
    pointer_rows.append({"section":sec["name"],"cell_rva":"0x%X"%cr,
     "string_rva":"0x%X"%tr,"encoding":"VA64","text":api_strings[tr]})
   p+=8
  p=(start+3)//4*4
  while p+4<=stop:
   tr=rva_targets.get(struct.unpack_from("<I",mm,p)[0])
   if tr is not None:
    cr=sec["va"]+(p-sec["raw"])
    targets[cr]={"kind":"STRING_POINTER","label":api_strings[tr]}
    pointer_rows.append({"section":sec["name"],"cell_rva":"0x%X"%cr,
     "string_rva":"0x%X"%tr,"encoding":"RVA32","text":api_strings[tr]})
   p+=4
 exec_secs=[s for s in secs if s["flags"]&0x20000000]
 fns=[]
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",mm,p)
  if st>=en or en-st>2_000_000:continue
  sec=next((z for z in exec_secs if z["va"]<=st and en<=z["va"]+max(z["vs"],z["rs"])),None)
  if sec and off(st) is not None and off(en-1) is not None:fns.append((st,en))
 workers=max(1,min(a.workers,os.cpu_count() or 1))
 print("MODE=GA22_DYNAMIC_READ_ONLY","SHA256="+digest,"PID="+str(a.pid),
  "TYPE5_SLOTS="+str(len(slots)),"LIVE_STRINGS="+str(good),
  "FOCUS_SLOTS="+str(len(focus_slots)),"RDATA_API_STRINGS="+str(len(api_strings)),
  "POINTER_CELLS="+str(len(pointer_rows)),"FUNCTIONS="+str(len(fns)),
  "TARGETS="+str(len(targets)),flush=True)
 ctx=mp.get_context("spawn");hits=[];done=0
 batches=(len(fns)+499)//500
 with ctx.Pool(processes=workers,initializer=init_worker,
  initargs=(dll,secs,base,targets)) as pool:
  for j,(n,res) in enumerate(pool.imap_unordered(scan_batch,chunks(fns,500),chunksize=1),1):
   done+=n;hits.extend(res)
   if j%10==0 or j==batches:
    print("PASS",done,"/",len(fns),"XREFS",len(hits),flush=True)
 owners=sorted({x["fn"] for x in hits})
 endmap={x:y for x,y in fns}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 call_rows=[];dump=[];ins_count=0;dumped=0
 for start in owners[:180]:
  end=endmap[start];ro=off(start)
  if ro is None:continue
  dumped+=1
  dump.extend(["","="*80,"FUNCTION=0x%X END=0x%X"%(start,end)])
  for ins in md.disasm(bytes(mm[ro:ro+end-start]),base+start):
   site=ins.address-base;ann=[]
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     tr=ins.address+ins.size+op.mem.disp-base
     v=targets.get(tr)
     if v:ann.append(v["kind"]+"="+v["label"][:120])
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-base
    call_rows.append({"owner":"0x%X"%start,"site":"0x%X"%site,"target":"0x%X"%dest})
    ann.append("CALL=0x%X"%dest)
   line=" %08X  %-8s %s"%(site,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   dump.append(line);ins_count+=1
 csvout(out/"01.csv",["section","rva","virtual_size","raw_size","raw_offset","flags"],[
  {"section":s["name"],"rva":"0x%X"%s["va"],"virtual_size":"0x%X"%s["vs"],
   "raw_size":"0x%X"%s["rs"],"raw_offset":"0x%X"%s["raw"],"flags":"0x%X"%s["flags"]}
  for s in secs])
 csvout(out/"02.csv",["cell_rva","file_off","token","token_index","live_ptr","string"],slot_rows)
 combined=[]
 for x in focus_slots:
  combined.append({"kind":"TYPE5_CELL","target_rva":x["cell_rva"],
   "label":x["string"],"detail":"TOKEN="+x["token"]+" INDEX="+str(x["token_index"])})
 for r,s in api_strings.items():
  combined.append({"kind":"RDATA_STRING","target_rva":"0x%X"%r,"label":s,"detail":""})
 csvout(out/"03.csv",["kind","target_rva","label","detail"],combined)
 csvout(out/"04.csv",["owner","end","site","target_rva","kind","label","mnemonic","operands"],[
  {"owner":"0x%X"%x["fn"],"end":"0x%X"%x["end"],"site":"0x%X"%x["site"],
   "target_rva":"0x%X"%x["target"],"kind":x["kind"],"label":x["label"],
   "mnemonic":x["mn"],"operands":x["ops"]}
  for x in sorted(hits,key=lambda z:(z["kind"],z["label"],z["fn"],z["site"]))])
 csvout(out/"05.csv",["owner","site","target"],call_rows)
 (out/"06.txt").write_text("\n".join(dump)+"\n",encoding="utf-8")
 old=[];by={int(x["cell_rva"],16):x for x in slot_rows}
 for r,n in OLD_SLOTS.items():
  x=by.get(r);old.append(n+"="+(x["string"] if x else "NO_TYPE5_CELL_AT_OLD_RVA"))
 call_counts={}
 for x in call_rows:call_counts[x["target"]]=call_counts.get(x["target"],0)+1
 summary=["ANIIMO GA22 DYNAMIC IL2CPP / COMPUTE CROSSREF",
  "GAMEASSEMBLY_SHA256="+digest,"IMAGE_BASE=0x%X"%base,
  "DATA_RVA=0x%X"%data["va"],"DATA_RAW=0x%X"%data["rs"],
  "RDATA_RVA=0x%X"%rd["va"],"PDATA_RVA=0x%X"%pdata["va"],
  "PID="+str(a.pid),"MODULE_BASE="+("0x%X"%mb if mb else "NONE"),
  "LIVE_STATUS="+status,"TYPE5_QWORDS="+str(len(slots)),
  "LIVE_DECODED_STRINGS="+str(good),"FOCUS_SLOTS="+str(len(focus_slots)),
  "RDATA_API_STRINGS="+str(len(api_strings)),"RDATA_POINTER_CELLS="+str(len(pointer_rows)),
  "P_DATA_FUNCTIONS="+str(len(fns)),"CODE_XREFS="+str(len(hits)),
  "OWNER_FUNCTIONS="+str(len(owners)),"DISASSEMBLED_FUNCTIONS="+str(dumped),
  "DISASSEMBLED_INSTRUCTIONS="+str(ins_count),"DIRECT_CALLS_IN_OWNERS="+str(len(call_rows)),
  "CALL_TARGET_COUNTS="+json.dumps(call_counts,sort_keys=True),
  "OLD_GA20_RVA_CHECKS="+";".join(old),"GAME_FILES_MODIFIED=FALSE",
  "PROCESS_MEMORY_ACCESSED=True","PROCESS_MEMORY_WRITTEN=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>LIMIT:raise SystemExit("OUTPUT_OVER_100MB="+p.name)
 print("\n".join(summary),flush=True)
 mm.close();f.close()

if __name__=="__main__":main()
