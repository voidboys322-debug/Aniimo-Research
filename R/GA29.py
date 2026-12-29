#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,struct,re
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_MEM,X86_REG_RIP
EXPECTED="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
BASE=0x180000000
LIMIT=100_000_000
FOCUS={
0x1eeb411:"Density task upstream A",
0x1eeb570:"Density task upstream B",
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
0x1f13ac0:"SegmentGrass"}
KEY=re.compile(r"(density|vegetation|grass|foliage|leaf|chunk|kernel|compute|cull|lod|instance|block|storage|render|property)",re.I)
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def pe(path):
 f=open(path,"rb");m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 u16=lambda o:struct.unpack_from("<H",m,o)[0]
 u32=lambda o:struct.unpack_from("<I",m,o)[0]
 u64=lambda o:struct.unpack_from("<Q",m,o)[0]
 if m[:2]!=b"MZ":raise RuntimeError("BAD_MZ")
 p=u32(0x3c)
 if m[p:p+4]!=b"PE\0\0" or u16(p+4)!=0x8664 or u16(p+24)!=0x20b:raise RuntimeError("BAD_PE_X64")
 n=u16(p+6);opt=p+24;sz=u16(p+20);base=u64(opt+24);ss=[]
 for i in range(n):
  o=opt+sz+i*40
  ss.append({"name":bytes(m[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "va":u32(o+12),"vs":u32(o+8),"rs":u32(o+16),"raw":u32(o+20),"flags":u32(o+36)})
 def off(r):
  for s in ss:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
    d=r-s["va"];return s["raw"]+d if d<s["rs"] else None
  return None
 return f,m,ss,off,base
def secfor(r,ss):
 for s in ss:
  if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):return s
 return None
def printable(buf):
 b=buf.split(b"\0",1)[0]
 if len(b)<5:return ""
 try:s=b.decode("utf-8")
 except:return ""
 if sum(c.isprintable() for c in s)/max(1,len(s))<.88:return ""
 return s[:180]
def decode_at(m,off,rva):
 fo=off(rva)
 if fo is None:return ""
 # Try null-terminated ASCII/UTF-8, then UTF-16LE
 a=printable(bytes(m[fo:fo+256]))
 if a:return a
 raw=bytes(m[fo:fo+512])
 for n in range(0,min(len(raw)-2,96),2):
  if raw[n:n+2]==b"\0\0":
   try:
    s=raw[:n].decode("utf-16le")
    if len(s)>=5 and sum(c.isprintable() for c in s)/len(s)>.88:return s[:180]
   except:pass
 return ""
def decode_managed(m,off,va):
 rva=va-BASE
 fo=off(rva)
 if fo is None:return ""
 try:
  length=struct.unpack_from("<i",m,fo+0x10)[0]
  if length<5 or length>120:return ""
  raw=bytes(m[fo+0x14:fo+0x14+length*2])
  s=raw.decode("utf-16le")
  if sum(c.isprintable() for c in s)/len(s)>.88:return s
 except:pass
 return ""
def csvout(p,fields,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 digest=sha(dll)
 if digest!=EXPECTED:raise SystemExit("GAMEASSEMBLY_HASH_MISMATCH="+digest)
 f,m,ss,off,base=pe(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_CHANGED")
 pdata=next((s for s in ss if s["name"]==".pdata"),None)
 if not pdata:raise SystemExit("PDATA_MISSING")
 fnmap={}
 for p in range(pdata["raw"],pdata["raw"]+pdata["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if st<en and en-st<=2_000_000 and off(st) is not None and off(en-1) is not None:fnmap[st]=(en,off(st))
 missing=[hex(x) for x in FOCUS if x not in fnmap]
 refs=[];cells={}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 for st,label in FOCUS.items():
  if st not in fnmap:continue
  en,fo=fnmap[st]
  for ins in md.disasm(bytes(m[fo:fo+(en-st)]),BASE+st):
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
    target=ins.address+ins.size+op.mem.disp-BASE
    sec=secfor(target,ss)
    if not sec:continue
    row={"fn":hex(st),"label":label,"ins":hex(ins.address-BASE),"cell":hex(target),
     "section":sec["name"],"mnemonic":ins.mnemonic,"op":ins.op_str,"operand":oi}
    refs.append(row)
    if sec["name"]==".data":
     z=cells.setdefault(target,{"refs":0,"fns":set(),"ops":set(),"ins":[]})
     z["refs"]+=1;z["fns"].add(st);z["ops"].add(ins.mnemonic)
     z["ins"].append(ins.address-BASE)
 cellrows=[];valrows=[]
 for cell,z in sorted(cells.items()):
  sf=secfor(cell,ss);fo=off(cell)
  cellrows.append({"cell":hex(cell),"refs":z["refs"],"functions":len(z["fns"]),
    "fn_list":";".join(hex(x) for x in sorted(z["fns"])),
    "ops":";".join(sorted(z["ops"])),"ins":";".join(hex(x) for x in z["ins"][:16])})
  for delta in range(-0x10,0x29,8):
   rr=cell+delta;oo=off(rr)
   if oo is None or oo+8>len(m):continue
   q=struct.unpack_from("<Q",m,oo)[0];d=struct.unpack_from("<I",m,oo)[0]
   ptr="";decoded="";section=""
   if BASE<=q<BASE+0x80000000:
    tr=q-BASE;ss2=secfor(tr,ss);section=ss2["name"] if ss2 else "UNMAPPED"
    decoded=decode_at(m,off,tr) or decode_managed(m,off,q)
    ptr=hex(tr)
   valrows.append({"cell":hex(cell),"delta":hex(delta),"slot":hex(rr),
    "qword":hex(q),"dword":hex(d),"float32":repr(struct.unpack_from("<f",m,oo)[0]),
    "pointer_rva":ptr,"pointer_section":section,"decoded":decoded})
 # Search native read-only sections for relevant literal tokens.
 strings=[]
 for s in ss:
  if s["name"] not in (".rdata",".data"):continue
  st=s["raw"];end=min(len(m),st+s["rs"]);blob=bytes(m[st:end])
  for match in re.finditer(rb"[ -~]{5,180}\x00",blob):
   raw=match.group()[:-1]
   try:v=raw.decode("utf-8")
   except:continue
   if KEY.search(v):
    strings.append({"section":s["name"],"rva":hex(s["va"]+match.start()),"encoding":"ASCII","string":v})
  # UTF-16LE chunks, requiring printable code points
  for match in re.finditer(rb"(?:[\x20-\x7e]\x00){5,90}\x00\x00",blob):
   raw=match.group()[:-2]
   try:v=raw.decode("utf-16le")
   except:continue
   if KEY.search(v):
    strings.append({"section":s["name"],"rva":hex(s["va"]+match.start()),"encoding":"UTF16","string":v})
 # Keep exact unique strings and stable order.
 dedup={}
 for x in strings:dedup[(x["section"],x["rva"],x["string"])]=x
 strings=list(dedup.values())
 strings.sort(key=lambda x:(x["section"],int(x["rva"],16)))
 summary=["ANIIMO GA29 DENSITY STATIC DATA AND STRING MAP","GAMEASSEMBLY_SHA256="+digest,
  "FOCUS_FUNCTIONS="+str(len(FOCUS)),"MISSING_FOCUS="+",".join(missing),
  "RIP_REFERENCES="+str(len(refs)),"UNIQUE_DATA_CELLS="+str(len(cells)),
  "DATA_CELL_VALUE_ROWS="+str(len(valrows)),"KEYWORD_STRINGS="+str(len(strings)),
  "PROCESS_MEMORY_ACCESSED=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01.csv",["fn","label","ins","cell","section","mnemonic","op","operand"],refs)
 csvout(out/"02.csv",["cell","refs","functions","fn_list","ops","ins"],cellrows)
 csvout(out/"03.csv",["cell","delta","slot","qword","dword","float32","pointer_rva","pointer_section","decoded"],valrows)
 csvout(out/"04.csv",["section","rva","encoding","string"],strings)
 for q in out.iterdir():
  if q.is_file() and q.stat().st_size>LIMIT:raise SystemExit("FILE_OVER_100MB="+q.name)
 print("\n".join(summary),flush=True)
 for x in strings[:120]:print("STRING",x["section"],x["rva"],x["encoding"],repr(x["string"]),flush=True)
 m.close();f.close()
if __name__=="__main__":main()
