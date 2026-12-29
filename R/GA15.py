#!/usr/bin/env python3
import argparse,csv,hashlib,json,struct,collections,mmap
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP

EXPECTED="782c614f72c31148143074911a177c7afa56ea326f204163bd2aabb73a0b0140"
BASE=0x180000000
MAX_OUT=100_000_000
SLOTS={
 0x70112C8:"CS_5_6",0x73CA048:"CS_2_4",0x73CB1E8:"CS_SLOT",
 0x73CC078:"CS_FLOAT_BUFFER",0x73CC088:"CS_FLOAT_ARRAY",
 0x73CC140:"CS_VECTOR",0x73CF1A8:"CULL_A",0x73CF1D8:"CULL_B"
}
FUNCS={
 0x1F3E7E0:(0x1F3EC00,"CS_CALL_A"),0x1F40190:(0x1F409D1,"CS_CALL_B"),
 0x1F40AF0:(0x1F4107A,"CS_CALL_C"),0x1F41080:(0x1F414B7,"CS_CALL_D"),
 0x1F41520:(0x1F416A3,"CS_WRAP_5"),0x1F41724:(0x1F41AC3,"CS_WRAP_6"),
 0x1EC1FDA:(0x1EC2694,"VEC_CALL_A"),0x1EC27A5:(0x1EC2BCD,"VEC_CALL_B"),
 0x1EE4BD0:(0x1EE6068,"VEC_CALL_C"),0x1F45740:(0x1F45919,"VEC_CALL_D"),
 0x1F47BDF:(0x1F47F02,"VEC_CALL_E"),0x1EAA070:(0x1EAA0C1,"CULL_CALL_A"),
 0x1EAB420:(0x1EAC7CA,"CULL_CALL_B"),0x1EAE664:(0x1EB0CC6,"CULL_CALL_C"),
 0x1EBD940:(0x1EBD9F1,"CULL_CALL_D"),0x1ECA6C0:(0x1ECA769,"CULL_WRAP_1"),
 0x1ECAA56:(0x1ECAE33,"CULL_WRAP_2"),0x45075C0:(0x450764D,"CULL_WRAP_4"),
 0x4507960:(0x45079DF,"CULL_WRAP_5"),0x8799C0:(0x879ADD,"CS_PROP_INIT"),
 0x17A4490:(0x17A44C5,"FOLIAGE_PROP")
}
API=[
 "ComputeShader::SetConstantBuffer","ComputeShader::Internal_SetConstantBuffer",
 "ComputeShader::SetBuffer","ComputeShader::Internal_SetBuffer",
 "ComputeShader::Internal_SetGraphicsBuffer","ComputeShader::SetFloat",
 "ComputeShader::SetVector","ComputeShader::SetFloatArray",
 "ComputeShader::SetVectorArray","ComputeShader::Dispatch",
 "ComputeShader::FindKernel","SetConstantBuffer","ConstantBuffer",
 "ScheduleVegetationCullingJob16Bit_Injected","VegetationCulling",
 "terrainDetailDensityScale","detailObjectDensity","softVegetation"
]
CALLS={0x586220:"ICALL_RESOLVER",0x4451050:"CS_SetFloat_STR",
 0x44500A0:"CS_SetFloat_ID",0x4450180:"CS_SetVector_ID",
 0x4450260:"CS_SetFloatArray_ID",0x44511B0:"CS_SetVector_STR",
 0x44514B0:"CS_SetFloatArray_STR"}
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def pe(path):
 f=open(path,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
 u16=lambda o:struct.unpack_from("<H",mm,o)[0]
 u32=lambda o:struct.unpack_from("<I",mm,o)[0]
 u64=lambda o:struct.unpack_from("<Q",mm,o)[0]
 if mm[:2]!=b"MZ":raise ValueError("BAD_MZ")
 p=u32(0x3c)
 if mm[p:p+4]!=b"PE\0\0":raise ValueError("BAD_PE")
 machine=u16(p+4);n=u16(p+6);opt=p+24;osz=u16(p+20);magic=u16(opt)
 if machine!=0x8664 or magic!=0x20b:raise ValueError("NOT_X64_PE32_PLUS")
 base=u64(opt+24)
 if base!=BASE:raise ValueError("IMAGE_BASE_MISMATCH")
 sec=[]
 for i in range(n):
  o=opt+osz+i*40
  sec.append({"name":bytes(mm[o:o+8]).split(b"\0",1)[0].decode("ascii","replace"),
   "vs":u32(o+8),"va":u32(o+12),"rs":u32(o+16),"raw":u32(o+20),
   "flags":u32(o+36)})
 def off(r):
  for s in sec:
   if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
    d=r-s["va"]
    return s["raw"]+d if d<s["rs"] else None
  return None
 return f,mm,sec,off,base
def ascii_at(mm,off,r,lim=320):
 o=off(r)
 if o is None:return ""
 b=bytes(mm[o:min(len(mm),o+lim)]).split(b"\0",1)[0]
 if len(b)<3:return ""
 try:s=b.decode("utf-8")
 except UnicodeDecodeError:s=b.decode("latin-1","replace")
 return s if all(c.isprintable() or c in "\t" for c in s) else ""
def csvout(p,cols,rows):
 with p.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=cols,extrasaction="ignore");w.writeheader();w.writerows(rows)
def main():
 a=argparse.ArgumentParser();a.add_argument("--dll",required=True);a.add_argument("--out",required=True);x=a.parse_args()
 dll=Path(x.dll);out=Path(x.out);out.mkdir(parents=True,exist_ok=True)
 if sha(dll)!=EXPECTED:raise SystemExit("GAMEASSEMBLY_SHA_MISMATCH")
 f,mm,secs,off,base=pe(dll)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 dis=[];rips=[];calls=[];errs=[]
 exec_secs=[s for s in secs if s["flags"]&0x20000000]
 for start,(end,label) in sorted(FUNCS.items()):
  sec=next((s for s in exec_secs if s["va"]<=start and end<=s["va"]+max(s["vs"],s["rs"])),None)
  o=off(start)
  if sec is None or o is None:
   errs.append({"function":hex(start),"stage":"MAP","detail":"NOT_IN_EXEC_SECTION"});continue
  lines=["","="*88,"FUNCTION=0x%X NAME=%s END=0x%X"%(start,label,end)]
  n=0
  for i in md.disasm(bytes(mm[o:o+end-start]),base+start):
   n+=1;site=i.address-base;notes=[]
   for op in i.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     target=i.address+i.size+op.mem.disp-base;sl=SLOTS.get(target,"");text=ascii_at(mm,off,target)
     q=""
     po=off(target)
     if sl and po is not None:q="0x%X"%struct.unpack_from("<Q",mm,po)[0]
     if sl or text:
      notes.append("RIP=0x%X"%target)
      if sl:notes.append("SLOT="+sl)
      if q:notes.append("QWORD="+q)
      if text:notes.append("STR="+json.dumps(text,ensure_ascii=False))
     rips.append({"fn":hex(start),"name":label,"site":hex(site),"target":hex(target),
       "slot":sl,"qword":q,"string":text,"mnemonic":i.mnemonic,"operands":i.op_str})
   if i.mnemonic=="call" and i.operands and i.operands[0].type==X86_OP_IMM:
    dest=i.operands[0].imm-base
    calls.append({"fn":hex(start),"name":label,"site":hex(site),"target":hex(dest),
      "label":CALLS.get(dest,""),"operands":i.op_str})
   line=" %08X  %-8s %s"%(site,i.mnemonic,i.op_str)
   if notes:line+=" ; "+" | ".join(notes)
   lines.append(line)
  if not n:errs.append({"function":hex(start),"stage":"DISASM","detail":"NO_INSTRUCTIONS"})
  dis.extend(lines)
  print("SCANNED",label,"INS",n,flush=True)
 strings=[]
 for s in secs:
  if s["name"]!=".rdata":continue
  data=bytes(mm[s["raw"]:s["raw"]+s["rs"]])
  for term in API:
   needle=term.encode()
   pos=0
   while True:
    z=data.find(needle,pos)
    if z<0:break
    raw=data[z:z+300].split(b"\0",1)[0]
    strings.append({"rva":hex(s["va"]+z),"match":term,"text":raw.decode("utf-8","replace")[:280]})
    pos=z+len(needle)
 slot_counts=collections.Counter(z["slot"] for z in rips if z["slot"])
 report=["ANIIMO VEGETATION CULL V15","SHA256="+EXPECTED,
  "FUNCTIONS="+str(len(FUNCS)),"DISASSEMBLED="+str(len({z["fn"] for z in rips+calls})),
  "RIP_ROWS="+str(len(rips)),"CALL_ROWS="+str(len(calls)),
  "SLOT_COUNTS="+json.dumps(slot_counts,sort_keys=True),
  "API_STRINGS="+str(len(strings)),
  "CONSTANT_BUFFER_API="+json.dumps([z for z in strings if "ConstantBuffer" in z["match"] or "ConstantBuffer" in z["text"]],ensure_ascii=False),
  "ERRORS="+str(len(errs)),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
 (out/"01.txt").write_text("\n".join(dis)+"\n",encoding="utf-8")
 csvout(out/"02.csv",["fn","name","site","target","slot","qword","string","mnemonic","operands"],rips)
 csvout(out/"03.csv",["fn","name","site","target","label","operands"],calls)
 csvout(out/"04.csv",["rva","match","text"],strings)
 csvout(out/"05.csv",["function","stage","detail"],errs)
 for p in out.iterdir():
  if p.is_file() and p.stat().st_size>MAX_OUT:raise SystemExit("OUTPUT_OVER_100MB")
 print("\n".join(report),flush=True)
 mm.close();f.close()
if __name__=="__main__":main()
