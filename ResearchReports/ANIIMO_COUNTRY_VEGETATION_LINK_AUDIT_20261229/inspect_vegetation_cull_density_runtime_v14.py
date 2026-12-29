#!/usr/bin/env python3
import argparse,csv,hashlib,json,struct,collections,re
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP

EXPECTED_SHA256="74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242"
IMAGE_BASE=0x180000000
TARGET_SLOTS={
  0x70112C8:"COMPUTE_SHADER_5|COMPUTE_SHADER_6",
  0x73CA048:"COMPUTE_SHADER_2|COMPUTE_SHADER_4",
  0x73CB1E8:"COMPUTE_SHADER_SLOT",
  0x73CC078:"COMPUTE_SHADER_SET_FLOAT_OR_BUFFER_SLOT",
  0x73CC088:"COMPUTE_SHADER_SET_FLOAT_ARRAY_SLOT",
  0x73CC140:"COMPUTE_SHADER_VECTOR_SLOT",
  0x73CF1A8:"VEGETATION_CULLING_SLOT_A",
  0x73CF1D8:"VEGETATION_CULLING_SLOT_B"
}
KNOWN={
  0x1F3E7E0:(0x1F3EC00,"CS5/6_SLOT_CALLER_A"),
  0x1F40190:(0x1F409D1,"CS5/6_SLOT_CALLER_B"),
  0x1F40AF0:(0x1F4107A,"CS5/6_SLOT_CALLER_C"),
  0x1F41080:(0x1F414B7,"CS5/6_SLOT_CALLER_D"),
  0x1F41520:(0x1F416A3,"COMPUTE_SHADER_WRAPPER_5"),
  0x1F41724:(0x1F41AC3,"COMPUTE_SHADER_WRAPPER_6"),
  0x1EC1FDA:(0x1EC2694,"COMPUTE_SHADER_VECTOR_CALLER_A"),
  0x1EC27A5:(0x1EC2BCD,"COMPUTE_SHADER_VECTOR_CALLER_B"),
  0x1EE4BD0:(0x1EE6068,"COMPUTE_SHADER_VECTOR_CALLER_C"),
  0x1F45740:(0x1F45919,"COMPUTE_SHADER_VECTOR_CALLER_D"),
  0x1F47BDF:(0x1F47F02,"COMPUTE_SHADER_VECTOR_CALLER_E"),
  0x1EAA070:(0x1EAA0C1,"VEGETATION_CULLING_CALLER_A"),
  0x1EAB420:(0x1EAC7CA,"VEGETATION_CULLING_CALLER_B"),
  0x1EAE664:(0x1EB0CC6,"VEGETATION_CULLING_CALLER_C"),
  0x1EBD940:(0x1EBD9F1,"VEGETATION_CULLING_CALLER_D"),
  0x1ECA6C0:(0x1ECA769,"VEGETATION_CULLING_WRAPPER_1"),
  0x1ECAA56:(0x1ECAE33,"VEGETATION_CULLING_WRAPPER_2"),
  0x45075C0:(0x450764D,"VEGETATION_CULLING_WRAPPER_4"),
  0x4507960:(0x45079DF,"VEGETATION_CULLING_WRAPPER_5"),
  0x8799C0:(0x879ADD,"COMPUTE_SHADER_PROPERTY_BINDING_INIT"),
  0x17A4490:(0x17A44C5,"FOLIAGE_VOXEL_BUFFER_PROPERTY_BINDING")
}
API_STRINGS=[
 "ComputeShader::SetConstantBuffer","ComputeShader::Internal_SetConstantBuffer",
 "ComputeShader::Internal_SetBuffer","ComputeShader::Internal_SetGraphicsBuffer",
 "ComputeShader::SetBuffer","ComputeShader::SetFloat","ComputeShader::SetVector",
 "ComputeShader::SetFloatArray","ComputeShader::SetVectorArray",
 "VegetationCulling","ScheduleVegetationCullingJob16Bit_Injected",
 "terrainDetailDensityScale","detailObjectDensity","softVegetation"
]
MAX_OUTPUT=100_000_000

def sha256_file(p):
 h=hashlib.sha256()
 with Path(p).open("rb") as f:
  for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
 return h.hexdigest()
def parse_pe(path):
 f=open(path,"rb");mm=__import__("mmap").mmap(f.fileno(),0,access=__import__("mmap").ACCESS_READ)
 def u16(o):return struct.unpack_from("<H",mm,o)[0]
 def u32(o):return struct.unpack_from("<I",mm,o)[0]
 def u64(o):return struct.unpack_from("<Q",mm,o)[0]
 pe=u32(0x3c)
 if mm[:2]!=b"MZ" or mm[pe:pe+4]!=b"PE\0\0":raise ValueError("INVALID_PE")
 if u16(pe+24)!=0x20b:raise ValueError("NOT_PE32_PLUS")
 nsec=u16(pe+6);optsz=u16(pe+20);opt=pe+24
 base=u64(opt+24)
 if base!=IMAGE_BASE:raise ValueError("IMAGE_BASE_MISMATCH=0x{:X}".format(base))
 secs=[]
 for i in range(nsec):
  o=opt+optsz+i*40
  name=bytes(mm[o:o+8]).split(b"\0",1)[0].decode("ascii","replace")
  secs.append({"name":name,"vsize":u32(o+8),"va":u32(o+12),"rawsize":u32(o+16),"raw":u32(o+20)})
 def rva_to_off(rva):
  for s in secs:
   span=max(s["vsize"],s["rawsize"])
   if s["va"]<=rva<s["va"]+span:
    delta=rva-s["va"]
    if delta>=s["rawsize"]:return None
    return s["raw"]+delta
  return None
 return mm,secs,rva_to_off,base
def read_ascii(mm,rva_to_off,rva,limit=320):
 off=rva_to_off(rva)
 if off is None:return ""
 end=min(len(mm),off+limit);raw=bytes(mm[off:end]).split(b"\0",1)[0]
 if len(raw)<3:return ""
 try:s=raw.decode("utf-8")
 except Exception:
  try:s=raw.decode("latin-1")
  except Exception:return ""
 if not all((c.isprintable() or c in "\t") for c in s):return ""
 return s
def write_csv(path,fields,rows):
 with Path(path).open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument("--dll",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args()
 dll=Path(a.dll);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 if not dll.is_file():raise SystemExit("GAMEASSEMBLY_NOT_FOUND="+str(dll))
 digest=sha256_file(dll)
 if digest.lower()!=EXPECTED_SHA256:raise SystemExit("GAMEASSEMBLY_SHA256_MISMATCH="+digest)
 mm,secs,rva_to_off,base=parse_pe(dll)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 disasm_lines=[];rip_rows=[];call_rows=[];errors=[]
 print("MODE=READ_ONLY_VEGETATION_CULL_DENSITY_RUNTIME_V14",flush=True)
 print("GAMEASSEMBLY_SHA256="+digest,flush=True)
 print("TARGET_FUNCTIONS={}".format(len(KNOWN)),flush=True)
 for start,(end,label) in sorted(KNOWN.items()):
  off=rva_to_off(start);size=end-start
  if off is None:
   errors.append({"stage":"FUNCTION_MAP","function":"0x{:X}".format(start),"detail":"RVA_UNMAPPED"});continue
  data=bytes(mm[off:off+size])
  lines=["","="*100,"FUNCTION={} NAME={} END=0x{:X} SIZE={}".format("0x{:X}".format(start),label,end,size)]
  ins_count=0
  for ins in md.disasm(data,base+start):
   ins_count+=1;site=ins.address-base;ann=[]
   for op in ins.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
     target=ins.address+ins.size+op.mem.disp-base
     slot_label=TARGET_SLOTS.get(target,"")
     ptr_off=rva_to_off(target)
     ptr_value=""
     if ptr_off is not None and target in TARGET_SLOTS:
      ptr_value="0x{:X}".format(struct.unpack_from("<Q",mm,ptr_off)[0])
     textval=read_ascii(mm,rva_to_off,target)
     if slot_label or textval:
      ann.append("RIP_TARGET=0x{:X}".format(target))
      if slot_label:ann.append("SLOT="+slot_label)
      if ptr_value:ann.append("SLOT_VALUE="+ptr_value)
      if textval:ann.append("STRING="+json.dumps(textval,ensure_ascii=False))
     rip_rows.append({"function":"0x{:X}".format(start),"function_name":label,
        "site":"0x{:X}".format(site),"target_rva":"0x{:X}".format(target),
        "target_slot":slot_label,"target_qword":ptr_value,"target_text":textval,
        "mnemonic":ins.mnemonic,"operands":ins.op_str})
   if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
    dest=ins.operands[0].imm-base
    call_rows.append({"function":"0x{:X}".format(start),"function_name":label,
        "site":"0x{:X}".format(site),"target_rva":"0x{:X}".format(dest),
        "target_label":{0x586220:"IL2CPP_ICALL_RESOLVER",0x4451050:"ComputeShader.SetFloat(string,float)",
           0x44500A0:"ComputeShader.SetFloat(int,float)",0x4450180:"ComputeShader.SetVector(int,Vector4)",
           0x4450260:"ComputeShader.SetFloatArray(int,float[])",0x44511B0:"ComputeShader.SetVector(string,Vector4)",
           0x44514B0:"ComputeShader.SetFloatArray(string,float[])"}.get(dest,""),
        "operands":ins.op_str})
   line="  {:08X}  {:8s} {}".format(site,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   lines.append(line)
  if ins_count==0:errors.append({"stage":"DISASSEMBLY","function":"0x{:X}".format(start),"detail":"NO_INSTRUCTIONS"})
  disasm_lines.extend(lines)
  print("DISASSEMBLED={} {} INSTRUCTIONS={}".format(label,"0x{:X}".format(start),ins_count),flush=True)
 # Decode relevant API strings in the known compute shader string region.
 string_rows=[]
 textsec=next((s for s in secs if s["name"]==".rdata"),None)
 if textsec:
  raw=bytes(mm[textsec["raw"]:textsec["raw"]+textsec["rawsize"]])
  for term in API_STRINGS:
   needle=term.encode("ascii")
   pos=0
   while True:
    i=raw.find(needle,pos)
    if i<0:break
    rva=textsec["va"]+(i)
    around=raw[i:i+300].split(b"\0",1)[0]
    string_rows.append({"rva":"0x{:X}".format(rva),"match":term,
       "string":around.decode("utf-8","replace")[:280]})
    pos=i+len(needle)
 write_csv(out/"02_RIP_SLOT_AND_STRING_REFERENCES.csv",
  ["function","function_name","site","target_rva","target_slot","target_qword","target_text","mnemonic","operands"],rip_rows)
 write_csv(out/"03_DIRECT_CALLS.csv",
  ["function","function_name","site","target_rva","target_label","operands"],call_rows)
 write_csv(out/"04_API_STRING_LOCATIONS.csv",["rva","match","string"],string_rows)
 write_csv(out/"05_ERRORS.csv",["stage","function","detail"],errors)
 (out/"01_TARGETED_DISASSEMBLY.txt").write_text("\n".join(disasm_lines)+"\n",encoding="utf-8")
 slot_counts=collections.Counter(x["target_slot"] for x in rip_rows if x["target_slot"])
 strings=sorted({x["target_text"] for x in rip_rows if x["target_text"]})
 lines=["ANIIMO VEGETATION CULL DENSITY RUNTIME CROSSWALK V14","GAMEASSEMBLY_SHA256="+digest,
  "FUNCTIONS_REQUESTED={}".format(len(KNOWN)),
  "FUNCTIONS_DISASSEMBLED={}".format(len({x["function"] for x in rip_rows}|{x["function"] for x in call_rows})),
  "RIP_REFERENCE_ROWS={}".format(len(rip_rows)),"DIRECT_CALL_ROWS={}".format(len(call_rows)),
  "TARGET_SLOT_COUNTS="+json.dumps(slot_counts,sort_keys=True),
  "API_STRING_OCCURRENCES={}".format(len(string_rows)),
  "RELEVANT_API_STRINGS="+json.dumps([x for x in string_rows if x["match"] in ("ComputeShader::SetConstantBuffer","ComputeShader::Internal_SetConstantBuffer","ComputeShader::Internal_SetBuffer","ComputeShader::Internal_SetGraphicsBuffer")],ensure_ascii=False),
  "ERROR_ROWS={}".format(len(errors)),"GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE",
  "READ_ONLY=True","MAX_OUTPUT_FILE_BYTES={}".format(MAX_OUTPUT)]
 (out/"00_REPORT.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
 for f in out.iterdir():
  if f.is_file() and f.stat().st_size>MAX_OUTPUT:raise SystemExit("OUTPUT_OVER_100MB="+str(f))
 print("\n".join(lines),flush=True)
if __name__=="__main__":main()
