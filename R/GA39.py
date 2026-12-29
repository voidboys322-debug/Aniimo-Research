#!/usr/bin/env python3
import argparse,csv,hashlib,mmap,os,struct
from pathlib import Path
from collections import defaultdict
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_AC_READ,CS_AC_WRITE
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP
BASE=0x180000000
EXPECTED_DLL="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
EXPECTED_META="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
START=0x17a0000
END=0x17c0000
OFFSETS={0x20,0x28,0x30,0x34,0x38,0x3c,0x40,0x48,0x50,0x58,0x5c,0x60,0x68,0x70,0x78}
CRITICAL={0x38,0x3c,0x48,0x5c}
TARGETS={
 0x17a6460:"Foliage vector converter",0x17a6860:"Foliage particle config",
 0x17a7ad5:"Foliage property IDs",0x17a7da0:"Foliage count helper",
 0x17a80b0:"Foliage generation coordinator",0x17a8260:"Foliage generation continuation",
 0x17a82e0:"Foliage voxel data builder",0x17a8750:"Foliage voxel sampler",
 0x17a8c10:"Foliage grow dispatcher",0x17a8d70:"Foliage grow fallback",
 0x17a8e70:"Foliage growth preparation",0x17a9050:"Foliage zero-count prep",
 0x17a9120:"Foliage GrowDensity",0x17a93a0:"Foliage GrowDensity alternate",
 0x17b32a0:"Foliage property value helper",0x17b3700:"Foliage property generation",
 0x17b3be0:"Foliage property configuration",0x17b67d0:"Foliage vector conversion",
 0x17b6a87:"Foliage vector property caller",0x17b6d7e:"Foliage config caller",
 0x17b72b6:"Foliage zero-property caller",0x17b7470:"Foliage vector property setter",
 0x17a7a00:"Local field writer 17A7A00",0x17a97a0:"Local field writer 17A97A0",
 0x17a0820:"Local field writer 17A0820",0x17be230:"Local field writer 17BE230",
 0x17b8107:"Local field writer 17B8107",0x17b8433:"Local field writer 17B8433",
 0x17b8650:"Local field writer 17B8650",0x17ac5f0:"Local field writer 17AC5F0",
 0x17a5f90:"Local field writer 17A5F90",0x17a5de0:"Local field writer 17A5DE0",
 0x17a632e:"Local field writer 17A632E",0x17b2e00:"Local field writer 17B2E00",
 0x17af510:"Local field writer 17AF510",0x17b4fb0:"Local field writer 17B4FB0",
 0x17ac5f0:"Local field writer 17AC5F0",0x17ac7a0:"Local field writer 17AC7A0",
}
FOCUS=TARGETS
TABLE={
 0x6ed06b0:0x17a6460,0x6ed06d8:0x17a6860,0x6ed07a8:0x17a7da0,
 0x6ed07e0:0x17a82e0,0x6ed07e8:0x17a8750,0x6ed0808:0x17a8c10,
 0x6ed0810:0x17a8d70,0x6ed0818:0x17a8e70,0x6ed0820:0x17a9050,
 0x6ed0828:0x17a9120,0x6ed0830:0x17a93a0,0x6f1e770:0x1c523f0,
 0x6f4a5b8:0x22d4260,0x6f4a5c8:0x22d45b0,0x6f4a650:0x22d6e70,
 0x6f59ad8:0x25e50d0,0x6f4a498:0x22d34b0,0x6f4a4a0:0x22d3510,
 0x72fd990:0x445ad50,0x72fd8c8:0x445a520,0x72fd828:0x4459ce0}
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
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
    d=r-s["va"];return s["raw"]+d if d<s["rs"] else None
  return None
 return f,m,secs,off,base
def csvout(path,fields,rows):
 with path.open("w",encoding="utf-8-sig",newline="") as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def txt(m,off,rva):
 p=off(rva)
 if p is None:return ""
 b=bytes(m[p:p+180]).split(b"\0",1)[0]
 try:s=b.decode("utf-8")
 except UnicodeDecodeError:return ""
 return s[:160] if len(s)>4 and sum(c.isprintable() or c in "\t\r\n" for c in s)/len(s)>.92 else ""
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
 a=ap.parse_args();dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 ds=sha(dll);ms=sha(meta)
 if ds!=EXPECTED_DLL:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
 if ms!=EXPECTED_META:raise SystemExit("METADATA_HASH_CHANGED="+ms)
 f,m,secs,off,base=parse(dll)
 if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
 pd=next((s for s in secs if s["name"]==".pdata"),None)
 if not pd:raise SystemExit("PDATA_MISSING")
 execsecs=[s for s in secs if s["flags"]&0x20000000];funcs=[];fnmap={}
 for p in range(pd["raw"],pd["raw"]+pd["rs"]-11,12):
  st,en,uw=struct.unpack_from("<III",m,p)
  if START<=st<END and st<en and en-st<2_000_000 and any(q["va"]<=st and en<=q["va"]+max(q["vs"],q["rs"]) for q in execsecs):
   fo=off(st);last=off(en-1)
   if fo is not None and last is not None:funcs.append((st,en,fo));fnmap[st]=(en,fo)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 allfields=[];calls=[];xrefs=[];candidates=[];disas={};nins=0
 for st,en,fo in funcs:
  raw=bytes(m[fo:fo+(en-st)]);per=[];inslines=[]
  for ins in md.disasm(raw,BASE+st):
   nins+=1;ann=[]
   if ins.mnemonic in ("call","jmp") and ins.operands and ins.operands[0].type==X86_OP_IMM:
    target=ins.operands[0].imm-BASE
    if START<=target<END or target in TARGETS:
     calls.append({"caller":hex(st),"site":hex(ins.address-BASE),"target":hex(target),"target_label":TARGETS.get(target,"Local Foliage-cluster function"),"mnemonic":ins.mnemonic})
    if target in TARGETS:ann.append("CALL="+TARGETS[target])
   for oi,op in enumerate(ins.operands):
    if op.type!=X86_OP_MEM:continue
    if op.mem.base==X86_REG_RIP:
     cell=ins.address+ins.size+op.mem.disp-BASE
     if cell in TABLE:
      xrefs.append({"function":hex(st),"site":hex(ins.address-BASE),"cell":hex(cell),"target":hex(TABLE[cell]),"instruction":ins.mnemonic+" "+ins.op_str})
      ann.append("FOLIAGE_SLOT="+hex(cell)+"->"+hex(TABLE[cell]))
     s=txt(m,off,cell)
     if s and ("UnityEngine." in s or "ComputeShader" in s or "Vegetation" in s):ann.append("RDATA="+s)
    elif op.mem.base not in (0,X86_REG_RSP,X86_REG_RBP) and op.mem.disp in OFFSETS:
     ac=getattr(op,"access",0);acc=("R" if ac&CS_AC_READ else "")+("W" if ac&CS_AC_WRITE else "") or "?"
     row={"function":hex(st),"site":hex(ins.address-BASE),"mnemonic":ins.mnemonic,
      "base":ins.reg_name(op.mem.base),"index":ins.reg_name(op.mem.index) if op.mem.index else "",
      "disp":hex(op.mem.disp),"access":acc,"instruction":ins.mnemonic+" "+ins.op_str}
     allfields.append(row);per.append(row)
   line=" %08X  %-8s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
   if ann:line+=" ; "+" | ".join(ann)
   inslines.append(line)
  # group critical field writes by base register; a same-base multi-offset signature is stronger than aggregate offsets.
  groups=defaultdict(set)
  for x in per:
   if "W" in x["access"] and int(x["disp"],16) in CRITICAL:groups[x["base"]].add(int(x["disp"],16))
  best=max((len(v) for v in groups.values()),default=0)
  if best>=2 or st in TARGETS or st in FOCUS:
   offsets=sorted(set().union(*groups.values())) if groups else []
   candidates.append({"function":hex(st),"label":TARGETS.get(st,FOCUS.get(st,"Local cluster candidate")),
    "best_same_base_critical":best,"critical_offsets":";".join(hex(x) for x in offsets),
    "all_field_accesses":len(per),"function_size":en-st})
   disas[st]=(TARGETS.get(st,FOCUS.get(st,"Local cluster candidate")),inslines)
 # read the exact known function-pointer cells from GA37's live-discovered .data positions
 table_rows=[]
 for cell,target in sorted(TABLE.items()):
  p=off(cell);v=u64(m,p) if p is not None and p+8<=len(m) else 0
  table_rows.append({"cell":hex(cell),"value":hex(v),"expected":hex(BASE+target),
   "matches":v==BASE+target,"target":hex(target),"label":TARGETS.get(target,"")})
 summary=[
 "ANIIMO GA39 LOCAL FOLIAGE OBJECT WRITERS / EXACT METHOD SLOT XREFS",
 "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,"METADATA_SIZE="+str(meta.stat().st_size),
 "LOCAL_RANGE_START="+hex(START),"LOCAL_RANGE_END="+hex(END),
 "LOCAL_FUNCTIONS="+str(len(funcs)),"LOCAL_INSTRUCTIONS="+str(nins),
 "LOCAL_FIELD_ACCESSES="+str(len(allfields)),"LOCAL_CANDIDATES="+str(len(candidates)),
 "EXACT_SLOT_COUNT="+str(len(TABLE)),"EXACT_SLOT_XREFS="+str(len(xrefs)),
 "PROCESS_MEMORY_ACCESSED=False","PROCESS_MEMORY_WRITTEN=FALSE","GAME_FILES_MODIFIED=FALSE","READ_ONLY=True"]
 (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
 csvout(out/"01_local_fields.csv",["function","site","mnemonic","base","index","disp","access","instruction"],allfields)
 csvout(out/"02_local_candidates.csv",["function","label","best_same_base_critical","critical_offsets","all_field_accesses","function_size"],sorted(candidates,key=lambda x:(-x["best_same_base_critical"],-x["all_field_accesses"])))
 csvout(out/"03_local_calls.csv",["caller","site","target","target_label","mnemonic"],calls)
 csvout(out/"04_exact_slots.csv",["cell","value","expected","matches","target","label"],table_rows)
 csvout(out/"05_slot_xrefs.csv",["function","site","cell","target","instruction"],xrefs)
 selected=sorted(disas)
 with (out/"06_focus.txt").open("w",encoding="utf-8") as z:
  z.write("\n".join(summary)+"\n")
  for st in selected:
   label,body=disas[st];z.write("\n"+"="*86+"\nFUNCTION="+hex(st)+" LABEL="+label+"\n"+"\n".join(body)+"\n")
 print("\n".join(summary))
 for x in sorted(candidates,key=lambda x:(-x["best_same_base_critical"],-x["all_field_accesses"]))[:60]:
  print("LOCAL_CANDIDATE",x["function"],"same_base="+str(x["best_same_base_critical"]),"offsets="+x["critical_offsets"],"accesses="+str(x["all_field_accesses"]))
 for x in xrefs[:100]:print("SLOT_XREF",x["function"],x["site"],x["cell"],x["target"])
 print("FOCUS_FUNCTIONS_DUMPED="+str(len(selected)))
 m.close();f.close()
if __name__=="__main__":main()
