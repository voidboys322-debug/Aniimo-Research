import os,sys,struct,re,collections
def main():
 if len(sys.argv)!=4: raise SystemExit("usage: v18.py GameAssembly.dll V17_report.txt output_dir")
 dll,src,out=sys.argv[1:];os.makedirs(out,exist_ok=True)
 data=open(dll,"rb").read()
 def u16(o):return struct.unpack_from("<H",data,o)[0]
 def u32(o):return struct.unpack_from("<I",data,o)[0]
 def u64(o):return struct.unpack_from("<Q",data,o)[0]
 pe=u32(0x3c);op=pe+24;ns=u16(pe+6);osz=u16(pe+20)
 if data[:2]!=b"MZ" or data[pe:pe+4]!=b"PE\0\0" or u16(op)!=0x20b:raise SystemExit("INVALID_PE")
 base=u64(op+24);secs=[]
 for i in range(ns):
  o=op+osz+i*40
  secs.append((data[o:o+8].split(b"\0")[0].decode("ascii","replace"),u32(o+12),u32(o+8),u32(o+16),u32(o+20),u32(o+36)))
 def sec(r):
  for x in secs:
   n,va,vs,rs,rp,ch=x
   if va<=r<va+max(vs,rs):return x
  return None
 def rf(r):
  x=sec(r)
  if x and r-x[1]<x[3]:return x[4]+r-x[1]
  return None
 def hx(b):return " ".join("%02X"%x for x in b)
 text=open(src,encoding="utf-8",errors="replace").read()
 targets={}
 for ln in text.splitlines():
  m=re.match(r"TARGET_RVA=(0x[0-9A-F]+) LABELS=(.*)",ln)
  if m:targets[int(m.group(1),16)]=m.group(2)
 matches=[]
 for ln in text.splitlines():
  if re.match(r"(RIP|DIRECT) TARGET=",ln):matches.append(ln)
 by=collections.Counter()
 owners=collections.defaultdict(collections.Counter)
 for ln in matches:
  m=re.match(r"(RIP|DIRECT) TARGET=(0x[0-9A-F]+) OWNER=(0x[0-9A-F]+)-(0x[0-9A-F]+) SITE=(0x[0-9A-F]+) (.*)",ln)
  if m:
   kind,t,o,e,site,ins=m.groups();t=int(t,16);o=int(o,16)
   by[(kind,t)]+=1;owners[o][t]+=1
 outl=["ANIIMO V18 STATIC DATA / CLASS-METADATA FOLLOW-UP","DLL_SIZE=%d"%len(data),"IMAGE_BASE=0x%X"%base,"V17_TARGETS=%d"%len(targets),"V17_MATCH_LINES=%d"%len(matches),"","[V17 MATCH COUNTS BY TARGET]"]
 for (kind,t),n in sorted(by.items(),key=lambda z:(-z[1],z[0])):
  outl.append("%s TARGET=0x%X COUNT=%d LABELS=%s"%(kind,t,n,targets.get(t,"")))
 outl+=["","[PE SECTIONS]"]
 for n,va,vs,rs,rp,ch in secs:outl.append("%s RVA=0x%X VIRTUAL=0x%X RAW=0x%X FILE=0x%X FLAGS=0x%X"%(n,va,vs,rs,rp,ch))
 # Dump the actual data objects and adjacent pointer/metadata fields.
 focus=[0x706FF88,0x7006F28,0x7006E50,0x70112C8,0x57DC658,0x57E60A8,0x584FDC8,0x57E88C8,0x6AF8ACC,0x6F2A7B0,0x7302AB8,0x7302AF8,0x72EC818,0x72EC820,0x7302E28,0x72F3380]
 outl+=["","[FOCUSED DATA WINDOWS: QWORD/DWORD INTERPRETATION]"]
 for r in focus:
  off=rf(r);lab=targets.get(r,"")
  if off is None:
   outl.append("RVA=0x%X UNMAPPED LABEL=%s"%(r,lab));continue
  x=sec(r);outl.append("\nRVA=0x%X FILE=0x%X SECTION=%s LABEL=%s"%(r,off,x[0],lab))
  start=max(x[4],off-0x30);end=min(x[4]+x[3],off+0x90)
  for pos in range(start,end,16):
   chunk=data[pos:min(pos+16,end)]
   rr=x[1]+pos-x[4]
   outl.append("  +0x%X FILE=0x%X %s"%(rr,pos,hx(chunk)))
  qstart=max(x[4],(off-0x20)//8*8);qend=min(x[4]+x[3],off+0x90)
  for pos in range(qstart,qend-7,8):
   val=u64(pos);rr=x[1]+pos-x[4]
   if val>=base and val-base<len(data):
    tr=val-base;ts=sec(tr);kind=ts[0] if ts else "?"
    outl.append("  QWORD RVA=0x%X VALUE=0x%X -> TARGET_RVA=0x%X SECTION=%s"%(rr,val,tr,kind))
   elif val and val<0x100000000:
    outl.append("  QWORD RVA=0x%X VALUE=0x%X"%(rr,val))
 # Owners with the largest number of references to the class-like pointer.
 outl+=["","[TOP OWNER FUNCTIONS BY V17 REFERENCES TO 0x706FF88]"]
 top=sorted(owners.items(),key=lambda z:(-z[1].get(0x706FF88,0),z[0]))[:80]
 for o,c in top:
  if c.get(0x706FF88,0):outl.append("OWNER=0x%X COUNT=%d TARGETS=%s"%(o,c[0x706FF88],",".join("0x%X"%t for t in sorted(c))))
 # Keep disassembly evidence for the vegetation wrapper and the compute-shader setter caller.
 outl+=["","[SELECTED V17 DISASSEMBLY BLOCKS]"]
 p=text.find("[OWNER DISASSEMBLY]")
 if p>=0:
  blocks=re.split(r"\n(?=OWNER=0x)",text[p:])
  wanted=("OWNER=0x1ECAA56 ","OWNER=0x1F41080 ","OWNER=0x1F41724 ","OWNER=0x1C49BE0 ")
  for b in blocks:
   if b.startswith(wanted):outl.append(b[:18000])
 report=os.path.join(out,"01_STATIC_DATA_CLASS_TRACE_V18.txt")
 with open(report,"w",encoding="utf-8") as f:f.write("\n".join(outl)+"\n")
 summary=["ANIIMO V18 STATIC DATA / CLASS-METADATA FOLLOW-UP","V17_TARGETS=%d"%len(targets),"V17_MATCH_LINES=%d"%len(matches),"FOCUSED_WINDOWS=%d"%len(focus),"REPORT_BYTES=%d"%os.path.getsize(report),"READ_ONLY=True","NO_FULL_FUNCTION_RESCAN=True"]
 with open(os.path.join(out,"SUMMARY.txt"),"w",encoding="utf-8") as f:f.write("\n".join(summary)+"\n")
 print("\n".join(summary));print("OUTPUT_DIR="+out)
if __name__=="__main__":main()
