import os,sys,re,json,struct,hashlib,zlib,glob,collections,subprocess
from pathlib import Path

def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(4*1024*1024),b""): h.update(b)
 return h.hexdigest()

def fnv1a(s):
 h=2166136261
 for b in s.encode("utf-8"): h=((h^b)*16777619)&0xffffffff
 return h

def djb2(s):
 h=5381
 for b in s.encode("utf-8"): h=((h*33)^b)&0xffffffff
 return h

def sdbm(s):
 h=0
 for b in s.encode("utf-8"): h=(b+(h<<6)+(h<<16)-h)&0xffffffff
 return h

def jenkins(s):
 h=0
 for b in s.encode("utf-8"):
  h=(h+b)&0xffffffff; h=(h+(h<<10))&0xffffffff; h^=h>>6
 h=(h+(h<<3))&0xffffffff; h^=h>>11; h=(h+(h<<15))&0xffffffff
 return h

def murmur3(data,seed=0):
 b=data.encode("utf-8"); h=seed; n=len(b)//4
 for i in range(n):
  k=int.from_bytes(b[i*4:i*4+4],"little"); k=(k*0xcc9e2d51)&0xffffffff; k=((k<<15)|(k>>17))&0xffffffff; k=(k*0x1b873593)&0xffffffff
  h^=k; h=((h<<13)|(h>>19))&0xffffffff; h=(h*5+0xe6546b64)&0xffffffff
 tail=b[n*4:]; k=0
 for i,x in enumerate(tail): k|=x<<(8*i)
 if tail:
  k=(k*0xcc9e2d51)&0xffffffff; k=((k<<15)|(k>>17))&0xffffffff; k=(k*0x1b873593)&0xffffffff; h^=k
 h^=len(b); h^=h>>16; h=(h*0x85ebca6b)&0xffffffff; h^=h>>13; h=(h*0xc2b2ae35)&0xffffffff; h^=h>>16
 return h

def main():
 if len(sys.argv)!=5: raise SystemExit("usage: aniimo_v21_property_map.py GameAssembly.dll global-metadata.dat repo_root output_dir")
 dll,metadata,repo,out=map(os.path.abspath,sys.argv[1:]); os.makedirs(out,exist_ok=True)
 v20=Path(repo)/"ResearchReports/ANIIMO_BATCH_INVESTIGATION_V20_20261222"
 native=(v20/"01_INTEGRATED_NATIVE_XREF_V20.txt").read_text(encoding="utf-8",errors="replace")
 assets=(v20/"02_SHADER_ASSET_REFLECTION_V20.txt").read_text(encoding="utf-8",errors="replace")
 summary=(v20/"SUMMARY.txt").read_text(encoding="utf-8",errors="replace")
 if "SETFLOAT_CELL RVA=0x6FCB228" not in native: raise SystemExit("V20 report not found or incomplete")
 # Five exact cells read by caller 0x1C49BE0. Keep values opaque until proven otherwise.
 cells=[0x6FCB228,0x6FCB2A8,0x6FCB2B8,0x6FCB2C8,0x6FCB2D8]
 tokens={}
 with open(dll,"rb") as f:
  mm=f.read()
 with open(metadata,"rb") as f:
  md=f.read()
 for cell in cells:
  vals=[]
  for off in range(cell,cell+0x100,4):
   if off+4>len(mm): break
   v=struct.unpack_from("<I",mm,off)[0]
   if (v>>16)==0xA001: vals.append((off-cell,v))
  tokens[cell]=vals
 # Collect names from reflection reports and local shader/resource reports, without changing any source.
 roots=[Path(repo)/"ResearchReports/ANIIMO_VEGETATION_TARGET_DUMP_20261222_160722",
        Path(repo)/"ResearchReports/ANIIMO_VEGETATIONCULL_DECOMPILATION_20261222_174433",
        Path(v20)]
 names=set()
 rx=re.compile(r'"name"\s*:\s*"([^"]+)"|(?:^|[\s,;])(_[A-Za-z][A-Za-z0-9_]+)',re.M)
 for root in roots:
  if not root.exists(): continue
  for p in root.rglob("*"):
   if not p.is_file() or p.stat().st_size>8_000_000: continue
   if p.suffix.lower() not in (".json",".txt",".csv",".hlsl",".shader",".compute",".cginc",".md"): continue
   try: s=p.read_text(encoding="utf-8",errors="ignore")
   except Exception: continue
   for m in rx.finditer(s):
    n=m.group(1) or m.group(2)
    if n and len(n)<128: names.add(n)
 names.update(["_DensityScale","_FadeCurve","_LodInfos","_CullDistance","_LodCount"])
 funcs={"CRC32":lambda s:zlib.crc32(s.encode())&0xffffffff,"FNV1A":fnv1a,"DJB2_XOR":djb2,"SDBM":sdbm,"JENKINS":jenkins,"MURMUR3":murmur3}
 token_set={v for arr in tokens.values() for _,v in arr}
 matches=[]
 for n in sorted(names):
  for alg,fn in funcs.items():
   h=fn(n)
   # Test common signed/unsigned and high-tag representations; do not infer a match from partials.
   candidates={h, h|0xA0010000, (h&0xffff)|0xA0010000}
   for c in candidates & token_set: matches.append((c,alg,n,h))
 # Find all exact 32-bit token occurrences in GameAssembly and global-metadata.
 occurrences=[]
 for cell,arr in tokens.items():
  for rel,v in arr:
   needle=struct.pack("<I",v)
   start=0; found=0
   while True:
    at=mm.find(needle,start)
    if at<0: break
    occurrences.append((v,cell,rel,at)); found+=1; start=at+1
    if found>=200: break
 # Parse useful native evidence around SetFloat callsites from V20 report.
 focus=[]
 lines=native.splitlines()
 for i,line in enumerate(lines):
  if "SETFLOAT_CELL RVA=" in line or "OWNER=0x1C49BE0" in line or "TARGET_RVA=0x1C49BE0" in line:
   focus.extend(f"{j+1}: {lines[j]}" for j in range(max(0,i-2),min(len(lines),i+5)))
 # Extract reflection lines only for candidate compute shaders.
 refl=[x for x in assets.splitlines() if re.search(r"VegetationCull|SegmentGrass|_DensityScale|_FadeCurve|CB_PARAM.*(Grass|Foliage|Density|Cull)",x,re.I)]
 outp=Path(out)/"01_PROPERTY_ID_AND_CALLSITE_CORRELATION_V21.txt"
 with outp.open("w",encoding="utf-8") as f:
  f.write("ANIIMO V21 PROPERTY ID / CALLSITE CORRELATION (READ ONLY)\n")
  f.write(f"DLL_SIZE={len(mm)}\nDLL_SHA256={sha(dll)}\nV20_SUMMARY_SHA256={hashlib.sha256(summary.encode()).hexdigest()}\n")
  f.write(f"CELLS={len(cells)}\nCANDIDATE_NAMES={len(names)}\nHASH_ALGORITHMS={len(funcs)}\nEXACT_HASH_MATCHES={len(matches)}\nTOKEN_OCCURRENCES={len(occurrences)}\n")
  f.write("\n[RAW TOKEN VALUES]\n")
  for cell,arr in tokens.items():
   f.write(f"CELL=0x{cell:X} COUNT={len(arr)}\n")
   for rel,v in arr: f.write(f"  +0x{rel:X} TOKEN=0x{v:08X}\n")
  f.write("\n[EXACT HASH MATCHES ONLY]\n")
  for v,a,n,h in matches: f.write(f"TOKEN=0x{v:08X} ALGORITHM={a} NAME={n} HASH=0x{h:08X}\n")
  f.write("\n[OTHER STATIC OCCURRENCES]\n")
  for v,c,r,at in occurrences: f.write(f"TOKEN=0x{v:08X} SOURCE_CELL=0x{c:X}+0x{r:X} DLL_FILE=0x{at:X}\n")
  f.write("\n[SETFLOAT CALLSITE CONTEXT FROM V20]\n"+"\n".join(dict.fromkeys(focus))+"\n")
  f.write("\n[VEGETATION / GRASS REFLECTION EVIDENCE]\n"+"\n".join(refl)+"\n")
  f.write("\n[INTERPRETATION LIMITS]\n")
  f.write("No hash match does not disprove a Unity property ID: Unity may use a proprietary hash or runtime-generated ID.\n")
  f.write("A token match is only a candidate until the caller's argument flow and shader reflection agree.\n")
  f.write("Terrain detail density, VegetationCull _DensityScale, and SegmentGrassInstanceDataGenerator remain separate systems.\n")
 # compact summary for clipboard
 report=outp.read_text(encoding="utf-8")
 lines=report.splitlines()
 brief=[x for x in lines if re.match(r"(DLL_SIZE|DLL_SHA256|CELLS|CANDIDATE_NAMES|HASH_ALGORITHMS|EXACT_HASH_MATCHES|TOKEN_OCCURRENCES)=",x)]
 brief += [x for x in lines if x.startswith("TOKEN=0x")][:20]
 brief += [f"REPORT={outp}",f"REPORT_BYTES={outp.stat().st_size}","READ_ONLY=True"]
 (Path(out)/"SUMMARY.txt").write_text("ANIIMO V21 PROPERTY MAP\n"+"\n".join(brief)+"\n",encoding="utf-8")
 print("ANIIMO V21 PROPERTY ID / CALLSITE CORRELATION")
 print("\n".join(brief))
if __name__=="__main__": main()
