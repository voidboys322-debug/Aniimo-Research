#!/usr/bin/env python3
# ANIIMO V27: exact Unity API/method-slot crosswalk + targeted vegetation disassembly.
# Static analysis only: no game/process memory access and no file modification.
import os, sys, re, csv, mmap, struct, hashlib, json, time, collections, concurrent.futures
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP

EXPECTED_DLL = "74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242"
BASE_EXPECTED = 0x180000000
ICALL_RESOLVER = 0x586220
MAX_OWNERS = 280
MAX_INSNS_PER_OWNER = 2600
MAX_REPORT_CHARS = 42000000
WRAPPERS = {
  0x4451050:"ComputeShader.SetFloat(string,float)",
  0x44500A0:"ComputeShader.SetFloat(int,float)",
  0x4450260:"ComputeShader.SetFloatArray(int,float[])",
  0x44514B0:"ComputeShader.SetFloatArray(string,float[])",
  0x4451100:"ComputeShader.SetInt(string,int)",
  0x4450180:"ComputeShader.SetVector(int,Vector4)",
  0x44511B0:"ComputeShader.SetVector(string,Vector4)",
  0x1ECA6C0:"Vegetation culling wrapper 1",
  0x1ECAA56:"Vegetation culling wrapper 2",
  0x1ECAE8F:"Vegetation culling wrapper 3",
  0x45075C0:"Vegetation culling wrapper 4",
  0x4507960:"Vegetation culling wrapper 5",
  0x43F87B0:"terrainDetailDensityScale setter wrapper",
  0x43F8760:"terrainDetailDensityScale getter wrapper",
  0x4509140:"Terrain detail object density wrapper"
}
INTEREST = re.compile(r"segmentgrass|generatecount|vegetationvisibility|vegetationcull|vegetationnew|vegetationdensity|densityscale|foliage|grass|plantspawn|leaf|culldistance|homegrass|m_enablevegetation|setvegetationshow|setvegetationvisible|instancebuffer|instancecount|densitymap", re.I)
API_RE = re.compile(r"ComputeShader::(SetFloat|SetInt|SetFloatArray|SetVector|SetTexture|Internal_SetBuffer|Internal_SetGraphicsBuffer|Dispatch|FindKernel|GetKernelThreadGroupSizes)|QualitySettings::(set_softVegetation|set_terrainDetailDensityScale|set_terrainDetailDistance)|Terrain::set_detailObjectDensity|TerrainData::set_detailObjectDensity|VegetationMultiDraw::|ScheduleVegetationCullingJob", re.I)
_WMM = _WBASE = _WTARGETS = _WMD = None

def init_worker(path, base, targets):
    global _WMM, _WBASE, _WTARGETS, _WMD
    f = open(path, "rb")
    _WMM = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    _WBASE, _WTARGETS = base, targets
    _WMD = Cs(CS_ARCH_X86, CS_MODE_64)
    _WMD.detail = True

def scan_chunk(chunk):
    hits, decoded, errors = [], 0, 0
    for a, b, off in chunk:
        if off is None: continue
        try:
            for ins in _WMD.disasm(_WMM[off:off+b-a], _WBASE+a):
                decoded += 1
                dest = kind = None
                if ins.operands and ins.operands[0].type == X86_OP_MEM:
                    op = ins.operands[0]
                    if op.mem.base == X86_REG_RIP:
                        dest = ins.address + ins.size + op.mem.disp - _WBASE
                        rd, wr = bool(op.access & 1), bool(op.access & 2)
                        kind = "RIP_READ_WRITE" if rd and wr else "RIP_WRITE" if wr else "RIP_READ" if rd else "RIP_MEMORY"
                elif ins.operands and ins.operands[0].type == X86_OP_IMM and (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)):
                    dest = ins.operands[0].imm - _WBASE
                    kind = "DIRECT_CALL" if ins.group(CS_GRP_CALL) else "DIRECT_JUMP"
                if dest in _WTARGETS:
                    hits.append((dest, a, ins.address-_WBASE, ins.mnemonic, ins.op_str, kind))
        except Exception:
            errors += 1
    return decoded, errors, hits

def hashfile(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for z in iter(lambda:f.read(4*1024*1024),b""): h.update(z)
    return h.hexdigest()

def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]

def parse_pe(mm):
    if mm[:2] != b"MZ": raise SystemExit("INVALID_MZ")
    pe=u32(mm,0x3c); op=pe+24; ns=u16(mm,pe+6); osz=u16(mm,pe+20)
    if mm[pe:pe+4] != b"PE\0\0" or u16(mm,op)!=0x20b: raise SystemExit("INVALID_PE32_PLUS")
    base=u64(mm,op+24)
    if base != BASE_EXPECTED: raise SystemExit("IMAGE_BASE_CHANGED="+hex(base))
    sec=[]
    for i in range(ns):
        o=op+osz+i*40
        sec.append((mm[o:o+8].split(b"\0")[0].decode("ascii","replace"),u32(mm,o+12),u32(mm,o+8),u32(mm,o+16),u32(mm,o+20)))
    def sf(r):
        for s in sec:
            if s[1] <= r < s[1]+max(s[2],s[3]): return s
        return None
    def rf(r):
        s=sf(r)
        return s[4]+r-s[1] if s and r-s[1] < s[3] else None
    return base,sec,sf,rf,op

def parse_api_targets(path):
    out=collections.defaultdict(set)
    rx=re.compile(r"^TARGET_RVA=0x([0-9A-Fa-f]+)\s+LABELS=(.*)$")
    with open(path,"r",encoding="utf-8",errors="replace") as f:
        for line in f:
            m=rx.match(line.strip())
            if not m: continue
            r=int(m.group(1),16); labels=m.group(2)
            names=re.findall(r"V11_API_STRING:[^|]+",labels)
            for name in names:
                if API_RE.search(name): out[r].add(name.strip())
            if re.search(r"METHOD_SLOT.*(COMPUTE_SHADER|VEGETATION_CULLING|TERRAIN_DETAIL)",labels,re.I):
                out[r].add("METHOD_SLOT: "+labels[:360])
    for r,n in WRAPPERS.items(): out[r].add("KNOWN_WRAPPER: "+n)
    out[ICALL_RESOLVER].add("IL2CPP icall resolver")
    return out

def parse_v26(csvpath, sumpath):
    sbo=collections.defaultdict(list); sites=collections.defaultdict(dict); high=set()
    with open(csvpath,"r",encoding="utf-8-sig",newline="") as f:
        rd=csv.reader(f); next(rd,None)
        for row in rd:
            if len(row)<7: continue
            try: cell=int(row[0],16); owner=int(row[2],16); site=int(row[3],16)
            except Exception: continue
            val=row[1]
            sbo[owner].append((cell,val,site,row[4],row[5],row[6]))
            sites[owner][site]=val
            if INTEREST.search(val): high.add(owner)
    joint=set(); jdata={}
    with open(sumpath,"r",encoding="utf-8",errors="replace") as f:
        for line in f:
            m=re.match(r"JOINT_OWNER=0x([0-9A-Fa-f]+)\s+STRINGS=(.*?)\s+APIs=(.*)$",line.strip())
            if m:
                o=int(m.group(1),16); joint.add(o); jdata[o]=(m.group(2),m.group(3))
    return sbo,sites,high,joint,jdata

def get_cstring(mm,off,n=240):
    if off is None or off<0 or off>=len(mm): return None
    b=mm[off:min(len(mm),off+n)].split(b"\0",1)[0]
    if len(b)<4: return None
    try: s=b.decode("utf-8")
    except Exception:
        try: s=b.decode("ascii")
        except Exception: return None
    return s if all(c.isprintable() or c in "\t" for c in s) else None

def main():
    if len(sys.argv)!=7:
        raise SystemExit("usage: script.py GameAssembly.dll V26_report.txt V26_csv.csv V26_SUMMARY.txt V20_report.txt output_dir")
    dll,v26report,v26csv,v26summary,v20,out=sys.argv[1:]
    for p in (dll,v26report,v26csv,v26summary,v20):
        if not os.path.isfile(p): raise SystemExit("REQUIRED_INPUT_MISSING="+p)
    dh=hashfile(dll)
    if dh!=EXPECTED_DLL: raise SystemExit("DLL_SHA256_MISMATCH="+dh)
    os.makedirs(out,exist_ok=True)
    api=parse_api_targets(v20)
    strings,sites,high,joint,jdata=parse_v26(v26csv,v26summary)
    f=open(dll,"rb"); mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
    base,sec,sf,rf,op=parse_pe(mm)
    pdata=next((x for x in sec if x[0]==".pdata"),None)
    if not pdata: raise SystemExit("P_DATA_MISSING")
    er=u32(mm,op+112+24); es=u32(mm,op+112+28); eo=rf(er)
    if eo is None or not es: raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
    funcs=[]
    for i in range(es//12):
        a=u32(mm,eo+i*12); b=u32(mm,eo+i*12+4)
        if b>a and b-a<=0x20000: funcs.append((a,b,rf(a)))
    funcs.sort(); fmap={x[0]:x for x in funcs}
    if len(funcs)<300000: raise SystemExit("FUNCTION_TABLE_INCOMPLETE="+str(len(funcs)))
    ranked=sorted(high,key=lambda o:(0 if any(re.search(r"segmentgrass|generatecount|_vegetationvisibility|densityscale|plantspawn|foliagevoxel",s,re.I) for _,s,*_ in strings.get(o,[])) else 1,o))
    candidates=set(joint)
    for o in ranked:
        if len(candidates)>=MAX_OWNERS: break
        candidates.add(o)
    missing=sorted(o for o in candidates if o not in fmap)
    targets=set(api)
    chunks=[funcs[i:i+2200] for i in range(0,len(funcs),2200)]
    workers=max(1,min(8,(os.cpu_count() or 2)-1))
    hits=[]; decoded=errors=done=0; t0=time.time()
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers,initializer=init_worker,initargs=(dll,base,targets)) as pool:
        for dd,ee,hh in pool.map(scan_chunk,chunks,chunksize=1):
            decoded+=dd; errors+=ee; hits.extend(hh); done+=1
            if done%24==0:
                print("V27_PROGRESS=%d/%d INSTRUCTIONS=%d API_XREFS=%d ELAPSED=%.1f"%(done,len(chunks),decoded,len(hits),time.time()-t0),flush=True)
    elapsed=time.time()-t0
    hbo=collections.defaultdict(list)
    for h in hits: hbo[h[1]].append(h)
    csvout=os.path.join(out,"03_EXACT_UNITY_API_NATIVE_XREFS_V27.csv")
    with open(csvout,"w",newline="",encoding="utf-8-sig") as cf:
        w=csv.writer(cf); w.writerow(["target_rva","target_labels","owner_rva","site_rva","xref_kind","mnemonic","operands"])
        for target,owner,site,mn,ops,kind in sorted(hits,key=lambda x:(x[1],x[2],x[0])):
            w.writerow([hex(target)," | ".join(sorted(api.get(target,()))),hex(owner),hex(site),kind,mn,ops])
    apireport=os.path.join(out,"01_EXACT_UNITY_API_CALLER_CROSSWALK_V27.txt")
    al=["ANIIMO V27 EXACT UNITY API / METHOD-SLOT / WRAPPER CROSSWALK (READ ONLY)", "DLL_SHA256="+dh,
        "FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS_DECODED=%d"%decoded,"DECODE_ERRORS=%d"%errors,
        "API_TARGETS=%d"%len(api),"API_XREFS=%d"%len(hits),"API_XREF_OWNERS=%d"%len(hbo),
        "V26_JOINT_OWNERS=%d"%len(joint),"SCAN_WORKERS=%d"%workers,"ELAPSED_SECONDS=%.1f"%elapsed,
        "READ_ONLY=True","","[API TARGET MAP]"]
    for target in sorted(api): al.append("TARGET_RVA=0x%X LABELS=%s"%(target," | ".join(sorted(api[target]))))
    al += ["","[NATIVE API XREFS]"]
    for target,owner,site,mn,ops,kind in sorted(hits,key=lambda x:(x[0],x[1],x[2])):
        al.append("TARGET=0x%X OWNER=0x%X SITE=0x%X KIND=%s %s %s LABELS=%s"%(target,owner,site,kind,mn,ops," | ".join(sorted(api.get(target,())))))
    with open(apireport,"w",encoding="utf-8") as af: af.write("\n".join(al)+"\n")
    detailpath=os.path.join(out,"02_VEGETATION_OWNER_DISASSEMBLY_V27.txt")
    detail=["ANIIMO V27 TARGETED VEGETATION / GRASS OWNER DISASSEMBLY (READ ONLY)","DLL_SHA256="+dh,
            "JOINT_OWNERS_FROM_V26=%d"%len(joint),"HIGH_SIGNAL_STRING_OWNERS=%d"%len(high),
            "DETAILED_OWNERS=%d"%len(candidates),"API_XREF_OWNERS=%d"%len(hbo),
            "MISSING_FUNCTION_STARTS="+(";".join(hex(x) for x in missing)),"READ_ONLY=True",""]
    chars=sum(len(x)+1 for x in detail); md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    for owner in sorted(candidates,key=lambda o:(0 if o in joint else 1,o)):
        fn=fmap.get(owner)
        if not fn: continue
        a,b,off=fn; ss=strings.get(owner,[]); ah=hbo.get(owner,[])
        lines=["\nOWNER=0x%X END=0x%X SIZE=%d V26_STRINGS=%d V27_API_XREFS=%d JOINT=%s"%(owner,b,b-a,len(ss),len(ah),owner in joint)]
        if owner in jdata: lines.extend(["  V26_JOINT_STRINGS="+jdata[owner][0],"  V26_JOINT_APIS="+jdata[owner][1]])
        for cell,val,site,kind,mn,ops in sorted(ss,key=lambda x:(x[2],x[0])):
            lines.append("  STRING_XREF SITE=0x%X CELL=0x%X KIND=%s VALUE=%s"%(site,cell,kind,json.dumps(val,ensure_ascii=False)))
        for target,own,site,mn,ops,kind in sorted(ah,key=lambda x:(x[2],x[0])):
            lines.append("  V27_API_XREF SITE=0x%X TARGET=0x%X KIND=%s %s %s LABELS=%s"%(site,target,kind,mn,ops," | ".join(sorted(api.get(target,())))))
        if off is not None:
            insns=list(md.disasm(mm[off:off+b-a],base+a))
            for ins in insns[:MAX_INSNS_PER_OWNER]:
                rva=ins.address-base; ann=[]
                if rva in sites.get(owner,{}): ann.append("V26_STRING="+json.dumps(sites[owner][rva],ensure_ascii=False))
                if ins.operands and ins.operands[0].type==X86_OP_MEM:
                    mo=ins.operands[0]
                    if mo.mem.base==X86_REG_RIP:
                        dest=ins.address+ins.size+mo.mem.disp-base
                        if dest in api: ann.append("API_TARGET=0x%X {%s}"%(dest," | ".join(sorted(api[dest]))))
                        elif sf(dest) and sf(dest)[0]==".rdata":
                            txt=get_cstring(mm,rf(dest))
                            if txt and API_RE.search(txt): ann.append("RDATA_STRING="+json.dumps(txt,ensure_ascii=False))
                if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
                    dest=ins.operands[0].imm-base
                    if dest==ICALL_RESOLVER: ann.append("IL2CPP_ICALL_RESOLVER")
                    if dest in WRAPPERS: ann.append("KNOWN_WRAPPER="+WRAPPERS[dest])
                    if dest in api: ann.append("API_CALL_TARGET="+" | ".join(sorted(api[dest])))
                suffix=" ; "+" ; ".join(ann) if ann else ""
                lines.append("  %08X %-9s %s%s"%(rva,ins.mnemonic,ins.op_str,suffix))
            if len(insns)>MAX_INSNS_PER_OWNER: lines.append("DISASSEMBLY_TRUNCATED_INSTRUCTIONS=%d"%(len(insns)-MAX_INSNS_PER_OWNER))
        n=sum(len(x)+1 for x in lines)
        if chars+n>MAX_REPORT_CHARS: detail.append("REPORT_TRUNCATED_AT_MAX_REPORT_CHARS"); break
        detail.extend(lines); chars+=n
    with open(detailpath,"w",encoding="utf-8") as df: df.write("\n".join(detail)+"\n")
    summary=os.path.join(out,"SUMMARY.txt")
    with open(summary,"w",encoding="utf-8") as sfp:
        sfp.write("ANIIMO V27 EXACT UNITY API / VEGETATION CALLER ANALYSIS\nDLL_SHA256=%s\n"%(dh))
        sfp.write("FUNCTIONS=%d\nINSTRUCTIONS_DECODED=%d\nDECODE_ERRORS=%d\n"%(len(funcs),decoded,errors))
        sfp.write("API_TARGETS=%d\nAPI_XREFS=%d\nAPI_XREF_OWNERS=%d\n"%(len(api),len(hits),len(hbo)))
        sfp.write("V26_JOINT_OWNERS=%d\nV26_HIGH_SIGNAL_OWNERS=%d\nDETAILED_OWNERS=%d\n"%(len(joint),len(high),len(candidates)))
        sfp.write("ELAPSED_SECONDS=%.1f\n"%(elapsed))
        for name,p in (("API_REPORT",apireport),("DETAIL_REPORT",detailpath),("API_CSV",csvout)):
            sfp.write("%s=%s\n%s_BYTES=%d\n"%(name,p,name,os.path.getsize(p)))
        sfp.write("READ_ONLY=True\n")
        for target in sorted(api):
            labels=" | ".join(sorted(api[target])); n=sum(1 for h in hits if h[0]==target)
            if n or API_RE.search(labels): sfp.write("API_TARGET=0x%X XREFS=%d LABELS=%s\n"%(target,n,labels))
        for owner in sorted(joint):
            sfp.write("JOINT_OWNER=0x%X STRINGS=%d API_XREFS=%d\n"%(owner,len(strings.get(owner,[])),len(hbo.get(owner,[]))))
    with open(summary,"r",encoding="utf-8") as sfp: print(sfp.read(),end="")

if __name__=="__main__": main()
