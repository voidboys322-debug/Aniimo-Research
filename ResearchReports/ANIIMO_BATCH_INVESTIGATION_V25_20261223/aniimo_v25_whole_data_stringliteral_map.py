#!/usr/bin/env python3
# Aniimo V25: whole-.data IL2CPP StringLiteral discovery + live resolution + SetFloat caller mapping.
# READ ONLY: no game files or process memory are modified.
import os, sys, struct, hashlib, re, json, ctypes, math
from collections import defaultdict

EXPECTED_DLL="74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242"
EXPECTED_META="213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff"
IMAGE_BASE_EXPECTED=0x180000000
SETFLOAT_STRING_WRAPPER=0x4451050
TYPE_STRING_LITERAL=5
MAX_RAW_SLOTS=100000

def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]
def sha(b): return hashlib.sha256(b).hexdigest()
def typ(v): return (v & 0xE0000000)>>29
def idx27(v): return (v & 0x1FFFFFFE)>>1
def hx(v): return "0x%X"%v
def read_file(p):
    with open(p,"rb") as f:return f.read()
def parse_pe(d):
    if d[:2]!=b"MZ": raise RuntimeError("PE_MZ_MISSING")
    pe=u32(d,0x3c)
    if d[pe:pe+4]!=b"PE\0\0": raise RuntimeError("PE_SIGNATURE_MISSING")
    nsec=u16(d,pe+6); optsz=u16(d,pe+20); opt=pe+24
    if u16(d,opt)!=0x20b: raise RuntimeError("NOT_PE32_PLUS")
    imagebase=u64(d,opt+24)
    secs=[]
    for i in range(nsec):
        o=opt+optsz+i*40
        nm=d[o:o+8].split(b"\0",1)[0].decode("ascii","replace")
        secs.append(dict(name=nm,va=u32(d,o+12),vsize=u32(d,o+8),rawsize=u32(d,o+16),raw=u32(d,o+20),flags=u32(d,o+36)))
    return imagebase,secs
def get_process_reader(pid, data_sec, data_bytes, slots):
    from ctypes import wintypes
    k=ctypes.WinDLL("kernel32",use_last_error=True)
    ps=ctypes.WinDLL("psapi",use_last_error=True)
    k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]; k.OpenProcess.restype=wintypes.HANDLE
    k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID,wintypes.LPVOID,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]; k.ReadProcessMemory.restype=wintypes.BOOL
    k.CloseHandle.argtypes=[wintypes.HANDLE]
    ps.EnumProcessModulesEx.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.HMODULE),wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.DWORD]; ps.EnumProcessModulesEx.restype=wintypes.BOOL
    ps.GetModuleBaseNameW.argtypes=[wintypes.HANDLE,wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD]; ps.GetModuleBaseNameW.restype=wintypes.DWORD
    def rpm(h,addr,n):
        if n<=0:return b""
        b=ctypes.create_string_buffer(n); got=ctypes.c_size_t()
        ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),b,n,ctypes.byref(got))
        return b.raw[:got.value] if ok and got.value==n else None
    h=k.OpenProcess(0x0410,False,pid)
    if not h:return None,"OPEN_PROCESS_FAILED"
    try:
        mods=(wintypes.HMODULE*4096)(); needed=wintypes.DWORD()
        ok=ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03)
        if not ok:return None,"ENUM_MODULES_FAILED"
        count=min(4096,needed.value//ctypes.sizeof(wintypes.HMODULE)); base=None
        for mod in mods[:count]:
            nm=ctypes.create_unicode_buffer(260)
            if ps.GetModuleBaseNameW(h,mod,nm,260) and nm.value.lower()=="gameassembly.dll":
                base=mod if isinstance(mod,int) else ctypes.cast(mod,ctypes.c_void_p).value
                break
        if not base:return None,"GAMEASSEMBLY_NOT_FOUND"
        # Read the complete raw .data region once; fall back to individual cells if it fails.
        bulk=rpm(h,base+data_sec["va"],data_sec["rawsize"])
        strings={}; rows=[]
        for r,p,t,refs in slots:
            cellval=None
            off=r-data_sec["va"]
            if bulk is not None and 0<=off<=len(bulk)-8:
                cellval=u64(bulk,off)
            else:
                raw=rpm(h,base+r,8)
                if raw:cellval=u64(raw,0)
            decoded="UNRESOLVED_OR_NOT_A_POINTER"
            if cellval is not None and 0x10000<cellval<0x0000800000000000:
                if cellval in strings:
                    decoded=strings[cellval]
                else:
                    hdr=rpm(h,cellval+0x10,4)
                    if hdr:
                        slen=struct.unpack("<i",hdr)[0]
                        if 0<=slen<=2048:
                            txt=rpm(h,cellval+0x14,slen*2) if slen else b""
                            if txt is not None:
                                try:
                                    st=txt.decode("utf-16le")
                                    if all(ch.isprintable() or ch in "\t\r\n" for ch in st):
                                        decoded=json.dumps(st,ensure_ascii=False)
                                except Exception:pass
                    strings[cellval]=decoded
            rows.append((pid,base,r,t,refs,cellval,decoded))
        return rows,"READ_ATTEMPTED"
    finally:
        k.CloseHandle(h)

def main():
    if len(sys.argv)<5: raise SystemExit("usage: V25.py GameAssembly.dll global-metadata.dat V20_native_xref.txt output_dir [comma-separated-pids]")
    dllp,metap,nativep,out=sys.argv[1:5]
    pids=[int(x) for x in (sys.argv[5].split(",") if len(sys.argv)>5 and sys.argv[5].strip() else []) if x.strip().isdigit()]
    os.makedirs(out,exist_ok=True)
    d=read_file(dllp); m=read_file(metap); ds=sha(d); ms=sha(m)
    if ds!=EXPECTED_DLL:raise SystemExit("DLL_SHA256_MISMATCH="+ds)
    if ms!=EXPECTED_META:raise SystemExit("METADATA_SHA256_MISMATCH="+ms)
    imagebase,secs=parse_pe(d)
    if imagebase!=IMAGE_BASE_EXPECTED:raise SystemExit("IMAGE_BASE_CHANGED="+hx(imagebase))
    data=next((s for s in secs if s["name"]==".data"),None)
    rd=next((s for s in secs if s["name"]==".rdata"),None)
    if not data or not rd:raise SystemExit("DATA_OR_RDATA_SECTION_MISSING")

    # Map all aligned .rdata VA64 pointers into .data.
    rdata_refs=defaultdict(list); r_lo=rd["raw"]; r_hi=min(len(d),r_lo+rd["rawsize"])
    d_lo=data["va"]; d_hi=data["va"]+data["rawsize"]
    rdata_data_ptrs=0
    for p in range((r_lo+7)//8*8,r_hi-7,8):
        v=u64(d,p)
        if imagebase+d_lo<=v<imagebase+d_hi:
            rdata_data_ptrs+=1
            target=v-imagebase
            rdata_refs[target].append(p)

    # Scan the entire raw .data section for type-5 qwords, not just the V24 39-slot window.
    raw_slots=[]; start=(data["va"]+7)//8*8; end=data["va"]+data["rawsize"]
    for r in range(start,end-7,8):
        p=data["raw"]+(r-data["va"])
        if p<0 or p+8>len(d):continue
        q=u64(d,p); lo=q&0xffffffff; hi=q>>32
        if hi==0 and typ(lo)==TYPE_STRING_LITERAL:
            raw_slots.append((r,p,lo))
    if len(raw_slots)>MAX_RAW_SLOTS:
        raise SystemExit("RAW_TYPE5_SLOT_LIMIT_EXCEEDED="+str(len(raw_slots)))

    # Correlate each token cell with static .rdata pointers and V20 native code xrefs.
    raw_rvas={r for r,p,t in raw_slots}
    code_refs=defaultdict(list); owners_by_cell=defaultdict(set); owner_cells=defaultdict(set)
    native_status="NOT_FOUND"
    if os.path.isfile(nativep):
        native_status="SCANNED"
        pat=re.compile(r"(?:RIP_READ|RIP_ADDRESS|RIP_READ_WRITE|RIP_WRITE) TARGET=0x([0-9A-Fa-f]+) OWNER=0x([0-9A-Fa-f]+)(?:-0x[0-9A-Fa-f]+)? SITE=0x([0-9A-Fa-f]+)")
        with open(nativep,"r",encoding="utf-8",errors="replace") as f:
            for line in f:
                mt=pat.search(line)
                if not mt:continue
                target=int(mt.group(1),16); owner=int(mt.group(2),16); site=int(mt.group(3),16)
                if target in raw_rvas:
                    code_refs[target].append((owner,site,line.strip()))
                    owners_by_cell[target].add(owner); owner_cells[owner].add(target)

    slots=[]
    for r,p,t in raw_slots:
        refs=rdata_refs.get(r,[])
        crefs=code_refs.get(r,[])
        slots.append((r,p,t,len(refs),len(crefs)))
    # Keep all type-5 candidates for live resolution. False positives remain unresolved.
    slots.sort(key=lambda x:x[0])
    live_rows=[]; live_status="NOT_REQUESTED_OR_NOT_WINDOWS"
    if os.name=="nt" and ctypes.sizeof(ctypes.c_void_p)==8 and pids:
        live_status="READ_ATTEMPTED"
        for pid in pids:
            try:
                rdrows,status=get_process_reader(pid,data,d,[(r,p,t,refs) for r,p,t,refs,cr in slots])
                if rdrows is None:live_rows.append((pid,status))
                else:live_rows.extend(rdrows)
            except Exception as e:
                live_rows.append((pid,"ERROR:"+repr(e)))
    live_by_rva={row[2]:row for row in live_rows if len(row)==7}
    decoded_by_rva={r:row[6] for r,row in live_by_rva.items()}
    decoded_strings=[(r,p,t,refs,cr,decoded_by_rva.get(r,"NOT_READ")) for r,p,t,refs,cr in slots]
    good=[x for x in decoded_strings if x[5].startswith('"')]
    kw=re.compile(r"density|veget|grass|foliage|terrain|detail|instance|generate|wind|cull|blade|leaf|tree|plant|slope|toe|shoulder|clip",re.I)
    relevant=[x for x in good if kw.search(x[5])]
    density=[x for x in good if re.search(r"density",x[5],re.I)]
    grass=[x for x in good if re.search(r"grass|veget|foliage|blade|leaf|plant",x[5],re.I)]

    # Read only relevant caller disassembly blocks from the published V20 xref report.
    setfloat_owners=set(); owner_blocks={}; current=None; capture=False
    if owners_by_cell and os.path.isfile(nativep):
        with open(nativep,"r",encoding="utf-8",errors="replace") as f:
            for line in f:
                mh=re.match(r"OWNER=0x([0-9A-Fa-f]+) END=",line)
                if mh:
                    current=int(mh.group(1),16); capture=current in owner_cells
                    if capture:owner_blocks[current]=[]
                    continue
                if capture and current is not None:
                    if "call" in line.lower():
                        owner_blocks[current].append(line.rstrip())
                        if re.search(r"call\s+0x184451050\b",line,re.I):setfloat_owners.add(current)
    setfloat_map=[]
    for owner in sorted(setfloat_owners):
        cells=sorted(owner_cells.get(owner,[]))
        names=[(r,decoded_by_rva.get(r,"NOT_READ")) for r in cells]
        setfloat_map.append((owner,names,owner_blocks.get(owner,[])))

    report=os.path.join(out,"01_WHOLE_DATA_STRINGLITERAL_LIVE_MAP_V25.txt")
    with open(report,"w",encoding="utf-8") as f:
        w=lambda x="":f.write(str(x)+"\n")
        w("ANIIMO V25 WHOLE .DATA STRINGLITERAL + LIVE STRING + SETFLOAT CALLER MAP (READ ONLY)")
        w("DLL_SHA256="+ds);w("METADATA_SHA256="+ms);w("IMAGE_BASE=0x%X"%imagebase)
        w("UNITY_ENGINE_VERSION=2022.3.62f1 (from V23 Player.log)")
        w("DATA_RVA=0x%X DATA_RAW_SIZE=0x%X"%(data["va"],data["rawsize"]))
        w("RDATA_RVA=0x%X RDATA_RAW_SIZE=0x%X"%(rd["va"],rd["rawsize"]))
        w("RDATA_TO_DATA_POINTERS=%d"%rdata_data_ptrs)
        w("RAW_TYPE5_QWORDS_IN_WHOLE_DATA=%d"%len(raw_slots))
        w("V20_NATIVE_XREF_STATUS="+native_status)
        w("TYPE5_WITH_RDATA_REF=%d"%sum(1 for x in slots if x[3]))
        w("TYPE5_WITH_NATIVE_CODE_REF=%d"%sum(1 for x in slots if x[4]))
        w("TYPE5_WITH_RDATA_OR_CODE_REF=%d"%sum(1 for x in slots if x[3] or x[4]))
        w("PIDS="+(",".join(map(str,pids)) if pids else "NONE"))
        w("LIVE_STATUS="+live_status)
        w("LIVE_SLOT_ROWS=%d"%sum(1 for x in live_rows if len(x)==7))
        w("LIVE_DECODED_STRINGS=%d"%len(good))
        w("DENSITY_STRING_MATCHES=%d"%len(density))
        w("GRASS_OR_VEGETATION_STRING_MATCHES=%d"%len(grass))
        w("SETFLOAT_STRING_CALLER_FUNCTIONS=%d"%len(setfloat_map))
        w("\n[ALL WHOLE-.DATA TYPE-5 TOKENS]")
        for r,p,t,refs,cr in slots:
            dec=decoded_by_rva.get(r,"NOT_READ")
            w("CELL_RVA=0x%X FILE=0x%X TOKEN=0x%08X INDEX_V27_PLUS=%d RDATA_REFS=%d CODE_REFS=%d LIVE_STRING=%s"%(r,p,t,idx27(t),refs,cr,dec))
        w("\n[ALL DENSITY-NAMED STRINGS]")
        for r,p,t,refs,cr,dec in density:w("CELL_RVA=0x%X TOKEN=0x%08X STRING=%s"%(r,t,dec))
        w("\n[ALL GRASS / VEGETATION / FOLIAGE STRINGS]")
        for r,p,t,refs,cr,dec in grass:w("CELL_RVA=0x%X TOKEN=0x%08X STRING=%s"%(r,t,dec))
        w("\n[OTHER SEMANTICALLY RELEVANT STRINGS]")
        for r,p,t,refs,cr,dec in relevant:
            if (r,p,t,refs,cr,dec) not in density and (r,p,t,refs,cr,dec) not in grass:
                w("CELL_RVA=0x%X TOKEN=0x%08X STRING=%s"%(r,t,dec))
        w("\n[CODE XREFS FROM V20]")
        for r,p,t,refs,cr in slots:
            for owner,site,line in code_refs.get(r,[]):
                w("CELL_RVA=0x%X STRING=%s OWNER=0x%X SITE=0x%X EDGE=%s"%(r,decoded_by_rva.get(r,"NOT_READ"),owner,site,line))
        w("\n[OWNERS THAT CALL STRING-BASED COMPUTESHADER.SETFLOAT]")
        for owner,names,calls in setfloat_map:
            w("OWNER=0x%X"%owner)
            for r,n in names:w("  CELL_RVA=0x%X STRING=%s"%(r,n))
            for c in calls:w("  %s"%c)
        w("\n[INTERPRETATION]")
        w("V25 scans the entire raw .data section for qwords with MetadataUsage type 5; it is not limited to the prior V24 39-cell region.")
        w("A live string is accepted only after reading a plausible x64 IL2CPP String object and validating UTF-16 printable content.")
        w("A native caller is linked only when the V20 xref report contains a matching cell reference and the owner disassembly contains a direct call to RVA 0x4451050 (string-based Shader.PropertyToID -> ComputeShader.SetFloat wrapper).")
        w("No process memory or game files are modified. V24's five focus strings were tone/clip parameters, not _DensityScale.")
    summary=os.path.join(out,"SUMMARY.txt")
    with open(summary,"w",encoding="utf-8") as f:
        f.write("ANIIMO V25 WHOLE .DATA STRINGLITERAL LIVE MAP\n")
        f.write("DLL_SHA256=%s\nMETADATA_SHA256=%s\n"%(ds,ms))
        f.write("RAW_TYPE5_QWORDS=%d\nTYPE5_WITH_RDATA_REF=%d\nTYPE5_WITH_NATIVE_CODE_REF=%d\n"%(len(raw_slots),sum(1 for x in slots if x[3]),sum(1 for x in slots if x[4])))
        f.write("RDATA_TO_DATA_POINTERS=%d\nNATIVE_XREF_STATUS=%s\n"%(rdata_data_ptrs,native_status))
        f.write("PIDS=%s\nLIVE_SLOT_ROWS=%d\nLIVE_DECODED_STRINGS=%d\n"%((",".join(map(str,pids)) if pids else "NONE"),sum(1 for x in live_rows if len(x)==7),len(good)))
        f.write("DENSITY_STRING_MATCHES=%d\nGRASS_OR_VEGETATION_STRING_MATCHES=%d\n"%(len(density),len(grass)))
        f.write("SETFLOAT_STRING_CALLER_FUNCTIONS=%d\n"%(len(setfloat_map)))
        f.write("REPORT=%s\nREPORT_BYTES=%d\nREAD_ONLY=True\n"%(report,os.path.getsize(report)))
        for r,p,t,refs,cr,dec in density[:100]:f.write("DENSITY=0x%X %s\n"%(r,dec))
        for r,p,t,refs,cr,dec in grass[:100]:f.write("GRASS=0x%X %s\n"%(r,dec))
        for owner,names,calls in setfloat_map:
            f.write("SETFLOAT_OWNER=0x%X CELLS=%s\n"%(owner,",".join("0x%X=%s"%(r,n) for r,n in names)))
    print(open(summary,"r",encoding="utf-8").read(),end="")

if __name__=="__main__":main()
